#!/usr/bin/env python3
"""
EFS Key Extractor — Unicorn emulation of Appdome rulebase key derivation.

Emulates sub_281D58 (RSA key parse + derive) natively in Unicorn ARM64,
then extracts the derived key from qword_C05650.

Usage:
    python efs_key_extract.py oxide_1.13.1019_libloader/libloader
"""

import struct
import sys
from pathlib import Path

from unicorn import *
from unicorn.arm64_const import *

# ── Constants from IDA ──────────────────────────────────────────────

FUNC_281D58     = 0x281D58    # rulebase key derive (calls RSA parse + derive)
FUNC_281DA8     = 0x281DA8    # rulebase init (uses derived key)

# Globals
QWORD_C05650    = 0xC05650    # derived crypto context (output of 281D58)
QWORD_C05658    = 0xC05658    # parsed rulebase dictionary
BYTE_C05660     = 0xC05660    # rulebase blob name (decrypted)
BYTE_C05673     = 0xC05673    # init flag
QWORD_BDB796    = 0xBDB796    # feature flags
DWORD_BDC348    = 0xBDC348    # page size
DWORD_C1E048    = 0xC1E048    # hw crypto bitmask

# dispatch_once tokens (need to be 0 = not yet executed)
ONCE_BDC2C8     = 0xBDC2C8
ONCE_BDBA20     = 0xBDBA20
ONCE_BF0008     = 0xBF0008

# Memory layout
STACK_TOP       = 0x80000000
STACK_SIZE      = 0x200000
HEAP_BASE       = 0x200000000
HEAP_SIZE       = 0x10000000    # 256MB for crypto allocations

# Stubs
STUB_BASE       = 0x300000000
STUB_SIZE       = 0x10000


class HeapAllocator:
    def __init__(self, base, size):
        self.base = base
        self.ptr = base + 0x1000  # skip first page
        self.end = base + size
        self.allocs = {}

    def malloc(self, size):
        size = max(size, 8)
        aligned = (size + 0xF) & ~0xF
        if self.ptr + aligned > self.end:
            raise MemoryError(f"Heap exhausted at {self.ptr:#x}")
        ptr = self.ptr
        self.ptr += aligned
        self.allocs[ptr] = aligned
        return ptr

    def calloc(self, n, size):
        ptr = self.malloc(n * size)
        return ptr

    def free(self, ptr):
        pass  # no-op, heap grows only


def load_binary(path):
    """Load Mach-O, return (data, segments)."""
    data = Path(path).read_bytes()
    if struct.unpack_from('<I', data, 0)[0] != 0xFEEDFACF:
        raise ValueError("Not a 64-bit Mach-O")
    ncmds = struct.unpack_from('<I', data, 16)[0]
    segments = []
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<II', data, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            name = data[off+8:off+24].split(b'\x00')[0].decode()
            va, vsz, fo, fsz = struct.unpack_from('<QQQQ', data, off+24)
            segments.append((name, va, vsz, fo, fsz))
        off += cmdsize
    return data, segments


def setup_emulator(binary_path):
    """Map binary + stack + heap, install hooks."""
    data, segments = load_binary(binary_path)

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    heap = HeapAllocator(HEAP_BASE, HEAP_SIZE)

    # Map segments
    for name, va, vsz, fo, fsz in segments:
        if vsz == 0:
            continue
        base = va & ~0xFFF
        size = ((va + vsz - base + 0xFFF) & ~0xFFF)
        try:
            mu.mem_map(base, size, UC_PROT_ALL)
            if fsz > 0:
                mu.mem_write(va, data[fo:fo+fsz])
        except UcError:
            pass

    # Stack
    mu.mem_map(STACK_TOP - STACK_SIZE, STACK_SIZE, UC_PROT_ALL)
    mu.reg_write(UC_ARM64_REG_SP, STACK_TOP - 0x1000)

    # Heap
    mu.mem_map(HEAP_BASE, HEAP_SIZE, UC_PROT_ALL)

    # Stub page for hook returns
    mu.mem_map(STUB_BASE, STUB_SIZE, UC_PROT_ALL)
    # Write RET instruction at stub base
    mu.mem_write(STUB_BASE, b'\xC0\x03\x5F\xD6')  # RET

    # Pre-set globals
    mu.mem_write(BYTE_C05673, b'\x00')          # init flag = not done
    mu.mem_write(DWORD_BDC348, struct.pack('<I', 0x4000))  # page size = 16KB

    return mu, heap, data


# ── Import hooks ────────────────────────────────────────────────────

# sub_8D0A50 = malloc(size) → returns heap ptr
# sub_8D018C = malloc(size) → returns heap ptr
# sub_8D0378 = calloc(n, size) → returns zeroed heap ptr
# sub_8D0174 = free(ptr)
# sub_8D0A74 = memcpy(dst, src, n)
# sub_8D036C = memset(dst, 0, n)  [bzero]
# sub_8D0F30 = dispatch_once(token, block) → call block if token==0
# sub_8D0228 = __cxa_throw / abort
# sub_8D07C8 = dlsym(RTLD_DEFAULT, name) → 0 (not found)
# sub_8D1218 = strlen(s)
# sub_8D11DC = strcmp(a, b)
# sub_8D120C = printf/log
# sub_8D12D8 = strtol-like
# sub_8D114C = syscall check (return 0 = success)
# sub_8D1140 = sigaction
# sub_8D111C = sigaction restore
# sub_8D13BC = vm_allocate(task, addr_ptr, size, flags)

HOOK_FUNCS = {
    0x8D0A50: 'malloc',
    0x8D018C: 'malloc',
    0x8D0378: 'calloc',
    0x8D0174: 'free',
    0x8D0A74: 'memcpy',
    0x8D036C: 'bzero',
    0x8D0F30: 'dispatch_once',
    0x8D0228: 'abort',
    0x8D07C8: 'dlsym',
    0x8D1218: 'strlen',
    0x8D11DC: 'strcmp',
    0x8D120C: 'nop',
    0x8D12D8: 'strtol',
    0x8D114C: 'return_0',
    0x8D1140: 'nop',
    0x8D111C: 'nop',
    0x8D13BC: 'vm_allocate',
    0x8D06E4: 'nop',        # cleanup
    0x8D0B58: 'nop',        # objc_alloc
    0x8D0CB4: 'nop',        # objc_msgSend
    0x8D0C78: 'nop',        # objc_msgSend
    0x8D0CCC: 'nop',        # objc_msgSend
    0x8D0C9C: 'nop',        # objc_release
    0x8D0B28: 'mmap',       # mmap
    0x8D0EA0: 'nop',        # dispatch_once variant
    0x8D01D4: 'nop',        # objc retain
    0x8D0F68: 'nop',        # another dispatch
    0x8D10C8: 'nop',        # NSString conversion
    # Crypto engine init — force success
    0x14152C: 'return_1',
    0x141548: 'return_1',
    # Error handler — suppress (don't abort)
    0xE43C0: 'nop',
}


def install_hooks(mu, heap):
    """Hook imported functions via code callback."""

    def hook_code(uc, address, size, user_data):
        if address not in HOOK_FUNCS:
            return

        func_name = HOOK_FUNCS[address]
        x0 = uc.reg_read(UC_ARM64_REG_X0)
        x1 = uc.reg_read(UC_ARM64_REG_X1)
        x2 = uc.reg_read(UC_ARM64_REG_X2)
        lr = uc.reg_read(UC_ARM64_REG_LR)

        if func_name == 'malloc':
            size_val = x0 if x0 > 0 else 16
            ptr = heap.malloc(size_val)
            uc.reg_write(UC_ARM64_REG_X0, ptr)
            uc.reg_write(UC_ARM64_REG_PC, lr)

        elif func_name == 'calloc':
            ptr = heap.calloc(x0, x1)
            uc.reg_write(UC_ARM64_REG_X0, ptr)
            uc.reg_write(UC_ARM64_REG_PC, lr)

        elif func_name == 'free':
            heap.free(x0)
            uc.reg_write(UC_ARM64_REG_PC, lr)

        elif func_name == 'memcpy':
            if x2 > 0 and x2 < 0x1000000:
                src_data = bytes(uc.mem_read(x1, x2))
                uc.mem_write(x0, src_data)
            uc.reg_write(UC_ARM64_REG_PC, lr)

        elif func_name == 'bzero':
            if x1 > 0 and x1 < 0x1000000:
                uc.mem_write(x0, b'\x00' * x1)
            uc.reg_write(UC_ARM64_REG_PC, lr)

        elif func_name == 'dispatch_once':
            # x0 = token_ptr, x1 = block_func_ptr
            # dispatch_once: if *token == 0, call block, set *token = -1
            # Apple's dispatch_once doesn't return a value, but the Appdome
            # wrapper sub_14152C checks the token after the call.
            try:
                token = struct.unpack('<Q', bytes(uc.mem_read(x0, 8)))[0]
            except:
                token = 1
            if token == 0 and x1 != 0:
                # Mark as done FIRST (so nested calls see it's done)
                uc.mem_write(x0, struct.pack('<Q', 0xFFFFFFFFFFFFFFFF))
                # Call block function
                uc.reg_write(UC_ARM64_REG_LR, lr)
                uc.reg_write(UC_ARM64_REG_PC, x1)
            else:
                # Already done — token already non-zero
                uc.reg_write(UC_ARM64_REG_PC, lr)

        elif func_name == 'dlsym':
            uc.reg_write(UC_ARM64_REG_X0, 0)  # not found
            uc.reg_write(UC_ARM64_REG_PC, lr)

        elif func_name == 'strlen':
            if x0 > 0:
                try:
                    s = bytes(uc.mem_read(x0, 4096))
                    length = s.index(0) if 0 in s else len(s)
                except:
                    length = 0
                uc.reg_write(UC_ARM64_REG_X0, length)
            else:
                uc.reg_write(UC_ARM64_REG_X0, 0)
            uc.reg_write(UC_ARM64_REG_PC, lr)

        elif func_name == 'strcmp':
            try:
                s1 = bytes(uc.mem_read(x0, 256))
                s2 = bytes(uc.mem_read(x1, 256))
                s1 = s1[:s1.index(0)] if 0 in s1 else s1
                s2 = s2[:s2.index(0)] if 0 in s2 else s2
                result = 0 if s1 == s2 else (1 if s1 > s2 else -1)
            except:
                result = -1
            uc.reg_write(UC_ARM64_REG_X0, result & 0xFFFFFFFF)
            uc.reg_write(UC_ARM64_REG_PC, lr)

        elif func_name == 'vm_allocate':
            # x0 = task, x1 = addr_ptr, x2 = size, x3 = flags
            size_val = x2 if x2 > 0 else 0x4000
            ptr = heap.malloc(size_val)
            uc.mem_write(x1, struct.pack('<Q', ptr))
            uc.reg_write(UC_ARM64_REG_X0, 0)  # KERN_SUCCESS
            uc.reg_write(UC_ARM64_REG_PC, lr)

        elif func_name == 'mmap':
            # x0=addr, x1=len, x2=prot, x3=flags, x4=fd, x5=offset
            size_val = x1 if x1 > 0 else 0x4000
            ptr = heap.malloc(size_val)
            uc.reg_write(UC_ARM64_REG_X0, ptr)
            uc.reg_write(UC_ARM64_REG_PC, lr)

        elif func_name == 'strtol':
            uc.reg_write(UC_ARM64_REG_X0, 0)
            uc.reg_write(UC_ARM64_REG_PC, lr)

        elif func_name == 'return_0':
            uc.reg_write(UC_ARM64_REG_X0, 0)
            uc.reg_write(UC_ARM64_REG_PC, lr)

        elif func_name == 'return_1':
            uc.reg_write(UC_ARM64_REG_X0, 1)
            uc.reg_write(UC_ARM64_REG_PC, lr)

        elif func_name == 'abort':
            print(f"  [!] abort called from {lr:#x}")
            uc.emu_stop()

        elif func_name == 'nop':
            uc.reg_write(UC_ARM64_REG_X0, 0)
            uc.reg_write(UC_ARM64_REG_PC, lr)

    mu.hook_add(UC_HOOK_CODE, hook_code)

    # Track which non-hooked functions are called
    call_trace = []
    def hook_bl_trace(uc, address, size, user_data):
        if address in HOOK_FUNCS:
            return
        # Check if this is a function entry (after BL)
        if len(call_trace) < 200:
            # Check if prev instruction was BL to here
            insn_bytes = bytes(uc.mem_read(address, 4))
            insn = struct.unpack('<I', insn_bytes)[0]
            # STP at function entry
            if (insn & 0xFFC00000) in (0xA9000000, 0xA9800000):
                lr = uc.reg_read(UC_ARM64_REG_LR)
                call_trace.append(f"{address:#x} (from {lr:#x})")

    mu.hook_add(UC_HOOK_CODE, hook_bl_trace)

    # Catch unmapped access
    def hook_unmapped(uc, access, address, size, value, user_data):
        pc = uc.reg_read(UC_ARM64_REG_PC)
        lr = uc.reg_read(UC_ARM64_REG_LR)
        print(f"  [!] Unmapped {address:#x} at PC={pc:#x} LR={lr:#x}")
        uc.emu_stop()
        return False

    mu.hook_add(UC_HOOK_MEM_UNMAPPED, hook_unmapped)
    return call_trace


def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <libloader_binary>")
        sys.exit(1)

    binary = sys.argv[1]
    print(f"[*] Loading {binary}...")
    mu, heap, data = setup_emulator(binary)

    print("[*] Installing hooks...")
    call_trace = install_hooks(mu, heap)

    # ── Step 1: Emulate sub_281D58 ──
    # sub_281D58 calls:
    #   sub_29BBA8(PEM_KEY @ 0xBDBAC2, 0xFFFFFFFF) → RSA parse
    #   sub_29BCB8(handle, 0, 0, 0) → derive
    #   qword_C05650 = result
    # ── Step 0: Run import resolver first ──
    # sub_8A87DC decrypts the import blob and returns decrypted buffer
    # Then the resolver cache at qword_C0A390 needs to be populated
    # But we can skip this — the crypto library functions are IN the binary,
    # they just go through stubs. The stubs need the resolver cache.
    #
    # Alternative: hook the resolver stubs to resolve directly via dlsym
    # Since we CAN'T call dlsym in Unicorn, we need to resolve statically.
    #
    # Actually, the sub_8D0XXX stubs are resolved to LIBC functions.
    # Let's populate the resolver cache with addresses of our hook stubs.
    # The resolver cache is at qword_C0A390. Each stub does:
    #   MOV X16, #idx
    #   B resolver_dispatcher
    # The dispatcher looks up cache[idx]. If cache[idx] != 0, jumps there.
    # We need cache[idx] = our hook address for each idx.

    # Parse stubs to find idx for each sub_8D0XXX
    print("[*] Populating resolver cache for import stubs...")
    # Read resolver cache base - it's at qword_C0A390 = 0 initially
    # We'll create it in heap
    cache_ptr = heap.malloc(987 * 8)  # 987 import slots
    # The resolver uses unk_C0A398 (from ADRL in dispatcher at 0x8A8BEC)
    mu.mem_write(0xC0A390, struct.pack('<Q', cache_ptr))
    mu.mem_write(0xC0A398, struct.pack('<Q', cache_ptr))
    # For each hooked function, find its stub index and write a redirect
    for stub_addr in HOOK_FUNCS:
        # Read first instruction: MOV X16, #idx → 0xD280XXXX (MOVZ X16, #imm)
        try:
            insn_bytes = bytes(mu.mem_read(stub_addr, 4))
            insn = struct.unpack('<I', insn_bytes)[0]
            if (insn & 0xFFE0001F) == 0xD2800010:  # MOVZ X16, #imm
                idx = (insn >> 5) & 0xFFFF
                # Write stub_addr into cache[idx] so dispatcher redirects to us
                mu.mem_write(cache_ptr + idx * 8, struct.pack('<Q', stub_addr))
        except:
            pass

    print("[*] Emulating sub_281D58 (RSA key derivation)...")

    # Set up: SP, LR = return address
    return_addr = STUB_BASE + 0x100
    mu.mem_write(return_addr, b'\xC0\x03\x5F\xD6')  # RET at return addr

    mu.reg_write(UC_ARM64_REG_SP, STACK_TOP - 0x2000)
    mu.reg_write(UC_ARM64_REG_LR, return_addr)
    mu.reg_write(UC_ARM64_REG_X29, STACK_TOP - 0x2000 + 0x100)

    try:
        mu.emu_start(FUNC_281D58, return_addr, timeout=30 * 1000000)  # 30 sec
        print("[+] sub_281D58 completed")
    except UcError as e:
        pc = mu.reg_read(UC_ARM64_REG_PC)
        lr = mu.reg_read(UC_ARM64_REG_LR)
        print(f"[-] Emulation error at PC={pc:#x} LR={lr:#x}: {e}")

    if call_trace:
        print(f"[*] Call trace ({len(call_trace)} entries):")
        for t in call_trace[:20]:
            print(f"    {t}")

    # Read result
    result_bytes = bytes(mu.mem_read(QWORD_C05650, 8))
    result = struct.unpack('<Q', result_bytes)[0]
    print(f"[*] qword_C05650 = {result:#x}")

    if result != 0:
        # Read the crypto context to extract key bytes
        print(f"[+] Crypto context at {result:#x}")
        ctx_data = bytes(mu.mem_read(result, 64))
        print(f"    First 64 bytes: {ctx_data.hex()}")

        # The context likely contains a pointer to key bytes
        for offset in range(0, 64, 8):
            ptr = struct.unpack_from('<Q', ctx_data, offset)[0]
            if HEAP_BASE <= ptr < HEAP_BASE + HEAP_SIZE:
                try:
                    key_data = bytes(mu.mem_read(ptr, 32))
                    print(f"    Offset +{offset}: ptr {ptr:#x} → {key_data.hex()}")
                except:
                    pass
    else:
        print("[-] Derivation returned NULL — check hooks")
        # Debug: show what happened
        for addr in [QWORD_BDB796, BYTE_C05673, DWORD_C1E048]:
            val = bytes(mu.mem_read(addr, 8))
            print(f"    {addr:#x} = {val.hex()}")


if __name__ == '__main__':
    main()

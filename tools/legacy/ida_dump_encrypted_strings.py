"""
Appdome Encrypted String Reference Dumper (IDA Python)
======================================================
Extracts all encrypted string references from an Appdome-protected binary
by scanning cross-references to the string decryption function.

Usage (inside IDA):
    File -> Script file... -> ida_dump_encrypted_strings.py

    Or from the IDA Python console:
        exec(open("/path/to/ida_dump_encrypted_strings.py").read())

Output:
    - JSON file at /tmp/appdome_strings_dump.json
    - Summary table printed to IDA console

The script finds all xrefs to the decryption routine at 0x2123CC,
then walks backwards through the preceding instructions to extract:
    - X1 (ADRL): source address of the encrypted string blob
    - X0 (ADRL/MOV): destination buffer address
    - The calling address and its containing function name
    - 64 bytes of raw encrypted data at each source address

Expects ~1042 xrefs yielding ~583 unique source addresses in the
range 0xB00000-0xBF0000.

Modules used: idaapi, idautils, idc, ida_name, ida_ua
"""

import json
import idaapi
import idautils
import idc
import ida_name
import ida_ua

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
DECRYPT_FUNC_ADDR = 0x2123CC       # Address of the string decryption function
LOOKBACK_COUNT    = 5               # How many instructions to scan backwards
RAW_READ_SIZE     = 64              # Bytes of encrypted data to capture
OUTPUT_JSON_PATH  = "/tmp/appdome_strings_dump.json"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def prev_insn_addr(ea):
    """Return the address of the instruction immediately before *ea*."""
    return idc.prev_head(ea, 0)


def decode_insn_at(ea):
    """Decode the instruction at *ea* and return an ida_ua.insn_t, or None."""
    insn = ida_ua.insn_t()
    if ida_ua.decode_insn(insn, ea) > 0:
        return insn
    return None


def operand_is_reg(ea, op_index, reg_name):
    """Check whether operand *op_index* at *ea* is the register *reg_name*."""
    op_text = idc.print_operand(ea, op_index)
    if op_text is None:
        return False
    return op_text.strip().upper() == reg_name.upper()


def get_mnem(ea):
    """Return the mnemonic string at *ea* (uppercase)."""
    m = idc.print_insn_mnem(ea)
    return m.upper() if m else ""


def scan_for_adrl_reg(call_ea, reg_name):
    """
    Walk backwards up to LOOKBACK_COUNT instructions from *call_ea* looking
    for an ADRL (or ADRP+ADD pair that IDA shows as ADRL) that loads into
    *reg_name*.  Returns the loaded immediate value, or None.
    """
    ea = call_ea
    for _ in range(LOOKBACK_COUNT):
        ea = prev_insn_addr(ea)
        if ea == idaapi.BADADDR:
            break

        mnem = get_mnem(ea)

        # ADRL Xn, #imm  -- IDA sometimes shows this as a single pseudo-insn
        if mnem == "ADRL" and operand_is_reg(ea, 0, reg_name):
            val = idc.get_operand_value(ea, 1)
            if val is not None and val != 0:
                return val

        # ADRP Xn, #page  followed by ADD Xn, Xn, #off  -- IDA may keep them
        # separate.  We handle the ADD case: if we see ADD Xn, Xn, #off we
        # peek at the next-prior instruction for a matching ADRP.
        if mnem == "ADD" and operand_is_reg(ea, 0, reg_name):
            add_off = idc.get_operand_value(ea, 2)
            prev_ea = prev_insn_addr(ea)
            if prev_ea != idaapi.BADADDR:
                if get_mnem(prev_ea) == "ADRP" and operand_is_reg(prev_ea, 0, reg_name):
                    page_val = idc.get_operand_value(prev_ea, 1)
                    if page_val is not None and add_off is not None:
                        return page_val + add_off

        # Plain MOV Xn, #imm  (less common, but possible)
        if mnem in ("MOV", "MOVZ", "MOVK") and operand_is_reg(ea, 0, reg_name):
            val = idc.get_operand_value(ea, 1)
            if val is not None and val != 0:
                return val

    return None


def read_raw_bytes(ea, size):
    """Read *size* bytes from address *ea* and return as a hex string."""
    data = idaapi.get_bytes(ea, size)
    if data is None:
        return ""
    return " ".join(f"{b:02x}" for b in data)


def guess_string_size(ea, max_scan=256):
    """
    Heuristic: read up to *max_scan* bytes and return the offset of the
    first null byte (approximate encrypted string length).  Returns
    *max_scan* if no null is found.
    """
    data = idaapi.get_bytes(ea, max_scan)
    if data is None:
        return 0
    try:
        return data.index(b"\x00")
    except ValueError:
        return max_scan


# ---------------------------------------------------------------------------
# Main extraction logic
# ---------------------------------------------------------------------------

def collect_xrefs():
    """Return a list of addresses that reference DECRYPT_FUNC_ADDR."""
    xrefs = []
    for xref in idautils.XrefsTo(DECRYPT_FUNC_ADDR, 0):
        xrefs.append(xref.frm)
    return xrefs


def extract_string_entries(xrefs):
    """
    For each xref (call site), walk backwards to find X1 (source) and
    X0 (destination) operands.  Returns a list of entry dicts.
    """
    entries = []
    seen_src = set()

    for caller in xrefs:
        try:
            src_addr = scan_for_adrl_reg(caller, "X1")
            dst_addr = scan_for_adrl_reg(caller, "X0")

            func = idaapi.get_func(caller)
            func_name = ""
            if func:
                func_name = ida_name.get_name(func.start_ea) or ""

            entry = {
                "src_addr":    f"0x{src_addr:X}" if src_addr else None,
                "dst_addr":    f"0x{dst_addr:X}" if dst_addr else None,
                "caller":      f"0x{caller:X}",
                "caller_func": func_name,
                "raw_hex":     "",
                "size_hint":   0,
            }

            if src_addr and src_addr not in seen_src:
                seen_src.add(src_addr)

            if src_addr:
                entry["raw_hex"]   = read_raw_bytes(src_addr, RAW_READ_SIZE)
                entry["size_hint"] = guess_string_size(src_addr)

            entries.append(entry)

        except Exception as exc:
            print(f"[!] Error processing xref at 0x{caller:X}: {exc}")

    return entries, seen_src


def print_summary(entries, unique_sources):
    """Print a summary table to the IDA console."""
    print("")
    print("=" * 90)
    print("  Appdome Encrypted String References")
    print("=" * 90)
    print(f"  Decryption function : 0x{DECRYPT_FUNC_ADDR:X}")
    print(f"  Total xrefs found  : {len(entries)}")
    print(f"  Unique src addrs   : {len(unique_sources)}")

    if unique_sources:
        lo = min(unique_sources)
        hi = max(unique_sources)
        print(f"  Source addr range   : 0x{lo:X} - 0x{hi:X}")

    print("-" * 90)
    print(f"  {'Caller':<14} {'Function':<30} {'Src (X1)':<14} {'Dst (X0)':<14} {'Size':>5}")
    print("-" * 90)

    for e in entries:
        src = e["src_addr"] or "N/A"
        dst = e["dst_addr"] or "N/A"
        print(f"  {e['caller']:<14} {e['caller_func']:<30} {src:<14} {dst:<14} {e['size_hint']:>5}")

    print("-" * 90)
    print(f"  Total entries exported: {len(entries)}")
    print("=" * 90)
    print("")


def write_json(entries, path):
    """Write the collected entries to a JSON file."""
    payload = {"strings": entries}
    try:
        with open(path, "w") as fp:
            json.dump(payload, fp, indent=2)
        print(f"[+] JSON written to {path} ({len(entries)} entries)")
    except Exception as exc:
        print(f"[!] Failed to write JSON: {exc}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    print("[*] Appdome encrypted-string dumper starting...")
    print(f"[*] Target decryption function: 0x{DECRYPT_FUNC_ADDR:X}")

    idaapi.auto_wait()  # Ensure auto-analysis is complete

    xrefs = collect_xrefs()
    if not xrefs:
        print("[!] No cross-references found. Is the address correct?")
        return

    print(f"[*] Found {len(xrefs)} xrefs to decryption function")

    entries, unique_sources = extract_string_entries(xrefs)

    print_summary(entries, unique_sources)
    write_json(entries, OUTPUT_JSON_PATH)

    print("[*] Done.")


if __name__ == "__main__":
    main()
else:
    # When exec()'d inside IDA, __name__ is not "__main__"
    main()

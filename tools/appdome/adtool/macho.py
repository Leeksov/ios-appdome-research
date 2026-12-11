"""Minimal, dependency-free reader for thin (or fat, arm64 slice) 64-bit Mach-O images."""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path

from .errors import AdError

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC, FAT_MAGIC_64 = 0xCAFEBABE, 0xCAFEBABF
CPU_TYPE_ARM64 = 0x0100000C

LC_SEGMENT_64 = 0x19
LC_RPATH = 0x8000001C
LC_ENCRYPTION_INFO_64 = 0x2C
LC_ID_DYLIB = 0xD
#: load commands that make dyld load another image (name string at +8)
LC_DYLIB_KINDS = {0xC: "LOAD", 0x80000018: "WEAK", 0x8000001F: "REEXPORT", 0x20: "LAZY", 0x80000023: "UPWARD"}

#: low 36 bits of a rebased pointer (plain or DYLD_CHAINED_PTR_64[_OFFSET] rebase) hold the target
PTR_TARGET_MASK = 0xFFFFFFFFF


@dataclass(frozen=True)
class Segment:
    name: str
    vmaddr: int
    vmsize: int
    fileoff: int
    filesize: int


@dataclass(frozen=True)
class Section:
    segname: str
    name: str
    addr: int
    size: int
    offset: int

    @property
    def end(self) -> int:
        return self.addr + self.size


@dataclass
class LoadCommand:
    cmd: int
    offset: int
    size: int


def arm64_slice(data: bytes) -> bytes:
    """Return the arm64 slice of a fat binary, or `data` unchanged for a thin one."""
    if len(data) < 8:
        raise AdError("file too short to be a Mach-O image")
    magic = struct.unpack_from(">I", data, 0)[0]
    if magic not in (FAT_MAGIC, FAT_MAGIC_64):
        return data
    n = struct.unpack_from(">I", data, 4)[0]
    for i in range(n):
        if magic == FAT_MAGIC_64:
            cputype, _, off, size = struct.unpack_from(">iiQQ", data, 8 + i * 32)
        else:
            cputype, _, off, size = struct.unpack_from(">iiII", data, 8 + i * 20)
        if cputype == CPU_TYPE_ARM64:
            return data[off:off + size]
    raise AdError("fat binary has no arm64 slice")


@dataclass
class MachO:
    """Parsed 64-bit Mach-O image (file bytes plus segment / section tables)."""

    data: bytes
    path: str = ""
    segments: list[Segment] = field(default_factory=list)
    sections: list[Section] = field(default_factory=list)
    commands: list[LoadCommand] = field(default_factory=list)

    @classmethod
    def load(cls, path: str | Path) -> "MachO":
        p = Path(path)
        if not p.is_file():
            raise AdError(f"no such file: {p}")
        return cls.parse(p.read_bytes(), str(p))

    @classmethod
    def parse(cls, data: bytes, path: str = "") -> "MachO":
        data = arm64_slice(data)
        if len(data) < 32 or struct.unpack_from("<I", data, 0)[0] != MH_MAGIC_64:
            raise AdError(f"{path or 'input'}: not a 64-bit Mach-O image (FairPlay-decrypted thin arm64 expected)")
        m = cls(data=data, path=path)
        ncmds = struct.unpack_from("<I", data, 16)[0]
        off = 32
        for _ in range(ncmds):
            if off + 8 > len(data):
                raise AdError(f"{path}: truncated load commands")
            cmd, size = struct.unpack_from("<II", data, off)
            if size < 8:
                raise AdError(f"{path}: malformed load command at {off:#x}")
            m.commands.append(LoadCommand(cmd, off, size))
            if cmd == LC_SEGMENT_64:
                name = data[off + 8:off + 24].rstrip(b"\0").decode("latin1")
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<4Q", data, off + 24)
                nsects = struct.unpack_from("<I", data, off + 64)[0]
                m.segments.append(Segment(name, vmaddr, vmsize, fileoff, filesize))
                for i in range(nsects):
                    so = off + 72 + 80 * i
                    sn = data[so:so + 16].rstrip(b"\0").decode("latin1")
                    sg = data[so + 16:so + 32].rstrip(b"\0").decode("latin1")
                    addr, sz, fo = struct.unpack_from("<QQI", data, so + 32)
                    m.sections.append(Section(sg, sn, addr, sz, fo))
            off += size
        return m

    # ------------------------------------------------------------------ lookup
    def segment(self, name: str) -> Segment | None:
        return next((s for s in self.segments if s.name == name), None)

    def section(self, segname: str, name: str) -> Section | None:
        return next((s for s in self.sections if s.segname == segname and s.name == name), None)

    def require_section(self, segname: str, name: str) -> Section:
        s = self.section(segname, name)
        if s is None:
            raise AdError(f"{self.path}: section {segname},{name} not found")
        return s

    @property
    def base(self) -> int:
        t = self.segment("__TEXT")
        return t.vmaddr if t else 0

    # ------------------------------------------------------------------ memory
    def va2off(self, va: int) -> int:
        for s in self.segments:
            if s.filesize and s.vmaddr <= va < s.vmaddr + s.filesize:
                return va - s.vmaddr + s.fileoff
        raise AdError(f"{self.path}: address {va:#x} is not file-backed")

    def read(self, va: int, n: int) -> bytes:
        o = self.va2off(va)
        return self.data[o:o + n]

    def cstr(self, va: int) -> bytes:
        o = self.va2off(va)
        e = self.data.index(b"\0", o)
        return self.data[o:e]

    def section_bytes(self, sec: Section) -> bytes:
        return self.read(sec.addr, sec.size)

    def ptr_target(self, raw: int) -> int:
        """Target VA of a rebased pointer (plain pointer or chained-fixup rebase)."""
        t = raw & PTR_TARGET_MASK
        return t + self.base if t < self.base else t

    def pointers(self, sec: Section) -> list[int]:
        raw = self.section_bytes(sec)
        return [self.ptr_target(p) for (p,) in struct.iter_unpack("<Q", raw[: len(raw) // 8 * 8])]

    def init_funcs(self) -> list[int]:
        """Entries of every `__mod_init_func` section (Thumb bit cleared)."""
        out: list[int] = []
        for s in self.sections:
            if s.name == "__mod_init_func":
                out += [p & ~1 for p in self.pointers(s)]
        return out

    # ------------------------------------------------------------------ load commands
    def lc_string(self, lc: LoadCommand) -> bytes:
        so = struct.unpack_from("<I", self.data, lc.offset + 8)[0]
        return self.data[lc.offset + so:lc.offset + lc.size].split(b"\0")[0]

    def rpaths(self) -> list[str]:
        return [self.lc_string(c).decode("utf-8", "replace") for c in self.commands if c.cmd == LC_RPATH]

    def dylibs(self) -> list[str]:
        return [self.lc_string(c).decode("utf-8", "replace") for c in self.commands if c.cmd in LC_DYLIB_KINDS]

    def encryption_info(self) -> tuple[int, int, int] | None:
        """(cryptoff, cryptsize, cryptid) of LC_ENCRYPTION_INFO_64, if present."""
        for c in self.commands:
            if c.cmd == LC_ENCRYPTION_INFO_64:
                return struct.unpack_from("<III", self.data, c.offset + 8)
        return None

    def text_to_segment_end(self) -> bytes:
        """Bytes from the start of `__TEXT,__text` to the end of the `__TEXT` segment (R(img))."""
        text = self.require_section("__TEXT", "__text")
        seg = self.segment("__TEXT")
        assert seg is not None
        return self.data[self.va2off(text.addr):seg.fileoff + seg.vmsize]

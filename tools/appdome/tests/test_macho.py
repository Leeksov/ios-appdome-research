import struct

import pytest

from adtool.errors import AdError
from adtool.macho import MachO, arm64_slice
from synth import Sect, Seg, build_macho, lc_dylib, lc_str


def _image():
    return build_macho([
        Seg("__TEXT", [Sect("__text", b"\x1f\x20\x03\xd5" * 16), Sect("__cstring", b"abc\0def\0")]),
        Seg("__DATA", [Sect("__mod_init_func", struct.pack("<QQ", 0x4000 | 1, 0x8000_0000_0000_4000))]),
    ], [lc_str(0x8000001C, "@executable_path/Frameworks"), lc_dylib("/usr/lib/libobjc.A.dylib"),
        lc_dylib("@rpath/x.framework/x", weak=True)])


def test_parse_segments_sections():
    data, addrs = _image()
    m = MachO.parse(data, "t")
    assert [s.name for s in m.segments] == ["__TEXT", "__DATA"]
    t = m.require_section("__TEXT", "__text")
    assert t.addr == addrs["__TEXT,__text"] and t.size == 64
    assert m.cstr(addrs["__TEXT,__cstring"] + 4) == b"def"
    assert m.read(t.addr, 4) == b"\x1f\x20\x03\xd5"


def test_init_funcs_mask_tag_bits():
    m = MachO.parse(_image()[0])
    assert m.init_funcs() == [0x4000, 0x4000]


def test_load_commands():
    m = MachO.parse(_image()[0])
    assert m.rpaths() == ["@executable_path/Frameworks"]
    assert m.dylibs() == ["/usr/lib/libobjc.A.dylib", "@rpath/x.framework/x"]
    seg = m.segment("__TEXT")
    assert m.text_to_segment_end() == m.data[m.va2off(m.require_section("__TEXT", "__text").addr):seg.vmsize]


def test_fat_slice():
    thin = _image()[0]
    fat = struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">iiIII", 0x0100000C, 0, 64, len(thin), 14)
    fat += b"\0" * (64 - len(fat)) + thin
    assert arm64_slice(fat) == thin


def test_errors():
    with pytest.raises(AdError):
        MachO.parse(b"\0" * 64)
    m = MachO.parse(_image()[0])
    with pytest.raises(AdError):
        m.va2off(0x7FFFFFFF)
    with pytest.raises(AdError):
        m.require_section("__TEXT", "__nope")

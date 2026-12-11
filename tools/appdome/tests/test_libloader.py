"""imports / pool / strings / info on a synthetic 6.27-style libloader."""
import pytest

from adtool.imports import decrypt_imports
from adtool.libinfo import info
from adtool.macho import MachO
from adtool.pool import find_pool, pool_strings
from adtool.strings import StringDecryptor, cfstrings, code_bound, find_decryptors
from synth import IMPORTS, INIT_CODE, POOL_TEXT, SALT, STRINGS, build_libloader


@pytest.fixture(scope="module")
def lib():
    s = build_libloader()
    return s, MachO.parse(s.data, "synthetic")


def test_imports(lib):
    s, m = lib
    t = decrypt_imports(m)
    assert t.names == IMPORTS
    assert t.key == s.import_key and t.mode == "abs"


def test_pool(lib):
    s, m = lib
    p = find_pool(m)
    assert p is not None and p.data == POOL_TEXT
    assert p.pool_va == s.addrs["__DATA,__data"] and p.desc_va == s.addrs["__DATA,__const"]
    assert "X25519MLKEM768" in pool_strings(p.data, p.pool_va).values()


def test_sweep_and_single(lib):
    s, m = lib
    d = StringDecryptor(m)
    assert d.key == INIT_CODE
    assert d.find_section().name == "__objc_ctorinfo"
    assert d.sweep() == {str(va): t for va, t in s.strings.items()}
    va = next(iter(s.strings))
    assert d.decrypt_str(va).decode() == s.strings[va]


def test_call_sites(lib):
    s, m = lib
    decs = {x.va: x for x in find_decryptors(m, StringDecryptor(m), min_calls=50)}
    assert set(decs) == {s.dec_str, s.dec_sel}
    assert decs[s.dec_sel].kind == "sel" and decs[s.dec_str].kind == "str"
    for d in decs.values():
        assert all(c.flag == 0 and c.src in s.strings for c in d.calls)
        assert all(s.strings[int(k)] == v for k, v in d.strings.items())


def test_cfstrings(lib):
    s, m = lib
    cf = cfstrings(m, StringDecryptor(m))
    assert [v["str"] for v in cf.values()] == STRINGS[:2]
    assert all(v["flags"] == "0x7c8" for v in cf.values())


def test_info(lib):
    _, m = lib
    r = info(m, deep=True)
    assert r["version"] == "6.27.99.12345" and r["build"] == "99"
    km = r["key_material"]
    assert km["string_key"]["key"] == INIT_CODE.hex()
    assert [c["salt"] for c in km["config_name_salt_candidates"]] == [SALT]
    assert km["string_section"]["section"] == "__TEXT,__objc_ctorinfo"
    assert km["data_pool"]["length"] == hex(len(POOL_TEXT))
    assert code_bound(m) is None          # no __objc_varinfo / __ad_fuse_const

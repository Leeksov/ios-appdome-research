"""Integration tests on real samples: `AD_SAMPLES=manifest.json pytest --samples tests`.

Manifest: {"<name>": {"libloader": path, "app": path, "refs": {...}}} where every ref is optional:
  imports (idx name lines), pool (raw bin or null = no pool), sweep ({va: str}), callsites ([{va: str}, ...]),
  cfstrings ({hex va: {str}}), thunks ({thunks}), config (directory of a previous decode), events
  (events_summary.json), integrity / integrity2 (keyhash / keyhash2 JSON), unity_key, unity_sha256,
  efs {dir, bundle_id, uuid, random_seed, size, files, plist_files}, eud {files: {type: path}, bundle_id, uuid, plist}.
"""
from __future__ import annotations

import hashlib
import json
import os
import plistlib
import random
from functools import lru_cache
from pathlib import Path

import pytest

from adtool import integrity, mbd
from adtool.config import decode_app, name_hash
from adtool.efs import consts_from, decrypt_efs, eud_decrypt
from adtool.events import summarize
from adtool.imports import decrypt_imports
from adtool.macho import MachO
from adtool.pool import find_pool
from adtool.strings import StringDecryptor, cfstrings, find_decryptors
from adtool.thunks import decode_thunks
from adtool.unity import decrypt_app_metadata, unity_key

pytestmark = pytest.mark.samples


def _names() -> list[str]:
    p = os.environ.get("AD_SAMPLES")
    return sorted(json.loads(Path(p).read_text())) if p and Path(p).is_file() else []


SAMPLES = _names() or ["none"]


@lru_cache(maxsize=None)
def _lib(path: str) -> MachO:
    return MachO.load(path)


@lru_cache(maxsize=None)
def _decoded(app: str, lib: str):
    return decode_app(app, lib)


def _ref(s: dict, key: str):
    r = s.get("refs", {}).get(key)
    if r is None and key not in s.get("refs", {}):
        pytest.skip(f"no '{key}' reference")
    return r


def _canon(o, salt):
    if isinstance(o, dict):
        return {(k[1:] if k.startswith("#") and len(k) == 65 else k if k.startswith("$") else name_hash(k, salt)):
                _canon(v, salt) for k, v in o.items()}
    if isinstance(o, list):
        return [_canon(v, salt) for v in o]
    return o


@pytest.mark.parametrize("name", SAMPLES)
def test_imports(manifest, record, name):
    s = manifest[name]
    ref = [ln.split(" ", 1)[1].strip() for ln in Path(_ref(s, "imports")).read_text().splitlines() if ln.strip()]
    got = decrypt_imports(_lib(s["libloader"])).names
    ok = sum(a == b for a, b in zip(got, ref))
    record(name, "imports", ok, len(ref))
    assert ok == len(ref) == len(got)


@pytest.mark.parametrize("name", SAMPLES)
def test_pool(manifest, record, name):
    s = manifest[name]
    ref = _ref(s, "pool")
    p = find_pool(_lib(s["libloader"]))
    if ref is None:
        record(name, "pool", int(p is None), 1, "build has no pool")
        assert p is None
        return
    data = Path(ref).read_bytes()
    record(name, "pool (bytes)", sum(a == b for a, b in zip(p.data, data)) if p else 0, len(data))
    assert p is not None and p.data == data


@pytest.mark.parametrize("name", SAMPLES)
def test_strings(manifest, record, name):
    s = manifest[name]
    m = _lib(s["libloader"])
    d = StringDecryptor(m)
    sweep = json.loads(Path(_ref(s, "sweep")).read_text())
    got = d.sweep()
    ok = sum(got.get(k) == v for k, v in sweep.items())
    record(name, "strings sweep", ok, len(sweep))
    allstr: dict[str, str] = {}
    for x in find_decryptors(m, d):
        allstr.update(x.strings)
    tot = okc = 0
    for f in s["refs"].get("callsites", []):
        ref = {k: v for k, v in json.loads(Path(f).read_text()).items() if not v.startswith("<ERR")}
        okc += sum(allstr.get(k) == v for k, v in ref.items())
        tot += len(ref)
    record(name, "strings call sites", okc, tot, "vs emulation")
    cf_ref = json.loads(Path(_ref(s, "cfstrings")).read_text())
    cf = cfstrings(m, d)
    okf = sum(cf.get(k, {}).get("str") == v["str"] for k, v in cf_ref.items())
    record(name, "cfstrings", okf, len(cf_ref))
    assert ok == len(sweep) and okc == tot and okf == len(cf_ref)


@pytest.mark.parametrize("name", SAMPLES)
def test_thunks(manifest, record, name):
    s = manifest[name]
    t = decode_thunks(_lib(s["libloader"]))
    ref = s["refs"].get("thunks")
    if not ref:
        record(name, "thunks", 0, 0, f"no reference; decoded {len(t.thunks) if t else 0}")
        return
    r = json.loads(Path(ref).read_text())["thunks"]
    ok = sum(t.thunks.get(k) == v for k, v in r.items()) if t else 0
    record(name, "thunks", ok, len(r))
    assert ok == len(r)


@pytest.mark.parametrize("name", SAMPLES)
def test_config(manifest, record, name):
    s = manifest[name]
    rdir = Path(_ref(s, "config"))
    d = _decoded(s["app"], s["libloader"])
    ridx = json.loads((rdir / "index.json").read_text())
    assert d.index["salt"] == ridx["salt"] and d.index["keys"] == ridx["keys"]
    ok = exact = 0
    for fn in ridx["files"]:
        ref = json.loads((rdir / f"{fn}.json").read_text())
        mine = d.files.get(fn)
        if mine is None:
            continue
        same = all(mine[k] == ref[k] for k in ("header", "content_type", "trailer_len"))
        same &= _canon(mine["data"], d.index["salt"]) == _canon(ref["data"], d.index["salt"])
        ok += same
        exact += mine["data"] == ref["data"]
    record(name, "config files", ok, len(ridx["files"]), f"{exact} with identical name resolution")
    assert ok == len(ridx["files"])


@pytest.mark.parametrize("name", SAMPLES)
def test_events(manifest, record, name):
    s = manifest[name]
    ref = json.loads(Path(_ref(s, "events")).read_text())
    got = summarize(_decoded(s["app"], s["libloader"]))
    ok = sum(a == b for a, b in zip(got, ref))
    record(name, "events descriptors", ok, len(ref))
    assert ok == len(ref) == len(got)


@pytest.mark.parametrize("name", SAMPLES)
def test_integrity(manifest, record, name):
    s = manifest[name]
    k = json.loads(Path(_ref(s, "integrity")).read_text())
    k2 = json.loads(Path(_ref(s, "integrity2")).read_text())
    r = integrity.run(s["app"], s["libloader"], _decoded(s["app"], s["libloader"]))
    c = r["checks"]
    fw = lambda e: {n: v.get("pass") for n, v in e.items()}  # noqa: E731
    pairs = [
        (c["text"]["computed"], k["text"]["computed"]), (c["text"]["pass"], k["text"]["pass"]),
        (c["rpath"]["pass"], k["AntampRpathLoadCommands"]["pass"]),
        (c["rpath"]["computed_n"], k["AntampRpathLoadCommands"]["computed_n"]),
        (c["dylibs"]["pass"], k["AntampDylibLoadCommands"]["pass"]),
        (c["dylibs"]["computed_n"], k["AntampDylibLoadCommands"]["computed_n"]),
        (c["selrefs"]["pass"], k["selrefs"]["pass"]), (c["selrefs"]["computed_n"], k["selrefs"]["computed_n"]),
        (r["gating"]["at"], k2["at_gating"]["at"]), (r["gating"]["bs"], k2["at_gating"]["bs"]),
        ({b: v["effect"] for b, v in r["gating"]["bits"].items()}, {b: v["effect"] for b, v in k2["at_gating"]["bits"].items()}),
        (r["main_sections"], k2["main_sections"]),
        (c["infoplist"]["present"], k2["infoplist_postfuse"]["present"]),
        (c["infoplist"].get("diffs"), k2["infoplist_postfuse"].get("diffs")),
        (c["frameworks"]["disabled"], k2["frameworks_0x36A51C"]["disabled"]),
        (fw(c["frameworks"]["entries"]), fw(k2["frameworks_0x36A51C"]["entries"])),
    ]
    ok = sum(a == b for a, b in pairs)
    record(name, "integrity fields", ok, len(pairs), " ".join(f"{a}:{b}" for a, b in r["summary"].items()))
    assert ok == len(pairs)


@pytest.mark.parametrize("name", SAMPLES)
def test_unity(manifest, record, name):
    s = manifest[name]
    want = _ref(s, "unity_key")
    d = _decoded(s["app"], s["libloader"])
    from adtool.config import load_app
    key = unity_key(d.get("UnityEncIosEncodedKey")[0], load_app(s["app"]).bundle_id)
    record(name, "unity key", int(key.hex() == want), 1)
    assert key.hex() == want
    hidden = Path(s["app"]) / d.get("HiddenMetadataPath")[0]
    if not hidden.is_file():
        record(name, "unity metadata sha256", 0, 0, f"{hidden.name} not in the local bundle")
        pytest.skip("hidden metadata file not in the local app bundle")
    res = decrypt_app_metadata(s["app"], d)
    ok = hashlib.sha256(res.data).hexdigest() == s["refs"]["unity_sha256"]
    record(name, "unity metadata sha256", int(ok), 1)
    assert ok


@pytest.mark.parametrize("name", SAMPLES)
def test_efs(manifest, record, name):
    e = _ref(manifest[name], "efs")
    rnd = random.Random(e["random_seed"])
    plain = bytes(rnd.randrange(256) for _ in range(e["size"]))
    consts = consts_from(None)
    ok = tot = 0
    for f in e["files"]:
        raw = (Path(e["dir"]) / f).read_bytes()
        _, pt = decrypt_efs(raw, consts, e["bundle_id"], e["uuid"])
        tot += 1
        ok += pt == plain
    for f in e.get("plist_files", []):
        _, pt = decrypt_efs((Path(e["dir"]) / f).read_bytes(), consts, e["bundle_id"], e["uuid"])
        tot += 1                                   # written as repeated plist documents
        ok += isinstance(plistlib.loads(pt[:pt.index(b"</plist>") + 8]), dict)
    record(name, "efs files", ok, tot, "emulator-written files")
    assert ok == tot


@pytest.mark.parametrize("name", SAMPLES)
def test_eud(manifest, record, name):
    e = _ref(manifest[name], "eud")
    consts = consts_from(None)
    ok = tot = 0
    for kt, f in e["files"].items():
        pt = eud_decrypt(Path(f).read_bytes(), consts, int(kt), e["bundle_id"], e["uuid"])
        tot += 1
        ok += plistlib.loads(pt) == e["plist"]
    record(name, "eud blobs", ok, tot, "emulator-written blobs")
    assert ok == tot


@pytest.mark.parametrize("name", SAMPLES)
def test_mbd(manifest, record, name):
    s = manifest[name]
    data = _decoded(s["app"], s["libloader"]).file_for("mobileBotConfig")
    if data is None:
        pytest.skip("no mobileBotConfig")
    host = mbd.select_host(data)
    h, p = mbd.build_headers(host, {"ts": 1765000000, "device_id": "D"}, encrypt=bool(host.get("signing_key")))
    n = len(host.get("headers_config") or {})
    record(name, "mbd headers", 0, 0, f"{len(p)}/{n} entries built (no reference values; "
           + ("6.27.12320 field names only)" if not p else "composites need caller inputs)"))

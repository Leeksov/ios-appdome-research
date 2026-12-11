"""App-integrity references (keyhash) recomputed from an .app and compared with the fused config.

  text        base64(MD5(main[__TEXT,__text start .. __TEXT.vmaddr + vmsize]))     vs AntampAppTextHash
  rpath       {base64(MD5(path))} of every LC_RPATH                                vs AntampRpathLoadCommands
  dylibs      {base64(MD5(name))} of every LC_LOAD_*DYLIB                          vs AntampDylibLoadCommands
  frameworks  same per embedded framework; ref entries without a loaded image are skipped (no event),
              images not in the reference are never checked                       vs AntampFrameworksDylibCommands
  selrefs     chunks of 20 selector names of __DATA,__objc_selrefs:
              hex(SHA256(AES-256-CTR_k8(concat(names)))), counter 0 (128-bit LE)   vs selrefs_checksums
  infoplist   post-fuse Info.plist snapshot (YI6PrmvQYdfheVKfyt0r) minus plist_fused_skip, top-level keys
              compared; first mismatch -> event 198dd70126fef28a_56684db0962787a
Gating comes from the libloader `at` fusion word (see fusion.py).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import os
import plistlib
import struct
from pathlib import Path
from typing import Any

from .config import MAIN_CONFIG, DecodedConfig, key_type8, load_app
from .crypto import ctr_le
from .errors import AdError
from .fusion import at_gating
from .macho import MachO

BUNDLE_ROOT = "/private/var/containers/Bundle/Application/00000000-0000-0000-0000-000000000000/"
PLIST_SNAPSHOT = "YI6PrmvQYdfheVKfyt0r"
POSTFUSE_TABLE = "a28327275e93bc9e89a7"
EV_PLIST = "198dd70126fef28a_56684db0962787a"
EV_FW_ADDED = "68faa0bdfcdfe01d_5a324d668df80a8"
EV_FW_REMOVED = "68faa0bdfcdfe01d_8625441b2a7e85b"


def b64md5(b: bytes) -> str:
    return base64.b64encode(hashlib.md5(b).digest()).decode()


def text_hash(img: MachO) -> dict[str, Any]:
    t = img.require_section("__TEXT", "__text")
    seg = img.segment("__TEXT")
    assert seg is not None
    start, end = img.va2off(t.addr), seg.fileoff + seg.vmsize
    enc = img.encryption_info()
    return {"computed": b64md5(img.data[start:end]), "range": [hex(start), hex(end)],
            "fairplay_encrypted": bool(enc and enc[2])}


def name_hashes(names: list[str]) -> dict[str, str]:
    return {b64md5(n.encode()): n for n in names}


def setcmp(expected: list[str], computed: dict[str, str]) -> dict[str, Any]:
    e, c = set(expected), set(computed)
    return {"expected_n": len(expected), "computed_n": len(computed),
            "added": sorted(computed[h] for h in c - e), "removed_hashes": sorted(e - c),
            "ordered_equal": list(expected) == list(computed), "pass": e == c}


def selref_checksums(img: MachO, key: bytes, chunk: int = 20) -> list[str]:
    sec = img.section("__DATA", "__objc_selrefs")
    if sec is None:
        return []
    names = []
    for (p,) in struct.iter_unpack("<Q", img.section_bytes(sec)):
        names.append(b"" if p >> 63 else img.cstr(img.ptr_target(p)))
    return [hashlib.sha256(ctr_le(key, bytes(16), b"".join(names[i:i + chunk]))).hexdigest()
            for i in range(0, len(names), chunk)]


def bundle_images(app: Path) -> list[tuple[str, Path]]:
    """Mach-O images of the bundle with the path they would have on a device (PlugIns excluded)."""
    root = BUNDLE_ROOT + app.name
    imgs = []
    for dp, _, fn in sorted(os.walk(app)):
        for f in sorted(fn):
            p = Path(dp) / f
            try:
                with open(p, "rb") as fh:
                    m = fh.read(4)
            except OSError:
                continue
            if m in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
                rel = p.relative_to(app).as_posix()
                if not rel.startswith("PlugIns/"):
                    imgs.append((root + "/" + rel, p))
    return imgs


def frameworks_check(app: Path, cfg: DecodedConfig) -> dict[str, Any]:
    off, _ = cfg.get("disable_all_frameworks_dylibs_inject_validation")
    ref_file, _ = cfg.get("AntampFrameworksDylibCommands")
    r: dict[str, Any] = {"disabled": bool(off), "file": ref_file, "entries": {}}
    data = cfg.file_for("AntampFrameworksDylibCommands")
    if data is None:
        r["pass"] = None
        return r
    info = data["info"] if isinstance(data, dict) else data
    imgs = [x for x in bundle_images(app) if ".framework/" in x[0]]
    checked = set()
    for ent in info:
        name = ent["name"]
        hit = next((x for x in imgs if x[0].endswith("/" + name)), None)
        if hit is None:
            r["entries"][name] = {"status": "skipped (no loaded image, no event)"}
            continue
        checked.add(hit[0])
        live = name_hashes(MachO.load(hit[1]).dylibs())
        c = setcmp(ent["hashes"], live)
        e = {"image": hit[0], **c}
        if c["added"]:
            e["event"] = {"id": EV_FW_ADDED, "DylibNames": c["added"], "FrameworkName": name}
        elif c["removed_hashes"]:
            e["event"] = {"id": EV_FW_REMOVED, "RemovedDylibsHashes": c["removed_hashes"], "FrameworkName": name}
        r["entries"][name] = e
    r["unchecked_framework_images"] = sorted(p for p, _ in imgs if p not in checked)
    r["pass"] = all(v.get("pass", True) for v in r["entries"].values())
    return r


def infoplist_check(app: Path, cfg: DecodedConfig) -> dict[str, Any]:
    if PLIST_SNAPSHOT not in cfg.files:
        return {"present": False}
    raw = cfg.data(PLIST_SNAPSHOT)
    if isinstance(raw, str):
        try:
            raw = base64.b64decode(raw, validate=True)
        except (binascii.Error, ValueError):
            raw = raw.encode()
    fused = plistlib.loads(raw)
    table = cfg.data(POSTFUSE_TABLE) if POSTFUSE_TABLE in cfg.files else {}
    ent = table.get(app.name + "/Info.plist", {}) if isinstance(table, dict) else {}
    skip = ent.get(PLIST_SNAPSHOT, {}).get("plist_fused_skip", [])
    for k in skip:
        fused.pop(k, None)
    cur = plistlib.loads((app / "Info.plist").read_bytes())
    diffs = [{"key": k, "kind": "changed" if k in cur else "removed"} for k in fused if fused[k] != cur.get(k)]
    r: dict[str, Any] = {"present": True, "compared_keys": len(fused), "skip": skip, "diffs": diffs,
                         "added_keys_ignored": [k for k in cur if k not in fused and k not in skip],
                         "pass": not diffs}
    if diffs:
        r["event"] = {"id": EV_PLIST, "DeveventDetailedErrorMessage":
                      "file Info.plist was changed after fuse. Key was " + diffs[0]["kind"], "data": diffs[0]["key"]}
    return r


def run(app_path: str | Path, libloader: str | Path, cfg: DecodedConfig) -> dict[str, Any]:
    """All integrity checks; every check reports `pass` (True / False / None = no reference)."""
    a = load_app(app_path)
    main = MachO.load(a.main_exe)
    lib = MachO.load(libloader)
    if MAIN_CONFIG not in cfg.files:
        raise AdError("decoded config has no main config")
    checks: dict[str, Any] = {}

    exp, k = cfg.get("AntampAppTextHash")
    th = text_hash(main)
    checks["text"] = {"key": k, "expected": exp, **th, "pass": (th["computed"] in exp) if exp else None}
    for nm, ref, names in (("rpath", "AntampRpathLoadCommands", main.rpaths()),
                           ("dylibs", "AntampDylibLoadCommands", main.dylibs())):
        exp, k = cfg.get(ref)
        checks[nm] = {"key": k, **setcmp(exp or [], name_hashes(names))} if exp is not None else {"key": None, "pass": None}
    checks["frameworks"] = frameworks_check(a.path, cfg)

    key8 = key_type8(main, lib)
    exp = cfg.main.get("selrefs_checksums")
    comp = selref_checksums(main, key8)
    checks["selrefs"] = {"expected_n": len(exp or []), "computed_n": len(comp),
                         "mismatch_chunks": [i for i, (x, y) in enumerate(zip(exp or [], comp)) if x != y],
                         "pass": (exp == comp) if exp is not None else None}
    checks["infoplist"] = infoplist_check(a.path, cfg)

    switches = {f: cfg.get(f)[0] for f in ("disable_dylib_inject_validation", "disable_rpath_inject_validation",
                                         "disable_all_frameworks_dylibs_inject_validation")}
    sections = {f"{s}/{n}": main.section(s, n) is not None
                for s, n in (("__DATA", "__secstring"), ("__DATA", "__objc_methdefs"), ("__DATA", "__objc_selrefs"))}
    summary = {}
    for name, c in checks.items():
        p = c.get("pass")
        summary[name] = "PASS" if p is True else "FAIL" if p is False else "n/a"
    return {"app": a.path.name, "main_exe": a.executable, "summary": summary, "checks": checks,
            "switches": switches, "gating": at_gating(lib.data), "main_sections": sections}

"""Command-line interface: `python3 -m adtool <command> ...`."""
from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path
from typing import Any, Callable

from . import __version__, jsonio
from .errors import AdError

Handler = Callable[[argparse.Namespace], int]


# ---------------------------------------------------------------------- helpers
def _lib(path: str):
    from .macho import MachO
    return MachO.load(path)


def _cfg(a: argparse.Namespace):
    """DecodedConfig from --decoded DIR or by decoding the app now."""
    from .config import config_from_args, load_consts
    return config_from_args(a.app, getattr(a, "libloader", None), getattr(a, "decoded", None),
                            load_consts(getattr(a, "consts", None)), getattr(a, "salt", None))


def _libloader_path(a: argparse.Namespace) -> Path:
    from .config import find_libloader, load_app
    return find_libloader(load_app(a.app), a.libloader)


def _write_bytes(path: str | None, data: bytes) -> None:
    if path:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_bytes(data)
    else:
        sys.stdout.buffer.write(data)


def _note(msg: str) -> None:
    print(msg, file=sys.stderr)


def _app_args(p: argparse.ArgumentParser, decoded: bool = True) -> None:
    p.add_argument("app", help="FairPlay-decrypted <App>.app directory")
    p.add_argument("--libloader", help="libloader binary (default: <App>.app/Frameworks/libloader.framework/libloader)")
    if decoded:
        p.add_argument("--decoded", metavar="DIR", help="reuse the output directory of `config` instead of decoding again")
    p.add_argument("--consts", metavar="FILE", help="JSON with libloader constants (static key types)")
    p.add_argument("--salt", help="config name salt (default: auto-detected from libloader)")


# ---------------------------------------------------------------------- commands
def cmd_info(a: argparse.Namespace) -> int:
    from .libinfo import info
    jsonio.emit(info(_lib(a.libloader), deep=a.deep), a.output)
    return 0


def cmd_imports(a: argparse.Namespace) -> int:
    from .imports import decrypt_imports
    t = decrypt_imports(_lib(a.libloader))
    _note(f"[*] {len(t.names)} imports, key {t.key.hex()} ({t.mode} index)")
    if a.json:
        jsonio.emit({"key": t.key.hex(), "mode": t.mode, "names": t.names}, a.output)
    else:
        text = "".join(f"{i} {n}\n" for i, n in enumerate(t.names))
        _write_bytes(a.output, text.encode()) if a.output else sys.stdout.write(text)
    return 0


def cmd_pool(a: argparse.Namespace) -> int:
    from .pool import find_pool, pool_strings
    p = find_pool(_lib(a.libloader))
    if p is None:
        _note("[*] no __DATA string pool in this build (6.27+ only)")
        return 1
    _note(f"[*] descriptor {p.desc_va:#x} pool {p.pool_va:#x} len {p.length:#x} key {p.key.hex()} "
          f"(init func {p.init_func:#x}, score {p.score:.3f})")
    if a.strings:
        jsonio.emit(pool_strings(p.data, p.pool_va), a.output)
    else:
        if not a.output:
            raise AdError("pool: give -o FILE for the binary pool (or --strings for JSON)")
        _write_bytes(a.output, p.data)
    return 0


def cmd_strings(a: argparse.Namespace) -> int:
    from .strings import StringDecryptor, cfstrings, code_bound, find_decryptors
    m = _lib(a.libloader)
    dec = StringDecryptor(m)
    _note(f"[*] key = 32 bytes at {dec.key_va:#x}: {dec.key.hex()}")
    if a.va:
        jsonio.emit({hex(int(v, 16)): dec.decrypt_str(int(v, 16)).decode("utf-8", "backslashreplace") for v in a.va})
        return 0
    modes = set(a.mode or ["sweep", "callsites", "cfstrings", "code-bound"])
    res: dict[str, Any] = {"key_va": hex(dec.key_va), "key": dec.key.hex()}
    if "sweep" in modes:
        sec = dec.find_section()
        res["section"] = f"{sec.segname},{sec.name}"
        res["sweep"] = dec.sweep(sec)
        _note(f"[*] sweep {sec.segname},{sec.name} {sec.addr:#x}+{sec.size:#x}: {len(res['sweep'])} strings")
    if "callsites" in modes:
        res["decryptors"] = []
        for d in find_decryptors(m, dec):
            res["decryptors"].append({"va": hex(d.va), "kind": d.kind, "call_sites": len(d.calls),
                                      "calls": [c.__dict__ for c in d.calls], "strings": d.strings})
            _note(f"[*] decryptor {d.va:#x} ({d.kind}): {len(d.calls)} call sites, {len(d.strings)} strings")
    if "cfstrings" in modes:
        res["cfstrings"] = cfstrings(m, dec)
        _note(f"[*] cfstrings: {len(res['cfstrings'])}")
    if "code-bound" in modes:
        res["code_bound"] = code_bound(m)
    if a.outdir:
        out = Path(a.outdir)
        out.mkdir(parents=True, exist_ok=True)
        for k in ("sweep", "cfstrings", "code_bound"):
            if k in res:
                jsonio.emit(res[k], str(out / f"{k}.json"))
        for d in res.get("decryptors", []):
            tag = d["va"][2:]
            jsonio.emit(d["calls"], str(out / f"calls_{tag}.json"))
            jsonio.emit(d["strings"], str(out / f"strings_{tag}.json"))
        _note(f"[*] wrote {out}")
    else:
        jsonio.emit(res, a.output)
    return 0


def cmd_selectors(a: argparse.Namespace) -> int:
    from .strings import StringDecryptor, find_decryptors
    m = _lib(a.libloader)
    out: dict[str, str] = {}
    for d in find_decryptors(m, StringDecryptor(m)):
        if d.kind == "sel":
            out.update(d.strings)
    _note(f"[*] {len(out)} selectors")
    jsonio.emit(dict(sorted(out.items(), key=lambda kv: int(kv[0]))), a.output)
    return 0


def cmd_thunks(a: argparse.Namespace) -> int:
    from .thunks import decode_thunks
    t = decode_thunks(_lib(a.libloader))
    if t is None:
        _note("[*] no import-redirection thunk layer in this build")
        return 1
    _note(f"[*] resolver {t.resolver:#x}: {len(t.thunks)} thunks, {len({v[1] for v in t.thunks.values()})} unique names")
    jsonio.emit({"resolver": hex(t.resolver), "blob": hex(t.blob), "key": t.key.hex(), "iv": t.iv.hex(),
                 "table": hex(t.table), "thunks": t.thunks}, a.output)
    return 0


def cmd_config_decode(a: argparse.Namespace) -> int:
    from .config import decode_app, load_consts
    extra: list[str] = []
    if a.names_from_libloader:
        from .strings import StringDecryptor
        lib = _lib(str(_libloader_path(a)))
        extra = list(StringDecryptor(lib).sweep().values())
    d = decode_app(a.app, a.libloader, a.salt, a.dict or (), load_consts(a.consts), extra)
    if a.output:
        out = Path(a.output)
        out.mkdir(parents=True, exist_ok=True)
        for fn, rec in d.files.items():
            jsonio.emit(rec, str(out / f"{fn}.json"))
        jsonio.emit(d.index, str(out / "index.json"))
        _note(f"[*] {len(d.files)} files decoded (salt {d.index['salt']}) -> {out}")
    else:
        jsonio.emit({"index": d.index, "files": d.files})
    return 0


def cmd_config_hash(a: argparse.Namespace) -> int:
    from .config import name_hash, salt_candidates
    salt = a.salt
    if not salt:
        if not a.libloader:
            raise AdError("config hash: give --salt or --libloader")
        cands = salt_candidates(_lib(a.libloader))
        if len(cands) != 1:
            raise AdError(f"several salt candidates in libloader ({', '.join(cands)}); pass --salt")
        salt = cands[0]
    jsonio.emit({n: name_hash(n, salt) for n in a.name})
    return 0


def cmd_config_file(a: argparse.Namespace) -> int:
    from .config import build_names, classify, decrypt_container, key_type1, load_name_candidates
    if a.key:
        key = bytes.fromhex(a.key)
    elif a.bundle_id:
        key = key_type1(a.bundle_id)
    else:
        raise AdError("config file: give --key HEX64 or --bundle-id (type-1 files)")
    c, pt = decrypt_container(Path(a.file).read_bytes(), key)
    names = build_names(load_name_candidates(a.dict or ()), a.salt) if a.salt else {}
    ctype, data, tr = classify(pt, names)
    jsonio.emit({"header": c.header_json(), "content_type": ctype, "trailer_len": tr, "data": data}, a.output)
    return 0


def cmd_config_keys(a: argparse.Namespace) -> int:
    from .config import find_libloader, key_type1, key_type8, load_app
    from .macho import MachO
    app = load_app(a.app)
    lib = MachO.load(find_libloader(app, a.libloader))
    jsonio.emit({"bundle_id": app.bundle_id, "main_exe": app.executable,
                 "1": key_type1(app.bundle_id).hex(), "8": key_type8(MachO.load(app.main_exe), lib).hex()})
    return 0


def cmd_efs(a: argparse.Namespace) -> int:
    from .efs import consts_from, decrypt_efs, parse_efs, read_uuid, scan
    if a.efs_cmd == "scan":
        jsonio.emit([{"path": p, "kind": k} for p, k in scan(a.root)], a.output)
        return 0
    raw = Path(a.file).read_bytes()
    if a.efs_cmd == "info":
        jsonio.emit(parse_efs(raw).to_json())
        return 0
    key = bytes.fromhex(a.key) if a.key else None
    h, pt = decrypt_efs(raw, consts_from(a.consts), a.bundle_id, read_uuid(a.uuid), key)
    _note(f"[*] key type {h.key_type}, salt {'yes' if h.salt else 'no'}, {len(pt)} bytes")
    _write_bytes(a.output, pt)
    return 0


def cmd_eud(a: argparse.Namespace) -> int:
    import plistlib
    from .efs import consts_from, eud_decrypt, read_uuid
    key = bytes.fromhex(a.key) if a.key else None
    pt = eud_decrypt(Path(a.file).read_bytes(), consts_from(a.consts), a.type, a.bundle_id, read_uuid(a.uuid), key, a.skip)
    if a.raw:
        _write_bytes(a.output, pt)
        return 0
    try:
        obj = plistlib.loads(pt)
    except Exception:
        raise AdError("decrypted data is not a property list (wrong key type / bundle id / uuid?); use --raw") from None
    jsonio.emit(_plist_json(obj), a.output)
    return 0


def _plist_json(o: Any) -> Any:
    if isinstance(o, dict):
        return {str(k): _plist_json(v) for k, v in o.items()}
    if isinstance(o, list):
        return [_plist_json(v) for v in o]
    if isinstance(o, bytes):
        return {"$data_b64": base64.b64encode(o).decode()}
    if hasattr(o, "isoformat"):
        return o.isoformat()
    if type(o).__name__ == "UID":
        return {"$uid": o.data}
    return o


def cmd_unity(a: argparse.Namespace) -> int:
    from .unity import decrypt_app_metadata
    cfg = None if a.key_b64 and a.hidden else _cfg(a)
    r = decrypt_app_metadata(a.app, cfg, a.key_b64, a.hidden, not a.keep_magic)
    _note(f"[*] {r.hidden_path}: key {r.key.hex()}, stored magic {r.stored_magic:#010x}, {r.size} bytes")
    if not a.output:
        raise AdError("unity-metadata: give -o OUT (decrypted global-metadata.dat)")
    _write_bytes(a.output, r.data)
    return 0


def cmd_integrity(a: argparse.Namespace) -> int:
    from .integrity import run
    r = run(a.app, _libloader_path(a), _cfg(a))
    _note("[*] " + ", ".join(f"{k} {v}" for k, v in r["summary"].items()))
    jsonio.emit(r, a.output)
    return 0 if "FAIL" not in r["summary"].values() else 3


def cmd_events(a: argparse.Namespace) -> int:
    from .events import report
    r = report(_cfg(a))
    _note(f"[*] {r['descriptors']} descriptors, {len(r['event_map'])} event ids ({r['unresolved_ids']} unresolved), "
          f"file {r['descriptor_file']}")
    jsonio.emit(r["event_map"] if a.map_only else r, a.output)
    return 0


def cmd_events_score(a: argparse.Namespace) -> int:
    from .events import ScoreEngine, score_setup, summarize
    cfg = _cfg(a)
    sc, descs, present = score_setup(cfg, summarize(cfg))
    e = ScoreEngine(sc, descs)
    t0 = 0
    reported = {c: e.report(c, t0) for c in a.report or []}
    unknown = [c for c, v in reported.items() if v is None]
    if unknown:
        _note(f"[!] not in the descriptor table: {', '.join(unknown)}")
    jsonio.emit({"events_score_document": present, "parameters": sc.__dict__,
                 "scores": {k: d.score for k, d in sorted(descs.items())},
                 "reported": reported, "aggregate": e.aggregate(t0 + a.at), "state": json.loads(e.state(t0 + a.at)),
                 "threatscore_header": base64.b64encode(str(e.aggregate(t0 + a.at)).encode()).decode()}, a.output)
    return 0


def cmd_mbd(a: argparse.Namespace) -> int:
    from . import mbd
    if a.mbd_cmd == "selftest":
        r = mbd.selftest()
        jsonio.emit(r)
        return 0 if r["pass"] else 3
    if a.cfg:
        host = mbd.select_host(jsonio.load(a.cfg), a.host)
    elif a.app:
        cfg = _cfg(a)
        data = cfg.file_for("mobileBotConfig")
        if data is None:
            raise AdError("no mobileBotConfig in this app's config")
        host = mbd.select_host(data, a.host)
    elif a.mbd_cmd == "build":
        _note("[*] no --cfg/--app: synthetic host config with random keys")
        host = mbd.example_host()
    else:
        raise AdError("mbd verify: give --cfg FILE or --app App.app")
    inputs = dict(x.split("=", 1) for x in a.input)
    if a.mbd_cmd == "build":
        dev = {"ts": a.ts, "nonce": a.nonce, "device_id": a.device_id, "threats": a.threat, "appid": a.appid}
        h, p = mbd.build_headers(host, dev, inputs, bad=a.bad, encrypt=not a.plain)
        jsonio.emit({"host": host.get("host"), "plaintext": p, "headers": h}, a.output)
        return 0
    from cryptography.hazmat.primitives import serialization
    load = lambda p: serialization.load_pem_private_key(Path(p).read_bytes(), None) if p else None  # noqa: E731
    h = jsonio.load(a.headers)
    r = mbd.verify(host, h.get("headers", h), load(a.priv), load(a.priv_bad), inputs)
    jsonio.emit(r, a.output)
    return 0 if r["verdict"] != "INVALID" else 3


def cmd_deflat(a: argparse.Namespace) -> int:
    from .deflat import run
    run(a.libloader, a.outdir, a.funcs, a.idalib_python, a.no_cff, a.max_rounds, log=_note)
    return 0


# ---------------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="adtool", description="Static decryption toolkit for Appdome libloader 6.26 / 6.27 (arm64).")
    ap.add_argument("--version", action="version", version=f"adtool {__version__}")
    sp = ap.add_subparsers(dest="cmd", metavar="<command>")
    sp.required = True

    def add(name: str, fn: Handler, help: str, **kw) -> argparse.ArgumentParser:
        p = sp.add_parser(name, help=help, description=help, **kw)
        p.set_defaults(fn=fn)
        return p

    def out(p: argparse.ArgumentParser, what: str = "JSON output file (default: stdout)") -> None:
        p.add_argument("-o", "--output", help=what)

    p = add("info", cmd_info, "version, build, sections, init funcs and key-material locations")
    p.add_argument("libloader")
    p.add_argument("--deep", action="store_true", help="also locate the string section and the __DATA pool")
    out(p)

    p = add("imports", cmd_imports, "decrypt the XOR-32 import-name table (__ASSETS)")
    p.add_argument("libloader")
    p.add_argument("--json", action="store_true", help="JSON with key and names instead of 'idx name' lines")
    out(p, "output file (default: stdout)")

    p = add("pool", cmd_pool, "decrypt the __DATA string pool (6.27)")
    p.add_argument("libloader")
    p.add_argument("--strings", action="store_true", help="emit {va: string} JSON instead of the raw pool")
    out(p, "output file (raw pool, or JSON with --strings)")

    p = add("strings", cmd_strings, "static AES-256-CTR string decryption: sweep, call sites, CFStrings, code-bound")
    p.add_argument("libloader")
    p.add_argument("--mode", action="append", choices=["sweep", "callsites", "cfstrings", "code-bound"],
                   help="restrict to these views (repeatable; default: all)")
    p.add_argument("--va", nargs="+", metavar="HEX", help="decrypt the strings at these addresses only")
    p.add_argument("--outdir", help="write sweep.json, cfstrings.json, calls_<va>.json, strings_<va>.json")
    out(p)

    p = add("selectors", cmd_selectors, "selectors decrypted at the call sites of the selector decryptors")
    p.add_argument("libloader")
    out(p)

    p = add("thunks", cmd_thunks, "decode the import-redirection trampolines (6.26, 6.27.12320)")
    p.add_argument("libloader")
    out(p)

    cp = add("config", lambda a: 2, "fused configuration: decode | hash | file | keys")
    csp = cp.add_subparsers(dest="config_cmd", metavar="<subcommand>")
    csp.required = True
    p = csp.add_parser("decode", help="decode every config file of an app (default subcommand)")
    p.set_defaults(fn=cmd_config_decode)
    _app_args(p, decoded=False)
    p.add_argument("--dict", nargs="+", metavar="JSON", help="extra name dictionaries (JSON list or object)")
    p.add_argument("--names-from-libloader", action="store_true", help="also try every decrypted libloader string as a name")
    p.add_argument("-o", "--output", metavar="DIR", help="output directory (<file>.json + index.json); default: one JSON on stdout")
    p = csp.add_parser("hash", help="hashed element name(s) of config keys")
    p.set_defaults(fn=cmd_config_hash)
    p.add_argument("name", nargs="+")
    p.add_argument("--salt")
    p.add_argument("--libloader", help="take the salt from this libloader")
    p = csp.add_parser("file", help="decrypt one container with a known key")
    p.set_defaults(fn=cmd_config_file)
    p.add_argument("file")
    p.add_argument("--key", help="32-byte key, hex")
    p.add_argument("--bundle-id", help="derive the type-1 key from this bundle id")
    p.add_argument("--salt", help="name salt (resolves hashed names)")
    p.add_argument("--dict", nargs="+", metavar="JSON")
    out(p)
    p = csp.add_parser("keys", help="type-1 and type-8 keys of an app")
    p.set_defaults(fn=cmd_config_keys)
    p.add_argument("app")
    p.add_argument("--libloader")

    ep = add("efs", lambda a: 2, "EFS data-at-rest files: info | decrypt | scan")
    esp = ep.add_subparsers(dest="efs_cmd", metavar="<subcommand>")
    esp.required = True
    for name, hlp in (("info", "parse the header"), ("decrypt", "decrypt an EFS file")):
        p = esp.add_parser(name, help=hlp)
        p.set_defaults(fn=cmd_efs)
        p.add_argument("file")
        if name == "decrypt":
            p.add_argument("--bundle-id")
            p.add_argument("--uuid", help="install UUID (Library/if9rflTffx contents or path to that file)")
            p.add_argument("--key", help="explicit 32-byte key, hex (types 3 / 8)")
            p.add_argument("--consts", help="JSON overriding the built-in K5 / S5 / static keys (or $EFS_CONSTS)")
            out(p, "plaintext output file (default: stdout)")
    p = esp.add_parser("scan", help="list files that start with an Appdome magic")
    p.set_defaults(fn=cmd_efs)
    p.add_argument("root")
    out(p)

    p = add("eud", cmd_eud, "decrypt an EUD blob (Library/EN2UH9DZF3.plist or an EUD$/EUD2$ value)")
    p.add_argument("file")
    p.add_argument("--bundle-id", required=True)
    p.add_argument("--uuid", help="install UUID (type 0)")
    p.add_argument("--type", type=int, default=0, choices=[0, 5], help="key type (0 default, 5 if config bit 0x20)")
    p.add_argument("--key", help="explicit key, hex")
    p.add_argument("--skip", type=int, default=0, help="bytes to skip before the IV")
    p.add_argument("--consts", help="JSON overriding the built-in K5 / S5 (or $EFS_CONSTS)")
    p.add_argument("--raw", action="store_true", help="write the raw plaintext instead of plist JSON")
    out(p)

    p = add("unity-metadata", cmd_unity, "decrypt the hidden IL2CPP global-metadata.dat (key from the decoded config)")
    _app_args(p)
    p.add_argument("--key-b64", help="UnityEncIosEncodedKey (skips config decoding together with --hidden)")
    p.add_argument("--hidden", help="hidden metadata path relative to the app (HiddenMetadataPath)")
    p.add_argument("--keep-magic", action="store_true", help="keep the corrupted magic")
    out(p, "output file")

    p = add("integrity", cmd_integrity, "recompute the keyhash integrity references and compare (exit 3 on FAIL)")
    _app_args(p)
    out(p)

    vp = add("events", lambda a: 2, "threat events: map (event id -> descriptor) | score (EVENTS_SCORE model)")
    vsp = vp.add_subparsers(dest="events_cmd", metavar="<subcommand>")
    vsp.required = True
    p = vsp.add_parser("map", help="event id -> externalID, code, reason, reaction (default subcommand)")
    p.set_defaults(fn=cmd_events)
    _app_args(p)
    p.add_argument("--map-only", action="store_true", help="print only the event-id map")
    out(p)
    p = vsp.add_parser("score", help="EVENTS_SCORE aggregate for a set of reported events")
    p.set_defaults(fn=cmd_events_score)
    _app_args(p)
    p.add_argument("--report", nargs="+", metavar="EVENT_ID", help="events reported at t=0")
    p.add_argument("--at", type=int, default=0, metavar="SECONDS", help="evaluate the aggregate this long after t=0")
    out(p)

    mp = add("mbd", lambda a: 2, "Mobile Bot Defense headers: build | verify | selftest")
    msp = mp.add_subparsers(dest="mbd_cmd", metavar="<subcommand>")
    msp.required = True
    for name in ("build", "verify"):
        p = msp.add_parser(name, help="build request headers" if name == "build" else "verify headers server-side")
        p.set_defaults(fn=cmd_mbd)
        p.add_argument("--cfg", help="decoded mobileBotConfig JSON (a `config` output file)")
        p.add_argument("--app", help="take mobileBotConfig from this app's config")
        p.add_argument("--libloader")
        p.add_argument("--decoded", metavar="DIR")
        p.add_argument("--consts")
        p.add_argument("--salt")
        p.add_argument("--host", help="host entry to use (default: first)")
        p.add_argument("--input", action="append", default=[], metavar="NAME=VALUE", help="caller-supplied value")
        if name == "build":
            p.add_argument("--bad", action="store_true", help="compromised state: signing_key_bad + bad secret")
            p.add_argument("--threat", action="append", default=[], metavar="FAMILY")
            p.add_argument("--ts", type=int, default=1765000000)
            p.add_argument("--nonce", default="0102030405060708090A0B0C0D0E0F10")
            p.add_argument("--device-id", default="5E2C9A1B-0000-4000-8000-0000DEADBEEF")
            p.add_argument("--appid", default="00000000-0000-0000-0000-000000000000")
            p.add_argument("--plain", action="store_true", help="do not RSA-encrypt")
        else:
            p.add_argument("headers", help="JSON with the headers (or the output of `mbd build`)")
            p.add_argument("--priv", required=True, help="PEM private key matching signing_key")
            p.add_argument("--priv-bad", help="PEM private key matching signing_key_bad")
        out(p)
    p = msp.add_parser("selftest", help="build + verify with throw-away keys")
    p.set_defaults(fn=cmd_mbd)

    p = add("deflat", cmd_deflat, "full static pipeline incl. CFF removal (needs lief, capstone, unicorn)")
    p.add_argument("libloader")
    p.add_argument("outdir")
    p.add_argument("--funcs", help="function list JSON [[start, end], ...]")
    p.add_argument("--idalib-python", help="python with IDA idalib, to build the function list")
    p.add_argument("--no-cff", action="store_true", help="only the static steps (imports, pool, strings)")
    p.add_argument("--max-rounds", type=int, default=4)
    return ap


_DEFAULT_SUB = {"config": ("decode", {"decode", "hash", "file", "keys"}), "events": ("map", {"map", "score"})}


def _normalise(argv: list[str]) -> list[str]:
    """`config <App.app>` = `config decode <App.app>`, `events <App.app>` = `events map <App.app>`."""
    if len(argv) >= 2 and argv[0] in _DEFAULT_SUB:
        default, subs = _DEFAULT_SUB[argv[0]]
        if argv[1] not in subs and argv[1] not in ("-h", "--help"):
            return [argv[0], default] + argv[1:]
    return argv


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(_normalise(list(sys.argv[1:] if argv is None else argv)))
    try:
        return args.fn(args)
    except AdError as e:
        print(f"adtool: error: {e}", file=sys.stderr)
        return 2
    except FileNotFoundError as e:
        print(f"adtool: error: {e.strerror}: {e.filename}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 0

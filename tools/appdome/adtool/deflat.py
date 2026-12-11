"""`deflat`: static deobfuscation pipeline (imports, pool, strings, CFF removal, IDA config).

Steps 1-4 use the static decoders of this package; the CFF engine in `cff/` (needs lief, capstone,
unicorn) runs as subprocesses:
  5. function list (IDA idalib `cff/hl_funcs.py`, unless --funcs)
  6. `cff/deflat_all.py` (unflatten + split) and `cff/difftest.py` (differential emulation against a
     baseline = original + empty __CFF segment); failing functions are excluded and the loop repeats
  7. ida_cfg.json + ida_apply.py for IDA
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from . import jsonio
from .errors import AdError
from .imports import decrypt_imports
from .libinfo import version
from .macho import MachO
from .pool import find_pool
from .strings import StringDecryptor, find_decryptors

CFF_DIR = Path(__file__).with_name("cff")


def _run(*args: Any, env: dict[str, str] | None = None) -> str:
    e = dict(os.environ)
    e.update(env or {})
    r = subprocess.run([str(a) for a in args], capture_output=True, text=True, env=e)
    if r.returncode:
        sys.stderr.write(r.stdout + r.stderr)
        raise AdError("step failed: " + " ".join(map(str, args)))
    return r.stdout


def _null_baseline(binary: Path, deflat: Path, out: Path) -> None:
    import lief
    patched = lief.parse(str(deflat))            # keep a reference: lief iterators do not own the binary
    cs = next(s for s in patched.segments if s.name == "__CFF")
    b = lief.parse(str(binary))
    seg = lief.MachO.SegmentCommand("__CFF", list(b"\x00" * cs.virtual_size))
    seg.init_protection = seg.max_protection = 5
    b.add(seg)
    b.write(str(out))


def static_outputs(binary: Path, outdir: Path, log=print) -> dict[str, Any]:
    """Steps 1-4: imports.txt, pool.bin, calls_/strings_<va>.json. Returns the partial IDA config."""
    m = MachO.load(binary)
    log(f"[*] LIBLOADER_VERSION {version(m)}")
    imp = decrypt_imports(m)
    (outdir / "imports.txt").write_text("".join(f"{i} {n}\n" for i, n in enumerate(imp.names)))
    log(f"[*] imports: {len(imp.names)}")
    cfg: dict[str, Any] = {"funcs": "funcs.json", "imports": "imports.txt", "strings": []}
    p = find_pool(m)
    (outdir / "pool.bin").write_bytes(p.data if p else b"")
    if p:
        cfg.update(pool_va=p.pool_va, pool_bin="pool.bin")
        log(f"[*] data pool @ {p.pool_va:#x} len {p.length:#x}")
    else:
        log("[*] no data pool")
    dec = StringDecryptor(m)
    used: set[str] = set()
    for d in find_decryptors(m, dec):
        tag = f"{d.va:x}"
        label = d.kind if d.kind not in used else f"{d.kind}{len(used) + 1}"
        used.add(label)
        jsonio.emit([{"call": c.call, "src": c.src, "flag": c.flag} for c in d.calls], str(outdir / f"calls_{tag}.json"))
        jsonio.emit(d.strings, str(outdir / f"strings_{tag}.json"))
        cfg["strings"].append([f"calls_{tag}.json", f"strings_{tag}.json", tag, label])
        log(f"[*] decryptor {d.va:#x}: {len(d.calls)} call sites, {d.plausible}/{len(d.strings)} strings ({label})")
    return cfg


def run(binary: str, outdir: str, funcs: str | None = None, idalib_python: str | None = None,
        no_cff: bool = False, max_rounds: int = 4, log=print) -> Path:
    binp = Path(binary).resolve()
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    cfg = static_outputs(binp, out, log)
    py = sys.executable
    if no_cff and not funcs:
        cfg.pop("funcs")
    if funcs:
        shutil.copy(funcs, out / "funcs.json")
    elif not no_cff:
        if not idalib_python:
            raise AdError("need --funcs (JSON [[start, end], ...]) or --idalib-python")
        tmp = out / "idb"
        tmp.mkdir(exist_ok=True)
        shutil.copy(binp, tmp / "orig")
        _run(idalib_python, CFF_DIR / "hl_funcs.py", tmp / "orig", out / "funcs.json")
    if not no_cff:
        name = out.resolve().name
        deflat, null = out / f"{name}.deflat", out / f"{name}.null"
        excl: list[Path] = []
        env_imp = {"AD_IMPORTS": str(out / "imports.txt")}
        for rnd in range(max_rounds):
            r = _run(py, CFF_DIR / "deflat_all.py", binp, out / "funcs.json", deflat, *excl, env=env_imp)
            log("    " + r.strip().splitlines()[-1])
            _null_baseline(binp, deflat, null)
            ex = out / f"excl_{rnd}.json"
            env = {"AD_DIFFTEST_OUT": str(ex)}
            if "pool_va" in cfg:
                env.update(AD_POOL_VA=hex(cfg["pool_va"]), AD_POOL_BIN=str(out / "pool.bin"))
            r = _run(py, CFF_DIR / "difftest.py", null, deflat, f"{deflat}.funcs.json", "1000000", env=env)
            log("    difftest: " + (r.splitlines() or [""])[0])
            if not jsonio.load(ex):
                break
            excl.append(ex)
        cfg["chunks"] = f"{name}.deflat.chunks.json"
        if Path(f"{deflat}.funcs.json").exists():
            shutil.copy(f"{deflat}.funcs.json", out / "funcs.json")
        if Path(f"{deflat}.chunks.json").exists():
            os.replace(f"{deflat}.chunks.json", out / cfg["chunks"])
    jsonio.emit(cfg, str(out / "ida_cfg.json"))
    shutil.copy(CFF_DIR / "ida_apply.py", out / "ida_apply.py")
    log(f"[+] done -> {out}")
    return out

"""`info`: version, layout and key-material locations of a libloader image."""
from __future__ import annotations

import hashlib
import re
from typing import Any

from .config import salt_candidates
from .errors import AdError
from .fusion import fusion_blocks
from .macho import MachO
from .strings import StringDecryptor

_VERSION_RE = re.compile(rb"LIBLOADER_VERSION=([0-9.]+)")


def version(m: MachO) -> str | None:
    v = _VERSION_RE.search(m.data)
    return v.group(1).decode() if v else None


def info(m: MachO, deep: bool = False) -> dict[str, Any]:
    """Static facts; `deep` also locates the string section and the __DATA pool (slower)."""
    ver = version(m)
    parts = ver.split(".") if ver else []
    inits = m.init_funcs()
    r: dict[str, Any] = {
        "file": m.path.rsplit("/", 1)[-1],
        "sha256": hashlib.sha256(m.data).hexdigest(),
        "size": len(m.data),
        "version": ver,
        "series": ".".join(parts[:2]) if len(parts) >= 2 else None,
        "build": parts[2] if len(parts) > 2 else None,
        "global_build": parts[3] if len(parts) > 3 else None,
        "segments": [{"name": s.name, "vmaddr": hex(s.vmaddr), "vmsize": hex(s.vmsize)} for s in m.segments],
        "sections": [{"name": f"{s.segname},{s.name}", "addr": hex(s.addr), "size": hex(s.size)} for s in m.sections],
        "init_funcs": [hex(x) for x in inits],
    }
    keys: dict[str, Any] = {}
    if inits:
        keys["string_key"] = {"source": f"first 32 code bytes of the last __mod_init_func entry {inits[-1]:#x}",
                              "key": m.read(inits[-1], 32).hex()}
    a = m.segment("__ASSETS")
    if a:
        keys["import_table"] = {"segment": "__ASSETS", "vmaddr": hex(a.vmaddr), "size": hex(a.filesize)}
    salts = salt_candidates(m)
    keys["config_name_salt_candidates"] = [{"salt": s, "offset": hex(m.data.find(b"\0" + s.encode() + b"\0") + 1)}
                                           for s in salts]
    fb = fusion_blocks(m.data)
    keys["fusion_blocks"] = {t: {"offset": hex(v["offset"]), "size": len(v["value"]),
                                 "value": v["value"][:16].hex()} for t, v in sorted(fb.items())}
    for name in ("__ad_fuse_const", "__objc_varinfo", "__adi", "__adsectests"):
        s = next((x for x in m.sections if x.name == name), None)
        if s:
            keys[name] = {"section": f"{s.segname},{s.name}", "addr": hex(s.addr), "size": hex(s.size)}
    if deep:
        try:
            sec = StringDecryptor(m).find_section()
            keys["string_section"] = {"section": f"{sec.segname},{sec.name}", "addr": hex(sec.addr), "size": hex(sec.size)}
        except AdError as e:
            keys["string_section"] = {"error": str(e)}
        from .pool import find_pool
        p = find_pool(m)
        keys["data_pool"] = None if p is None else {
            "descriptor": hex(p.desc_va), "pool": hex(p.pool_va), "length": hex(p.length),
            "init_func": hex(p.init_func), "key": p.key.hex(), "score": round(p.score, 4)}
    r["key_material"] = keys
    return r

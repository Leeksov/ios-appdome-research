"""Fused configuration ("rulebase") of 6.26 / 6.27 apps.

Location: <App>.app/j1O1pP4cpnaLPxs2xoSf/ (main config uTPEauDexK34zwVRiCRp, signing data
lYP4xmYbqW3nBGyIZ1JN, Info.plist snapshot YI6PrmvQYdfheVKfyt0r, post-fuse table a28327275e93bc9e89a7,
and <uuid> files referenced by string values).

Container: u32 magic 0x10FF1CE1 (key blobs: 0x26010000) | u32 version | u32 header length | ... |
+0x18 u32 cipher (2 = AES-256-CTR) | +0x1C u32 IV length | +0x20 IV | TLVs {u32 type, u32 len, value}
up to the header length; TLV 3 = key type. Ciphertext = file[hdrlen:], 128-bit little-endian counter
starting at the IV.

Keys: type 1 = SHA256(bundleId || "whitelist") (bundleId = Info.plist mainAppBundleId, else
CFBundleIdentifier); type 8 = M || M with M = MD5(R(main) || R(libloader) || R(libloader)[:len/2]),
R(img) = __TEXT,__text start .. end of __TEXT; static types (2/4/6/7): built-in 6.27.12320 values,
overridable with a constants file.

Body: BSON with scrambled type tags; element names = HEX_UPPER(SHA256(name || salt)) with a 32-letter
per-build salt that is stored in plain text in libloader (auto-detected). Unresolved names stay "#<hash>".
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import plistlib
import re
import struct
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .crypto import ctr_le, md5, sha256
from .errors import AdError
from .macho import MachO

CONFIG_DIR = "j1O1pP4cpnaLPxs2xoSf"
MAIN_CONFIG = "uTPEauDexK34zwVRiCRp"
CONTAINER_MAGICS = {0x10FF1CE1: "config", 0x26010000: "key blob"}
DATA_DIR = Path(__file__).with_name("data")

# scrambled BSON type tags
T_STR, T_DOC, T_ARR, T_BIN, T_BOOL, T_NULL, T_I32, T_DBL = 246, 212, 28, 89, 65, 154, 126, 33
T_I64 = (56, 102)
_TAGS = {T_STR, T_DOC, T_ARR, T_BIN, T_BOOL, T_NULL, T_I32, T_DBL, *T_I64}
_HASH_RE = re.compile(r"[0-9A-F]{64}")


# ---------------------------------------------------------------------- app inputs
@dataclass
class AppInfo:
    path: Path
    bundle_id: str
    executable: str
    info: dict

    @property
    def main_exe(self) -> Path:
        return self.path / self.executable

    @property
    def config_dir(self) -> Path:
        return self.path / CONFIG_DIR


def load_app(app: str | Path) -> AppInfo:
    """Read Info.plist of an .app bundle."""
    p = Path(app)
    ip = p / "Info.plist"
    if not ip.is_file():
        raise AdError(f"{p}: not an .app bundle (Info.plist missing)")
    info = plistlib.loads(ip.read_bytes())
    bid = info.get("mainAppBundleId") or info.get("CFBundleIdentifier")
    if not bid or "CFBundleExecutable" not in info:
        raise AdError(f"{ip}: CFBundleIdentifier / CFBundleExecutable missing")
    return AppInfo(p, bid, info["CFBundleExecutable"], info)


def find_libloader(app: AppInfo, override: str | None = None) -> Path:
    """libloader path: explicit override, else <App>.app/Frameworks/libloader.framework/libloader."""
    p = Path(override) if override else app.path / "Frameworks/libloader.framework/libloader"
    if not p.is_file():
        raise AdError(f"libloader not found at {p}; pass --libloader")
    return p


# ---------------------------------------------------------------------- keys
def key_type1(bundle_id: str) -> bytes:
    return sha256(bundle_id.encode() + b"whitelist")


def key_type8(main: MachO, libloader: MachO) -> bytes:
    rm, rl = main.text_to_segment_end(), libloader.text_to_segment_end()
    h = md5(rm + rl + rl[: len(rl) >> 1])
    return h + h


def load_consts(path: str | None) -> dict[str, Any]:
    """User-supplied libloader constants: {"K5": hex, "S5": str, "static": {"2": hex, ...}}."""
    if not path:
        return {}
    p = Path(path)
    if not p.is_file():
        raise AdError(f"constants file not found: {p}")
    try:
        d = json.loads(p.read_text())
    except json.JSONDecodeError as e:
        raise AdError(f"{p}: invalid JSON ({e})") from None
    if not isinstance(d, dict):
        raise AdError(f"{p}: expected a JSON object")
    return d


def static_keys(consts: dict[str, Any]) -> dict[int, bytes]:
    out = {}
    for k, v in (consts.get("static") or {}).items():
        b = bytes.fromhex(v)
        if len(b) != 32:
            raise AdError(f"static key type {k}: expected 64 hex characters")
        out[int(k)] = b
    return out


# ---------------------------------------------------------------------- container
@dataclass
class Container:
    magic: int
    version: int
    hdrlen: int
    cipher: int
    iv: bytes
    key_type: int | None
    tlv: dict[int, bytes] = field(default_factory=dict)
    word0c: int = 0

    def header_json(self) -> dict[str, Any]:
        return {"magic": hex(self.magic), "version": self.version, "hdrlen": self.hdrlen, "f0c": self.word0c,
                "cipher": self.cipher, "iv": self.iv.hex(), "key_type": self.key_type,
                "tlv": {str(k): v.hex() for k, v in self.tlv.items()}}


def parse_container(b: bytes) -> Container:
    if len(b) < 0x20:
        raise AdError("container too short")
    magic, ver, hlen, w0c = struct.unpack_from("<IIII", b, 0)
    if magic not in CONTAINER_MAGICS:
        raise AdError(f"unknown container magic {magic:#x}")
    cipher, ivlen = struct.unpack_from("<II", b, 0x18)
    if hlen > len(b) or 0x20 + ivlen > hlen:
        raise AdError("container header length out of range")
    iv = b[0x20:0x20 + ivlen]
    tlv: dict[int, bytes] = {}
    o = 0x20 + ivlen
    while o + 8 <= hlen:
        t, n = struct.unpack_from("<II", b, o)
        tlv[t] = b[o + 8:o + 8 + n]
        o += 8 + n
    kt = struct.unpack("<I", tlv[3])[0] if len(tlv.get(3, b"")) == 4 else None
    return Container(magic, ver, hlen, cipher, iv, kt, tlv, w0c)


def decrypt_container(b: bytes, key: bytes) -> tuple[Container, bytes]:
    c = parse_container(b)
    if c.cipher != 2:
        raise AdError(f"unsupported container cipher {c.cipher}")
    return c, ctr_le(key, c.iv, b[c.hdrlen:])


# ---------------------------------------------------------------------- names
def name_hash(name: str, salt: str) -> str:
    return hashlib.sha256(name.encode() + salt.encode()).hexdigest().upper()


def load_name_candidates(dict_files: Iterable[str] = (), extra: Iterable[str] = ()) -> set[str]:
    """Packaged dictionary + aliases + user dictionaries (JSON list or object) + extra strings."""
    cands: set[str] = set(json.loads((DATA_DIR / "config_names.json").read_text()))
    for canon, rnd in load_aliases().items():
        cands.add(canon)
        cands.update(rnd)
    for f in dict_files:
        p = Path(f)
        if not p.is_file():
            raise AdError(f"dictionary not found: {p}")
        d = json.loads(p.read_text())
        if isinstance(d, dict):
            cands |= {k["key"] for k in d["keys"]} if "keys" in d else set(d) | {v for v in d.values() if isinstance(v, str)}
        else:
            cands |= {x for x in d if isinstance(x, str)}
    cands |= set(extra)
    for s in list(cands):
        m = re.match(r"^([0-9a-f]{16})_[0-9a-f]{15}$", s)
        if m:
            cands.add(m.group(1))
    return cands


def load_aliases() -> dict[str, list[str]]:
    d = json.loads((DATA_DIR / "aliases.json").read_text())
    return {k: v for k, v in d.items() if not k.startswith("_")}


def build_names(cands: Iterable[str], salt: str) -> dict[str, str]:
    return {name_hash(s, salt): s for s in cands}


def salt_candidates(lib: MachO) -> list[str]:
    """NUL-delimited 32-letter strings stored in plain text in libloader."""
    return sorted({m.group(1).decode() for m in re.finditer(rb"(?<=\0)([A-Za-z]{32})(?=\0)", lib.data)})


def detect_salt(main_plain: bytes, lib: MachO, cands: set[str]) -> str:
    """Pick the libloader string that resolves the most hashed names of the main config."""
    hashes = {h.decode() for h in re.findall(rb"[0-9A-F]{64}", main_plain)}
    best: tuple[int, str] | None = None
    probe = sorted(cands)
    for salt in salt_candidates(lib):
        hits = sum(1 for s in probe if name_hash(s, salt) in hashes)
        if hits and (best is None or hits > best[0]):
            best = (hits, salt)
    if best is None:
        raise AdError("name salt not found in libloader; pass --salt")
    return best[1]


# ---------------------------------------------------------------------- BSON
def _cstr(b: bytes, o: int) -> tuple[str, int]:
    e = b.index(b"\0", o)
    return b[o:e].decode("utf-8", "replace"), e + 1


def _value(t: int, b: bytes, o: int, names: dict[str, str]) -> tuple[Any, int]:
    if t == T_STR:
        n = struct.unpack_from("<i", b, o)[0]
        return b[o + 4:o + 4 + n - 1].decode("utf-8", "replace"), o + 4 + n
    if t in (T_DOC, T_ARR):
        n = struct.unpack_from("<i", b, o)[0]
        return parse_bson(b[o:o + n], names, t == T_ARR), o + n
    if t == T_BIN:
        n = struct.unpack_from("<i", b, o)[0]
        data = b[o + 5:o + 5 + n]
        try:
            return {"$bin_utf8": data.decode("utf-8")}, o + 5 + n
        except UnicodeDecodeError:
            return {"$bin_b64": base64.b64encode(data).decode()}, o + 5 + n
    if t == T_BOOL:
        return b[o] == 1, o + 1
    if t == T_NULL:
        return None, o
    if t == T_I32:
        return struct.unpack_from("<i", b, o)[0], o + 4
    if t == T_DBL:
        return struct.unpack_from("<d", b, o)[0], o + 8
    if t in T_I64:
        return struct.unpack_from("<q", b, o)[0], o + 8
    raise ValueError(f"unknown BSON tag {t} at {o:#x}")


def parse_bson(b: bytes, names: dict[str, str], is_array: bool = False) -> Any:
    """Parse a scrambled-tag BSON document; hashed element names are resolved through `names`."""
    total = struct.unpack_from("<i", b, 0)[0]
    o, end = 4, min(total, len(b)) - 1
    res: Any = [] if is_array else {}
    while o < end:
        t = b[o]
        name, o = _cstr(b, o + 1)
        v, o = _value(t, b, o, names)
        if is_array:
            res.append(v)
        else:
            res[names.get(name) or ("#" + name if _HASH_RE.fullmatch(name) else name)] = v
    return res


def classify(pt: bytes, names: dict[str, str]) -> tuple[str, Any, int]:
    """(content type, decoded data, trailer length) of a decrypted body."""
    if len(pt) >= 5:
        n = struct.unpack_from("<i", pt, 0)[0]
        if 5 <= n <= len(pt) and pt[n - 1] == 0 and pt[4] in _TAGS:
            try:
                return "bson", parse_bson(pt[:n], names), len(pt) - n
            except (ValueError, struct.error, IndexError):
                pass
    if pt[:2] == b"PK":
        end = pt.rfind(b"PK\x05\x06")
        zlen = end + 22 + struct.unpack_from("<H", pt, end + 20)[0] if end >= 0 else len(pt)
        try:
            z = zipfile.ZipFile(io.BytesIO(pt[:zlen]))
            return "zip", {i.filename: z.read(i).decode("utf-8", "replace") for i in z.infolist()}, len(pt) - zlen
        except zipfile.BadZipFile:
            return "zip?", base64.b64encode(pt).decode(), 0
    body = pt
    m = re.search(rb"[0-9A-F]{64}", pt)
    if m and len(pt) - m.start() in (320, 640):
        body = pt[:m.start()]
    try:
        s = body.decode("utf-8")
    except UnicodeDecodeError:
        return "binary", base64.b64encode(pt).decode(), 0
    if s[:1] in ("{", "["):
        try:
            return "json", json.loads(s), len(pt) - len(body)
        except json.JSONDecodeError:
            pass
    return "text", s, len(pt) - len(body)


# ---------------------------------------------------------------------- whole app
@dataclass
class DecodedConfig:
    index: dict[str, Any]
    files: dict[str, dict[str, Any]]

    @property
    def main(self) -> dict[str, Any]:
        return self.files[MAIN_CONFIG]["data"]

    def data(self, fn: str) -> Any:
        return self.files[fn]["data"]

    def get(self, name: str) -> tuple[Any, str | None]:
        """Value of a main-config key by readable name or any of its per-build aliases."""
        for k in [name] + load_aliases().get(name, []):
            if k in self.main:
                return self.main[k], k
        return None, None

    def file_for(self, name: str) -> Any:
        """Decoded data of the file referenced by a main-config key (None if absent)."""
        v, _ = self.get(name)
        return self.files[v]["data"] if isinstance(v, str) and v in self.files else None


def decode_app(app: str | Path, libloader: str | None = None, salt: str | None = None,
               dict_files: Iterable[str] = (), consts: dict[str, Any] | None = None,
               extra_names: Iterable[str] = ()) -> DecodedConfig:
    """Decrypt and decode every file of the app's fused configuration."""
    a = load_app(app)
    cdir = a.config_dir
    if not cdir.is_dir():
        raise AdError(f"{a.path}: no fused configuration directory {CONFIG_DIR}/")
    lib = MachO.load(find_libloader(a, libloader))
    keys: dict[int, bytes] = {1: key_type1(a.bundle_id), 8: key_type8(MachO.load(a.main_exe), lib)}
    from .efs import BUILTIN_CONSTS
    keys.update(static_keys(BUILTIN_CONSTS))         # 6.27.12320 static types; --consts overrides
    keys.update(static_keys(consts or {}))
    raws: dict[str, tuple[Container | None, bytes | None, str | None]] = {}
    for f in sorted(p for p in cdir.iterdir() if p.is_file()):
        b = f.read_bytes()
        try:
            c = parse_container(b)
            if c.key_type not in keys:
                raise AdError(f"key type {c.key_type} not available (static types need --consts)")
            raws[f.name] = (c, ctr_le(keys[c.key_type], c.iv, b[c.hdrlen:]), None)
        except AdError as e:
            raws[f.name] = (None, None, str(e))
    if MAIN_CONFIG not in raws or raws[MAIN_CONFIG][1] is None:
        raise AdError(f"{cdir}: main config {MAIN_CONFIG} missing or undecryptable")
    cands = load_name_candidates(dict_files, extra_names)
    if not salt:
        salt = detect_salt(raws[MAIN_CONFIG][1][:2_000_000], lib, cands)
    names = build_names(cands, salt)
    index: dict[str, Any] = {"app": a.path.name, "bundle_id": a.bundle_id, "main_exe": a.executable, "salt": salt,
                             "keys": {str(k): v.hex() for k, v in sorted(keys.items()) if k in (1, 8)}, "files": {}}
    files: dict[str, dict[str, Any]] = {}
    for fn, (c, pt, err) in raws.items():
        if c is None or pt is None:
            index["files"][fn] = {"error": err}
            continue
        ctype, data, tr = classify(pt, names)
        files[fn] = {"file": fn, "header": c.header_json(), "content_type": ctype, "trailer_len": tr, "data": data}
        nk = sum(1 for k in data if not k.startswith("#")) if ctype == "bson" and isinstance(data, dict) else None
        index["files"][fn] = {"key_type": c.key_type, "content": ctype, "size": len(pt), "named_keys": nk}
    main = files[MAIN_CONFIG]["data"]
    index["file_valued_keys"] = {k: v for k, v in main.items() if isinstance(v, str) and v in files}
    return DecodedConfig(index, files)


def load_decoded(outdir: str | Path) -> DecodedConfig:
    """Load the output of `config` (index.json + <file>.json) from disk."""
    d = Path(outdir)
    if not (d / "index.json").is_file():
        raise AdError(f"{d}: index.json not found (run `adtool config <App.app> -o {d}` first)")
    index = json.loads((d / "index.json").read_text())
    files = {}
    for fn in index["files"]:
        p = d / (fn + ".json")
        if p.is_file():
            files[fn] = json.loads(p.read_text(encoding="utf-8"))
    return DecodedConfig(index, files)


def config_from_args(app: str, libloader: str | None, decoded: str | None, consts: dict | None = None,
                     salt: str | None = None) -> DecodedConfig:
    """Use an existing `config` output directory if given, else decode the app now."""
    return load_decoded(decoded) if decoded else decode_app(app, libloader, salt=salt, consts=consts)

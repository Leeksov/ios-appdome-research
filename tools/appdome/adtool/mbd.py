"""Mobile Bot Defense (MBD) request headers, libloader 6.27.12320 (oxide); client builder + server verifier.

Builder (oxide 0xB6611C): resolve every headers_config entry (dependencies first); a value is
  * a built-in generator (0xB715A4: NONCE, TIMESTAMP, THREATSCORE, DEVICE-SIGNALS, ...),
  * a caller-supplied input (generator flag off), or
  * a composite: c1 SEP c2 ... cN [SEP secret], SHA-256 hex-upper when the hash flag is set (0xB67D7C).
Encrypted entries are RSA PKCS#1 v1.5 with `signing_key` (`signing_key_bad` when the device is
compromised), chunks of RSA_size - 42 bytes, hex upper; several chunks -> NAME_0..NAME_n (0xB64940).
Non-printable plain values are base64'd ('?' with ReplaceInvalidHeaderCharsWithWildcard) (0xB74328).

Verifier: RSA-decrypt with the clean / bad private key, check NONCE format, TIMESTAMP skew,
DEVICE-SIGNALS bound to the nonce, SIGNEDMESSAGE recomputed with the clean and bad secrets.
"""
from __future__ import annotations

import base64
import hashlib
import secrets
import time
from typing import Any

from .errors import AdError

# obfuscated field names of the 6.27.12320 mobileBotConfig / headers_config
F_NAME = "dvKSXqbJZHvLBDHVyMpGFbBlwGJShQOV"
F_GEN = "fBzqwfekXOiniDQooKnKPDcmBOcxnclk"
F_ENC = "AHcLlReZmHbqGImmPwfzOwlSvDHlEpjN"
F_HASH = "SLMmVYVQsIgtGGCUUfzTiqtJIxgZvXYZ"
F_EMPTY = "iKzomDrmxZUxFgEsvOFeXIuAXxwFVzzv"
F_COMP = "odLWXSGDxDrlIrjhdxHZEAyzhalqPQPx"
F_COUNT = "RCrqDKfffjFWEkYMCGnzruhwPPHmcuLQ"
F_LIST = "FginjUkqMZDRjDVAVOvzcQwyVNktKwgt"
F_SEP = "dnjeNPkIWgGhOkoGUlduNgDfJJeQYrxB"
F_KEYS = "ocLBYsVrVzwlGcZTuGkwOuPIaHoCKVLK"
F_KEY_GOOD = "syetFtaZRFGAvxPNfBkJkcvChjlxuexh"
F_KEY_BAD = "GzBssJADDalqxSKdGBgRbARPEhzhQZCp"
DEFAULT_SEP = " "
ID_DEVICE_SIGNALS = "lEItralnJcaglBuzAETjhrEiVUqhfduT"
ROLE = {"zphwzTwzfSkAudzxhDlohoAgUDyQXiuz": "NONCE", "AQuNcUUnuXrBoXJwBmxSDNpHHYWjLrZg": "TIMESTAMP",
        "qnyYatUZoNoQGqdxGdnVLFawLwaaSExA": "METADATA", "tEwCmjmnyDEmNWLrNSmphEWwhIYrFlCF": "THREATSCORE",
        "aKIWYMUcuVOtqwcJdlfDhRpPFzspwhUX": "APPID", "sduNQDpjhMVdNrIWtEdRBhOHbGVUSXEE": "MBDSALT",
        ID_DEVICE_SIGNALS: "DEVICE-SIGNALS", "WNsBEhSkCkScJBNINVfketcmJdDDBTiI": "IDANCHOR",
        "ebUHsRoolmohZKUAPelDeCAmQMuENhzH": "APP-ID-NEW", "znTlnkZZXKaZwLJxgBvyoxUcWSjXXZjZ": "OS-DEVICE-PROPERTIES",
        "xUHDmilBdLfcLtCbDUkEWYyNASqEetPx": "OS-PROVIDED-LOCATION", "fuhsKavfWWBsznnPZyKHyIQMEmrugMTp": "APP-VERIFIED",
        "BtStDQBjsydRjkLRZJwAzSUIpWTfwlHw": "EXTERNALIDS", "QzouDybsgLVSYeAdUkGqujgcJqdvDxEj": "SIGNEDMESSAGE"}
ROLE_ID = {r: k for k, r in ROLE.items()}


# ---------------------------------------------------------------------- RSA helpers
def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def pkcs1_to_spki(der: bytes) -> bytes:
    """Wrap a PKCS#1 RSAPublicKey in SubjectPublicKeyInfo."""
    algo = bytes.fromhex("300d06092a864886f70d0101010500")
    body = algo + b"\x03" + _der_len(len(der) + 1) + b"\x00" + der
    return b"\x30" + _der_len(len(body)) + body


def public_key_b64(pub: Any) -> str:
    from cryptography.hazmat.primitives import serialization
    return base64.b64encode(pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1)).decode()


def rsa_encrypt_chunks(b64key: str, plaintext: str) -> list[str]:
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.serialization import load_der_public_key
    pub = load_der_public_key(pkcs1_to_spki(base64.b64decode(b64key)))
    k = pub.key_size // 8
    data = plaintext.encode()
    return [pub.encrypt(data[i:i + k - 42], padding.PKCS1v15()).hex().upper()
            for i in range(0, max(len(data), 1), k - 42)]


# ---------------------------------------------------------------------- config
def example_host(rsa_keys: tuple[str, str] | None = None) -> dict[str, Any]:
    """Synthetic host config with oxide's structure; random secrets, generated or given RSA keys."""
    def e(name: str, enc: bool, comp: dict | None = None, hsh: bool = False) -> dict[str, Any]:
        d = {F_NAME: name, F_ENC: enc, F_GEN: True, F_EMPTY: True, F_HASH: hsh}
        if comp:
            d[F_COMP] = comp
        return d
    if rsa_keys is None:
        from cryptography.hazmat.primitives.asymmetric import rsa
        rsa_keys = tuple(public_key_b64(rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key())
                         for _ in range(2))  # type: ignore[assignment]
    rnd = lambda: secrets.token_urlsafe(36)[:48]  # noqa: E731
    hc = {
        ROLE_ID["APPID"]: e("APPID", False),
        ROLE_ID["DEVICE-SIGNALS"]: e("DBEKGUZKVC", True, {F_COUNT: 1, F_LIST: [ROLE_ID["NONCE"]]}),
        ROLE_ID["IDANCHOR"]: e("WMPMTCZNBG", True),
        ROLE_ID["NONCE"]: e("MUUJKJIFHT", True),
        ROLE_ID["SIGNEDMESSAGE"]: e("OYIQPQSPJY", True, {
            F_COUNT: 5, F_SEP: "_", F_KEYS: {F_KEY_GOOD: rnd(), F_KEY_BAD: rnd()},
            F_LIST: [ROLE_ID["TIMESTAMP"], ROLE_ID["NONCE"], ROLE_ID["IDANCHOR"], "BUKCOAYWIV", "JCIOJMWNIR"]}, hsh=True),
        ROLE_ID["TIMESTAMP"]: e("RASUTLLALW", True),
    }
    return {"host": "example-host", "headers_config": hc, "signing_key": rsa_keys[0], "signing_key_bad": rsa_keys[1],
            "rate_limit_threshold_miliseconds": 1000, "prerequest_head_check_time_interval_secs": 10,
            "is_certificate_pinning": False}


def select_host(hosts: Any, host: str | None = None) -> dict[str, Any]:
    """Pick one host object from a decoded mobileBotConfig (list of hosts, or {"data": [...]})."""
    if isinstance(hosts, dict) and "data" in hosts:
        hosts = hosts["data"]
    if isinstance(hosts, dict):
        hosts = [hosts]
    if not isinstance(hosts, list) or not hosts:
        raise AdError("mobileBotConfig: expected a non-empty list of host objects")
    if host is None:
        return hosts[0]
    for h in hosts:
        if h.get("host") == host:
            return h
    raise AdError(f"host {host!r} not in mobileBotConfig (have: {', '.join(str(h.get('host')) for h in hosts)})")


# ---------------------------------------------------------------------- builder
def builtin_value(eid: str, dev: dict[str, Any]) -> str:
    r = ROLE.get(eid)
    if r == "NONCE":
        return dev.get("nonce") or secrets.token_bytes(16).hex().upper()
    if r == "MBDSALT":
        return dev.get("salt") or secrets.token_bytes(32).hex().upper()
    if r == "TIMESTAMP":
        return str(dev.get("ts", int(time.time())))
    if r == "THREATSCORE":
        return base64.b64encode(str(dev.get("score", 0)).encode()).decode()
    if r == "APPID":
        return dev.get("appid", "00000000-0000-0000-0000-000000000000")
    if r == "IDANCHOR":
        return dev.get("device_id", "")
    if r == "APP-ID-NEW":
        return dev.get("app_identifier", "")
    if r == "OS-DEVICE-PROPERTIES":
        return "iOS/%s Apple/%s" % (dev.get("os", "Version 17.5 (Build 21F79)"), dev.get("hw", "iPhone14,2"))
    if r == "OS-PROVIDED-LOCATION":
        return dev.get("location", "No location permission")
    if r == "APP-VERIFIED":
        return "To-Be-Implemented-APP-VERIFIED"
    if r == "EXTERNALIDS":
        return "{" + ",".join("%s:%s" % kv for kv in dev.get("external_ids", {}).items()) + "}"
    if r == "METADATA":
        return base64.b64encode(("{" + ",".join("%s:%s" % kv for kv in dev.get("metadata", {}).items()) + "}").encode()).decode()
    if r == "DEVICE-SIGNALS":
        return ",".join(dev.get("threats", []))
    return ""


def fix_printable(v: str, wildcard: bool = False) -> str:
    b = v.encode()
    if all(c in (9, 32) or 33 <= c <= 126 for c in b):
        return v
    if wildcard:
        return "".join(chr(c) if (c in (9, 32) or 33 <= c <= 126) else "?" for c in b)
    return base64.b64encode(b).decode()


def _parts(entry: dict, values: dict, inputs: dict) -> list[str] | None:
    comp = entry[F_COMP]
    parts = []
    for c in comp[F_LIST][:comp[F_COUNT]]:
        v = values.get(c, inputs.get(c))
        if v is None or v == "":
            return None
        parts.append(v)
    return parts


def composite_digest(entry: dict, values: dict, inputs: dict, bad: bool) -> str | None:
    """SHA-256(c1 SEP c2 ... cN [SEP secret]) hex upper; None if a component is missing."""
    comp = entry[F_COMP]
    sep = comp.get(F_SEP) or DEFAULT_SEP
    parts = _parts(entry, values, inputs)
    if parts is None:
        return None
    msg = sep.join(parts)
    keys = comp.get(F_KEYS)
    if keys:
        msg = (msg + sep if parts else "") + keys[F_KEY_BAD if bad else F_KEY_GOOD]
    return hashlib.sha256(msg.encode()).hexdigest().upper()


def _composite_plain(entry: dict, values: dict, inputs: dict, threats: str) -> str | None:
    parts = _parts(entry, values, inputs)
    if parts is None:
        return None
    s = (entry[F_COMP].get(F_SEP) or DEFAULT_SEP).join(parts)
    return (threats + "," + s) if threats else s


def build_headers(host: dict[str, Any], dev: dict[str, Any], inputs: dict[str, str] | None = None, bad: bool = False,
                  wildcard: bool = False, encrypt: bool = True) -> tuple[dict[str, str], dict[str, str]]:
    """(headers as sent, plaintext values by header name)."""
    inputs = inputs or {}
    hc = host.get("headers_config") or {}
    key = host.get("signing_key_bad" if bad and host.get("signing_key_bad") else "signing_key") or ""
    values: dict[str, str] = {}
    headers: dict[str, str] = {}
    plain: dict[str, str] = {}
    pending = dict(hc)
    while pending:
        progressed = False
        for eid, e in list(pending.items()):
            comp = e.get(F_COMP)
            deps = comp[F_LIST][:comp[F_COUNT]] if comp else []
            if any(d in hc and d not in values and d != eid for d in deps):
                continue
            pending.pop(eid)
            progressed = True
            gen, enc, hsh = e.get(F_GEN, False), e.get(F_ENC, False), e.get(F_HASH, False)
            has_comp = bool(comp and (comp.get(F_COUNT, 0) > 0 or comp.get(F_KEYS)))
            if gen and hsh and has_comp:
                v = composite_digest(e, values, inputs, bad)
            elif not gen:
                v = inputs.get(eid)
            elif comp and comp.get(F_COUNT, 0) > 0 and eid == ID_DEVICE_SIGNALS:
                v = _composite_plain(e, values, inputs, builtin_value(eid, dev))
            elif has_comp:
                v = _composite_plain(e, values, inputs, "")
                ks = comp.get(F_KEYS)
                if v is not None and ks:
                    v = (v + (comp.get(F_SEP) or DEFAULT_SEP) if v else "") + ks[F_KEY_BAD if bad else F_KEY_GOOD]
                if v is not None and hsh:
                    v = hashlib.sha256(v.encode()).hexdigest().upper()
            else:
                v = builtin_value(eid, dev)
                if not enc and not hsh:
                    v = fix_printable(v, wildcard)
                if hsh:
                    v = hashlib.sha256(v.encode()).hexdigest().upper()
            if v is None or (v == "" and not e.get(F_EMPTY, False)):
                continue
            values[eid] = v
            name = e.get(F_NAME) or eid
            plain[name] = v
            if enc and key and encrypt:
                ch = rsa_encrypt_chunks(key, v)
                if len(ch) == 1:
                    headers[name] = ch[0]
                else:
                    headers.update({f"{name}_{i}": c for i, c in enumerate(ch)})
            else:
                headers[name] = v
        if not progressed:
            break
    return headers, plain


# ---------------------------------------------------------------------- verifier
def _rsa_dec(priv: Any, hexs: str) -> str | None:
    """PKCS#1 v1.5 decrypt one chunk; None unless the result is printable ASCII.

    OpenSSL >= 3.2 uses implicit rejection: decrypting with the wrong key returns pseudo-random
    bytes instead of raising, so the plaintext itself has to be validated.
    """
    from cryptography.hazmat.primitives.asymmetric import padding
    try:
        pt = priv.decrypt(bytes.fromhex(hexs), padding.PKCS1v15())
    except Exception:  # wrong key / corrupt chunk (older OpenSSL)
        return None
    return pt.decode("ascii") if pt and all(0x20 <= c < 0x7F for c in pt) else None


def decrypt_headers(host: dict[str, Any], headers: dict[str, str], priv_good: Any, priv_bad: Any = None):
    """Decrypt encrypted headers. One request uses one key pair (clean or compromised), so the key
    that decrypts the most headers to printable text is chosen for the whole request."""
    collected: dict[str, tuple[dict[str, Any], list[str]]] = {}
    for eid, e in (host.get("headers_config") or {}).items():
        name = e.get(F_NAME) or eid
        parts = [headers[name]] if name in headers else []
        i = 0
        while f"{name}_{i}" in headers:
            parts.append(headers[f"{name}_{i}"])
            i += 1
        if parts:
            collected[eid] = (e, parts)
    out: dict[str, str] = {eid: parts[0] for eid, (e, parts) in collected.items() if not e.get(F_ENC)}
    enc = {eid: parts for eid, (e, parts) in collected.items() if e.get(F_ENC)}
    best: tuple[int, str, dict[str, str]] | None = None
    for tag, k in (("good", priv_good), ("bad", priv_bad)):
        if k is None:
            continue
        dec: dict[str, str] = {}
        for eid, parts in enc.items():
            pt = [_rsa_dec(k, p) for p in parts]
            if all(x is not None for x in pt):
                dec[eid] = "".join(pt)  # type: ignore[arg-type]
        if best is None or len(dec) > best[0]:
            best = (len(dec), tag, dec)
    used: set[str] = set()
    if best and best[0]:
        used.add(best[1])
        out.update(best[2])
    return out, used


def verify(host: dict[str, Any], headers: dict[str, str], priv_good: Any, priv_bad: Any = None,
           inputs: dict[str, str] | None = None, now: float | None = None, skew: int = 300) -> dict[str, Any]:
    inputs = inputs or {}
    vals, used = decrypt_headers(host, headers, priv_good, priv_bad)
    rep: dict[str, Any] = {"rsa_key": sorted(used), "checks": {}}
    byrole = {ROLE.get(eid, eid): v for eid, v in vals.items()}
    nonce = byrole.get("NONCE")
    if nonce is not None:
        rep["checks"]["nonce_format"] = len(nonce) == 32 and all(c in "0123456789ABCDEF" for c in nonce)
    ts = byrole.get("TIMESTAMP")
    if ts is not None:
        rep["checks"]["timestamp_skew_ok"] = abs((now or time.time()) - int(ts)) <= skew
    ds = byrole.get("DEVICE-SIGNALS")
    if ds is not None and nonce:
        rep["checks"]["device_signals_bound_to_nonce"] = ds == nonce or ds.endswith("," + nonce)
        rep["threats"] = ds[:-len(nonce) - 1].split(",") if ds.endswith("," + nonce) else []
    for eid, e in (host.get("headers_config") or {}).items():
        if not (e.get(F_COMP) and e.get(F_HASH) and eid in vals):
            continue
        res = None
        for tag, is_bad in (("clean", False), ("compromised", True)):
            if composite_digest(e, vals, inputs, is_bad) == vals[eid]:
                res = tag
        rep["checks"]["signed_message"] = res or "MISMATCH"
    rep["values"] = {ROLE.get(k, k): v for k, v in vals.items()}
    ok = all(v not in (False, "MISMATCH") for v in rep["checks"].values())
    compromised = "bad" in used or rep["checks"].get("signed_message") == "compromised" or bool(rep.get("threats"))
    rep["verdict"] = ("compromised" if compromised else "clean") if ok else "INVALID"
    return rep


def selftest() -> dict[str, Any]:
    """Build and verify headers with throw-away keys: clean, compromised and tampered."""
    from cryptography.hazmat.primitives.asymmetric import rsa
    good, bad = (rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2))
    host = example_host((public_key_b64(good.public_key()), public_key_b64(bad.public_key())))
    inputs = {"BUKCOAYWIV": "session-abc", "JCIOJMWNIR": "user-42"}
    results = {}
    for label, is_bad, threats in (("clean", False, []), ("compromised", True, ["68e8d8774d68dcb4"])):
        h, _ = build_headers(host, {"ts": int(time.time()), "device_id": "DEVICE-1", "threats": threats}, inputs, bad=is_bad)
        results[label] = verify(host, h, good, bad, inputs)["verdict"]
    h, _ = build_headers(host, {"ts": int(time.time()), "device_id": "D"}, inputs)
    results["tampered"] = verify(host, h, good, bad, dict(inputs, JCIOJMWNIR="user-43"))["verdict"]
    results["pass"] = results == {"clean": "clean", "compromised": "compromised", "tampered": "INVALID"}
    return results

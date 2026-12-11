"""Fused config: container, keys, BSON, name salt, whole-app decoding on a synthetic bundle."""
import hashlib
import io
import json
import plistlib
import zipfile

import pytest

from adtool import cli
from adtool.config import (MAIN_CONFIG, build_names, classify, decode_app, decrypt_container, key_type1, key_type8,
                           name_hash, parse_bson, parse_container)
from adtool.errors import AdError
from adtool.macho import MachO
from synth import SALT, Sect, Seg, bson, build_libloader, build_macho, container

BID = "com.example.synthetic"
TRAILER = b"AB" * 32 + bytes(256)
REF_UUID = "11111111-2222-3333-4444-555555555555"


def test_key_type1_vector():
    assert key_type1(BID) == hashlib.sha256(BID.encode() + b"whitelist").digest()


def test_name_hash_and_bson_roundtrip():
    h = name_hash("selrefs_checksums", SALT)
    assert h == hashlib.sha256(b"selrefs_checksums" + SALT.encode()).hexdigest().upper()
    doc = {"a": 1, "b": [True, None, 2.5, "x"], "c": {"d": "e"}}
    names = build_names(["a", "b", "c", "d"], SALT)
    enc = bson(doc, lambda k: name_hash(k, SALT))
    assert parse_bson(enc, names) == doc
    assert parse_bson(bson({"zz": 1}, lambda k: name_hash(k, SALT)), {}) == {"#" + name_hash("zz", SALT): 1}


def test_classify_kinds():
    assert classify(b'{"k": [1]}' + TRAILER, {}) == ("json", {"k": [1]}, len(TRAILER))
    assert classify(b"1abc" + TRAILER, {})[:2] == ("text", "1abc")
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("CA-certs-iOS.pem", "PEM")
    assert classify(z.getvalue() + TRAILER, {})[:2] == ("zip", {"CA-certs-iOS.pem": "PEM"})
    assert classify(bson({"x": 1}) + TRAILER, {})[:2] == ("bson", {"x": 1})


def test_container_roundtrip_and_errors():
    key = bytes(range(32))
    b = container(b"hello", key, 8)
    c, pt = decrypt_container(b, key)
    assert (c.key_type, c.hdrlen, pt) == (8, 0x3C, b"hello")
    with pytest.raises(AdError):
        parse_container(b"\0" * 64)


def make_app(tmp_path):
    """Synthetic .app: type-8 main config, type-1 signing data, a referenced uuid file."""
    lib = build_libloader().data
    main, _ = build_macho([Seg("__TEXT", [Sect("__text", b"\x1f\x20\x03\xd5" * 64)])])
    app = tmp_path / "Synth.app"
    (app / "Frameworks/libloader.framework").mkdir(parents=True)
    (app / "Frameworks/libloader.framework/libloader").write_bytes(lib)
    (app / "Synth").write_bytes(main)
    (app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": BID, "CFBundleExecutable": "Synth"}))
    cdir = app / "j1O1pP4cpnaLPxs2xoSf"
    cdir.mkdir()
    k8 = key_type8(MachO.parse(main), MachO.parse(lib))
    h = lambda k: name_hash(k, SALT)  # noqa: E731
    main_doc = {"rootcheck_ios_jailbreak_paths": ["/var/jb"], "selrefs_checksums": [], "openssl_errors": REF_UUID,
                "decoy_not_in_dictionary": 0.5}
    (cdir / MAIN_CONFIG).write_bytes(container(bson(main_doc, h) + TRAILER, k8, 8))
    (cdir / REF_UUID).write_bytes(container(b'["err1"]' + TRAILER, k8, 8, iv=bytes(16)))
    (cdir / "lYP4xmYbqW3nBGyIZ1JN").write_bytes(container(b"1TEAM." + BID.encode() + TRAILER, key_type1(BID), 1))
    return app, k8


def test_decode_app(tmp_path):
    app, k8 = make_app(tmp_path)
    d = decode_app(app)
    assert d.index["salt"] == SALT
    assert d.index["keys"] == {"1": key_type1(BID).hex(), "8": k8.hex()}
    m = d.main
    assert m["rootcheck_ios_jailbreak_paths"] == ["/var/jb"]
    assert m["#" + name_hash("decoy_not_in_dictionary", SALT)] == 0.5
    assert d.index["file_valued_keys"] == {"openssl_errors": REF_UUID}
    assert d.data(REF_UUID) == ["err1"]
    assert d.files["lYP4xmYbqW3nBGyIZ1JN"]["data"] == "1TEAM." + BID
    assert d.files[MAIN_CONFIG]["trailer_len"] == len(TRAILER)


def test_cli_config(tmp_path, capsys):
    app, _ = make_app(tmp_path)
    out = tmp_path / "out"
    assert cli.main(["config", str(app), "-o", str(out)]) == 0
    idx = json.loads((out / "index.json").read_text())
    assert idx["salt"] == SALT and len(idx["files"]) == 3
    capsys.readouterr()
    assert cli.main(["config", "hash", "selrefs_checksums", "--salt", SALT]) == 0
    assert json.loads(capsys.readouterr().out) == {"selrefs_checksums": name_hash("selrefs_checksums", SALT)}
    assert cli.main(["config", str(tmp_path / "missing.app")]) == 2

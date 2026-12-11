"""integrity on a synthetic app whose references are computed independently in the test."""
import base64
import hashlib
import plistlib
import struct

from adtool import integrity
from adtool.config import MAIN_CONFIG, decode_app, key_type8, name_hash
from adtool.crypto import aes_ecb_encrypt
from adtool.macho import MachO
from synth import SALT, Sect, Seg, bson, build_libloader, build_macho, container, lc_dylib, lc_str

BID = "com.example.integrity"
SELS = [f"selector{i}:".encode() for i in range(45)]
RPATHS = ["@executable_path/Frameworks"]
DYLIBS = ["/usr/lib/libobjc.A.dylib", "@rpath/libloader.framework/libloader"]
TRAILER = b"AB" * 32 + bytes(256)


def _main(extra_dylib=None):
    names = b"".join(s + b"\0" for s in SELS)
    cmds = [lc_str(0x8000001C, r) for r in RPATHS] + [lc_dylib(d) for d in DYLIBS + ([extra_dylib] if extra_dylib else [])]
    seg = lambda refs: [Seg("__TEXT", [Sect("__text", b"\x1f\x20\x03\xd5" * 32), Sect("__objc_methname", names, 1)]),  # noqa: E731
                        Seg("__DATA", [Sect("__objc_selrefs", refs, 8)])]
    _, a = build_macho(seg(b"\0" * 8 * len(SELS)), cmds)
    offs, o = [], a["__TEXT,__objc_methname"]
    for s in SELS:
        offs.append(o)
        o += len(s) + 1
    return build_macho(seg(struct.pack("<%dQ" % len(offs), *offs)), cmds)[0]


def _ref_selrefs(key):
    out = []
    for i in range(0, len(SELS), 20):
        blob = b"".join(SELS[i:i + 20])
        ks = b"".join(aes_ecb_encrypt(key, j.to_bytes(16, "little")) for j in range((len(blob) + 15) // 16))
        out.append(hashlib.sha256(bytes(x ^ y for x, y in zip(blob, ks))).hexdigest())
    return out


def _app(tmp_path, live_main):
    lib = build_libloader().data
    ref_main = MachO.parse(_main())
    app = tmp_path / "I.app"
    (app / "Frameworks/libloader.framework").mkdir(parents=True)
    (app / "Frameworks/libloader.framework/libloader").write_bytes(lib)
    (app / "I").write_bytes(live_main)
    (app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": BID, "CFBundleExecutable": "I"}))
    (app / "j1O1pP4cpnaLPxs2xoSf").mkdir()
    k8 = key_type8(MachO.parse(live_main), MachO.parse(lib))
    b64 = lambda b: base64.b64encode(hashlib.md5(b).digest()).decode()  # noqa: E731
    seg = ref_main.segment("__TEXT")
    text = ref_main.data[ref_main.require_section("__TEXT", "__text").offset:seg.fileoff + seg.vmsize]
    doc = {"AntampAppTextHash": [b64(text)], "AntampRpathLoadCommands": [b64(r.encode()) for r in RPATHS],
           "AntampDylibLoadCommands": [b64(d.encode()) for d in DYLIBS],
           "selrefs_checksums": _ref_selrefs(key_type8(ref_main, MachO.parse(lib)))}
    (app / "j1O1pP4cpnaLPxs2xoSf" / MAIN_CONFIG).write_bytes(
        container(bson(doc, lambda k: name_hash(k, SALT)) + TRAILER, k8, 8))
    return app


def test_all_pass(tmp_path):
    app = _app(tmp_path, _main())
    r = integrity.run(app, app / "Frameworks/libloader.framework/libloader", decode_app(app))
    assert r["summary"] == {"text": "PASS", "rpath": "PASS", "dylibs": "PASS", "frameworks": "n/a",
                            "selrefs": "PASS", "infoplist": "n/a"}
    assert r["checks"]["selrefs"]["computed_n"] == 3


def test_injected_dylib_fails(tmp_path):
    app = _app(tmp_path, _main(extra_dylib="@executable_path/inject.dylib"))
    r = integrity.run(app, app / "Frameworks/libloader.framework/libloader", decode_app(app))
    assert r["summary"]["dylibs"] == "FAIL" and r["summary"]["rpath"] == "PASS"
    assert r["checks"]["dylibs"]["added"] == ["@executable_path/inject.dylib"]

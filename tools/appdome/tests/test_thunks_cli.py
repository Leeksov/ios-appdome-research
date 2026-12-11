"""Import-redirection thunks (synthetic) and CLI plumbing."""
import struct

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from adtool import cli
from adtool.macho import MachO
from adtool.thunks import BLOB_SIZE, decode_thunks
from synth import RET, Sect, Seg, build_macho, enc_add, enc_adrp, enc_bl, enc_movz

N = 1200
NAMES = [f"_imp{i % 37}" for i in range(N)]


def _thunk_lib():
    key, iv = bytes(range(32)), bytes(range(16))
    blob, offs = b"", []
    for i in range(37):
        offs.append(len(blob))
        blob += f"_imp{i}".encode() + b"\0"
    blob += b"\0" * (BLOB_SIZE - len(blob))
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ct = enc.update(blob) + enc.finalize()
    table = struct.pack("<%dI" % N, *(offs[i % 37] for i in range(N)))
    nwords = 16 + 3 * N

    def segs(text):
        return [Seg("__TEXT", [Sect("__text", text)]),
                Seg("__DATA", [Sect("__const", key + iv, 16), Sect("__table", table, 16), Sect("__blob", ct, 16)])]
    _, a = build_macho(segs(b"\0" * 4 * nwords))
    res = a["__TEXT,__text"]
    w = []
    for reg, tgt in ((0, a["__DATA,__blob"]), (1, a["__DATA,__const"]), (2, a["__DATA,__table"])):
        pc = res + 4 * len(w)
        w += [enc_adrp(reg, pc, tgt), enc_add(reg, reg, tgt & 0xFFF)]
    w += [RET] * (16 - len(w))
    for i in range(N):
        pc = res + 4 * len(w)
        w += [enc_movz(0, i, x=True), enc_bl(pc + 4, res), 0xD61F0200]       # br x16
    return build_macho(segs(struct.pack("<%dI" % len(w), *w)))


def test_thunks():
    data, a = _thunk_lib()
    t = decode_thunks(MachO.parse(data))
    assert t is not None and t.resolver == a["__TEXT,__text"] and t.table == a["__DATA,__table"]
    assert [v[1] for _, v in sorted(t.thunks.items(), key=lambda kv: kv[1][0])] == NAMES


@pytest.mark.parametrize("cmd", ["info", "imports", "pool", "strings", "selectors", "thunks", "config", "efs", "eud",
                                 "unity-metadata", "integrity", "events", "mbd", "deflat"])
def test_help(cmd, capsys):
    with pytest.raises(SystemExit) as e:
        cli.main([cmd, "--help"])
    assert e.value.code == 0 and "usage: adtool" in capsys.readouterr().out


def test_errors_are_reported(tmp_path, capsys):
    assert cli.main(["imports", str(tmp_path / "nope")]) == 2
    (tmp_path / "junk").write_bytes(b"\0" * 100)
    assert cli.main(["info", str(tmp_path / "junk")]) == 2
    assert "not a 64-bit Mach-O" in capsys.readouterr().err

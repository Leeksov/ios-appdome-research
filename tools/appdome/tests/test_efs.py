"""EFS / EUD with synthetic constants (the real K5 / S5 / static keys are not shipped)."""
import os
import plistlib

import pytest

from adtool import cli
from adtool.efs import K0, Consts, decrypt_efs, derive_key, encrypt_efs, eud_decrypt, pad0, parse_efs, xor32
from adtool.crypto import ctr_le
from adtool.errors import AdError

BID, UUID = "com.example.app", "7C1D2E3F-1111-2222-3333-444455556666"
FAKE = Consts.from_json({"K5": "280a174b" + "11" * 26 + "466d", "S5": "S" * 32, "static": {"2": "22" * 32}})
DATA = os.urandom(5000)


def test_key_type0_formula():
    salt = bytes(range(16))
    assert derive_key(0, FAKE, BID, UUID, salt) == xor32(K0, pad0(BID), pad0(UUID), salt)
    assert pad0("ab") == b"ab" + b"0" * 30 and len(pad0("x" * 40)) == 32


def test_nosalt_partial_xor():
    base = xor32(K0, pad0(BID))
    n = base.index(0) if 0 in base else 32
    k = derive_key(0, FAKE, BID, UUID, None)
    assert k[:n] == xor32(base, pad0(UUID))[:n] and k[n:] == base[n:]


@pytest.mark.parametrize("kt,salt", [(0, b""), (0, None), (5, b""), (5, None), (2, b"")])
def test_roundtrip(kt, salt):
    blob = encrypt_efs(DATA, FAKE, kt, BID, UUID, salt=salt)
    h, pt = decrypt_efs(blob, FAKE, BID, UUID)
    assert pt == DATA and h.key_type == kt and (h.salt is None) == (salt is None)


def test_random_access_offset():
    blob = encrypt_efs(DATA, FAKE, 0, BID, UUID)
    h = parse_efs(blob)
    key = derive_key(0, FAKE, BID, UUID, h.salt)
    assert ctr_le(key, h.iv, blob[h.hdrlen + 1000:], offset=1000) == DATA[1000:]


def test_missing_constants_errors():
    blob = encrypt_efs(DATA, FAKE, 5, BID, UUID)
    with pytest.raises(AdError, match="K5"):
        decrypt_efs(blob, Consts(), BID, UUID)
    with pytest.raises(AdError, match="uuid"):
        derive_key(0, FAKE, BID, None, b"")
    with pytest.raises(AdError, match="K5"):
        Consts.from_json({"K5": "00" * 32})


def test_eud_and_cli(tmp_path, capsys):
    pl = plistlib.dumps({"username": "alice", "n": 1}, fmt=plistlib.FMT_BINARY)
    iv = bytes(range(16))
    blob = iv + ctr_le(derive_key(0, FAKE, BID, UUID, None), iv, pl)
    assert eud_decrypt(blob, FAKE, 0, BID, UUID) == pl
    f = tmp_path / "EN2UH9DZF3.plist"
    f.write_bytes(blob)
    assert cli.main(["eud", str(f), "--bundle-id", BID, "--uuid", UUID]) == 0
    assert '"username": "alice"' in capsys.readouterr().out
    e = tmp_path / "f.bin"
    e.write_bytes(encrypt_efs(DATA, FAKE, 0, BID, UUID))
    out = tmp_path / "f.out"
    assert cli.main(["efs", "decrypt", str(e), "--bundle-id", BID, "--uuid", UUID, "-o", str(out)]) == 0
    assert out.read_bytes() == DATA
    assert cli.main(["efs", "scan", str(tmp_path)]) == 0
    assert '"EFS file"' in capsys.readouterr().out


def test_builtin_constants(tmp_path, monkeypatch):
    from adtool.efs import consts_from
    monkeypatch.delenv("EFS_CONSTS", raising=False)
    c = consts_from(None)
    assert c.k5.hex().startswith("280a174b") and len(c.s5) == 32 and set(c.static) == {2, 4, 6, 7}
    blob = encrypt_efs(DATA, c, 5, BID, UUID, salt=None)
    assert decrypt_efs(blob, c, BID, UUID)[1] == DATA
    over = tmp_path / "c.json"
    over.write_text('{"static": {"2": "' + "ab" * 32 + '"}}')
    c2 = consts_from(str(over))
    assert c2.static[2] == bytes.fromhex("ab" * 32) and c2.static[7] == c.static[7] and c2.k5 == c.k5

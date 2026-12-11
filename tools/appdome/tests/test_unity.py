import base64
import struct
import zlib

import pytest

from adtool.config import key_type1
from adtool.errors import AdError
from adtool.unity import IL2CPP_MAGIC, decrypt_metadata, unity_key
from synth import container

BID = "com.example.unity"


def test_unity_chain():
    ukey = bytes(range(100, 132))
    blob = container(ukey + b"\0" * 4, key_type1(BID), 1, magic=0x26010000)
    assert unity_key(base64.b64encode(blob).decode(), BID) == ukey
    meta = struct.pack("<I", 0x7CCFD0C3) + bytes(range(256)) * 40
    co = zlib.compressobj(9, zlib.DEFLATED, -15)
    payload = struct.pack("<I", len(meta)) + co.compress(meta) + co.flush()
    hidden = container(payload, ukey, 21, iv=bytes(range(16, 32)), magic=0x26010000)
    out, stored = decrypt_metadata(hidden, ukey)
    assert stored == 0x7CCFD0C3 and struct.unpack_from("<I", out)[0] == IL2CPP_MAGIC and out[4:] == meta[4:]
    assert decrypt_metadata(hidden, ukey, fix_magic=False)[0] == meta
    with pytest.raises(AdError):
        decrypt_metadata(hidden, bytes(32))

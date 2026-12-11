import hashlib

from adtool import mbd
from adtool.config import DecodedConfig
from adtool.events import ScoreConfig, ScoreEngine, Descriptor, event_map, report, summarize
from adtool.fusion import FUSION_SIG, at_gating, fusion_blocks


def test_score_engine():
    e = ScoreEngine(ScoreConfig(60, 10, 100), {
        "aaaa": Descriptor("aaaa", "JailbrokenDevice", 40), "bbbb": Descriptor("bbbb", "Frida", 50),
        "cccc": Descriptor("cccc", "Ssl", 30, dynamic=True), "dddd": Descriptor("dddd", "Unscored", -1)})
    e.report("cccc_1", 0)
    assert e.aggregate(0) == 30
    assert e.aggregate(61) == 10                     # dynamic expired -> clamped to min
    e.report("aaaa_x", 61); e.report("dddd_y", 61)
    assert e.aggregate(61) == 40
    e.report("bbbb_z", 62); e.report("cccc_1", 62)
    assert e.aggregate(62) == 100                    # saturates at max


def _cfg():
    desc = {"68e8d8774d68dcb4": {"externalID": "JailbrokenDevice",
                                 "messagePolicy": {"enforce": True, "quitAfterMessage": True, "sendAnalytics": True,
                                                   "threatEventsScore": 5, "message": "m"},
                                 "eventCodes": {"68e8d8774d68dcb4": 1, "68e8d8774d68dcb4_0123456789abcde": 2},
                                 "reasonData": {"68e8d8774d68dcb4": "r"}}}
    files = {"uTPEauDexK34zwVRiCRp": {"content_type": "bson", "data": {}},
             "d": {"content_type": "bson", "data": desc}}
    return DecodedConfig({"salt": "x", "files": {}}, files)


def test_events_report():
    cfg = _cfg()
    s = summarize(cfg)
    assert s[0]["family"] == "68e8d8774d68dcb4" and s[0]["score"] == 5
    m = event_map(s)
    assert m["68e8d8774d68dcb4_0123456789abcde"] == {"family": "68e8d8774d68dcb4", "externalID": "JailbrokenDevice",
                                                     "code": 2, "reason": None, "reaction": "eqa", "score": 5}
    r = report(cfg)
    assert r["descriptor_file"] == "d" and r["events_score"]["nonzero_scores"] == {"68e8d8774d68dcb4": 5}


def test_mbd_selftest_and_digest():
    assert mbd.selftest()["pass"]
    e = {mbd.F_COMP: {mbd.F_COUNT: 2, mbd.F_SEP: "_", mbd.F_LIST: ["a", "b"],
                      mbd.F_KEYS: {mbd.F_KEY_GOOD: "S", mbd.F_KEY_BAD: "B"}}}
    assert mbd.composite_digest(e, {"a": "1"}, {"b": "2"}, False) == hashlib.sha256(b"1_2_S").hexdigest().upper()
    assert mbd.composite_digest(e, {"a": "1"}, {}, False) is None
    assert mbd.fix_printable("a\x01") == "YQE="


def test_fusion_blocks():
    data = b"xx" + b"at" + FUSION_SIG + (4).to_bytes(4, "little") + (0x240000).to_bytes(4, "little") + b"yy"
    assert fusion_blocks(data)["at"]["value"] == (0x240000).to_bytes(4, "little")
    g = at_gating(data)
    assert g["at"] == "0x240000"
    assert g["bits"]["0x200000"]["effect"] == "ACTIVE" and g["bits"]["0x40000"]["effect"] == "inactive"

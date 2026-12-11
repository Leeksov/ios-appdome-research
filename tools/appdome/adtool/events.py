"""Threat-event descriptors of the fused config and the EVENTS_SCORE engine.

The descriptor document is the BSON file with the most entries carrying a `messagePolicy`.
Each descriptor: externalID, messagePolicy {enforce, quitAfterMessage, showTheMessage, sendAnalytics,
dispatchAppNotification, threatEventsScore, message, ...}, eventCodes {event id: code},
reasonData {event id: reason}. Event ids are `<16 hex family>[_<15 hex>]` (6.26: 32-hex parts).

EVENTS_SCORE (6.26.10882, 6.27.12320): the registry keeps the last report per family; the aggregate
sums the scores of live entries (dynamic events expire after dynamic_event_lifespan seconds,
score -1 = not scored), saturates at events_max_score and is clamped below at events_min_score.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any

from .config import DecodedConfig

INT32_MAX = 0x7FFFFFFF
_MP_KNOWN = ("enforce", "quitAfterMessage", "showTheMessage", "sendAnalytics", "dispatchAppNotification",
             "threatEventsScore", "message", "shortMessage", "extendedMetadata")


def descriptor_file(cfg: DecodedConfig) -> tuple[str, dict] | None:
    best = None
    for fn, rec in sorted(cfg.files.items()):
        d = rec.get("data")
        if rec.get("content_type") != "bson" or not isinstance(d, dict):
            continue
        n = sum(1 for v in d.values() if isinstance(v, dict) and "messagePolicy" in v)
        if n and (best is None or n > best[0]):
            best = (n, fn, d)
    return (best[1], best[2]) if best else None


def summarize(cfg: DecodedConfig) -> list[dict[str, Any]]:
    """One record per descriptor (family, externalID, reaction flags, score, events)."""
    df = descriptor_file(cfg)
    if df is None:
        return []
    out = []
    for k, v in df[1].items():
        if not (isinstance(v, dict) and "messagePolicy" in v):
            continue
        codes = v.get("eventCodes", {})
        fam = k if not k.startswith("#") else (sorted(codes)[0].split("_")[0] if codes else k)
        mp = v["messagePolicy"]
        out.append({
            "family": fam, "externalID": v.get("externalID"), "enforce": mp.get("enforce"),
            "quit": mp.get("quitAfterMessage"), "show": mp.get("showTheMessage"),
            "analytics": mp.get("sendAnalytics"), "notify": mp.get("dispatchAppNotification"),
            "score": mp.get("threatEventsScore"), "message": mp.get("message"),
            "other": {kk: vv for kk, vv in v.items() if kk not in ("externalID", "messagePolicy", "eventCodes", "reasonData")},
            "mp_extra": {kk: vv for kk, vv in mp.items() if kk not in _MP_KNOWN},
            "events": {c: [codes.get(c), v.get("reasonData", {}).get(c)] for c in codes},
        })
    return out


def event_map(summary: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """event id -> {family, externalID, code, reason, reaction}."""
    m = {}
    for d in summary:
        flags = "".join(f for f, k in (("e", "enforce"), ("q", "quit"), ("s", "show"), ("a", "analytics"),
                                       ("n", "notify")) if d.get(k))
        for eid, (code, reason) in d["events"].items():
            m[eid] = {"family": d["family"], "externalID": d["externalID"], "code": code, "reason": reason,
                      "reaction": flags, "score": d["score"]}
    return dict(sorted(m.items()))


# ---------------------------------------------------------------------- EVENTS_SCORE
@dataclass
class ScoreConfig:
    dynamic_event_lifespan: int = 60
    events_min_score: int = 0
    events_max_score: int = INT32_MAX


@dataclass
class Descriptor:
    family: str
    name: str
    score: int = 0
    dynamic: bool = False


class ScoreEngine:
    """Re-implementation of the EVENTS_SCORE aggregate (oxide 0x570CA0 / Marriott 0x4BCC3C)."""

    def __init__(self, cfg: ScoreConfig, descriptors: dict[str, Descriptor]):
        self.cfg = cfg
        self.desc = descriptors
        self.registry: dict[str, tuple[int, Descriptor]] = {}

    @staticmethod
    def family_of(code: str) -> str:
        i = code.find("_")
        return code if i < 0 or i >= 128 else code[:i]

    def report(self, code: str, now: int | None = None) -> int | None:
        fam = self.family_of(code)
        d = self.desc.get(fam) or self.desc.get(code)
        if d is None:
            return None
        self.registry[fam] = (int(time.time() if now is None else now), d)
        return d.score

    def _live(self, now: int):
        for fam, (ts, d) in self.registry.items():
            if d.dynamic and self.cfg.dynamic_event_lifespan < now - ts:
                continue
            yield d

    def aggregate(self, now: int | None = None) -> int:
        now = int(time.time() if now is None else now)
        total = 0
        for d in self._live(now):
            if d.score == -1:
                continue
            if d.score < self.cfg.events_max_score - total:
                total += d.score
            else:
                total = self.cfg.events_max_score
                break
        return max(total, self.cfg.events_min_score)

    def state(self, now: int | None = None) -> str:
        now = int(time.time() if now is None else now)
        return json.dumps({d.name: float(d.score) for d in self._live(now) if d.score >= 0})


def score_setup(cfg: DecodedConfig, summary: list[dict[str, Any]]) -> tuple[ScoreConfig, dict[str, Descriptor], bool]:
    """(score parameters, descriptors by family, EVENTS_SCORE document present)."""
    descs: dict[str, Descriptor] = {}
    for d in summary:
        sc = d.get("score")
        desc = Descriptor(d["family"], d.get("externalID") or d["family"], -1 if sc is None else int(sc),
                          bool(d["other"].get("dynamicEvent", False)))
        descs[d["family"]] = desc
        if len(d["family"]) == 32:
            descs.setdefault(d["family"][:16], desc)
    doc = cfg.file_for("EVENTS_SCORE")
    kw = {k: int(doc[k]) for k in ("dynamic_event_lifespan", "events_min_score", "events_max_score")
          if isinstance(doc, dict) and k in doc}
    return ScoreConfig(**kw), descs, doc is not None


def report(cfg: DecodedConfig) -> dict[str, Any]:
    """Everything the `events` command prints (ids whose name is unknown stay "#<hash>")."""
    summary = summarize(cfg)
    df = descriptor_file(cfg)
    sc, descs, present = score_setup(cfg, summary)
    emap = event_map(summary)
    return {"descriptor_file": df[0] if df else None, "descriptors": len(summary),
            "unresolved_ids": sum(1 for k in emap if k.startswith("#")),
            "events_score": {"document_present": present, **sc.__dict__,
                             "nonzero_scores": {k: v.score for k, v in sorted(descs.items()) if v.score != 0}},
            "event_map": emap, "summary": summary}

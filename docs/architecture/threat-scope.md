# Threat Scope dynamic enforcement — 5.26 (legacy)

> **Legacy (5.26).** In 6.27.1 there are no 601/615 codes and no server-side enforcement; see [events-6.27](events-6.27.md).
> See also the [corrections to legacy notes](../versions/README.md#corrections-to-legacy-notes).

## Architecture

```
┌─── DETECTION LAYER ──────────────────────────────────────────┐
│                                                                │
│  20+ detection sites call sub_3AD5B4 (send_gating_event):    │
│  ├── sub_226668 (security orchestrator, 16KB)                 │
│  ├── sub_312480 (network/SSL, 21KB, 6 calls)                 │
│  ├── sub_32007C (DYLD add_image, 18KB)                       │
│  ├── sub_253B10 (library validation, 20KB)                    │
│  ├── sub_3179E0 (exception port, 3 calls)                    │
│  ├── sub_3072EC (runtime checks, 2 calls)                    │
│  ├── sub_24E4FC (detection, 2 calls)                         │
│  └── ... (10+ more)                                          │
│                                                                │
├─── EVENT PIPELINE ───────────────────────────────────────────┤
│                                                                │
│  sub_3AD5B4 (send_gating_event, 1.7KB):                      │
│  ├── Encodes severity: a2 >> 1 = severity level              │
│  │   a2 & 1 = requires signing flag                          │
│  ├── Builds key-value pairs from varargs (a10+)              │
│  ├── sub_3A9DF8(context, event_struct, ...)                   │
│  │   └── threat_event_builder (13.5KB, 204 states CFF!)      │
│  │       Builds EventDescriptor from detection context        │
│  │       Sets threatCode, message, metadata                   │
│  ├── sub_3A8044(601) → create event object (code 601)        │
│  ├── sub_3A8044(615) → create log event (code 615)           │
│  ├── sub_3A7210(event) → validate event                      │
│  ├── sub_289B4C(container, data) → serialize                 │
│  ├── sub_1FBCE0(qword_C09850, container)                     │
│  │   └── SEND via EventDispatcher singleton                  │
│  └── sub_3B7334(response + 40) → extract enforcement policy  │
│                                                                │
├─── ENFORCEMENT LAYER ────────────────────────────────────────┤
│                                                                │
│  sub_3B360C (dynamic_enforcement, 15.2KB):                    │
│  ├── Reads from rulebase config:                              │
│  │   ├── messagePolicy → user-facing message                 │
│  │   ├── enforce → enforcement action type                   │
│  │   ├── enforce_feature → specific feature to enforce       │
│  │   ├── enforcement_fail_safe → fallback if server offline  │
│  │   └── threatEventsScore → score threshold                 │
│  ├── Policy decisions:                                        │
│  │   ├── BLOCK: terminate app                                │
│  │   ├── WARN: show alert ("security threat detected")       │
│  │   └── MONITOR: log only, no action                        │
│  └── Message: "The app has detected a potential security      │
│       threat on this device."                                 │
│                                                                │
├─── SCORING ENGINE ───────────────────────────────────────────┤
│                                                                │
│  sub_3C197C (score_engine, 4KB):                              │
│  ├── EVENTS_SCORE → cumulative threat score                  │
│  ├── dynamic_event_lifespan → score decay time               │
│  ├── events_min_score → threshold for WARN                   │
│  ├── events_max_score → threshold for BLOCK                  │
│  └── Scores accumulate per event, decay over time            │
│                                                                │
│  sub_3C307C (score_lock):                                     │
│  ├── eventsScoreInstanceLock → named mutex @ qword_C09EC0    │
│  └── Thread-safe score read/write via sub_28F0E0             │
│                                                                │
└── GLOBALS ───────────────────────────────────────────────────┘
   qword_C09850 = EventDispatcher singleton
   qword_C09EC0 = score lock handle
   qword_BDB796 = feature flags (bit 23 = THREAT_SCOPE enabled)
   byte_C09ACB  = enforcement initialized flag
```

## Event Flow

```
Detection (e.g. dladdr fails, frida detected)
    │
    ▼
sub_3AD5B4(context, severity=6, key1, val1, key2, val2, ...)
    │
    ├── Build EventDescriptor (sub_3A9DF8)
    │   ├── threatCode = detection type identifier
    │   ├── severity = encoded in argument (a2 >> 1)
    │   └── metadata = key-value pairs from varargs
    │
    ├── Create event objects
    │   ├── sub_3A8044(601) → detection event
    │   └── sub_3A8044(615) → audit/log event
    │
    ├── Validate (sub_3A7210)
    │
    ├── Serialize (sub_289B4C)
    │
    ├── Send to EventDispatcher
    │   └── sub_1FBCE0(qword_C09850, serialized_event)
    │       └── HTTPS POST → Appdome Threat Scope backend
    │
    ├── Score update
    │   └── sub_3C197C: score += event_weight
    │       ├── if score >= events_max_score → BLOCK
    │       └── if score >= events_min_score → WARN
    │
    └── Enforcement (sub_3B360C)
        ├── Read policy from rulebase config
        ├── enforce = "block" → kill app
        ├── enforce = "warn" → show UIAlertController
        │   └── "The app has detected a potential security
        │        threat on this device."
        └── enforce = "monitor" → log only
```

## Event Codes

| Code | Meaning |
|---|---|
| 601 | Security detection event (sent to backend) |
| 615 | Audit/logging event (local + backend) |

## Scoring System

The scoring system implements **accumulated threat scoring with decay**:

- Each detection event adds to the threat score
- Score decays over `dynamic_event_lifespan` (configurable)
- `events_min_score` threshold → WARN action
- `events_max_score` threshold → BLOCK action
- Thread-safe via named mutex `eventsScoreInstanceLock`
- Score state stored in `EVENTS_SCORE` config key

This allows Appdome to implement **graduated enforcement**: a single detection
triggers a warning, but multiple detections within a time window trigger blocking.

## Enforcement Policies

Configured via rulebase:

| Config Key | Values | Description |
|---|---|---|
| `enforce` | block, warn, monitor | Action to take |
| `enforce_feature` | feature-specific | Which feature triggered |
| `messagePolicy` | string | Message shown to user |
| `enforcement_fail_safe` | bool | What to do if server unreachable |
| `threatEventsScore` | int | Score weight for this event type |

## Key Functions

| Address | Name | Size | Description |
|---|---|---|---|
| `0x3AD5B4` | send_gating_event | 0x6E0 | Main entry — called from 20+ detection sites |
| `0x3A9DF8` | threat_event_builder | 0x34E4 | Builds EventDescriptor (204-state CFF monster) |
| `0x3B360C` | dynamic_enforcement | 0x3B48 | Reads policy, decides block/warn/monitor |
| `0x3A8044` | event_create | 0x1BC | Creates event with code (601/615) |
| `0x3A7210` | event_validate | 0x2CC | Validates event before sending |
| `0x3C197C` | score_engine | 0x1030 | Threat score accumulation + decay |
| `0x3C307C` | score_lock | 0x18C | Thread-safe score access |
| `0x3ADF08` | event_dispatcher_init | 0xC10 | EventDispatcher singleton setup |
| `0x1FBCE0` | event_send | — | Sends via EventDispatcher singleton |
| `0x3B7334` | enforcement_accessor | 0x8 | `return a1 + 44` — policy offset |

## Control points

1. **sub_3AD5B4**: NOP all calls → no events sent, no enforcement
2. **sub_3B360C**: force `enforce = "monitor"` → detections logged but no action
3. **Score engine**: reset `EVENTS_SCORE` to 0 → never reach thresholds
4. **EventDispatcher**: hook `sub_1FBCE0` → drop all events silently
5. **Feature flag**: clear bit 23 in `qword_BDB796` → THREAT_SCOPE disabled entirely

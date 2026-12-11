# Architecture

How libloader is structured at run time. Current pages describe 6.26.10882 / 6.27; legacy pages
describe 5.26 and are superseded where they conflict.

| Document | Builds | Content |
|---|---|---|
| [boot-and-modules-6.27](boot-and-modules-6.27.md) | 6.27 (+ 6.26.10882) | boot sequence, init-phase registry and scheduler, fusion blocks, component map, encrypted CFStrings |
| [events-6.27](events-6.27.md) | 6.27 (+ 6.26.10882) | event pipeline, event IDs and families, reactions, kill path, guarded handles, persistence |
| [network-6.27](network-6.27.md) | 6.27, 6.26.10882 | OpenSSL analytics transport, network-hook engine, 6.26 proxy / SSL / pinning modules |
| [app-side](app-side.md) | all three apps | what Appdome changes in the app bundle: injection, import redirection, integrity sources |
| [objc-surface-6.27](objc-surface-6.27.md) | 6.27.1 | ObjC classes, Appdome's swizzles, name recovery |
| [overview-v5.26](overview-v5.26.md) | legacy 5.26 | protection layers and call map |
| [events](events.md) | legacy 5.26 / 6.26.11471 | `_send_gating_event`, EventDispatcher, detection flags |
| [threat-scope](threat-scope.md) | legacy 5.26 | server-side enforcement and scoring |
| [runtime-killswitch](runtime-killswitch.md) | legacy 5.26 | boot sequence and module table as first understood |
| [objc-classes-v5.26](objc-classes-v5.26.md) | legacy 5.26 | obfuscated class map |

Corrections to the legacy pages: [versions](../versions/README.md#corrections-to-legacy-notes).
Terminology: [glossary](../glossary.md).

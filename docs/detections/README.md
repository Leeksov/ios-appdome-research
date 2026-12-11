# Detections

Start with the [detection matrix](detection-matrix.md): one row per mechanism across 6.26.10882
(Marriott), 6.27.1 (8ballpool) and 6.27.12320 (oxide), with addresses, event IDs, config inputs and
per-app reactions. Row IDs (D1, J1, H1, I1, E1, N1, P1) are shared with the detail pages.

| Document | Builds | Rows |
|---|---|---|
| [detection-matrix](detection-matrix.md) | 6.26.10882, 6.27.1, 6.27.12320 | all |
| [anti-debug-6.27](anti-debug-6.27.md) | same | D1–D13 |
| [jailbreak-6.27](jailbreak-6.27.md) | same | J1–J23, decoded path lists, RootHide heuristic |
| [anti-hook-frida-6.27](anti-hook-frida-6.27.md) | same | H1–H18 |
| [integrity-6.27](integrity-6.27.md) | same | I1–I13, reproduced reference values |
| [environment-6.27](environment-6.27.md) | same | E1–E12 |
| [network-6.27](../architecture/network-6.27.md), [mobilebot-defense](../features/mobilebot-defense.md), [encrypted-storage](../features/encrypted-storage.md) | same | N1–N10, P1–P3 |

Legacy pages (superseded where they conflict):

| Document | Build | Content |
|---|---|---|
| [anti-debug-v5.26](anti-debug-v5.26.md) | 5.26 | `sysctl` key poisoning, `_kill_debugger`, exception ports, secure threads |
| [dyld-checks](dyld-checks.md) | 5.26 | image counting, add-image callback, `dladdr`, `getenv` |
| [anti-frida-ssl](anti-frida-ssl.md) | 5.26 | anti-Frida module, SSL pinning, `InitFunc_1` registration |
| [network](network.md) | 5.26 | SSL pinning and network-hook detection |
| [jailbreak-map-v6.26](jailbreak-map-v6.26.md) | 6.26.11471 | jailbreak detection layers |

Machine-readable versions: [`data/detection_matrix.tsv`](../../data/detection_matrix.tsv) and the
per-build event maps ([data/README](../../data/README.md)).

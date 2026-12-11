# Documentation

| Folder | Content |
|---|---|
| [versions](versions/README.md) | per-version maps and deltas, corrections to legacy notes |
| [obfuscation](obfuscation/README.md) | obfuscation layers per version, CFF unflattening, deobfuscation results |
| [architecture](architecture/README.md) | boot and init phases, event pipeline, network, app-side changes, ObjC surface |
| [detections](detections/README.md) | detection matrix and per-category detail pages |
| [features](features/README.md) | fused config, keys, EFS / EUD, Mobile Bot Defense, scheduling, Unity |
| [structures](structures.md) | binary and data structure layouts: class diagrams, offset tables, relationships |
| [glossary](glossary.md) | terminology and notation |

Conventions: addresses are unslid VAs in the named build, written `0x…` with upper-case hex digits;
build prefixes `M` = 6.26.10882 (Marriott), `8` = 6.27.1 (8ballpool), `O` = 6.27.12320 (oxide).
File names carry the version they describe (`*-6.27.md`, `*-v5.26.md`); a page without a suffix covers
several versions. Uncertain statements are tagged *hyp.* / *hypothesis*.

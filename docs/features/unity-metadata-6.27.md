# Unity IL2CPP metadata encryption — 6.27.12320 (oxide)

Sample: oxide, libloader `6.27.12320.80479`. Result: the hidden file `Data/e51288db` decrypts to a
valid IL2CPP **v39** `global-metadata.dat` of 27 713 000 bytes (`0x1A6DDE8` = end of the last
section), with `mscorlib`, `System`, `UnityEngine` and `Assembly-CSharp` in the string section.
Command: `adtool unity-metadata` ([tools/appdome/README.md](../../tools/appdome/README.md)).
The 5.26 scheme is described in [unity-metadata-v5.26](unity-metadata-v5.26.md).

## 1. Call chain

```
UnityFramework  GlobalMetadata::Initialize sub_1B76F1C → sub_1B54F50 → LoadMetadataFile sub_1B6E4F4
                → open / fstat / mmap   (UnityFramework imports _mmap from libSystem)
libloader       mmap hook stub 0xBB64AC: save regs; 0xBB66A0 (enter); 0xBB6568 (enabled?)
                  → replacement 0xBB66B4, else tail-jump to the real mmap
                replacement 0xBB66B4(addr, len, prot, flags, fd, off):
                  fd == -1                         → real mmap
                  path(fd) (0x392B4C) contains GlobalMetadataRelativePath
                     ("Data/Managed/Metadata/global-metadata.dat")
                                                   → use HiddenMetadataPath ("Data/e51288db")
                  file exists → read whole file (0x32F4A4) → 0x3C1040(data, len, 21, …)
                  return the decrypted buffer instead of a mapping
config          0xBB7EA8 (pthread_once from 0xBB76F8): path → qword_F7ECB8,
                UnityEncIosEncodedKey → qword_F7ECC8
```

* Container reader `0x3C08D4`: header check `0x3C0354` (magics `0x26010000`, `0x10FF1CE1`,
  `0xB16B00B5`, `0xBE4EADED`, `0x26DF5CAA`), IV length at `+0x1C`, IV at `+0x20`; key from
  `ad_get_key_by_type` `0x3B71DC` with the **caller-supplied** type (the container's TLV is ignored
  here); AES-256-CTR.
* Wrappers: `0x3C1040` = `u32 raw_size` + raw deflate (inflated by `0x31341C` into an anonymous
  `mmap`); `0x3C1074` = plain (into `malloc`).
* Key type 21 (`0x3B71DC` case 21 → `0xBB7580` → `0xBB8280`): base64-decode `UnityEncIosEncodedKey`
  into `NSData` → `0x3C1074(blob, len, 1, …)` → first 32 bytes = AES key, **used raw** (no SHA-256; only
  the raw key inflates to the declared size).

## 2. Algorithm

Layout: see [structures.md#unity-hidden-metadata-container](../structures.md#unity-hidden-metadata-container).

1. Type-1 key = `SHA256("com.catsbit.oxidesurvivalisland" ‖ "whitelist")` =
   `6cf161988b6e389fcbd2d030e32824445fc75da98a30d9e840e8649f37827fa9`.
2. `UnityEncIosEncodedKey` (fused-config value, base64) = 92-byte container, magic `0x26010000`, key type 1,
   IV `ec041440ce584fbb4e5e3ba7915867d6` → AES-256-CTR with the type-1 key → 32-byte Unity key (key type 21)
   `f20e6e93251ca545af93ab30f5a63609ef7c2eeb844d6a1602223313f13c5635`.
3. `Data/e51288db`: AES-256-CTR with the Unity key from offset `0x3C`, container IV (at
   `+0x20`) `476c6b09583857546834beabaf5821b5` used as a little-endian 128-bit counter (+1 per block) → `u32` size (27 713 000) + raw deflate stream.
4. The inflated file has its magic replaced with `0x7CCFD0C3` (`DisableMetadataMagicCorruption = false`).
   Stock `UnityFramework` never checks the magic (`sub_1B54F50`), so the corruption only hides the file
   from dumpers *(inference)*. `adtool unity-metadata` restores `0xFAB11BAF` (optionally keeps the
   corrupted magic).

Steps with the tools: `adtool config` on the app bundle yields `UnityEncIosEncodedKey` from the main
config file `uTPEauDexK34zwVRiCRp`; `adtool unity-metadata` takes the bundle and that value and writes
the decrypted `global-metadata.dat`.

## 3. Decoy

`Data/Managed/Metadata/global-metadata.dat` (6 928 250 bytes) is a decoy: the real header byte for byte
except the magic, the first `0xD44` bytes equal to the real plaintext, the rest high-entropy filler.
The hook only uses its file descriptor to recognise the path. `0x1818288` in the decoy header is
section 24's offset, not the end of the data.

## 4. Changes vs 5.26

| | 5.26 | 6.27.12320 |
|---|---|---|
| cipher | AES-256-CBC (assumed) | AES-256-CTR, LE counter |
| compression | — | `u32` size + raw deflate |
| `UnityEncIosEncodedKey` | raw base64 key | type-1 key container (`0x26010000`) |
| AES tables | reverse(Te) XOR `0x55` | Te XOR `0x55` |
| decoy | plaintext-free | real header + plaintext prefix |
| hidden file | `Data/f998689c79049b` | `Data/e51288db` |
| interception | `open`/`read` | `mmap` replacement |

## 5. Unverified

* Where the hook is installed: there is no static reference to `0xBB64AC`/`0xBB66B4`; presumably the
  symbol-rebinding engine. Runtime check: `UnityFramework`'s `_mmap` GOT slot `0xFA12AB0` after init.
* `0x3C8124` decompiles badly; CTR is confirmed only by the successful decryption.
* The first-page `mmap` of the decoy into `qword_F7ECC0` (when magic corruption is on).
* `disable_metadata_on_demand_hooks` (`0x56EFD4` → `byte_F674F0`) gates an ObjC path hook `0x56ED60`
  (on-demand resources — guess).

The protected-image integrity checks of oxide cover only the 88 KB `OXIDE` stub executable, not
`UnityFramework` ([app-side](../architecture/app-side.md)).

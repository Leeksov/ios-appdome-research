# Sample registry

Binaries are **not** in the repository (see `.gitignore`). Identify a sample by its
`LIBLOADER_VERSION` string (plaintext in `__TEXT`) and SHA-256:

```sh
strings -a libloader | grep LIBLOADER_VERSION
shasum -a 256 libloader
```

Sorted by the 4th version field, which acts as a global build counter:

| `LIBLOADER_VERSION` | App / label | Size | SHA-256 | Docs |
|---|---|---|---|---|
| 5.26.9654.71427 | Oxide (`oxd_libloader`; a second Oxide build is compared in [5.26-oxide-builds-delta](docs/versions/5.26-oxide-builds-delta.md)) | 12,963,376 | `e88e41c8423f745a227d895c25b2605ed58e4576e328203383b71d585f4addf3` | [architecture/overview-v5.26](docs/architecture/overview-v5.26.md) |
| 6.26.1.75068 | — | — (image 6.6 MB) | `8e64653e428b2be1ab22f3b7f3e8298fa954c9210724e8e6c236262bcc796ebb` | [versions/6.26.1-delta](docs/versions/6.26.1-delta.md) |
| 6.26.10882.75861 | `marriot` sample | 14,603,616 | `99f29dbe1d328c9b2758adbf7a2177371cdc6dffc4519537044d552d61e5ce7a` | [versions/6.26](docs/versions/6.26.md) |
| 6.26.11471.78009 | — | 7.6 MB | — | [versions/5.26-to-6.26](docs/versions/5.26-to-6.26.md) |
| 6.27.1.80302 | `8ballpool` sample | 7,206,800 | `0ca763b2c4cceb611e850e930943557a1880331d9af85004387f1830afd81b37` | [versions/6.27](docs/versions/6.27.md) |
| 6.27.12320.80479 | `oxide` sample | 16,535,760 | `73fe3ad1e9a2dccfda6ad8b0fe99a102e7ef6b74486661c1075794dae49f187e` | [versions/6.27](docs/versions/6.27.md) |

## Applications

The 6.26 / 6.27 samples come from App Store IPAs with FairPlay removed (`cryptid` 0); the Apple
signature is retained. Values from each IPA's `Info.plist`:

| Sample | App | Bundle ID | `CFBundleShortVersionString` | `CFBundleVersion` | `MinimumOSVersion` | Main executable | `LIBLOADER_VERSION` | libloader SHA-256 |
|---|---|---|---|---|---|---|---|---|
| `marriot` | Marriott Bonvoy | `com.marriott.iphoneprod` | 10.116.0 | 2599 | 18.0 | `Marriott` | 6.26.10882.75861 | `99f29dbe1d328c9b2758adbf7a2177371cdc6dffc4519537044d552d61e5ce7a` |
| `8ballpool` | 8 Ball Pool | `com.miniclip.8ballpoolmult` | 56.36.1 | 5385 | 15.0 | `pool` | 6.27.1.80302 | `0ca763b2c4cceb611e850e930943557a1880331d9af85004387f1830afd81b37` |
| `oxide` | Oxide: Survival Island | `com.catsbit.oxidesurvivalisland` | 1.22.1239 | 1239 | 15.0 | `OXIDE` | 6.27.12320.80479 | `73fe3ad1e9a2dccfda6ad8b0fe99a102e7ef6b74486661c1075794dae49f187e` |
| `oxd_libloader` (5.26) | Oxide: Survival Island | `com.catsbit.oxidesurvivalisland` | unknown | unknown | unknown | — | 5.26.9654.71427 | `e88e41c8423f745a227d895c25b2605ed58e4576e328203383b71d585f4addf3` |

Builds whose third field is `1` (6.26.1, 6.27.1) do not follow the monotonic third field of
the other builds of the same branch. Their meaning is unknown.

Section lists, init functions and linked libraries of the three 6.26 / 6.27 samples:
[`data/samples_facts.json`](data/samples_facts.json).

What the payload contains depends on the app's protection profile: frameworks such as
`PDFKit`/`CoreData`/`Network` (Oxide) or `LocalAuthentication` (8ballpool) are linked only
when the matching feature is enabled.

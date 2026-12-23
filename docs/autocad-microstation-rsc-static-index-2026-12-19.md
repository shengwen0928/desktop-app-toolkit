# AutoCAD 2027 MicroStation RSC static index

## Source files and observed signatures

The indexer was run against the real source tree `D:\AutoCAD2027\AutoCAD 2027`. It found three `.rsc` files whose prefixes match the two observed MicroStation signatures:

| Source path | Bytes | SHA-256 | Signature | Printable ASCII runs (length >= 4) |
|---|---:|---|---|---:|
| `Fonts/font.rsc` | 605,387 | `620bd7e95a3146e4eb0ebb065416f5646f8d7aeb8574d70547d4b3d90b8fe25e` | `MICROSTATION_RSC_V5` | 359 |
| `Fonts/internat.rsc` | 117,631 | `ffcb99b90698584e9b58631f09f24797877cd272f5902d0b74ae2afd46922129` | `MICROSTATION_RSC_SYMBOLOGY` | 65 |
| `Support/lstyle.rsc` | 37,428 | `e22ea00f5e0ca919f72d854d1ed7323344b2eebbe7d8106ff8e4c16c2c967018` | `MICROSTATION_RSC_V5` | 376 |

Each of the three RSC files was found in `D:\AutoCAD2027_unpacked`. Independent SHA-256 comparisons between the source and unpacked copies matched for all three files, with identical byte lengths. This proves byte-for-byte preservation of these source files in the unpack tree; it does not prove that their contents were semantically decoded.

The resource files contain readable names and descriptions, including font names in the two font libraries and line-style names in `lstyle.rsc`. These are byte-offset observations only; the string list does not establish the resource table, record boundaries, glyph data, line-style geometry, or complete payload semantics.

## Toolkit change

`index_microstation_rsc_static.py` and `toolkit.py microstation-rsc-index` provide a reusable, read-only index of recognized signatures, the first 128 source bytes, SHA-256, size, and printable ASCII runs with offsets. The route-coverage auditor now distinguishes the two observed signatures and reports the static index route. Unknown `.rsc` prefixes remain unclassified rather than being called invalid.

Real-source execution produced `D:\AutoCAD2027_unpacked\microstation_rsc_static_index_20261219.json` with three indexed files and three recognized prefixes; the output SHA-256 is `d747c2fe40bea5371d7422cde0e71ef42d828c662c8e82e3c956eb76845fe9f6`.

Route inventory v24 was generated from all 2,614 installed source files. It classifies all three `.rsc` files under `microstation-rsc-static-indexer`, reduces files with no declared route from 50 to 47, and retains `extraction_completeness = NOT_PROVEN`. The v24 inventory has SHA-256 `eb8aa38dd3d4748f6ef882e2254bec99d9aaed83b444440bd17ec311d83ac29`. The route audit was run without an unpack coverage report, so its `exact_source_byte_copies_observed = 0` is not a source-versus-output reconciliation result; the separate three-file hash comparison above is the evidence for these RSC copies.

## Limits and next evidence needed

This change does not decode any RSC resource table or payload, and does not translate RSC contents to Rust. The available AutoCAD DGN reader `AcDgnLS.dbx` was identified as a 64-bit PE, but the REA native-analysis provider is unavailable because Ghidra is not configured on this computer. A provider-generated function/string cross-reference is therefore still missing. No AutoCAD or MicroStation runtime was started, and no tests or synthetic inputs were used.

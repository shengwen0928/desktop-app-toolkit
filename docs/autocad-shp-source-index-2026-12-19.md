# AutoCAD 2027 SHP source index

## Source coverage

The indexer was run on the actual `D:\AutoCAD2027\AutoCAD 2027` tree. It found both `.shp` files, decoded their source as strict ASCII, and indexed 115 definition entries. Both source files also exist in the unpack tree and their SHA-256 and byte lengths match exactly.

| Source | Bytes | SHA-256 | Definitions | Comments | Parse errors | Declared-count mismatches | Missing final zero | Lines over 128 bytes |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| `Support/gdt.shp` | 17,318 | `48294c04fac7f3706e1bcc81703c488eddb09f81ca89d3d2307a1c73ad9a690d` | 109 | 80 | 0 | 15 | 0 | 0 |
| `Support/ltypeshp.shp` | 606 | `225f84612d2bbce49e13fd10083b31c9b6e7180b254015db91feda5f6007a6db` | 6 | 10 | 0 | 0 | 0 | 0 |

The declared-count mismatches are preserved in the JSON by shape identifier. They occur in `gdt.shp` identifiers `100–104`, `106–110`, `112`, `114–116`, and `132`. The indexer does not silently “correct” them. Autodesk's SHP documentation describes an ASCII source format, definition headers with a declared byte count, comma-separated specification bytes, a terminating zero, and a 128-character line limit ([shape descriptions](https://help.autodesk.com/cloudhelp/2025/ENU/AutoCAD-Customization/files/GUID-DE941DB5-7044-433C-AA68-2A9AE98A5713.htm), [AutoCAD 2027 shape compilation](https://help.autodesk.com/view/ACD/2027/ENU/?guid=GUID-BC8EFEAC-D640-410A-8EC8-2EBB38DE6563)). The 15 observed differences need a focused explanation against that definition before the declared count can be treated as reconciled.

## Toolkit and real-source evidence

`extract_autocad_shp_definitions.py` and `toolkit.py autocad-shp-index` are reusable static source indexers. Route inventory v25 now recognizes both source files as `AUTOCAD_SHP_TEXT` and reduces files without any declared route from 47 to 45 across 2,614 installed files. v25 SHA-256: `9988c79d68fd8692ea5a22bacce1df2afae30adc6d465ac40aeb9cc4f17f2fb2`. The SHP index JSON SHA-256 is `055d98e83701540bf31a3a10c8a97b6a0eb5bfa79efc5083e5eb19b3a11a7e90`.

The installed toolkit command was also run against the real source tree; output SHA-256: `1b51b4b120b08538c868acfc3b1becdf855b1ff664ffb0d8bfb012bf9b16669e`. The SHP source files are not converted to Rust, and the indexer does not execute the published vector/arc/subshape command semantics or render glyphs. The install/unpack corpus also contains compiled SHX files with related names, but this report does not assert that they are exact compiler outputs of the current SHP source. No application was launched and no tests or synthetic inputs were used.

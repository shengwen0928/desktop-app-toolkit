# AutoCAD slide library and SLD record extraction

Date: 2026-12-19

## Format evidence and route

Autodesk documents AutoCAD Slide Library 1.0 as a 32-byte header followed by 36-byte directory entries. Each entry stores a NUL-terminated 32-byte name and a four-byte little-endian address; a null name ends the directory. Each address points to a complete slide file. The Release 9+ slide format has a 31-byte header followed by variable-length vector, offset-vector, fill, color, and end records. See [Autodesk slide-library format](https://help.autodesk.com/cloudhelp/2026/ENU/AutoCAD-DXF/files/GUID-DE646494-D20B-4837-B01D-996983B226D9.htm) and [Autodesk slide-file format](https://help.autodesk.com/cloudhelp/2026/ENU/AutoCAD-DXF/files/GUID-11E004A5-B63D-44A7-BE69-939E7EA4F901.htm).

Added the general `slb-extract` toolkit route, the `autocad-slide-library-extractor` route capability, and `.slb` signature detection. The extractor validates header and directory bounds, indexes slide names and offsets, extracts exact byte ranges, retains the complete source SLB, decodes documented Release 9+ headers and records, and preserves record raw bytes and offsets in per-slide JSON indexes. Bytes after an SLD end record are emitted separately without assigning them an undocumented meaning. Unsupported/legacy members remain intact and receive an explicit status.

## Real AutoCAD source

Source: `Support/zh-TW/acad.slb`; 105,416 bytes; SHA-256 `9dba18f28865f5e259bd199f15851039d90b9b57bd5e328fbfed9b3d3ca2845f`.

- Directory starts at byte 32, uses 36-byte entries, ends with a null-name sentinel at byte 6,476, and the first slide starts at byte 6,516.
- 179 directory entries were read. All offsets are distinct, inside the source bounds, after the directory, and the slides begin with the standard `AutoCAD Slide` signature.
- Repo toolkit and installed toolkit each emitted 360 files: the complete source library, 179 exact SLD files, 179 SLD record indexes, and one separately preserved 2-byte inter-member sequence (`0D 0A`) following `PYRAMID`'s end record. Its format meaning is not identified.
- The SLD indexes decoded 178 members with no trailing container bytes and 1 member with a separate 2-byte trailing gap. All 179 have the Release 9+ 31-byte header and an end record.
- Header test-number fields indicate 158 little-endian slides and 21 big-endian slides. Raw type-indicator byte is `0x56` for every slide; the extractor records it without coercing or inferring an undocumented meaning.
- 18,035 records were indexed: vector types `0x00`–`0x04` (3,810 total), offset vectors `0xFB` (8,236), end records `0xFC` (179), solid-fill vertices `0xFD` (1,570), common-endpoint vectors `0xFE` (3,431), and color records `0xFF` (809).

Independent verification sliced every member directly from the original SLB using its recorded source offset/size. Source-slice, SLD output, sidecar source SHA, and corresponding repo/installed output SHA matched for all 179 members; both complete library copies matched the source SHA. Repo and installed output trees each contain 360 files and have 0 path/hash mismatches.

- Repo manifest SHA-256: `c9645be8fc9e09254c2a34b808431dd1200af9cbd398a3a7be56389d381dfa1f`
- Installed-toolkit manifest SHA-256: `435c991a7c593625bfcb931d6761c97bada08f70216d7785bf0b26b8a61d4951`
- Route inventory v22 SHA-256: `8ddc5f0dc8e70cb54f298b0eb8d28954a5ca7ac7cf233329d24ff50d7dda983a`; 2,614 source files, 113 extensions, 51 files with no route, stale records 0, extraction completeness `NOT_PROVEN`.

This decodes SLB directory structures and documented SLD primitive records. It does not render the slides, validate their appearance against AutoCAD, reproduce slide commands/runtime, or establish overall application extraction completeness. No test suite or synthetic slide was used.

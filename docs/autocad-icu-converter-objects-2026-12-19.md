# AutoCAD ICU standalone converter objects

Date: 2026-12-19

## Source inspection

Inspected the actual AutoCAD installation directory `APDFL_RESOURCE/Unicode/icu`. It contains two standalone `.cnv` candidates. Both carry ICU DataHeader magic `DA 27` and the ASCII data format tag `cnvt`; the files use different byte orders and different declared header lengths.

| Source | Size | Byte order | Header bytes | SHA-256 |
|---|---:|---|---:|---|
| `ctb_gb18030.cnv` | 228,512 | big endian | 128 | `49745a12d71223a0e7a586b010f7a11aded9b9e21c8a7c3333cb3c6fda75bdc2` |
| `ctl_gb18030.cnv` | 228,416 | little endian | 32 | `c649dd15280bc2016b34a9d536c571d037eb67324bf4d0b220c1beac48711bfd` |

The differing header lengths are read from the endian-aware DataHeader field; neither file is assumed to have a fixed header size.

## Toolkit change

Added the general `icu-object-audit` route (`audit_icu_data_objects.py`). It indexes the common DataHeader fields, optionally requires a four-byte data format tag, preserves each complete object as an exact byte copy, and records source/output hashes. Candidate discovery is restricted to `.cnv` files. Files with invalid or unexpected headers are listed as skipped with a reason. Output paths must be new and outside the source tree.

This route does not parse converter mapping tables, implement text conversion, or prove that AutoCAD loads a particular object. It is an inventory and preservation route, not a Rust translation.

## Real-source run and parity of the tool copies

Ran both the repository toolkit and the installed toolkit against the real AutoCAD ICU directory, requiring format tag `cnvt`. Each run found 2 candidates, recognized 2, skipped 0. For both files, the source SHA-256, repository output SHA-256, and installed-toolkit output SHA-256 are identical.

- Repository manifest SHA-256: `9c5f608de53752738e8e15f900a0facbe1631afcb106553e07824d6da6bcce33`
- Installed-toolkit manifest SHA-256: `31110435f1468c360b83db9fba9e1a3870cbc9aee7a20ed6dc385cd8a26ebae0`
- Real installation route inventory: 2,614 files, 113 extensions, 57 files without a route in the current catalog, stale coverage records 0, extraction completeness `NOT_PROVEN`.
- In that inventory, `.cnv` has 2 source files, both routed to `icu-data-object-header-auditor`, and no `.cnv` files remain without a route.
- Route inventory JSON SHA-256: `183871728c58b44f4a6f33bf1481823c346057d646b9d42e474bfe2370341819`

No test suite, synthetic fixture, or AIWCAD process was used. Exact-copy equality here means the bytes preserved by this route match their real source files; it does not establish application completeness or behavioral parity.

# AutoCAD CHM route and extraction evidence

Date: 2026-12-19

## Route catalog correction

The current AutoCAD installation has five `.chm` files under `Help/`. Each starts with the four-byte `ITSF` signature. The toolkit already had a real-source CHM member extractor, but the route inventory did not recognize this signature or connect those files to the extractor. Added `.chm` + `ITSF` detection and the `chm-archive-member-extractor` route capability. A matching extension without the signature is not automatically classified as a CHM archive.

## Real-source extraction

Used the existing full 7-Zip build `7-Zip 26.06 (x64)` to invoke the repository toolkit and the installed toolkit against the actual `Help/` directory. Both runs reported 5 archives extracted, 559 members listed and written, 0 missing, 0 size mismatches, and 0 extra files.

| Source | Members | Source SHA-256 |
|---|---:|---|
| `AdRefMan.chm` | 91 | `b77b79bb9dbf8daf4c4cad8d43be46a1a621d48a0ad2013ba2af005f1293c3ab` |
| `adrefmanctxt.chm` | 12 | `b7015b99846831c38ed2b14db737333ca74ee28ad73e18f8497247eb8301ba72` |
| `AdskConnectionPoint.chm` | 169 | `2e658ac85967e2ebfc532086ce0c9686031cde3d5776545a1da97a63225db115` |
| `ole_err.chm` | 274 | `288b11abe2dc1fd4006737aefe1884233796dc9a1d296b5e2f6f05e00ab748b9` |
| `webbrw.chm` | 13 | `446440e2791d4686a89e329b2e195716db2fa8e4fef59922996cbd104a4db6f5` |

For each archive, the source SHA-256 in the manifest matched a fresh hash of the installed source. Every member path, archive size, and extracted SHA-256 matched between the repo-toolkit and installed-toolkit runs. The complete output trees each contain 559 files, with 0 path/hash mismatches.

## Updated installation inventory and limits

Rebuilt route inventory v21 from the actual AutoCAD installation: 2,614 source files across 113 extensions, 52 files with no route in this catalog, no stale coverage records. All five `.chm` files now resolve to `chm-archive-member-extractor`. The inventory explicitly keeps extraction completeness at `NOT_PROVEN`.

- Route inventory JSON SHA-256: `8e5f48fbcd105add8ed218d27da4b3f7b609fd890b1806d9a30af9ed48e5a882`
- Repo manifest SHA-256: `655df702417466eb0b1d5326653d540790a4b42e2fd8be4a79d814d17d23def4`
- Installed-toolkit manifest SHA-256: `304475348f733ef25e3e9c84948d5d9c947ad1ebb1244845ca020a42efe6a4e4`

This is container member extraction only. The HTML, scripts, navigation, executable payloads, and HTML Help runtime behavior are not interpreted here. No test suite, synthetic archive, or AIWCAD process was used.

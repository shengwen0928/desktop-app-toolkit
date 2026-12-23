# AutoCAD 2027 原始來源位元組保留路線

## 工具包變更

`audit_extraction_route_coverage.py` 為受 polyglot source-extension catalog 辨識的來源加入 `exact-source-bytes-preserver` 路線。此路線只保留來源原始位元組到獨立輸出樹，不產生 Rust、不解析語法，也不宣稱功能或執行期等價。

`batch_preserve_source_bytes.py` 讀取 coverage v1 與基線 route-evidence audit，選出基線中仍缺 route evidence 的來源；可接受先前 route-run manifests，並在複製前重新驗證它們的來源、工具和產物雜湊。每個輸出都會和真實來源重算 SHA-256，產生標準 `toolkit-extraction-run-v1` manifest。

## 真實 AutoCAD 2027 執行

- Coverage：`D:\AutoCAD2027_unpacked\toolkit_route_coverage_v53_20261221.json`
- Coverage SHA-256：`23F50B079369E572CA9468670D0490D260BD086FE61872B7970C88B01BF83896`
- 基線：`D:\AutoCAD2027_unpacked\phase1_route_evidence_audit_v44_20261221.json`
- 輸出根目錄：`D:\AutoCAD2027_unpacked\source_exact_bytes_v55_20261221`
- 新增 manifest：`D:\AutoCAD2027_unpacked\source_exact_bytes_route_run_v55_20261221.json`
- 313 個真實來源檔被逐位元組複製；來源與輸出 SHA-256 313/313 完全相等。
- route evidence audit：`D:\AutoCAD2027_unpacked\source_exact_bytes_evidence_audit_v55_20261221.md`，313/313 records verified、integrity issues 0。
- 擷取範圍包含 148 `.lsp`、35 `.json`、33 `.js`、20 `.dcl`、19 `.html`、12 `.txt`、11 `.css`、9 `.xml`、6 `.fxo` 等。它們仍是原始語言／資產 bytes，尚未轉譯。

## 七份增量 manifest 對帳

v44 基線有 467 個來源缺少 verified route-run evidence。CAD driver、SHX index、Autodesk DUMPSHX、SHP index、LM4、FAS、exact-byte preservation 七份增量 manifests 合計 518 verified records、440 個不同來源。逐路徑與 v44 缺口比對，440 個都在基線缺口且互不重疊，故這個固定基線加指定增量仍有 27 個來源缺證據。

七份 manifest 使用新 coverage v53 合併稽核：518/518 records verified、integrity issues 0。該 audit 僅包含七份增量 manifest；它的 2,174 個未涵蓋來源不是全域剩餘量。27 是與 v44 全量基線缺口做逐路徑集合差後的剩餘數。

## 接續仍缺的 27 個來源

| 路線 | 真實來源 |
| --- | --- |
| ICU data object | `APDFL_RESOURCE/Unicode/icu/ctb_gb18030.cnv`; `APDFL_RESOURCE/Unicode/icu/ctl_gb18030.cnv` |
| ICU common data | `APDFL_RESOURCE/Unicode/icu/icudt78b.dat`; `APDFL_RESOURCE/Unicode/icu/icudt78l.dat`; `resources/icudtl.dat` |
| ATLAST/Forth | `atlast.dxt` |
| ONNX | `BlockIndexer/block_encoder.onnx`; `BlockIndexer/text_encoder.onnx` |
| Express PGC | `Express/acet1501.pgc`; `Express/alias.pgc` |
| System variable assets | `Express/defaults.svf`; `Express/sysvdlg.dat` |
| ISO BMFF | `Help/markup_import_toolclip.mp4`; `Help/trace_toolclip.mp4` |
| V8 snapshot | `resources/v8_context_snapshot.bin` |
| Jet MDB | `Sample/Database Connectivity/db_samples.mdb` |
| NRBF | `Sample/Mechanical Sample/Grill Schedule.dxe` |
| CFBF/VBA | `Sample/Mechanical Sample/mass-balance.xls`; `UserDataCache/zh-tw/Support/support.cdc` |
| zero-byte resources | `Support/deuo2Placeholder.dct`; `Update/acad.task` |
| slide library | `Support/zh-TW/acad.slb` |
| PSF | `UserDataCache/Support/acad.psf` |
| Visual LISP FSL | `videinit.fsl`; `vlinit.fsl` |
| COM type library | `vl16.tlb`; `vl16_u.tlb` |

這些是接續工作清單，不表示對應格式或語義已完成。整體 AutoCAD 解包完整度仍為 `NOT_PROVEN`。

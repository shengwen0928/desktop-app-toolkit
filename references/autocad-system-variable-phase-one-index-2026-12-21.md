# AutoCAD System Variable 第一階段索引

AutoCAD SVF 與 `sysvdlg.dat` 工具現在支援 JSON-only 索引，以及以真實 coverage 驗證來源的標準 route-run manifest。若提供 `--run-manifest`，會要求 `--coverage` 並拒絕 `--rust-out`；原有 Rust 靜態資料選項保留供第二階段使用。

## 真實來源結果

- `Express/defaults.svf`：346 個變數記錄、347 行、5,374 bytes；來源 SHA-256 `6c052b47fd24c48e40a7cc557d9fc38e5adc83e8870b5a14267158141ffc8ac6`。
- `Express/sysvdlg.dat`：1,040 個記錄、419,644 bytes；來源 SHA-256 `410f61b06a33b0492954cb3033adfeadab00fbd0d971376d8798911864f8207d`。
- 產物為 JSON 格式索引，沒有生成 Rust。
- 兩份 manifest 各自獨立稽核，來源／工具／輸出 2/2 verified，integrity issues 0。

證據：`D:\AutoCAD2027_unpacked\source_sysvar_json_v57_20261221`、`source_svf_route_run_v57_20261221.json`、`source_sysvdlg_route_run_v57_20261221.json`、`source_sysvar_route_evidence_audit_v57_20261221.md`。

索引保存來源行、變數名稱、值及欄位描述；它不實作 AutoCAD 系統變數行為。

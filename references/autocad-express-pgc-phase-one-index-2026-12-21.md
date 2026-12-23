# AutoCAD Express PGC 第一階段索引

`autocad-pgc-catalog` 現在支援第一階段 JSON-only 索引及可選的標準 route-run manifest。當提供 `--run-manifest` 時必須提供真實 coverage，工具會確認來源屬於 `autocad-express-pgc-static-indexer` 路線並核對來源大小／SHA-256；此模式拒絕 `--rust-out`，避免第一階段提前生成 Rust。既有可選 Rust 輸出供第二階段使用時保留。

## AutoCAD 2027 真實執行

- `Express/acet1501.pgc`：93 筆記錄，來源 SHA-256 `c5ed3d0f86a95e99e4cbb24bd9515cb3532749504d8cf5f9c5029c57d4e7c229`。
- `Express/alias.pgc`：1,939 筆記錄，來源 SHA-256 `07ebde17bef7e22188be0dbdfb8832e0826d458e9aec30e0926ae85fe969e1c6`。
- 產物為 JSON static index，沒有生成 Rust。
- 兩份標準 route-run manifest 經獨立 audit 2/2 verified，integrity issues 0。

證據路徑：

- `D:\AutoCAD2027_unpacked\source_pgc_outputs_v56_20261221`
- `D:\AutoCAD2027_unpacked\source_pgc_acet1501_route_run_v56_20261221.json`
- `D:\AutoCAD2027_unpacked\source_pgc_alias_route_run_v56_20261221.json`
- `D:\AutoCAD2027_unpacked\source_pgc_route_evidence_audit_v56_20261221.md`

此索引保留 PGC 記錄及位元組來源，不實作 Express 命令執行或 AutoCAD 功能。

# AutoCAD 2027 SHP 原始定義索引與路線證據

通用工具 `autocad-shp-index` 新增可選的 `--coverage` 與 `--run-manifest`。提供 manifest 時，工具會核對來源根目錄與 v1 coverage 清冊一致，驗證兩個真實 `.shp` 的來源大小與 SHA-256，輸出索引 JSON，並為每個來源記錄標準 `toolkit-extraction-run-v1` 證據。索引仍只涵蓋定義邊界、規格值、註解和宣告位元組數；不執行 shape code、不渲染圖形、不產生 Rust。

## AutoCAD 2027 真實來源結果

- 清冊：`D:\AutoCAD2027_unpacked\toolkit_route_coverage_v44_20261221.json`
- 來源根：`D:\AutoCAD2027\AutoCAD 2027`
- `Support/gdt.shp`：109 definitions、80 comments、parse errors 0、encoded definition count mismatches 0、byte-accounting errors 0、missing final zero 0。
- `Support/ltypeshp.shp`：6 definitions、10 comments、parse errors 0、encoded definition count mismatches 0、byte-accounting errors 0、missing final zero 0。
- 合計 115 definitions、90 comments；兩筆 run records 的 source/tool/output hashes 均通過獨立稽核。
- `gdt.shp` 有 15 個 raw-value count mismatches；它是 Unicode shape code 7 參照擴寬造成的 raw value 數與宣告位元組數差異。索引器逐項計算 encoded byte count 後，這 15 個的 encoded count 全部符合宣告值，因此 encoded definition mismatch 為 0。原始差異仍保留於 JSON，不予隱去。

## 證據

- 索引報告：`D:\AutoCAD2027_unpacked\source_shp_index_v49_20261221.json`，SHA-256 `AC383655DE0ED3B9D0F5F4B38C6AE46D15B2A42BC54E292A033EC8DF36AF4658`
- 執行 manifest：`D:\AutoCAD2027_unpacked\source_shp_route_run_v49_20261221.json`
- 路線稽核：`D:\AutoCAD2027_unpacked\source_shp_route_evidence_audit_v49_20261221.md`，2/2 verified、integrity issues 0。

## 全階段增量解讀

相對 v44 基線中 467 個沒有已驗證 route-run 證據的來源，CAD driver、SHX、Autodesk DUMPSHX 與 SHP index 四批 manifest 合計 196 verified records、118 個不同來源；逐路徑確認 118 個皆在基線缺口且不重疊，增量後還有 349 個缺證據來源。此結果只合併指定增量與 v44 的固定基線，不是全量歷史 manifest 重跑。整體解包完整度仍為 `NOT_PROVEN`。

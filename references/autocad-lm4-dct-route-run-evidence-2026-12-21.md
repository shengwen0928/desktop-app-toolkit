# AutoCAD 2027 LM4 DCT 路線執行證據

`extract_lm4_morphology_dictionaries.py` 新增可選 `--coverage`／`--run-manifest`。啟用時會只處理清冊明確分類為 `lm4-morphology-header-preserver` 的真實 DCT 路徑，核對來源大小與 SHA-256，並將輸出檔逐一登錄於標準 `toolkit-extraction-run-v1` manifest。舊版詳細 LM4 manifest 與既有輸出格式保留。

## 真實來源

- AutoCAD 2027 coverage：`D:\AutoCAD2027_unpacked\toolkit_route_coverage_v44_20261221.json`
- 來源：`Support/cat.dct`、`Support/csy.dct`、`Support/rus.dct`
- 3/3 個來源都符合已知 Morphology + LM4 header layout；沒有把其他 DCT 誤交給此 route。
- 詳細路線 manifest：`D:\AutoCAD2027_unpacked\source_lm4_detail_manifest_v50_20261221.json`
- 標準 route-run manifest：`D:\AutoCAD2027_unpacked\source_lm4_route_run_v50_20261221.json`
- route evidence audit：`D:\AutoCAD2027_unpacked\source_lm4_route_evidence_audit_v50_20261221.md`，來源／工具／輸出 3/3 verified，integrity issues 0。
- 輸出根目錄：`D:\AutoCAD2027_unpacked\source_lm4_outputs_v50_20261221`
- 來源輸出筆數：cat 88、csy 147、rus 95，合計 330 個已列雜湊的產物。

路線保留已驗證 header、opaque payload、靜態觀察的 reader regions，以及讀取器對 packed-u32 欄位的位元視圖；來源重建檢查為 `EXACT_TO_EOF`。LM4 詞圖、形態語義、執行期載入與 AutoCAD 行為尚未解出或證明，不能把這個路線稱為完整 DCT 解碼。

## 全階段增量

相對固定 v44 route-evidence 基線 467 個缺證據來源，CAD driver、SHX inventory、Autodesk DUMPSHX、SHP index、LM4 DCT 五份 manifest 合計 199/199 records verified、121 個不同來源。逐路徑 join 確認 121 個都在基線缺口且彼此不重疊，增量後缺證據來源 346 個。這不是完整歷史 manifest 重掃；整體解包完整度仍是 `NOT_PROVEN`。

# AutoCAD 2027 SHX 真實來源反編譯路線

## 工具與範圍

通用工具包新增 `cad-shx-decompile`，由 `batch_autocad_shx_decompile.py` 呼叫安裝包自帶的 Autodesk `Express/dumpshx.exe`，對 extraction-route-coverage 清冊中的真實 `.shx` 來源逐檔輸出 `.shp`，並寫出 `toolkit-extraction-run-v1` 路線紀錄。這是第一階段的格式反編譯，不輸出 Rust，也不接 AIWCAD 功能或 UI。

Autodesk 官方文件說明 DUMPSHX 會將 SHX 轉為對應的 SHP，並辨識 shape、Big Font 與 Unifont 類型。此輸出是反編譯表示，不能證明原始註解、原始 SHP 文字或編譯器內部資訊可被逐字還原，也不證明載入或執行期行為。

## 真實 AutoCAD 2027 執行

- 來源清冊：`D:\AutoCAD2027_unpacked\toolkit_route_coverage_v44_20261221.json`
- 來源根目錄：`D:\AutoCAD2027\AutoCAD 2027`
- Autodesk 工具：`D:\AutoCAD2027\AutoCAD 2027\Express\dumpshx.exe`
- 工具版本：1.6；AuthentiCode 驗證有效，簽署者 Autodesk, Inc.
- DUMPSHX SHA-256：`78D6D5EAE80FAD11604D871EB7ABBD73F864324EB3B9AF348BADA4F062C1E273`
- 批次工具 SHA-256：`44160923879C7B7BD73895AE54B502F3A33A32941C29C8E2213A18738346E873`
- 執行結果：78 個 SHX 全部產生 SHP；失敗 0；輸出 78 檔、總計 19,582,845 bytes、空檔 0。
- 先前自製解析器拒絕的 18 個實際 SHX 也全部由 Autodesk 工具產生 SHP。
- 所有來源、批次工具、Autodesk 工具及輸出都由獨立 route evidence audit 重算雜湊；78/78 通過，完整性問題 0。

## 可重驗證據

- 執行 manifest：`D:\AutoCAD2027_unpacked\cad_shx_dumpshx_route_run_v48_20261221.json`
- 路線稽核 JSON：`D:\AutoCAD2027_unpacked\cad_shx_dumpshx_evidence_audit_v48_20261221.json`
- 路線稽核 Markdown：`D:\AutoCAD2027_unpacked\cad_shx_dumpshx_evidence_audit_v48_20261221.md`
- 輸出根目錄：`D:\AutoCAD2027_unpacked\source_shx_dumpshx_outputs_v48_20261221`
- 前一版 SHX 局部索引結果另外保留於 `source_shx_parser_outputs_v47_20261221`，不與 SHP 反編譯結果混為一談。

## 第一階段整體狀態

以 route evidence audit v44（SHA-256 `007C9E32F69E6E2927116B501CC7B630D6380C8F26D6E273CFFB9921F456D381`）為基準，其 2,614 個來源中有 467 個缺少已驗證 route-run 證據。新執行的 CAD 驅動 38 筆及 SHX 78 筆都是基線缺口中的不同來源；三份增量 manifest（CAD 驅動、SHX 局部索引、Autodesk DUMPSHX）合計 194 筆已驗證記錄、116 個不同來源。因此依逐路徑交集計算，基線剩餘缺證據來源為 351 個。

此為基線加指定增量 manifest 的逐路徑核對，並非重新掃描所有歷史 manifest。整體應用解包完整度仍為 `NOT_PROVEN`；SHX 的所有語義、原始 SHP 精確恢復、載入及運作仍未證明。

## 通用工具用法

```powershell
python C:\Users\ad565\.gemini\config\skills\desktop-app-toolkit\scripts\toolkit.py cad-shx-decompile `
  --coverage D:\AutoCAD2027_unpacked\toolkit_route_coverage_v44_20261221.json `
  --dumpshx "D:\AutoCAD2027\AutoCAD 2027\Express\dumpshx.exe" `
  --out-dir D:\AutoCAD2027_unpacked\source_shx_dumpshx_outputs_v48_20261221 `
  --run-manifest D:\AutoCAD2027_unpacked\cad_shx_dumpshx_route_run_v48_20261221.json
```

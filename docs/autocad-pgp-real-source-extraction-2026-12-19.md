# AutoCAD PGP 真實來源擷取紀錄

日期：2026-12-19
來源：`D:\AutoCAD2027\AutoCAD 2027`

## 工具包改動

- 新增 `scripts/extract_autocad_pgp_records.py`，以 BOM 實際辨識 UTF-8 或 UTF-16LE，再逐行索引兩欄 alias/synonym、五欄 external command、註解及空行。
- `toolkit.py` 新增 `pgp-record-audit`；路由盤點只在 `.pgp` 實際帶支援 BOM 時列出 `autocad-pgp-record-parser`；`SKILL.md` 補充操作方式與限制。
- Repo 與已安裝 toolkit 對應的 extractor、`toolkit.py`、route audit、SKILL 四檔已同步；四組檔案雜湊一致。Extractor SHA-256：`ef6faad8a62820bd5d60fb28b898c002348f6a492c246024624f0ce62c7f9798`。

## 真實安裝來源結果

Repo 與已安裝 toolkit CLI 直接處理同一安裝目錄的三份 `.pgp`。各自結果均為 3/3 parsed、6 個輸出檔、0 錯誤；兩邊 6 個來源副本與索引逐檔 SHA-256 相同。擷取器回讀每份來源副本，並確認 JSON 索引可重讀；解碼後內容重新編碼也須與 BOM 後來源 bytes 相同。

| 相對路徑 | 來源 SHA-256 | 編碼 | 行數 | alias/synonym | 外部命令 | 判定 |
|---|---|---|---:|---:|---:|---|
| `UserDataCache/zh-tw/Support/acad.pgp` | `78bd3bee60577c5e902de261a8d289569ff3c76e1160c94839a45a820420ef26` | UTF-8 BOM | 559 | 419 | 9 | 命令別名與外部命令 |
| `UserDataCache/zh-tw/Support/acadSynonymsGlobalDB.pgp` | `3f43febc6cbadb21cc8992420e35dcea05a66ed2df807cde645856db732704a1` | UTF-16LE BOM | 89 | 85 | 0 | 同義詞對照 |
| `UserDataCache/zh-tw/Support/AutoCorrectUserDB.pgp` | `7ceb7f0f65da1b17f0b521e16c657f07d398168bb3a2d14bd4b36fe2e0d28342` | UTF-8 BOM | 2 | 0 | 0 | 註解模板，沒有設定資料列 |

Repo manifest：`D:\AutoCAD2027_unpacked\source_pgp_records_v3_repo_20261219_manifest.json`，SHA-256 `e8234b076523b41070cb728cd6a754a6275d6cb6d11da34bf64ffc0f6a84dda9`。安裝版 manifest：`D:\AutoCAD2027_unpacked\source_pgp_records_v4_installed_20261219_manifest.json`，SHA-256 `08712faff2b1e19ff940575bfdaf71db0ac17aa25ef7b9b66fad32f36ce2ba6e`。

## 整體路由與限制

真實安裝目錄有 2,614 個檔案、113 種副檔名。新增 PGP BOM 路由後，尚有 87 種副檔名沒有已知路由；stale/inconsistent coverage 為 0，解包完整性仍 `NOT_PROVEN`。路由清冊 `D:\AutoCAD2027_unpacked\toolkit_route_coverage_v16_20261219.json` SHA-256：`63e76fac8b7ae1468e3fd78eb6f982c7a19c6c86ee046ca5d8fc036c3170063d`。該清冊只盤點路由可用性，沒有執行所有解包工具。

兩欄與五欄只按原始列結構索引；未推論別名優先序、AutoCAD 命令解析、外部命令執行、同義詞套用或自動更正行為。沒有啟動 AIWCAD，也沒有執行測試或合成輸入。

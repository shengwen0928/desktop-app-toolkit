# AutoCAD `.config` 真實來源擷取紀錄

日期：2026-12-19
來源：`D:\AutoCAD2027\AutoCAD 2027`

## 工具包改動

- 新增 `scripts/extract_autocad_config_files.py` 與 `toolkit.py config-record-audit`。
- 依內容辨識 XML／JSON；XML 使用既有嚴格 XML 節點索引器，JSON 以 ordered object entries 表示物件欄位，保留重複鍵及整數/浮點原文，避免一般 dict 解析丟掉重複鍵或浮點轉換改變文字。
- route audit 僅對實際呈現 `<configuration...`／XML declaration 或 JSON object 開頭的 `.config` 指派 `application-config-parser`。SKILL 說明執行方式與語義邊界。
- Repo 與安裝版工具包的 extractor、toolkit CLI、route audit、SKILL 四個對應檔案同步後 SHA-256 相同。Extractor SHA-256：`3f6626a9c84a5241e49f7c83c3897c9c78fb48935ee555cf61d0c327e51d0501`。

## 真實來源結果

Repo 與安裝版 CLI 各自直接解析 AutoCAD 2027 安裝目錄中的 4 份 `.config`，均為 4/4 解析、8 個輸出、1 JSON + 3 XML、0 錯誤；兩版輸出的 8 個檔案逐檔 SHA-256 一致。擷取器回讀原始檔副本及結構索引，來源內容與 JSON 可讀回。

| 相對路徑 | 格式 | 大小 | 來源 SHA-256 |
|---|---|---:|---|
| `acad.exe.config` | XML | 1,445 | `50706f878080cbea9abc18186a23b9a2653259baa4ebbeb60be9b62641df94fc` |
| `accoreconsole.exe.config` | XML | 1,445 | `50706f878080cbea9abc18186a23b9a2653259baa4ebbeb60be9b62641df94fc` |
| `AdSkIdentitySDK.config` | JSON | 282 | `088ccdab10fbd077818bf8975fbcd73e1ab7989f760f3611c5f0c6577a890437` |
| `BFMigrator/BFMigrator.exe.config` | XML | 174 | `7554803a6ab044ee74e55dde03b7b4ca12bdb0b2c9d142c3a861d0e85e205462` |

Repo manifest：`D:\AutoCAD2027_unpacked\source_config_records_v1_repo_20261219_manifest.json`，SHA-256 `5ee3f5e8bd9888180a8e7259ef43a77a9cd5adb23d758c20680683ae3f4f9a51`。安裝版 manifest：`D:\AutoCAD2027_unpacked\source_config_records_v2_installed_20261219_manifest.json`，SHA-256 `c2538982f9bb54e5d6e3a0599196c2a12e74266e6941c2b7454bf18c776d1c49`。

## 全目錄路由與限制

安裝目錄盤點 2,614 個檔案、113 種副檔名；本次新增設定檔內容路由後，87 種副檔名沒有已知路由，stale/inconsistent coverage 0，解包完整性仍 `NOT_PROVEN`。路由清冊 JSON：`D:\AutoCAD2027_unpacked\toolkit_route_coverage_v17_20261219.json`，SHA-256 `eba3e050bcb4f5dda7ca66d6d2b98e15d345dc11e79159fdee5113b2e48c2beb`。該清冊是路由盤點，並不代表所有來源已執行擷取。

此工具只保存與索引 XML/JSON 結構，不解析 .NET runtime、SDK 設定對功能的影響，也不證明應用載入了這些設定。本次沒有啟動 AIWCAD，沒有執行測試或合成輸入。

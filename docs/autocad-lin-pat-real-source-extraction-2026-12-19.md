# AutoCAD LIN / PAT 真實來源擷取紀錄

日期：2026-12-19
來源：`D:\AutoCAD2027\AutoCAD 2027`
工具提交前工作樹：`D:\aiwcad-private\toolkit-evolution\desktop-app-toolkit`

## 工具包改動

- 新增 `scripts/extract_autocad_pattern_definitions.py`，以原始 bytes 讀取 `.lin`／`.pat`，逐行保留原始記錄、定義名稱/說明 bytes、數值欄位與行號；LIN 方括號內的 SHX／文字元素以 opaque bytes 保留，不推測其執行語義。
- `toolkit.py` 新增 `pattern-definition-audit` 路由；`audit_extraction_route_coverage.py` 把 `.lin`／`.pat` 登記為 `autocad-pattern-definition-parser`，並明列路由範圍與限制；`SKILL.md` 加入使用說明。
- Repo 與安裝版 `C:\Users\ad565\.gemini\config\skills\desktop-app-toolkit` 的四個對應檔案同步後雜湊相同。新擷取器 SHA-256：`476faa8b60e5a7a1de61ee3853004cf63aca101ed3254d61124e1044ea077390`。

## 真實安裝來源結果

使用 repo CLI 與安裝版 toolkit CLI，分別直接處理安裝樹內四份真實來源。兩次結果都是 4/4 檔解析、259 個定義、661 筆資料列、0 錯誤、8 個輸出檔；8 份輸出逐檔 SHA-256 一致。擷取器同時回讀來源副本及 JSON 索引，確認輸出位元組和 JSON 結構可讀回。數值以十進位原始文字保留，避免轉成浮點數時捨入；方括號複合 LIN 欄位保留原始 bytes，不拆解其內部語義。

| 相對路徑 | 來源 SHA-256 | 定義數 | 資料列數 |
|---|---|---:|---:|
| `UserDataCache/zh-tw/Support/acad.lin` | `14e71c0c521e65b536e5079499182f2027cb8a82228e9e30bc3634fdfce92491` | 45 | 45 |
| `UserDataCache/zh-tw/Support/acad.pat` | `a1dc2ef2000183677a8787a652a532904be332a09b7fcc55d5b41c66a8e3fc17` | 72 | 266 |
| `UserDataCache/zh-tw/Support/acadiso.lin` | `643494b34e1e40898df78d60ce77114bdd7c503c9bb842122056a1e889aae0ed` | 59 | 59 |
| `UserDataCache/zh-tw/Support/acadiso.pat` | `44268a8b43093dffa0348de5e70b37176a6fe95617b5cd98a7210d2f1984012c` | 83 | 291 |

安裝版執行 manifest：`D:\AutoCAD2027_unpacked\source_pattern_definitions_v5_installed_20261219_manifest.json`，SHA-256 `c5d71fd88b1917afce76877280714b05b175ade38b54ac35c3300a7a44bae06d`。Repo 版執行 manifest：`D:\AutoCAD2027_unpacked\source_pattern_definitions_v4_repo_20261219_manifest.json`，SHA-256 `cc7ec18549637158cae8494dff4ede9303667748df8fc1b9985a407baff18734`。

## 全來源路由盤點與界線

同一 AutoCAD 安裝樹共 2,614 個檔案、113 種副檔名；新增路由後，本目錄路由清冊列出 90 種副檔名沒有已知路由，沒有 stale/inconsistent coverage 記錄，解包完整性仍為 `NOT_PROVEN`。清冊 JSON：`D:\AutoCAD2027_unpacked\toolkit_route_coverage_v15_20261219.json`，SHA-256 `902b5979889041d477eb7845dc18e6ee9b4445f0c2e1afd5b941eb5d4131bece`。此盤點只記錄路由可用性，沒有執行所有擷取器，也不能證明完整解包。

解析器只抽取定義邊界、原始 bytes 與數值欄位；來源編碼不猜測，複合 LIN 形狀／文字欄位保持 opaque。圖樣渲染、SHX 資源解析、AutoCAD 載入規則、線型比例及互動行為未移植或核驗。本次沒有啟動 AIWCAD，也沒有執行測試或合成輸入。

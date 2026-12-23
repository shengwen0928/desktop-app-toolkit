# AutoCAD INI 真實來源擷取紀錄

日期：2026-12-19
來源：`D:\AutoCAD2027\AutoCAD 2027`

## 通用工具包改動

- 新增 `scripts/extract_autocad_ini_records.py` 與 `toolkit.py ini-record-audit`。
- 以 bytes 解析物理行、section、`key=value`、註解與空行；每行、key、value 及逗號子欄位保留原始 bytes。未猜測或轉換舊式文字編碼，因此繁體中文註解不會被錯誤重解碼。
- Route coverage 依 `[section]` 內容特徵，或 AutoCAD `bigfont.ini` 的註解樣板標記判斷路由，沒有只按 `.ini` 副檔名通配。
- Repo 與安裝版的 extractor、`toolkit.py`、route audit、SKILL 四檔同步後 SHA-256 相同。Extractor SHA-256：`9a6d71a49d23c068ecceacb8130a743ecd102939ad8f1fea09d292e287d674b7`。

## 真實來源結果

Repo 與已安裝 toolkit CLI 分別處理 AutoCAD 安裝目錄中 4 份 `.ini`，每次均為 4/4 parsed、8 個輸出、6 個 section、65 筆 key/value、1 份 comment-only template、0 錯誤。兩版 8 個輸出逐檔 SHA-256 相同，擷取器回讀了原始來源副本與 JSON 索引。

| 相對路徑 | 來源 SHA-256 | 位元組大小 | 行數 | section | key/value |
|---|---|---:|---:|---:|---:|
| `identityver.ini` | `04817512cdcfdb62273b56aa75c7e8ff8d2c273b162c07cae4f52aff0e80e765` | 88 | 3 | 1 | 2 |
| `zh-TW/identity.ini` | `134f344b1202e3b58f6bd76b9635f352a2b6a239f0a22c07a0ee997a77fa5c24` | 154 | 3 | 1 | 2 |
| `Support/Mtextmap.ini` | `95a0ba844b02c11dbb2f826f697178d3832257a7b7d26b9093a026660c9dd8c0` | 2,101 | 69 | 4 | 61 |
| `UserDataCache/zh-tw/Support/bigfont.ini` | `3104ec7aa9a499169e135bb044fc205713be4d285d8010396a30f354038cd58c` | 476 | 20 | 0 | 0 |

Repo manifest：`D:\AutoCAD2027_unpacked\source_ini_records_v1_repo_20261219_manifest.json`，SHA-256 `e27f15ae08d77cbeaf9395e93e3d05ba98345ec34dcbd896acf3eadeee898035`。安裝版 manifest：`D:\AutoCAD2027_unpacked\source_ini_records_v2_installed_20261219_manifest.json`，SHA-256 `b4f2914b06eb6ce4cfe5b3f9056533afc75d99baf3458bd07070be3ba3b5d24b`。

## 整體路由及限制

最新安裝目錄盤點含 2,614 個檔案、113 種副檔名；尚有 79 種副檔名沒有已知路由，stale/inconsistent coverage 0，解包完整性仍 `NOT_PROVEN`。路由清冊 JSON：`D:\AutoCAD2027_unpacked\toolkit_route_coverage_v18_20261219.json`，SHA-256 `f568b26b525c4def7eb86dc2b0444d48362045da06351ff697e5991237596069`。此清冊僅盤點路由可用性。

索引不解碼繁體中文註解，不推論各設定欄位的應用語義，也不實作 MTEXT 字型替代、SHX bigfont 選擇或 registry 行為。本次沒有啟動 AIWCAD，沒有執行測試或合成輸入。

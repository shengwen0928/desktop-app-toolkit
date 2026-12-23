# AutoCAD Type 1 字型資產真實來源抽取

日期：2026-12-19

## 範圍與證據方法

資料來源為實際安裝目錄 `D:\AutoCAD2027\AutoCAD 2027`。新增通用 `type1-font-audit` 路由，按內容簽章處理 PFB、PFM、AFM，輸出 byte-exact 原始副本與結構索引；每個來源及輸出重新讀取並核對 SHA-256。repo 版與已安裝技能包版都直接處理同一批真實來源，索引 SHA-256 逐檔一致。

PFM 解析依 Windows DDK Printer & Font Kit 的 PFMHEADER、PFMEXTENSION 和 PostScript PFM extent table 定義；此格式將 PostScript 字型輪廓和 Windows 度量分在 PFB/PFM 資產中。[Windows DDK Printer & Font Kit：PFM 結構與 PostScript profile](https://www.pcjs.org/documents/books/mspl13/win/w3ddkprn/#chapter-2-printer-font-metrics-pfm-files)；[National Archives PRONOM：Adobe PFM 格式記錄](https://pronom.nationalarchives.gov.uk/fmt/509)。

本輪是實際來源抽取和位元組核對，不使用合成輸入或測試套件。

## 實際結果

| 格式 | 真實來源數 | 解析結果 | 抽取輸出 |
|---|---:|---|---:|
| PFB | 4 | 全數解析為 ASCII／binary segments 與 EOF；4 份來源皆完整解析為 4 segments | 8 |
| PFM | 3 | 全數解析 117-byte header、30-byte extension、字型名稱 offset、224 個 extent 欄位；其中兩份 kerning table 計數為 0，一份無表 | 6 |
| AFM | 1 | 190 個字元度量列；保留原始行和行號，識別來源末尾 DOS SUB (`0x1A`) 位元組 | 2 |
| **合計** | **8** | **8 成功、0 錯誤** | **16** |

逐檔輸出清單在本機 manifest `D:\aiwcad_type1_font_assets_installed_20261219_manifest.json`，SHA-256：`a7e014caf3c1004113a05570cfe6375e66b21e0dac7b74702f40191b95de58c7`。逐檔讀回驗證結果皆為來源 hash 相符且 source copy byte-for-byte 相同；安裝包索引雜湊與 repo 版逐檔相同。安裝版路由清冊 `D:\toolkit_route_coverage_installed_v21_20261219.json` SHA-256：`965c1bd70b6e01c0b8d2c5ad9334e723c44072a571a86c47d7fbb997c9912294`。

固定在原始安裝目錄的路由盤點為 2,614 個檔案、113 種副檔名，未路由檔案由上一版的 75 降為 67；新增涵蓋 4 PFB、3 PFM、1 AFM，路由清單不一致數仍是 0，整體抽取完整性仍標記 `NOT_PROVEN`。

## 邊界

- PFB 只解析 segment framing 和可見 PostScript 名稱 token；不解密／解譯 Type 1 charstring、subroutine、hinting 或字形輪廓。
- PFM 只解析文件化標頭、extension offsets、名稱字串、extent values 和可界定的 pair kerning records；不安裝字型、不作 metric scaling、不做字元編碼、排版 shaping 或渲染。
- AFM 保留每列欄位與來源行，不推導複合字形／kerning 行為或字元映射。
- 此批結果不代表其他字型（例如 OpenType、SHX、BigFont、MMM）已完整處理，更不代表 AutoCAD 全部資產、功能、Rust 轉譯或 AIWCAD UI／操作等價已完成。

## 實際抽取位置

本機原始副本和索引：`D:\aiwcad_type1_font_assets_installed_20261219`。解包來源全樹盤點輸出尚未建立，本輪抽取範圍固定為已安裝 AutoCAD 來源樹。

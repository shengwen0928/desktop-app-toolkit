# AutoCAD Adobe 字型目錄與 MMM 資產盤點

日期：2026-12-19

## 方法

來源是實際安裝目錄 `D:\AutoCAD2027\AutoCAD 2027`。新增 `adobe-font-catalog-audit`，對 `.lst`、`.inf` 解析有界的行與記錄結構，對 `.mmm` 只按實際觀察到的簽章定位並列出可列印 ASCII 區段；每個輸出都保留 source bytes 並記錄 SHA-256。Repo 版與已安裝技能包版都對同一來源執行，5 份 JSON 索引 hash 逐檔相同，所有 source copy 逐位元組相同。

Adobe Font Metrics specification 說明 multiple-master metrics 及軸／master 的資料關係；實際安裝中的 `.mmm` 是 Windows binary Multiple Master Metrics 資產，和可讀的 AMFM/AFM 文本結構不同。[Adobe Font Metrics File Format Specification](https://adobe-type-tools.github.io/font-tech-notes/pdfs/5004.AFM_Spec.pdf)；[Adobe Type 1 Font PFB 資產說明及多重母版檔案組成](https://product.corel.com/help/Designer/540111156/Corel-DESIGNER-en/Corel-DESIGNER-Adobe-Type-1-Font-PFB.html)。本輪不把 AMFM 規則套用到 binary MMM 欄位。

## 真實來源結果

| 格式 | 檔案數 | 解析結果 |
|---|---:|---|
| Adobe FontList `.lst` | 2 | CMap 目錄 250 筆；Font 目錄 40 筆；欄位依來源順序保存 |
| Type 1 `.inf` | 1 | 26 筆鍵值／空行記錄；保留 DOS SUB 終止位元組 |
| Binary `.mmm` | 2 | 兩份都在 byte offset 172 命中本輪觀察簽章；可見字串包括 AdobeSansMM、AdobeSerifMM；度量／軸 payload 保持 opaque |
| **合計** | **5** | **5 成功、0 錯誤；10 個 source/index 輸出** |

安裝版抽取 manifest SHA-256：`b1acabb936c0f90fcbe7be59bf7aad70d24a4b1ea0e0213347b7c8d1ce4343b0`。安裝版 route report SHA-256：`e5d108cbf199cca5f1b5fbe82421a16987df95483d098bfa90c7282db2330c4a`。

固定在安裝目錄的路由盤點為 2,614 個來源檔、113 種副檔名；本輪讓未路由數由 67 降至 62，路由資料不一致數 0，完整抽取狀態仍是 `NOT_PROVEN`。

## 未完成項目

- MMM 目前只辨識實際來源簽章並列印字串，不解析 binary metric blocks、master designs 或 axes。
- FontList 的 OutlineFileName 等路徑只作記錄，沒有逐項確認目標存在性、檔案 hash 或載入引用關係。
- 此工作不實作字型安裝、解析／繪製 OTF、Type 1 字型渲染或 AIWCAD 字型引擎。
- 路由盤點是可用解析器清單，不等於所有格式的抽取已執行或內容完整。

抽取輸出留在本機 `D:\aiwcad_adobe_font_catalogs_installed_20261219`；manifest 位於同目錄旁。未複製至 Git。

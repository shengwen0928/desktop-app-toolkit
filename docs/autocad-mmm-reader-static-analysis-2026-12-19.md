# AutoCAD 2027 MMM reader 靜態分析

## 範圍

以官方 Ghidra 12.2 對真實 `DL210CoolType.dll` 做靜態分析，沒有執行 DLL 或 AutoCAD。來源 DLL SHA-256：`313BEEB777C53633E7743E90EBA23778D1149451D7C7CEF000E6000708D0535F`。分析輸出位於 `D:\AutoCAD2027_unpacked\native_ghidra_DL210CoolType_20261219`，索引 7,497 個函式，其中 7,493 個有反編譯內容，4 個標為 unavailable；因此這不是完整 DLL 語義解讀。

## 靜態程式路徑與真實位元組的核對結果

`FUN_180042d10` 對 `.MMM` 路徑開啟 reader。Ghidra 指令 `180042e6d–180042e80` 顯示它先讀 offset 0 的兩個位元組，組成 little-endian u16，只有值至少 `0x107`（263）才進入後續讀取。兩個安裝來源的檔頭都是 `0a 01`，值為 266，通過此 gate。注意 MMM 簽章 `ff 00 75 ...` 出現在 offset 172，不是檔案開頭。

只有在該 gate 通過時，程式碼後段才會在 offset 200 取 2 bytes、offset 348 取 4 bytes，並依 count 從 record start 逐筆讀 32 bytes。其 caller `FUN_1800b9cf0` 會把記錄傳給 `FUN_1800b3670`；後者掃描最多四個數值、依字型物件內預期數量比對並轉成整數向量。兩份來源都通過初始 gate，且後續欄位與表格界限吻合；這是靜態程式路徑與原始位元組對帳，仍不等於執行期已觀察到載入成功，也不證明各數值的軸名稱或字型語義。

對兩個實際來源直接核對原始候選欄位：

| 資產 | 檔案大小 | SHA-256 | offset 0 gate 值（要求 ≥263） | offset 200 u16 LE | offset 348 u32 LE | 32-byte 記錄 |
| --- | ---: | --- | ---: | ---: | --- |
| `zx______.mmm` | 7,248 | `d1f6d2449414aab2a6d8d288b5120fc049b8f11182f2db09bcad10ade54011d5` | 266（通過） | 1 | 7,216 | ASCII `470 wt 820 wd`，其後為 NUL padding |
| `zy______.mmm` | 7,248 | `dbb4bddb1dccdad13f4e25d769522a870ba94cdeddfabb9e0aeaa2d59231023e0` | 266（通過） | 1 | 7,216 | ASCII `300 wt 600 wd`，其後為 NUL padding |

記錄區段算術上滿足 `7,216 + 1 × 32 = 7,248`，與靜態程式路徑的 count／offset／record width 相符。這是來源位元組與程式碼對帳，不是觀察到原程式執行或成功載入。標頭內鄰近的字串含有 `AdobeSans...` / `AdobeSer...`；其他標頭欄位仍不命名。

## 通用工具的實際來源操作

`extract_adobe_font_asset_catalogs.py` 的 MMM 路由輸出 gate 判斷、gate 後候選 offset 欄位、每筆 32-byte 候選原始 hex/Base64、NUL 前 ASCII 描述及未解析前／後區段長度與 SHA-256；原始 MMM 仍逐位元組另存。來源不足以讀取欄位或候選記錄表越界時會拒絕，不會輸出部分成功結果。報告欄位明確把 gate 前提與候選結構分開。

對原始 AutoCAD 安裝樹分別執行 repo 版和已安裝 skill 版工具：兩次各處理 5 個 Adobe 字型資產（2 LST、1 INF、2 MMM），均為 5/5 成功、10 個輸出、錯誤 0。兩份 MMM 的 source、輸出副本雜湊逐一相等；repo 與安裝版索引雜湊也逐一相等。repo 版輸出在 `D:\AutoCAD2027_unpacked\source_adobe_font_catalogs_mmm_reader_v3_20261219_repo`，manifest SHA-256：`3e4f4e41ace4cde304e12908905ee5da40999594381cd382defb03436c8fe187`。兩個 MMM 的 repo／安裝版索引 SHA-256 分別為 `009defe2739eeb993f4b759196b0e1ed26fac26a97b89a177acb0c2e74e55d49` 與 `4f13e27bfbcbacb5b51bf640b6066e3042f272d01896ca09c0c47b11cb7ede9e`。

此格式的公開文件指出 Windows MMM 含軸、master、字元 metrics、kerning 與其他字型標頭資訊；這只用來界定尚待解析的範圍，不是本工具對這些區域的解碼證據。[FontLab 使用手冊](https://help.fontlab.com/pdf/FLS5WinManual.pdf#page=531) Adobe 的 Type 1 補充文件描述 Multiple Master Type 1 擴充，但未為本分析所見 Windows `.MMM` 固定 offset 提供逐欄位規格。[Adobe Type 1 Font Format Supplement](https://adobe-type-tools.github.io/font-tech-notes/pdfs/5015.Type1_Supp.pdf)

## 尚未完成

目前確認的是靜態程式碼的 gate、後續記錄讀法，及兩個真實來源在這些 offset 的相符值；尚未在執行期觀察 reader 載入或字型功能。MMM 的其他區域、字型軸名稱與單位、數值縮放、master 座標、模型插值、kerning／metrics 語義、資產引用與執行期行為仍未完整解析。這項分析沒有產生 MMM 到 Rust 的等價實作，也沒有接入 AIWCAD。AutoCAD 全體解包完整性仍未證明。

分析使用 Ghidra 匯出資料及來源檔位元組，不是測試套件或合成資料。

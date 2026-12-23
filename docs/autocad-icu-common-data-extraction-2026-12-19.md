# AutoCAD 2027 ICU Common Data 套件抽取

## 工具範圍

新增通用 `icu-dat-extract` 路由，解析 ICU Common Data (`CmnD`) v1 `.dat` 封裝表。ICU DataHeader 內的 endian 標記用於讀取 header size、ToC count 與 offset；每筆名稱及資料 offset 以 package data 起點為基準，資料成員需符合 16-byte 對齊。這些結構依 ICU 官方資料格式說明及 `pkg_gencmn.cpp` 封裝器格式註解實作。[ICU Data 文件](https://unicode-org.github.io/icu/userguide/icu_data/)、[ICU `pkg_gencmn.cpp`](https://github.com/unicode-org/icu/blob/release-78-3/icu4c/source/tools/toolutil/pkg_gencmn.cpp)

Extractor 對每個 package 保留原始封裝副本，並將 ToC 每筆成員依其偏移區間逐位元組抽出；manifest 記錄源檔、header、成員名稱、name/data offsets、大小、data format 與 SHA-256。它只解開容器，不解析 ICU 成員內部的 locale/resource、轉碼、斷詞或 collation payload 語義。

## AutoCAD 2027 真實來源結果

以 repo 版及安裝版 toolkit 各自執行一次，共掃描 4 個 `.dat` 候選；3 個為 `CmnD` 套件，1 個不同格式的 `Express/sysvdlg.dat`（419,644 bytes，SHA-256 `410f61b06a33b0492954cb3033adfeadab00fbd0d971376d8798911864f8207d`）明確列入 skipped 清單，未當成成功抽取。兩版各辨識 3 個套件、抽出 10,847 個成員及 3 個原始封裝副本，成員總位元組 76,346,064，錯誤 0。

| 真實來源 | 大小 | SHA-256 | endian | ToC 成員 | members bytes |
| --- | ---: | --- | --- | ---: | ---: |
| `APDFL_RESOURCE/Unicode/icu/icudt78b.dat` | 33,107,232 | `434bf82a531b1551d646f025e037c7e30f813c1865afb805a452c06cb2611037` | big | 4,305 | 32,973,536 |
| `APDFL_RESOURCE/Unicode/icu/icudt78l.dat` | 33,107,232 | `d5cf2a40dccbe471781ec7af85693bff542ff12f0b670c9630c4e72d60714b8b` | little | 4,305 | 32,973,536 |
| `resources/icudtl.dat` | 10,467,680 | `5070de99fbd8a48378543511fb7a072f85bf36f94b4f4e1d420d54be1435d6f1` | little | 2,237 | 10,398,992 |

10,847/10,847 個成員都帶有個別 ICU DataHeader magic。主要成員格式包括 10,323 個 `ResB` resource bundle、413 個 `cnvt` converter、43 個 `Brk ` break iterator，其餘格式類型保留在逐檔清單中。

repo 與安裝版逐套件核對 member name、name/data offset、data format、大小、SHA-256，差異 0；兩版每個原始封裝副本的 hash 均與安裝來源相同。repo manifest SHA-256：`3b338c9d09559429d04ad3672e7b225b23388675223455f7e1d96b37c985cf53`；安裝版 manifest SHA-256：`53364ca0d5eae6328b5071a3ba1104f43872d0b796596f6bf627fe9c5d5c3cbd`。兩個 manifest 的輸出路徑及產生時間不同；每個 package index SHA-256 與全部成員欄位相同。

repo 版實際輸出：`D:\AutoCAD2027_unpacked\source_icu_common_data_v4_20261219_repo`。安裝版實際輸出：`D:\AutoCAD2027_unpacked\source_icu_common_data_v4_20261219_installed`。完整 package/member manifests 分別位於這兩個輸出根目錄旁。

同一版真實來源 route inventory：2,614 個來源檔、113 種副檔名、59 個檔案在該 route catalog 中尚無路由，stale records 0；inventory JSON `D:\AutoCAD2027_unpacked\toolkit_route_coverage_v19_20261219.json` SHA-256 `b23e72e717fd294fde3e0c693a93be3da302fef31e8710c74485ffa7fe6fa340`。整體解包完整度仍標記 `NOT_PROVEN`。此 inventory 是路由可用性清單，不代表各路由均已執行。

## 尚未完成

套件成員位元組及名稱已抽出，但 ICU 成員內部語義未逐一解碼，亦未轉譯為 Rust 或接入 AIWCAD。`Express/sysvdlg.dat` 不屬於已辨識 `CmnD` 格式，仍待獨立辨識。整個 AutoCAD 來源解包完整度、功能與 UI 等價尚未證明。操作只用實際安裝來源，沒有執行測試套件或合成輸入。

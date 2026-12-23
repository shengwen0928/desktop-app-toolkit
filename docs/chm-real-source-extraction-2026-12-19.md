# AutoCAD 2027 CHM 真實來源解包

## 範圍與方法

新增通用 `chm-extract` 路由，呼叫完整 `7z.exe` 的 CHM handler。工具先以 `7z l -slt` 讀取封裝成員，再逐檔解出；拒絕絕對路徑、路徑穿越、Windows 不可用名稱、重複／大小寫衝突路徑和符號連結。Manifest 保存來源雜湊、封裝成員路徑／大小／壓縮方式、輸出檔大小與 SHA-256，並核對來源前後雜湊、遺漏、額外輸出和大小差異。

這是使用真實安裝來源進行的解包作業，不是合成樣本或測試套件。Windows `hh.exe -decompile` 對此批來源沒有產生輸出；7-Zip 的簡化 `7za.exe` 也無法開啟 CHM。完整 `7z.exe` 可讀取 CHM；其官方格式清單將 CHM 列為可解包格式。[7-Zip 官方格式清單](https://www.7-zip.org/)

## AutoCAD 2027 實際結果

來源目錄：`D:\AutoCAD2027\AutoCAD 2027\Help`。使用 7-Zip 26.06 x64，執行 repo 版及安裝版工具各一次；兩次都處理 5 個 CHM，並對 559 個成員逐項比較相對路徑、大小及 SHA-256，差異為 0。repo 版 manifest 的 559 個逐檔雜湊亦與安裝版輸出相同。

| 來源 | 來源大小 | SHA-256 | 解出檔案 | 解出位元組 |
| --- | ---: | --- | ---: | ---: |
| `AdRefMan.chm` | 160,398 | `b77b79bb9dbf8daf4c4cad8d43be46a1a621d48a0ad2013ba2af005f1293c3ab` | 91 | 570,975 |
| `adrefmanctxt.chm` | 11,561 | `b7015b99846831c38ed2b14db737333ca74ee28ad73e18f8497247eb8301ba72` | 12 | 14,113 |
| `AdskConnectionPoint.chm` | 143,115 | `2e658ac85967e2ebfc532086ce0c9686031cde3d5776545a1da97a63225db115` | 169 | 763,120 |
| `ole_err.chm` | 37,861 | `288b11abe2dc1fd4006737aefe1884233796dc9a1d296b5e2f6f05e00ab748b9` | 274 | 219,237 |
| `webbrw.chm` | 11,103 | `446440e2791d4686a89e329b2e195716db2fa8e4fef59922996cbd104a4db6f5` | 13 | 12,103 |

總計 559 個成員、1,579,548 位元組。兩次工具執行均為 5/5 封裝完成、遺漏 0、額外檔案 0、大小差異 0、路徑安全性拒絕 0。repo 與安裝版的 `extract_chm_archives.py`、`toolkit.py`、`SKILL.md` SHA-256 完全相同。

## 可核對產物

- 完整逐檔證據：[chm-real-source-extraction-manifest-2026-12-19.json](chm-real-source-extraction-manifest-2026-12-19.json)，SHA-256 `5af51d23aac9a096ffc7e0240cba0fd65249412734229cc7dc3238fc9c4bd98c`。
- Repo 版實際輸出：`D:\AutoCAD2027_unpacked\source_chm_toolkit_repo_v2_20261219`。
- 安裝版實際輸出：`D:\AutoCAD2027_unpacked\source_chm_toolkit_installed_20261219`。
- 7-Zip 26.06 x64 執行檔 SHA-256：`dc0493429fe28136fcb177a0e77c9875cbb3b0bff5f2f8eeba4df302e98cef76`。

## 尚未完成

此路由證明 CHM 容器成員已列出並解出，不解讀 HTML/JavaScript、目錄與索引的執行語義、HTML Help 檢視器行為或 AutoCAD 功能引用；也不代表 AutoCAD 全體資產已完整解包。解出內容尚未完整轉譯成 Rust、接入 AIWCAD 或做 UI 對齊。

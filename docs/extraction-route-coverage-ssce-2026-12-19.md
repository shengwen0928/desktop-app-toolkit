# SSCE 路由盤點更新（2026-12-19）

在 `audit_extraction_route_coverage.py` 加入真實簽章 `W\0\x05\x01` 的 `.dct` 偵測，並登錄 `ssce-compressed-lexicon-parser` 路由。這只表示 toolkit 已有對應解析器，不代表此盤點執行了解碼。

對實際 AutoCAD 2027 安裝目錄 `D:\AutoCAD2027\AutoCAD 2027` 重新執行唯讀路由盤點，使用已對該來源做 SHA-256 的 `unpack-coverage-v3` 清冊：2,614 個來源檔、113 種副檔名；本目錄路由清冊中無對應路由從先前 112 降為 97，過期或不一致 coverage 記錄 0。33 個 `.dct` 中，14 個 `#LID` text dictionary 與 15 個 SSCE compressed lexicon 有對應路由，3 個 `Morphology:` 二進位檔和 1 個空檔無對應路由。完整解包仍標記 **NOT_PROVEN**。

本次盤點 JSON 位於 `D:\aiwcad-private\work\route-coverage-ssce-v15.json`（SHA-256 `0882080c8861d94fa59bb854b248d88998df5269bdb724702fca580da89e7ac8`），Markdown 摘要同目錄。工具腳本 SHA-256 `0db33be46ee4d1d43fe583051fb0130a5d820fbd3d2ddad8939d815e7896fb1d`。15 個 SSCE 字典的逐字資料解碼及獨立來源對帳，另見 `native-ghidra-autocad-2027-2026-12-19.md`。

此更新沒有執行測試套件、合成資料或假應用。

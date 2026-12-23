# AutoCAD 2027 CFBF 與 VBA 實際來源抽取紀錄

日期：2026-12-19  
來源：`D:\AutoCAD2027\AutoCAD 2027`  
解包輸出：`D:\AutoCAD2027_unpacked`

## 已實際抽取與核對

- 通用 CFBF 抽取器處理 22 個真實容器：15 個 `.dvb`、4 個 `.dgn`、2 個 `.xls`、1 個 `.cdc`。
- 抽取 866 個目錄項與 597 個 stream，stream payload 合計 674,390 bytes。
- 使用獨立 `olefile 0.47` 重新讀取來源的每個 stream，並與 toolkit 輸出逐位元組比較：597/597 相符，0 mismatch。來源雜湊及逐 stream 雜湊記錄在配套 JSON。
- VBA 抽取器掃描符合 CFBF 檔頭的 17 個 `.dvb/.xls`：16 個含有 VBA，1 個 `.xls` 不含 VBA 並記錄略過；抽出 39 個模組，UTF-8 解碼文字共 165,266 bytes。
- 使用 `oletools 0.60.2` 再次解析原始 16 個 VBA 專案，逐一核對模組 OLE stream 路徑、解碼文字與輸出 SHA-256：39/39 相符，0 mismatch，0 parser errors。
- `.dvb` 模組類型共 18 `.cls`、10 `.frm`、8 `.bas`；另含 `ExtAttr.xls` 內 3 個 VBA 模組。來源專案及輸出雜湊見 `vba-project-sources-all-20261219.json`。

## 工具包改進

- 將 VBA source route 擴展至有 CFBF 檔頭的 `.dvb` 與 `.xls`，同時避免把沒有 VBA 的試算表當成解析失敗。
- 修正 `oletools` 版本資訊讀取，並先寫出 manifest 再發布輸出目錄，避免 manifest 生成失敗留下看似完整的資料夾。
- 技能說明明確列出候選格式、略過行為和解碼範圍限制。

## 尚未證明的部分

這些結果證明特定格式的容器 stream 與可由 oletools 解出的 VBA 原始碼在本次實際來源中可重現，不代表所有檔案已完整解出。CFBF stream 尚未解碼成各應用的完整語義；Excel 工作簿內容、`.cdc` 快取語義、DGN 元素語義、VBA 缺失來源或 p-code、AutoCAD runtime 行為仍未完成解析。沒有執行任何 VBA 巨集，也未做合成資料或測試套件。

全來源路由盤點仍有 2,614 個檔案，其中 115 個未命中目前明列的路由；報告狀態保持 `NOT_PROVEN`。本階段尚未完成 Rust 轉譯、AIWCAD 功能整合或 UI/操作一致性工作。

## 可稽核產物

`outputs/unpack-audit-2026-12-19/cfbf-vba/` 中包含逐 stream CFBF 核對清單、VBA 專案/模組雜湊清單、更新後路由盤點及 39 個解碼模組。初次 `.dvb` 專用抽取留下的無 manifest 目錄不屬於本次核准結果；本報告只引用 `source_vba_project_modules_20261219` 的有效產物。

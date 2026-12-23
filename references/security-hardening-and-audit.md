# 桌面應用與私有倉庫防禦性安全審計清單（整合 RedTeam-Tools 防禦視角）

本文件以**授權安全評估與防禦加固（Blue/Purple Team Hardening）**為唯一目的，整理桌面軟體開發、打包與發佈流程中必須檢查的安全邊界與對應工具分類，確保應用程式與私有發佈管線不留已知弱點。

> **合規邊界聲明**：本工具包僅收錄防禦加固、資產盤點、憑證外洩檢測與授權弱點評估方法論；不收錄亦不實作任何未經授權攻擊、C2 通訊、惡意 Payload 生成或防毒停用技術。

---

## 一、發佈前安全審計五大檢查面

| 檢查面 | 防禦風險目標 | 對應檢查工具／方法 | 落地本機腳本 / 規範 |
|---|---|---|---|
| **1. 程式碼與發佈物憑證防洩** | 防止 Git 歷史、設定檔或二進位內誤嵌 Admin PAT、私鑰、API Key | `truffleHog` / `Gitrob` 類正則與熵值掃描；將 Read-Only Update Token 與 Repo Admin Token 嚴格隔離 | `scripts/audit_repo_secrets.py` |
| **2. Windows 安裝與服務權限邊界** | 防止 Unquoted Service Path、錯誤 ACL（`Everyone` 可寫入安裝目錄）、AppLocker 異常 | MSI 安裝範圍隔離（Per-User vs Per-Machine `INSTALLFOLDER` 權限驗證）；檢查服務路徑是否皆有雙引號包裹 | `packaging/windows/*.wxs` 權限檢查與 `wix build` 驗證 |
| **3. 公開暴露面與基礎設施盤點** | 確認網域 SPF/DMARC 防偽造、SSL/TLS 憑證透明度、公開端點無非預期暴露 | `nuclei`（授權弱點模板掃描）、`spoofcheck`（SPF/DMARC 檢查）、`certSniff`（憑證異常監控） | 僅限自有網域與授權測試環境執行 |
| **4. 二進位完整性與更新驗證** | 防止中間人竄改更新檔、無簽章執行檔遭到替換 | Authenticode 數位簽章驗證；無簽章測試期強制 HTTPS + SHA-256 雜湊校驗和 | `desktop-app-toolkit` 工具 2（雙私庫隔離更新架構） |
| **5. 外部輸入邊界防護** | 防止桌面軟體解析外部 `.dwg` / `.dxf` / `.svg` / `.json` 時觸發記憶體越界或路徑穿越 | 邊界輸入驗證、Fuzzing 與靜態逆向比對（`rea` + `Must-Not-Break` 測試） | `references/reverse-engineering-pipeline.md` |

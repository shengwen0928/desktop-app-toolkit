# 逆向解包與零骨架重建工程管線（融合 REA 與 ADR 0003）

本文件將 REA (`reverse-engineer-anything`) 的二進位/封裝證據分析流與 **ADR 0003 Zero-Skeleton Law** 融入桌面應用程式對標與重建開發。

---

## 一、Route-First 目標分流策略（依交付產物選擇工具）

接到既有桌面應用逆向或資源提取任務時，**先判定目標載體格式，再選擇對應解析器**，禁止憑檔名或純字串猜測行為：

| 目標類型 | 特徵 / 檔案 | 首選解析路徑與策略 |
|---|---|---|
| **CUIX / XML 介面定義** | `.cuix` (ZIP 封裝之 `.cui` XML + BMP/PNG) | 解壓後完整索引所有 `RibbonTabSource`、`RibbonPanelSource`、`RibbonRow`、`MenuMacro` 與圖示資源；用 `audit_cuix_icons.py` 驗證 100% 映射零缺檔 |
| **WPF / .NET Managed 組件** | `.dll` / `.exe` (CLI header)、`.baml` / `.resources` | 從組件或解包目錄提取 `.baml`，完整走訪 MSBAML 記錄並核對 `DocumentEnd`、尾端與索引表；可封裝可逆原始位元組、記錄 spans、索引資料為 Rust 靜態資料。此路由不等同 XAML 語義反編譯，不實作 WPF 載入、版面、資源繫結、事件或 UI 行為；解包完整性須另以原始安裝樹、資源 ID 與雜湊來源對帳 |
| **Win32 原生對話框與資源** | `.dll` / `.exe` (`.rsrc` section) | 解析 `RT_DIALOG` / `DIALOGEX`（保留原始 **DLU** 座標，依 Windows 標準換成像素或 DPI 比例，如 `DLU × 1.5`）、`RT_STRING`、`RT_ICON`、`RT_BITMAP` |
| **Electron / JavaScript 應用** | `app.asar` / JS bundle | 檢查 Electron Fuses (`EnableNodeCliInspectArguments`)，對解包之 JS 模組建立 AST 呼叫圖與介面樹 |
| **Native PE/ELF 二進位** | C++ / Rust / MFC / Qt 原生可執行檔 | 靜態分析函式符號與字串引用，僅在靜態證據出現缺口時才進行受控執行期觀測（如 UIA、視窗訊息或 API Hook） |
| **安裝包與壓縮歸檔** | `.msi` / `.msix` / `.exe` (PyInstaller / WiX) | 先列舉完整成員清單與 SHA-256，區分啟動器外殼（bootloader）與實際應用層 |

---

## 二、Evidence Ledger（證據分類帳原則）

任何從解包與逆向產出的技術結論，必須嚴格區分三種狀態，禁止將推測寫成既定事實：

1. **Observation（直接觀測）**：直接從二進位資源、反編譯 XAML/BAML、UIA RawView 樹或實機 `PrintWindow` 截圖量測到的確切數值、雜湊或控制項樹。
2. **Inference（合理推論）**：從多處靜態交叉引用推導出的關聯（必須明確標註「推論」與來源證據路徑）。
3. **Unknown（待確認缺口）**：受限於混淆、加密、動態載入或缺少特定執行環境而未取得的部分，必須顯式記錄在缺口清單中，**不可假裝已完整解包**。

---

## 三、ADR 0003：Zero-Skeleton Law（零骨架與重建完整性法則）

當任務進入「依據逆向規格重建介面或功能」階段時，強制遵守以下交付閘門：

1. **零骨架／零佔位符**：禁止在重建程式碼中保留 `TODO`、`unimplemented!()`、空按鈕、`stub` 函式或只有外殼卻無實際圖示/互動的假元件。
2. **所有按鈕圖示零遺漏**：每個在 UI 定義檔出現的 `MacroID` / `Icon` 鍵值，必須在執行期資產表中找得到對應圖片，且尺寸與狀態（Normal / Hover / Disabled）完整。
3. **100% 可編譯與實機驗證**：每次重建或修改後，必須實際編譯通過、啟動新二進位檔，並透過 `capture_win.py` + `vision_diff.py` 確認無迴歸與零像素偏差。

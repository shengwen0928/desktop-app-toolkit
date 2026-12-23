# 純 Rust 桌面分層架構與無頭等價工程規範（融合 `craft-anything`）

本文件提煉自 `craft-anything` 的純 Rust 跨平台桌面應用架構，與 `REA`（證據驅動逆向）、`Strict Parity`（零差異對標）、`100x`（三輪打磨與變異閘門）及防禦性安全審計相互融合，構成完整的桌面軟體工程閉環。

---

## 一、L0–L6 嚴格單向分層（禁止跨層反依賴）

所有核心能力嚴格按層級向下依賴，UI 層絕不直接包含業務邏輯或格式解析：

| 層級 | 職責定位 | 典型模組 |
|---|---|---|
| **L0** | 基礎格式解析、雜湊與不可變證據結構 | `evidence` / `formats` / `doc` |
| **L1** | 反組譯、AST / JS / CUIX / BAML 解析器 | `disasm` / `js` / `parsers` |
| **L2** | 靜態分析與作業系統平台抽象（行程、視窗、同步原語） | `analysis` / `platform` |
| **L3** | 領域專用分析與計算引擎（幾何、渲染、對標） | `geom` / `render` / `constraints` |
| **L4** | 統一應用核心引擎與命令註冊表（`ToolSpec`） | `engine` |
| **L5** | AI 代理編排、MCP 伺服器與環境安裝設定 | `ai` / `mcp` / `setup` |
| **L6** | 純表現層桌面 GUI（唯一允許依賴 `egui` / `eframe` / `winit`） | `ui-egui` |

---

## 二、Headless Parity（無頭等價性）與單一命令真相

1. **命令為唯一狀態入口**：GUI 面板不得直接修改核心文件或引擎狀態，必須一律透過 L4 註冊的命令 ID（`ToolSpec`）派發。
2. **自動化完全等價**：確保 GUI 上能觸發的每一個功能，皆可由 CLI 與 MCP 自動化介面（例如 `--control` / `mcp`）無頭執行與驗收。
3. **無障礙與鍵盤無陷阱**：鍵盤導覽必須真實移動焦點（`request_focus`），而非僅繪製假外框；控制項須揭露 Role、Name（以可見標籤開頭）與 State，搭配 `vision_diff.py contrast`（文字 ≥ 4.5:1、控制項 ≥ 3:1）。
4. **自動化安全圍欄**：任何本機 CLI / MCP 自動化服務啟動時，必須強制綁定 `--automation-read-root` 與 `--automation-write-root`，拒絕越界讀寫。

---

## 三、Zero-Unsafe / 測試與品質閘門（結合 ADR 0003 & 100x）

1. **工作區禁用 `unsafe` 與骨架**：除明確隔離的系統邊界模組外，工作區全面 `unsafe_code = "forbid"`；每個必要 `unsafe` 區塊上方必須附帶 `// SAFETY:` 說明。禁止在非測試碼中留存 `todo!()`、`unimplemented!()` 或無意義 `unwrap()`。
2. **Hostile-Input Sweep（惡意輸入掃描）**：每修復一個剖析器或幾何計算 Crash，必須將觸發輸入加入惡意輸入回歸集（fuzz / hostile corpus）。
3. **行為關係斷言**：測試應斷言可觀察的關係不變量（例如「在邊界內」、「狀態已改變」、「像素差異為 0」），並配合 `scripts/audit_rust_architecture.py` 守住結構紀律。

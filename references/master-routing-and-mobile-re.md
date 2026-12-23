# 全載體智慧路由與跨平台逆向矩陣（融合 `reverse-skill` + `android-reverse-engineering` + `REA 7.1`）

本文件整合 `reverse-skill` 的 **Master Routing + 本機工具鏈探測 + `Evidence → Finding → Path` 證據鏈** 與 `android-reverse-engineering` 的 **Static-First 靜態優先升級策略**，讓代理在面對任何未知二進位或封裝檔案時，先探測本機可用工具、再路由到精準工法，絕不盲猜命令。

---

## 一、第一步：本機工具鏈自檢

在啟動任何逆向或重建任務前，先執行本機探測器確認可用工具：

```powershell
powershell -ExecutionPolicy Bypass -File C:\Users\ad565\.gemini\config\skills\desktop-app-toolkit\scripts\probe_toolchain.ps1
```

---

## 二、全載體智慧路由矩陣（依目標類型自動分流）

| 目標類型 | 判定特徵 | 靜態優先工具與工法 | 必要時升級動態觀測 |
|---|---|---|---|
| **Windows 原生桌面 / PE** | `.exe` / `.dll` (C++/MFC/Qt/Win32) | `rea open-binary` + `inspect_pe_imports` / `inspect_pe_resources`（提取 `RT_DIALOG` DLU / 圖示 / 字串） | `capture_win.py` (`PrintWindow`) + `uia_snapshot.ps1` + Thick-Client IPC/Pipe/Registry 檢查 |
| **.NET / WPF 桌面應用** | `.dll` / `.exe` (CLI Header) / `.baml` | `rea inspect_managed_artifact` + BAML→XAML 反編譯（提取精確 Width/Margin/Palette） | `uia_snapshot.ps1` 讀取 `AutomationId` 與視覺樹 |
| **Rust / Go 原生二進位** | `.dep-v0` / `.gopclntab` | `rea inspect_rust_binary` / `inspect_go_binary`（免裝編譯器直接還原依賴與模組邊界） | API 合約比對與邊界輸入掃描 |
| **Android APK / XAPK / DEX / SO** | `.apk` / `.dex` / `lib*.so` | **Static-First**：`jadx` / `Fernflower` 盤點 Network Stack (Retrofit/OkHttp/Interceptor) 與 JNI 委派點；對 `.so` 先檢查函式大小分佈（>10KB 巨型函式代表平坦化混淆） | 僅在字串加密或混淆導致靜態斷鏈時，於授權測試環境使用 JNI/方法追蹤並記錄 Evidence |
| **Electron / Web / JS** | `app.asar` / JS bundle | `rea inspect_electron_fuses` + `analyze_javascript_application` | `list_electron_targets` / DOM 與網路擷取對照 |
| **Unity / 遊戲與多媒體資源** | `global-metadata.dat` / `.assets` / `.rpa` / `.xp3` / EnigmaVB | **先驗 Magic Bytes**（防假副檔名誤導）：Unity IL2CPP 用 `rea inspect_il2cpp_metadata` + `AssetStudio`；Ren'Py `.rpa`/`.rpyc` 用 `unrpa`/`unrpyc`；封裝資源用 `GARbro`/通用解包器 | 圖片/音訊/字型資產抽取後檢驗 Hash 與解析度 |
| **安裝包與資源歸檔** | `.msi` / `.cuix` / `.zip` / PyInstaller | 先計算 SHA-256 與成員清單；CUIX 解壓後用 `audit_cuix_icons.py` 檢查 100% 映射 | — |

---

## 三、厚客戶端（Thick-Client）與 `Evidence → Finding → Path` 紀律

1. **Thick-Client 五大必查面**：本機設定/Token 儲存（Registry / AppData / SQLite）、Named Pipes / IPC 通訊邊界、DLL 載入路徑安全（防劫持）、TLS 憑證驗證、安裝目錄 ACL 權限。
2. **Evidence → Finding → Path**：每一項結論必須明確附上來源檔案/位址/工具輸出（Evidence）、發現的事實（Finding）與可重現的路徑（Path）。

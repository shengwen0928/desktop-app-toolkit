# Freefall Windows private capture 與 toolkit 差距（2026-12-21）

## 來源版本與範圍

- 本機 Freefall checkout：`work/freefall-reference`，HEAD `67d375713405aab12cea4bc5eadab121d822af71`，工作樹乾淨。
- Upstream README 標示 v0.3.0；Windows/Linux 是 preview，尚不是已完整驗證的 Windows 桌面產品。[Freefall README](https://github.com/walidboulanouar/freefall/blob/main/README.md)
- Windows 支援 issue 將 Windows 工作描述為 terminal-first，並列出仍在範圍內的 DPI-aware 多螢幕、SendInput safety gate、Esc 雙按與真人輸入中斷、以及 per-run token 的 loopback control channel；同時把 Windows 菜單列 app、Background/Drive mode、accessibility tree、exclude-app filtering、live bench 列為該 issue 不涵蓋。[Windows support issue #42](https://github.com/walidboulanouar/freefall/issues/42)

## Freefall pinned source 實際行為

在 `clients/windows/src/win/capture.rs`：

- 預設模式用 WGC `CreateForMonitor` 擷取所選螢幕。
- private mode 用 `CreateForWindow` 為目標 app 的每個頂層視窗建立 WGC stream，依視窗位置合成黑底影格；視窗沒有畫面時不產生 private frame。
- private target 綁定 PID 與 process start time。組合前和讀回視窗畫面後都會重新核對 owner；owner 改變的畫面會丟棄，不能退回 monitor capture。
- Stream 在影格不變時保留前一個 BGRA frame；只有第一張影格設 2 秒 deadline。這避免把正常靜止畫面當成 WGC 故障。

這些是該 pinned source 的實作證據，不代表 Freefall 的 Windows preview 已完成全產品能力或同條件速度驗證。

## Toolkit 現況與缺口

`multi_ai_operator/Program.cs` 目前用 `CreateForMonitor` 建立一個共用 WGC monitor stream，之後編碼一次並 fanout 給 actor sessions；WGC 閒置時還有 GDI 全桌面 change probe/heartbeat。Interop interface 雖宣告 `CreateForWindow`，目前沒有呼叫。UIA snapshot/action 可驗證指定 PID/HWND/path/name，但這不限制 screen capture 的像素範圍；故目前不是 private per-app capture。

## 下一個實作階段

新增 opt-in 單視窗 capture scope，保留現行全桌面模式為預設：

1. 明確綁定 HWND、PID 與 operator 啟動時讀到的 process creation time；每輪擷取前後重新驗證 owner/instance。
2. 影格攜帶實際 window origin，讓現有以 physical virtual-desktop pixels 為輸入的 move/click/drag 路徑仍映射到正確螢幕位置。
3. private scope 遇到目標失效、空影格或 WGC 錯誤時 fail closed；不得使用目前的 GDI 全桌面 fallback/heartbeat。
4. 先以 Release build 核對 protocol/client 相容；只有在使用者可接受 operator 切換期間的短暫游標中斷時，才用明確選定的真實視窗做 live 驗證。沒有此驗證前，標示為 build-verified、live-unverified。

這一階段先支援一個 operator-wide capture target，不宣稱不同 actor 已有彼此隔離、可並行的 private streams。後續 per-actor capture groups 需要新的 frame fanout/cache 架構與多 actor live 證據。

## 限制

本文件是 pinned source audit 與實作設計；沒有修改 operator code、沒有啟動 Freefall、沒有開啟/關閉視窗、沒有執行測試或合成操作，也沒有對目前 operator 做 live private capture。它不構成 SkyDive/Freefall parity 或較快/較準的證據。

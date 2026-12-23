# SkyDive／Freefall 與 Toolkit 現況稽核（2026-12-22）

## 範圍與判讀

這份補充保留既有、目前仍有使用者修改的 `skydive-freefall-capability-matrix-2026-12-21.md`，只記錄本日重新核對的 upstream、source 與執行中桌面狀態。Toolkit repo HEAD 為 `aa6b9fe`；Freefall checkout clean，`main` 與遠端 `refs/heads/main` 均為 `67d375713405aab12cea4bc5eadab121d822af71`，tag `v0.3.0` 為 `df13ad03e926380c8f236d3e90ce12bb46431276`。Freefall `pyproject.toml` 宣告 0.3.0、MIT。

狀態用語：**已實作**表示目前 source 有路徑；**文件描述**表示 reference 或設計文件提到但不代表本機 runtime；**未實作**表示本機沒有該產品能力；**實機未驗證**表示沒有對目前版本完成相符真實應用操作。不同狀態可以並存。建置、source、被動 frame ACK 都不等於模型能辨識或完成桌面工作。

## 能力矩陣

| 能力 | SkyDive 公開參考 | Freefall upstream | Toolkit source／執行狀態 | 差距與證據界線 |
|---|---|---|---|---|
| 持續畫面與視聽輸入 | 公開說明為整個桌面的 live video，模型在動作期間仍持續看到畫面；語音以 audio token stream 輸入。 | README 描述 change-gated、timestamped screen stream 和 Live voice/screen mode；Windows 是 preview。 | **已實作** WGC 單螢幕擷取、latest-only encoder mailbox（容量 1）、每 actor latest-frame send gate、QPC/UTC frame timestamp、舊 cache frame age 閘；`multi_ai_operator/Program.cs:1508-1695,1744-1790,2638-2727`。目前 operator PID 78284、AI-01 被動鏡像 PID 81104；runtime log 有 WGC `monitor=single`、actor ready。動態桌面紀錄約 38–43 FPS；一筆目前 runtime rolling window 為 ACK p95 25.9 ms、JPEG encode p95 9.9 ms、surface copy p95 14.3 ms、pending ACK 0。 | **實機未驗證** 模型持續觀看、語音、模型和輸入同步。capture-to-ACK 不是模型反應或 action-to-app latency；沒有同設備／同任務 SkyDive benchmark。僅單螢幕 runtime；多螢幕 fanout、遮罩與全 Freefall parity 未由本輪驗證。 |
| 影格共用、舊影格丟棄與背壓 | 公開說明為持續視訊；未公開內部編碼／fanout protocol。 | Windows source 說明 WGC/D3D11，full screen 一個 monitor item，Private mode 依 process windows 擷取。 | **已實作** 單一 `CachedFrameMessage`／JPEG fanout 到 actor sessions；WGC encode mailbox 最新值取代舊值，單 actor send gate 忙時略過中間影格、send 完再送仍新鮮的 latest frame。Source `Program.cs:1518-1524,1541-1556,1594-1600,2638-2727`。 | **實機未驗證** 多 actor 慢 consumer、併行 action+frame 的 fairness、網路外延遲和高負載下 capture age。上面當前量測只有 AI-01 loopback 被動 ACK。 |
| 模型即時規劃與辨識 | SkyDive 公開說明可在使用者仍描述任務時先開始第一步，並公布相對舊 computer-use 的自家 benchmark；屬官方測試數字，不是本機參考值。 | README 描述 fast decision model、planner 每行命令逐步交給 executor、Live mode；Windows preview 不等於本機安裝／驗收。 | **未實作於常駐 runtime**：登入 supervisor 只啟動 `MultiAiOperator.exe` 和 `CodexSessionAgent.exe --cursor-mirror`（`start_desktop_session.ps1:21-70`）。Cursor mirror 不啟動模型；本機 OCR 有辨識記錄，但 `textOutput=disabled`、`networkModelCalls=disabled`（`codex_session_agent/Program.cs:98-110`）。目前 OCR recognition 約 0.84–0.92 秒/筆，frame age 到 OCR 完成約 0.87–0.94 秒；實際吞吐約 1 筆/秒附近，不是宣告的 4 Hz 上限。 | **未實作** 自動 planner、快速 decision model、把 OCR/畫面語義送入目前常駐模型、連續語音理解與每步即時重新規劃。Codex app-server active path 支援 `turn/start` 單張 `localImage` 及有限 `turn/steer`（`Program.cs:120-224,945,1169-1177`），不是連續 video stream；本輪沒有啟動 model turn。Realtime adapter 另需 API key，使用者不希望以 API key 運作，未作為本機常駐方案。 |
| AI 動作、單 OS stream 與多 actor 排程 | SkyDive 公開聲稱可點擊、輸入、導覽；公開說明優先真人輸入。 | Freefall Windows source／README 說明 keyboard/mouse input、Drive/Background/Dry-run/Guide 模式。 | **已實作** 多 actor 游標及每 actor FIFO bounded queue（容量 64），單一 Windows executor round-robin 批次；實際 OS 仍只有一個 input stream。一般 action 走 `SendInput`，UIA 僅 `Invoke/Select/Toggle/SetValue` 並驗 PID/HWND/path/name/provider；`Program.cs:327,407,1348-1459,2731-2855`。 | **實機未驗證** 多 actor 同時操作、排程公平性、真實跨應用 click/key/UIA 成功率。虛擬游標不是多個獨立硬體滑鼠。UIPI、UAC 與 secure desktop 限制保留。 |
| 真人搶占、停止與敏感操作 | SkyDive 公開說明真人輸入優先、可停止，部分訊息／永久刪除動作會要求 review。 | Freefall README 公開 Esc 兩次停止、真人輸入搶占、刪除／付款／寄送／credential 確認及密碼欄位排除。 | **已實作部分** WH mouse/keyboard hooks、human-input generation/fresh-frame gate、actor stop 和 queue drain；`Program.cs:1239-1255,1372-1459,2731-2855`。 | **未實作／實機未驗證** 本機沒有等價 Esc-double-tap client binding、完整程式化敏感操作 risk/confirmation gate、密碼／敏感區域遮罩與安全審核器。Stop 無法撤回已進入同步 UIA 或 OS SendInput 的呼叫。不能稱 Freefall safety parity。 |
| 角色游標、overlay 與狀態 | SkyDive 公開支援文字、繪圖和畫面標註 overlay；未公開內部 cursor asset。 | Freefall macOS 有 companion/Guide 繪圖；Windows preview 限制另計。 | **已實作** 全桌面透明 overlay、多 actor cursor、AI 活動 label/邊緣光效；2026-12-22 commit `aa6b9fe` 讓一般桌面系統游標維持隱藏並由工具 overlay 顯示 human pointer，只有 PickerHost 暫露系統 cursor。**實機未驗證** 快速真實滑鼠移動、彈窗及所有 DPI/多螢幕下的殘影／位置。 | 目前只核實 WGC/actor ready 和靜態桌面快照；沒有證明視覺等同 SkyDive，也沒有驗收所有 actor style、annotation tools 或互動狀態。 |
| 登入自啟動與遠端 session | SkyDive 是 ChatGPT desktop app session；公開材料未證明本 toolkit 的遠端可見性。 | Freefall app/CLI architecture 及 consent flow 為 upstream 描述；Windows preview。 | **已實作** HKCU 登入後 supervisor monitor，互動登入後啟動 operator 和 passive cursor mirror；本次 live process 唯一 operator/mirror。listener 綁 `127.0.0.1:47219`。 | **實機未驗證** 重開機/重新登入時序、開機未登入狀態、遠端 ChatGPT/Codex session 是否看得到本機桌面。Loopback listener 不提供遠端可見性。當前重新啟動量測約 0.55 s listener-ready、0.55 s agent-ready，並非 cold boot latency 或零延遲。 |
| 速度、延遲與準確率 | OpenAI 於 SkyDive 公開頁公布其 OSWorld 測試相對既有 computer-use 更快等結果；不可直接套用到不同本機／任務。 | Freefall README 提供自己的 bench/replay 設計與 Windows preview 狀態，這不等於本機結果。 | **已實作 telemetry** frame-ready wait、surface copy、JPEG encode、WebSocket send、capture-to-ACK p50/p95/max，以及 input broker/queue/executor timing。 | **實機未驗證** model first-token/action、click-to-app response、task success、perception precision/recall 和任何與 SkyDive/Freefall 同條件比較。現有 25.9 ms p95 只覆蓋 capture-to-ACK。不能宣稱超越 SkyDive、更強辨識、近零端到端 latency。 |

## 本輪可核對 runtime

- 唯一 operator PID 78284、唯一 AI-01 passive cursor mirror PID 81104；AIWCAD PID 30596、AutoCAD PID 40496 保持執行且本輪沒有重啟。Operator deployed DLL SHA-256 為 `A7F80CAECD0385998240E2441BB6837478737EA3DA48D98F34C00E6D84BC124B`。
- Operator log 在 2026-12-22 04:18（台北時間）附近回報 AI-01 frame/ACK 約 38 FPS、ACK p95 約 25.9 ms、pending ACK 0、input queue 0。這是本機同桌面 loopback transport，非模型 action latency。
- Passive mirror OCR log 每筆 `lastRecognizeUs` 約 840,000–912,000 µs、decode 約 5,500–6,500 µs、capture age 完成約 870,000–944,000 µs；文字不輸出、不連模型、不送 actions。
- `codex_session_agent` 有非 passive 的 Codex app-server frame-turn/action source；supervisor 沒有啟動它。本輪沒有模型回合、桌面操作或真實應用 action 驗收。
- Freefall source checkout clean；本輪沒安裝或執行 Freefall，也沒跑 Freefall 測試。Windows support 仍由 upstream README 標 preview。
- Repo toolkit `SKILL.md` SHA-256 `B64D58B8440DD4BFC8FF440DA34503D712D230FC7378A8ADA168AB92DA52B8D2`，使用者指定 installed skill SHA-256 `CD66B1E180C15F14FD692FD3CD607B0F09013504D8B483196363DED456E10EA8`，目前不同；兩者都是既有使用者 dirty 檔，本輪未修改或提交。

## 下一個最高價值缺口

先把登入常駐的被動 OCR/游標 mirror 與使用者明確啟動的 Codex session 邊界設計清楚：目前 OCR 幾乎 1 Hz 且輸出 disabled，不能為 model action 提供新鮮畫面語義；Codex app-server 以逐張 `localImage` turn 工作，沒有公開 desktop-video append API。下一步需要在不使用 API key 的條件下核對安裝版 Codex app-server 協定是否有可用的高頻 image/audio session path，並以真實應用可觀測證據評估；若沒有，就將限制保留為缺口，不把 OCR telemetry 或 Realtime API adapter 冒充成已達成的持續自主操作。

## Reference sources

- [OpenAI: Meet SkyDive](https://openai.com/index/meet-skydive/) — 公開 live desktop video/audio、overlay、真人優先與 safeguards 概述；OpenAI 沒有公開所有 capture、encoding、protocol 或 multi-agent arbitration internals。
- [Freefall README](https://github.com/walidboulanouar/freefall/blob/67d375713405aab12cea4bc5eadab121d822af71/README.md), [Windows capture source](https://github.com/walidboulanouar/freefall/blob/67d375713405aab12cea4bc5eadab121d822af71/clients/windows/src/win/capture.rs), [Windows client README](https://github.com/walidboulanouar/freefall/blob/67d375713405aab12cea4bc5eadab121d822af71/clients/windows/README.md), [pyproject/license metadata](https://github.com/walidboulanouar/freefall/blob/67d375713405aab12cea4bc5eadab121d822af71/pyproject.toml).

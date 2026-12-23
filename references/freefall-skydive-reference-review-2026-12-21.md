# Freefall / SkyDive 通用桌面操作參考審查

日期：2026-12-21  
Freefall 公開原始碼：`walidboulanouar/freefall`，檢視時 HEAD `67d375713405aab12cea4bc5eadab121d822af71`  
授權：repo 根目錄 `LICENSE` 標示 MIT

版本核對補記：本機 checkout 為 shallow/grafted，HEAD 與查詢時遠端 `main` 同為 `67d375713405aab12cea4bc5eadab121d822af71`；遠端 tag `v0.3.0` 解析為 `df13ad03e926380c8f236d3e90ce12bb46431276`。因此目前 `main` checkout 與 0.3.0 release tag 必須分開標示，不能用 main source 直接代表發行 MSI。根目錄 `pyproject.toml` 版本為 0.3.0、license text 為 MIT；README 將 Windows/Linux 標為 preview。Windows README 描述 WGC+D3D11 capture，full-screen 僅選一個 monitor，Private mode 綁定 PID/process creation time；Windows CLI 的 Drive mode 仍因缺 consent UI 而拒絕。這些是 source/documentation 核對，沒有在本機執行 Freefall。

## 目標與證據界線

使用者要求先依 SkyDive 及 Freefall 的可觀察能力推進通用桌面操作工具，再繼續深化。本文記錄公開產品資料與 Freefall 原始碼中直接確認的內容，不推測 SkyDive 未公開的內部協定，也不把 Freefall README 宣稱當作本機實際執行證據。Freefall checkout 僅放在 `work/freefall-reference` 作唯讀研究；沒有執行 Freefall、安裝套件、讀取其設定金鑰或執行它的測試。

## SkyDive 可確認的基準

OpenAI 公開說明指出，SkyDive 持續向模型送入整個桌面的即時畫面，語音可串流輸入，動作進行時仍能看到桌面；使用者可移動滑鼠接管，並可在桌面上顯示文字、圖形和標註。2026-12-18 更新後官方頁面列出 Windows 可用。OpenAI 公開頁面沒有定義游標的圖形樣式，也沒有公開 SkyDive 影格協定或擷取 API。官方示範影片 06:58 畫面可見一般黑色箭頭游標和上方任務提示；這不足以證明它的所有游標模式或完整外觀規格。

來源：[Meet Skydive](https://openai.com/index/meet-skydive/)、[官方示範影片](https://www.youtube.com/watch?v=suIHOhNhgao)、[OpenAI Realtime conversations](https://developers.openai.com/api/docs/guides/realtime-conversations)。

## OpenAI 公開 API 可用性與邊界

截至 2026-12-21，OpenAI Realtime conversations 文件描述 Realtime 模型可接收即時音訊、`input_image` 圖片項目並使用 function calling。圖片是透過 `conversation.item.create` 傳入的 data URI；文件沒有定義整個桌面 continuous video track 或 Skydive 專用連線協定。這證明可以研究 Realtime 語音＋影格圖片的 adapter 路線，但不證明把每張 JPEG 送成圖片項目即可得到 SkyDive 相同的時序、視覺辨識、成本或低延遲。

若採此路線，需分開測量 frame 生產、圖片事件發送、模型回應及 action dispatch；同時確認 API rate/usage、圖片 detail、語音傳輸與真人搶占的互動。必須由使用者明確啟用雲端模型連線，因這會把桌面畫面／聲音送到 OpenAI API；初始研究時本機 operator 沒有 adapter，也未送出任何資料。

## 本機 Realtime 視覺 adapter 增量（2026-12-21）

新增 `multi_ai_operator/realtime_screen_agent` 獨立 .NET console project，讀取本機 actor 設定並連既有 `127.0.0.1:47219` frame protocol，再以 `ClientWebSocket` 連 `wss://api.openai.com/v1/realtime?model=gpt-realtime-2.1`。啟動前要求 `--share-screen-with-openai` 和環境變數 `OPENAI_API_KEY`；key 不寫入設定檔或 console。先完成本機 actor 認證並收到 `ready`，再開外部 Realtime session；session 等待 `session.created` 後送 `session.update`。JPEG 以 `conversation.item.create` 的 `input_image` data URI 傳入並要求文字 response。adapter 保留容量1、DropOldest 待送 frame queue；FPS 等待後排空 queue、選最新 frame。外送前要求 frame QPC frequency 與本機 `Stopwatch.Frequency` 相同，capture age 不超過預設1秒（`--max-frame-age-ms=1..5000`）；QPC 不可用或超齡即輸出 `stale_frame_skipped` 並丟棄。預設最多每秒1張（`--max-fps=1..10`），一筆模型回應結束後才送下一張，console 記錄 frame sequence、年齡、JPEG bytes、response elapsed 與 coalesced frame 數。

實際執行 Release build：`dotnet build .\toolkit-evolution\desktop-app-toolkit\multi_ai_operator\realtime_screen_agent\RealtimeScreenAgent.csproj -c Release`，結果 0 warnings／0 errors；`RealtimeScreenAgent.dll` SHA256 `4E67CCF60EA88D7BB9F9593ACB6ABBE8F265BEAFE5E0AC4CB3DB639166A83F63`。每張 frame 建立有 client ID 的 conversation item，`response.create` 使用 `conversation:none` 和 item reference，response 完成後送 `conversation.item.delete` 並等待相符的 `conversation.item.deleted`，避免長時間 session 累積舊影格。模型 response log 由同機 capture QPC 計算 `captureToResponseUs`，並將 response.create 至 response.done 分列為 `responseElapsedUs`，同時輸出 response status；operator frame ACK 僅在 ready 宣告 `frameAcknowledgements=true` 時送，legacy ready 未宣告則不 ACK。這些是待 live 使用的協定/量測路徑，不是已取得的效能數據。本次沒有設定/讀取 API key、建立 Realtime API 連線或送出 frame，也沒有重啟 operator、AIWCAD、AutoCAD 或現有 FrameObserver。故 adapter 只達 source/build 狀態；ACK negotiation、item reference/delete protocol、模型 response、實際辨識率、QPC gate live 行為和端到端延遲均未驗證。

這不是完整電腦操作 agent：尚未實作音訊、function-call action dispatch、敏感操作風險閘、真人搶占協作或 per-app capture。單張 JPEG 作 `input_image` 不等同 GPT-Live 官方所述透過同一 WebRTC connection 傳 camera video，更不證明 SkyDive 的桌面 feed parity。參考 [Realtime conversations](https://developers.openai.com/api/docs/guides/realtime-conversations)、[GPT-Live](https://developers.openai.com/api/docs/guides/live)。

## 靜止畫面 frame heartbeat（2026-12-21）

`multi_ai_operator/Program.cs` 的 WGC 閒置路徑在沒有 `FrameArrived` 250ms 後做 GDI 畫面 hash probe，過去只有像素改變才 encode/fanout，導致持續 vision consumer 在靜止畫面上只保留越來越舊的 frame timestamp。現在首個 GDI probe 建立 hash/time baseline；後續 pixel change 仍立即送，若持續靜止則每 1 秒以新的 `CopyFromScreen` 擷取、JPEG encode 並 fanout heartbeat，source 標記為 `GDI idle heartbeat`，不重用舊 frame 或偽造 timestamp。Operator broker status 增加 `idleGdiHeartbeatFrames`，FrameObserver 每秒 status 顯示 `idleHeartbeat`，區分 probe 次數、變更畫面和靜止心跳。Operator Release 命令 `dotnet build .\toolkit-evolution\desktop-app-toolkit\multi_ai_operator\MultiAiOperator.csproj -c Release` 成功，0 warnings/errors，DLL SHA256 `06333F79C5E44A0313782FBDC2BF1A3225C9A788DF66AAB25A5EAF577F1D221B`；Observer Release 命令 `dotnet build .\toolkit-evolution\desktop-app-toolkit\multi_ai_operator\frame_observer\FrameObserver.csproj -c Release` 成功，0 warnings/errors，DLL SHA256 `821F5AE0A2304832DCAFEE0F8249E7C27B3C7ECCDD4738C9515CAC4599E23982`。現行 operator PID38576 仍是舊 installed runtime；本次 AI-02 靜止畫面 live run只證明舊程序約10秒送出初始 frame後停止，沒有驗證新 heartbeat。新增約1 FPS靜止畫面 GDI/JPEG/fanout負載、實際 freshness 與 OCR/model latency 都待新 binary live 驗證。

## Freefall 原始碼觀察

2026-12-21 FrameObserver 的 fusion console 輸出節流修正：啟用 UIA fusion 時，`perception_fusion` 改為每次 OCR worker 完成即輸出，不再被每秒一次的輸出閘限制；純 OCR 顯示仍維持原節流。Release build 命令 `dotnet build .\toolkit-evolution\desktop-app-toolkit\multi_ai_operator\frame_observer\FrameObserver.csproj -c Release` 成功，0 warnings/errors，FrameObserver.dll SHA256 `DE912B1C4BF3EAC6463BBDE37B3BA2FD23F5F9B1ED0A162ABC83A2A8550FBF19`。這應使融合結果跟隨 OCR worker 吞吐量，但之前約 6–7 次/秒是另一輪 live 觀察，這次修改未部署或 live 驗證；辨識準確度、融合候選安全性和 end-to-end latency 沒有新證據。

其後以 repo Release binary 用 AI-02 對既有 AIWCAD PID30596/HWND `0x3FF1184` 唯讀連線約10秒：ready；UIA 44份、各160 nodes、`truncated=false`，round-trip 約95–124ms；frame sequence64874 一張、ACK1。該 frame OCR age 約846ms，超過 `--ocr-max-age-ms=500`，被正確抑制；沒有新 `perception_fusion` 輸出，故仍未能 live 驗證前述節流改動。AI-02 正常停止，既有 AI-01、operator PID38576、AIWCAD PID30596 未停止或重啟；沒有送 action。舊 operator 在此靜止畫面約10秒只送初始 frame，observer 新版輸出頻率與辨識準確度仍無結論。

- README 將 Freefall 描述為可接多家模型的語音／螢幕 agent；版本 0.3.0（2026-12-17）列出 macOS、Windows、Linux，但 Windows/Linux 標為 preview。
- 2026-12-21 重新查詢 upstream `origin/HEAD` 仍為 `67d375713405aab12cea4bc5eadab121d822af71`，與唯讀 checkout 相同；根目錄 `LICENSE` 為 MIT。當前 README 另描述 fast decision model 處理短判斷、planner 每完成一行即排程執行、Live mode（preview）約在交談時每秒提供一張畫面，並提供 `freefall replay` 六段行動時鐘及 `freefall bench` capture/provider latency。這些是 upstream README 的功能說明；不能外推成 Windows preview 的實機證據或跨平台相同效能。
- Windows client 位於 `clients/windows`，是 Rust CLI client，與 `clients/core` 共用協定／執行核心。`clients/windows/README.md` 記錄 Windows 擷取使用 Windows.Graphics.Capture、D3D11 staging readback、WIC JPEG；全螢幕預設只選一台顯示器，長邊縮到 1920。這是原始碼文件的實作描述，本文沒有在此主機執行 Freefall 來驗證實機表現。
- Windows Private mode 綁定目標程序 PID 與啟動時間，僅擷取該 app 的頂層視窗並以黑底合成；目標視窗失效或擷取失敗時不改送整個桌面。README 記載 UIA 讀取、密碼欄位遮蔽與目標視窗驗證。
- Windows 背景模式使用 UIA patterns 或發送到目標視窗的訊息，不移動系統游標。Windows Drive mode 目前因尚無 consent UI 而拒絕執行；不可把它誤報成 Windows 上已有完整 SkyDive 式游標控制。
- 協定包含 `media.frame.meta` 的 sequence、尺寸、display、timestamp／captured time；README 把畫面描述為 change-gated。檢視時 upstream `main` HEAD 為 `67d375713405aab12cea4bc5eadab121d822af71`；`clients/windows/src/win/capture.rs` 的 `Stream::latest` 會排空 frame pool、保留最新影格。程式註明 Windows 只在畫面變更時送 frame：首張最多等 2 秒，取到後快取最近的 BGRA 畫面，未變更時重用快取，不會將靜態畫面當成擷取失敗。畫面／動作時間拆為 observation、transport、inference、dispatch、app response、feedback clocks。
- 公開協定列出的原生繪圖 overlay（文字、箭頭、圓形等）在 macOS client 實作；Windows 和 Linux 的 draw 明確標為 TODO。Freefall 本身的游標/overlay 與 SkyDive 的游標外觀不能視為一樣。
- Freefall 將 planner、快速 decision model、安全閘、executor 分層。Windows 的 `WH_KEYBOARD_LL` / `WH_MOUSE_LL` 用來觀察真人接管；ESC 連按兩次停止，執行中可中止後續批次並釋放按住的鍵。這些是 Windows client 源碼與 README 的記錄。

## 對目前通用工具的對照

目前 `multi_ai_operator` 已有：loopback WebSocket actor 認證、持續桌面影格傳輸、單一擷取後 fan-out、忙碌時略過舊影格、序號、capture/encode/送達及 frame-ready wait 局部時間、FIFO 真實輸入仲裁、UIA PID/HWND/path/name 驗證，以及各 actor 的彩色游標。單顯示器且 WGC 可用時使用 `Direct3D11CaptureFramePool`/D3D11；`FrameArrived` 事件喚醒 broker，容量 1 的 drop-oldest channel 合併通知，取 frame 時 drain 並保留最新影格。多顯示器或 WGC 初始化失敗仍回退 GDI `CopyFromScreen` + JPEG quality 72，GDI 分支仍以 33 ms timer 驅動。最新 source 將 WGC 2 秒 watchdog 限定在第一張成功影格之前；首張成功後靜止期間持續等待事件，不因沒有新 frame event 降級 GDI，擷取/readback 例外仍 fallback。此調整符合 Freefall `Stream::latest` 對靜態畫面的處理方向，但本機沒有定時重送快取 frame；改動尚待 Release build 與 live 驗證，operator PID 20048 仍載入舊 binary，不能據此宣稱 runtime 或效能已改善。尚未接模型即時多模態端點，也沒有 Freefall 的 per-app 私有擷取或風險決策。真人 hook + FIFO 事件邊界取消及每 actor resume 閘已在 source 實作：每個真人接管 episode 首次輸入時通知 actor、拒絕該 actor 後續 actions，直到其回報最近已送達且擷取晚於該 episode 最後一次真人輸入的 frame sequence/generation 後 resume；broker 核對新鮮度，但不證明模型辨識正確。已開始的同步 UIA 呼叫不能中途取消；resume 依賴 actor client 遵守協定，尚未 live 驗證；Freefall 式快速停止優先佇列與逐段 action clocks 仍缺。

SkyDive 對照應優先採用「動作執行時保持新鮮畫面、語音與畫面事件可隨時改變下一步、真人可立即接管」。Freefall 提供可研究的 Windows API 與分層方式；不可直接照搬其 Windows preview 限制，也不可將未驗證的模型/API 接線宣稱為即時 AI。

## 下一步實作順序

1. 對目前單顯示器 WGC 路徑做真實 frame delivery 觀察；補多顯示器 WGC，保留共享影格來源、每 actor 最新影格優先和虛擬桌面座標，記錄 capture 到 actor 收到 frame 的完整時序。
2. 研究 OpenAI Realtime 的 input_image＋音訊＋function calling 接線，但先做明確 opt-in、外送資料說明和 stop；不可把逐張圖片輸入稱為 SkyDive video parity。取得 API/使用者授權後再做實際模型互動和延遲量測。
3. 另設 per-app capture scope：以 PID + process creation time 鎖定 app；目標失效時停止送影格，不能靜默退回全桌面。保留目前完整桌面模式並顯示共享範圍。
4. 增加真人輸入觀察與搶占；實際 Windows 輸入仍由一個仲裁器串行提交。先保證 Stop、搶占及釋放按鍵不被一般動作排隊延後。
5. Windows 版補可見的操作 overlay／角色狀態，依可直接觀察的 SkyDive 畫面檢視視覺差異；不臆測未公開游標細節。

本次只做原始碼審查與記錄，沒有執行測試或 Freefall client。下一個程式碼垂直切片是 Windows.Graphics.Capture 實作和真實畫面串流觀察；完成後才可報告實機能力。

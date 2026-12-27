---
name: desktop-app-toolkit
description: 跨應用通用桌面開發工具包與技術累積庫 — 涵蓋私人倉庫背景靜默自動更新、繁體中文 WiX v5 品牌安裝程式封裝與 BMP 生成、以及既有 Windows 桌面軟體 (CUIX/BAML/Win32) 介面解析與像素級比對工具。每次任務用到新技術時皆須將通用腳本與模式沉澱回此工具包。
---

# 通用桌面應用技術工具包 (`desktop-app-toolkit`)

## SkyDive／Freefall 多 AI 操作現況

使用者最新決策：Windows 原生游標已隱藏；工具 actor overlay 是唯一預期顯示的操作游標。原生游標 17 個角色曾改指向透明 CUR，SPI_SETCURSORS 曾回報成功，實拍曾確認原生游標消失；沒有 actor session 時 toolkit 游標不會出現。游標外觀應以目前 overlay source 和使用者最後提供的圖樣為準，未完成當前版本實機視覺驗收前不要宣稱樣式正確。

`multi_ai_operator` 以單一 Windows 輸入 executor 和多個 actor WebSocket session 提供虛擬角色游標、桌面 frame fanout 與 UIA snapshot。Windows 實際輸入仍是共享單一 OS input stream；虛擬游標不等於獨立硬體滑鼠。FrameObserver 以容量 1 的 DropOldest frame queue 丟棄過時待處理畫面，並每秒獨立輸出 FPS、capture age、編碼階段耗時、ACK 狀態與 actor cursorSampleToBrokerUs/cursorSampleCount（舊 operator 缺欄顯示 n/a）；若 operator stream 關閉且 channel drain 完成，observer 會記錄並退出，避免在已斷線時對完成的 channel 讀取造成忙等；此斷線修正只有 source/Release build 證據，未替換目前 PID 1184。FPS=0 表示觀察窗沒有收到新 frame。operator current source 在 WGC 閒置 250ms 後用 GDI 複製畫面並做 SHA-256 變更比對；內容變更立即編碼及 fanout，靜止時約每秒重新擷取並送出一張帶新 timestamp 的 `GDI idle heartbeat`。像素 buffer 與前次 SHA-256 摘要 buffer 重用。broker status 含 `idleGdiProbeCount`、`idleGdiProbeCopyTotalUs`、`idleGdiProbeChangedFrames` 與 `idleGdiHeartbeatFrames`，FrameObserver source 會輸出這些欄位，舊 operator 缺欄時顯示 `n/a`；舊 operator 的 `n/a` 行為及靜止畫面只送初始 frame 已由 AI-02 真實唯讀連線確認。Heartbeat 和新增 counter 目前只有 source/Release build 證據，未在執行 operator 載入驗證；靜止時約1 FPS額外 GDI/JPEG/fanout 成本待量測。idle GDI probe 的 `encodedBytesReadUs` 量測 JPEG `ToArray()` byte copy，不再回傳常數0。operator source 提供 actor `{"type":"stop"}` generation；收到 stop 後會提高該 actor generation 並直接排空該 actor bounded queue，將尚未開始的批次標記取消，避免 executor 逐批清理；`FrameProtocolClient.RequestStopAsync` 送出請求，`ParseStopAcknowledgement` 解析 broker 回覆。action watcher 不阻塞同一 actor 的 receive loop，executor 在事件邊界取消已取出的未提交工作；同步 UIA／OS input 已進入的呼叫仍可能完成，client 尚無 Esc double-tap binding。新 queue-drain stop 行為 Release build 成功，live 負載尚未驗證。先前 AI-03 12 次虛擬 cursor 更新未觸發新 frame 的證據對應舊執行版本。Freefall upstream README 的 fast decision/planner 逐行排程、Live preview 和六段行動時鐘仍是本機缺口，不把 README 的 Windows preview 功能描述當成本機實測。參見 `references/freefall-skydive-reference-review-2026-12-21.md` 和 `docs/skydive-freefall-capability-matrix-2026-12-21.md`。2026-12-21 新增 `desktopAccess` ready/status 來源欄位，回報互動桌面範圍、session、token integrity/elevation、管理員群組成員資格、monitor 數與 virtual bounds，並明列 `SendInput`、UIPI same-or-lower-integrity、secure desktop 不可訪問；repo/installed Release build 都成功且0 warnings/errors，未部署到執行 operator，沒有 live session 證據。任何 build 或局部 live 測量都不能宣稱 SkyDive parity、完整辨識、多 AI 排程無縫或近零延遲。

CodexSessionAgent 以本機 Codex app-server 與 ChatGPT 登入工作階段運作，不需 OPENAI_API_KEY；需明確 `--task`，只有加 `--allow-actions` 才會送 move/click/key。預設每分鐘最多 60 個新模型回合（約每秒一次啟動上限）；可用 `--max-turns-per-minute 1..60` 調低。每回合開始以 `localImage` 提交 frame，模型仍在處理時最多再 drain 容量 1 queue 並以單一 in-flight `turn/steer` 持續補送最新且未過時的 `localImage`，後續動作新鮮度以成功 steer 的 frame 為準；收到同機 QPC ticks/frequency 時，以單調 Stopwatch 計算 frame age；QPC 欄位部分缺失、頻率不同、ticks 無效或位於未來時 fail-closed。只有兩個 QPC 欄位都不存在的 legacy frame 才回退 UTC age；缺少／未來 UTC timestamp 或超齡 frame 仍 fail-closed，不能觸發桌面動作。真人接管時先停止 operator action batch，再以 app-server `turn/interrupt` 取消在途模型 turn；新世代真人輸入會中止既有 resume 等待。這不是 continuous video，steer 可能增加服務用量，且仍有端到端模型往返延遲。它建立獨立 Codex thread，不是目前聊天 thread。已有唯讀 AI-02 真實桌面 session 驗證 `turn/start` + 一次 `turn/steer`：steer accepted，turn completed，modelMs=11224，action=none；未送桌面輸入。Codex strict output schema 改用受支援的 `anyOf`/enum，失敗 turn 也遵守 max-turn rate limit。尚無 action-enabled live 驗證；模型往返仍約 11.2 秒，非近零延遲。

登入後游標路徑：`codex_session_agent --cursor-mirror --actor AI-01` 不啟動模型或 desktop action，每 8 ms 輪詢 Windows 指標，位置變更時經 loopback actor 更新 toolkit cursor；operator 的 WH_MOUSE_LL hook 也將非注入真人滑鼠座標直接更新到獨立 YOU overlay state，而 activity=false 的被動鏡像座標映射到同一 YOU state，不移動 AI actor 游標；此直接 hook 路徑只有 source/Release build 證據，尚未部署或 live 驗證。訊息帶 `activity=false`，並附同機 `sampledAtQpc`／`qpcFrequency`；operator status 的 `cursorSampleToBrokerUs` 是最近一次有效樣本從取樣到 broker 收到 cursor 訊息的單調時鐘耗時，`cursorSampleCount` 是有效樣本數，舊 client／broker 欄位缺失時為 null/0。 cursor mirror 同時監看 operator WebSocket receive task；連線先結束時 agent 會退出，交由 supervisor 重啟，避免滑鼠靜止時斷線長期卡住。cursor mirror 為維持 broker ACK window，現在會將完整 frame 解析後排入容量 1 的 DropOldest queue，送入佇列即 ACK，讓獨立本機 Windows OCR worker 只處理最新畫面、最高約 4 Hz；只在記憶體辨識，不呼叫模型/API、不輸出或保存辨識文字、不送桌面操作。Windows OCR 語言來自目前使用者 profile；recognizer 不可用時游標鏡像仍運作，但不做 OCR。worker 每秒只輸出處理/失敗數、最後 frame sequence、文字字數、OCR 耗時與 capture age。這是本機文字觀察，不等於語義理解、模型規劃、桌面操作或端到端延遲；新 source 尚未在目前執行中的 operator live 驗證。operator 不將使用者指標移動算成 AI 活動，避免單純使用滑鼠時顯示 actor 操作標籤／四邊框。`codex_session_agent/start_desktop_session.ps1` 作為登入 supervisor，從 `%LOCALAPPDATA%/DesktopAppToolkit/multi-ai-operator-handoff` 啟動 operator（若目前沒有 operator），每 25 ms 探測 `127.0.0.1:47219`（最多約 30 秒），再從獨立的 `multi-ai-cursor-handoff` deployment 啟動 AI-01 cursor mirror；agent 結束後以 100 ms 間隔重啟，listener timeout 或迴圈錯誤也以 500 ms 間隔重試。`session-startup.log` 記錄 supervisor/operator/agent PID、listener 等待毫秒、operator 成功送出 WebSocket ready 後記錄 `actor_ready AI-01`；supervisor 只以此事件確認 ready、agent 結束碼與迴圈例外類別/訊息；supervisor 先檢查同 deployment 的既有 agent，避免例外重試時重複啟動。agent stdout/stderr 另存唯一 GUID 名稱的 cursor-agent log；ready 輪詢不讀取仍由 agent 寫入的 stdout 檔。ready 表示 actor WebSocket 認證及 operator ready handshake 完成，不證明螢幕像素可見或滑鼠位置正確。HKCU Run 的 `DesktopToolkitCursorMirror` 直接啟動 supervisor；listener-ready log 每 10 ms 檢查一次、最多約 5 秒；舊 467 ms log 是 operator 在 ready handshake 前記錄連線事件的時間，不能作為 ready 延遲；新 `actor_ready` 尚無 live 測量。operator PID 58856 與 agent PID 53372 仍是舊版；新路徑待下一個 supervisor process 使用。只在互動使用者登入後可用，無法覆蓋 Winlogon/UAC secure desktop；8 ms 是本機輪詢間隔，不是零延遲或端到端 latency。

本次 actor session handoff source/build 證據：operator 允許帶有效 token 的 `replaceExisting=true` 連線取代同 actor 的被動 session，且舊 session 尚未送過任何桌面 actions；新 session 安裝後才回 ready 並正常關閉舊 socket。新 session ready 失敗時會回復仍開啟的舊 session，舊 handler 的 finally 不會清除新 session。舊 session 的 cursor 共用狀態修改、action enqueue、stop queue drain 與 resume generation 更新都在 `_stateLock` 內再次確認 session reference；被拒絕的舊訊息或 queue-full action 不會改 actor 位置／活動時間，也不能停止新 session 的 queue。CodexSessionAgent 只允許 `--cursor-mirror --replace-existing` 組合，登入 supervisor 已指向隔離部署目錄 `%LOCALAPPDATA%/DesktopAppToolkit/multi-ai-operator-handoff` 與 `multi-ai-cursor-handoff`。目前 operator PID 58856 和 cursor agent PID 53372 仍載入舊版本，未重啟、未做 live handoff；程式/build 證據不代表交接已在桌面生效。Windows Startup 仍是互動登入後執行，不能保證開機前、登入畫面或零延遲；工具游標未連線時，Windows 原生游標設定目前又是隱藏狀態，仍須保留可恢復基本指標的部署/故障處理方案。

本 Skill 為跨專案通用的全生命週期桌面工程與逆向工具庫，融合五大實戰體系精華：**Windows 零差異實機對標**、**REA 7.1.0 逆向證據管線**、**100x 工程打磨與變異閘門**、**craft-anything 純 Rust 分層與無頭等價架構**，以及 **防禦性安全審計與自動化靜默發佈**。

## 本專案的證據與操作硬性規則

- AIWCAD／AutoCAD 復刻工作**不得執行測試**：不執行 self-test、單元／整合／回歸測試、合成 fixture、假視窗、合成 PE、探針程式或為了湊覆蓋率而自動掃點控制項。工具文件中列出的這些入口僅作為既有能力索引，本專案不得呼叫。
- 只用真實 AutoCAD 來源、真實解包資料、真實 Rust 產品建置，以及原版和候選版的實際應用視窗／文件／操作來取得證據。需要檢查互動時，記錄實際觸發的操作、前後狀態與可重現結果；不得以測試替身或命令矩陣代替。
- 靜態盤點、來源雜湊、資源 ID 對帳、只讀 UIA／視窗幾何讀取、真實產品編譯與啟動不屬於合成測試；但各自只能支持其直接觀測範圍。編譯成功不證明語義或畫面等價，未操作的功能必須標為未查證，不能推估通過。
- 對自繪 UI 必須分開記錄「作業系統原生 UIA/AccessKit 樹」與「應用程式內部觀察到的互動控制項」。Canvas 自繪控件可能不會進入原生可存取性樹；兩者節點數或標籤數不同只能證明觀測介面不同，不能單獨證明畫面控制項缺失或不可操作。報告需保留來源、視窗/文件狀態、擷取方法及各來源計數，並以實際使用者操作確認功能行為。
- 若既有工具指令與本規則衝突，以本規則為準；修改工具包時同步標示哪些命令是純靜態盤點、哪些會執行測試或操作 UI，防止誤用。

```
[1. Magic-Byte 智慧識別與自動調度 (smart_unpack.py -> REA 7.1 / JADX / Unity)]
       │  自動偵測真實檔案格式 + 本機工具鏈 -> 靜態優先證據收集
       ▼
[2. 純 Rust L0-L6 分層建置 (craft-anything + ADR 0003 Zero-Skeleton)]
       │  audit_rust_architecture.py + audit_cuix_icons.py
       ▼
[3. 像素差異 × UIA × 原始碼自動定位 (parity_doctor.py + 100x Polish Loop)]
       │  capture_win.py -> vision_diff.py -> parity_doctor.py (直接指出錯哪顆按鈕與哪行碼)
       ▼
[4. 一鍵式發佈總閘門與靜默打包 (evolve_gate.py -> WiX v5 + 雙私庫更新)]
          evolve_gate.py (架構+防洩+1px變異測試) -> generate_wix_bmps.py -> MSI /qn
```

> **技術包累積原則**：往後每當實戰中用到一項新的通用技術，完成驗證後皆應將其抽離成與特定專案無關的通用腳本放入 `scripts/`，並在本 `SKILL.md` 補上條目與呼叫方式。

---

## 統一總司令入口 (`toolkit.py`)
所有進化引擎已收斂至單一入口 `scripts/toolkit.py`：
```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py --help
python <TOOLKIT_DIR>\scripts\toolkit.py probe
python <TOOLKIT_DIR>\scripts\toolkit.py coverage --source "<APP_ROOT>" --output "<UNPACKED_ROOT>" --report "C:\Temp\autocad2027-coverage.json" --sha256
python <TOOLKIT_DIR>\scripts\toolkit.py manifest-reconcile --left "baseline-map.json" --right "update-map.json" --path-prefix "VFS/" --right-filter "package_archive=x64/acadshared/acadshared.adix" --out "C:\Temp\package-reconcile.json"
python <TOOLKIT_DIR>\scripts\toolkit.py pe-rsrc --pe "path\to\res.dll"
python <TOOLKIT_DIR>\scripts\toolkit.py odis-fetch --manifest "C:\Autodesk\WI\...\pkg.example.xml" --base-url "https://dds.autodesk.com/" --output "<UNPACKED_ROOT>\source_odis_manifest_payloads_YYYYMMDD" --report "<UNPACKED_ROOT>\source_odis_manifest_payloads_YYYYMMDD\fetch.json"
python <TOOLKIT_DIR>\scripts\toolkit.py duel --ref-pid <AutoCAD-PID> --dut-pid <candidate-PID> --ref-hwnd <AutoCAD-HWND> --dut-hwnd <candidate-HWND> --activate-windows --capture-method screen --out "C:\Temp\duel" --src "D:\your-project" --with-uia --stable-check 2 --area frame
python <TOOLKIT_DIR>\scripts\toolkit.py live-windows --ProcessName aiwcad --Out "work\aiwcad-windows.json" --RequireSingle
python <TOOLKIT_DIR>\scripts\toolkit.py uia-action --ProcessId <PID> --Hwnd <HWND> --Path "0.5.4" --ExpectedName "3D 物件鎖點" --Action Invoke
python <TOOLKIT_DIR>\scripts\toolkit.py multi-ai-operator
python <TOOLKIT_DIR>\scripts\toolkit.py evolve --root "D:\your-project" --rounds 2
python ...\toolkit.py strict-audit checklist --out "C:\Temp\parity\checklist.json" --app "MyApp"
python ...\toolkit.py strict-audit audit --checklist "C:\Temp\parity\checklist.json" --manifest "...\full_compile_manifest.json" --out "C:\Temp\parity\strict_report.json"
python ...\toolkit.py recognize compare --ref ref.png --actual dut.png --out-dir "C:\Temp\parity\recog"
python ...\toolkit.py recognize offset --ref ref.png --actual dut.png
python ...\toolkit.py parity-gate uia-compare --ref ref-uia.json --actual dut-uia.json --out uia_diff.json
# 以下為純靜態深度解包與缺口稽核進化子命令（不執行測試套件或目標應用程式）：
python ...\toolkit.py deep-gap-audit --coverage-report "<coverage.json>" --audit-json "<audit.json>" --out-json "<gap.json>" --out-md "<gap.md>"
python ...\toolkit.py native-batch-export --batch-manifest "<worker.manifest.json>" --out "<route_run.json>" --statuses complete,partial --workers 12
python ...\toolkit.py native-decompile-parallel --coverage-report "<coverage.json>" --output-root "<out>" --project-root "<proj>" --manifest "<m.json>" --ghidra-install "<ghidra>" --workers 3 --order smallest-first --max-source-bytes 52428800
python ...\toolkit.py cuix-extract --coverage-report "<coverage.json>" --output-root "<out>" --manifest "<route_run.json>"
python ...\toolkit.py acb-batch --coverage-report "<coverage.json>" --output-root "<out>" --manifest "<route_run.json>"
python ...\toolkit.py baml-batch --ilspy-manifest "<ilspy_run.json>" --output-root "<out>" --manifest "<baml_manifest.json>"
python ...\toolkit.py mnr-extract --input-dir "<dir_with_mnr>" --output-dir "<png_out>" --manifest "<mnr_manifest.json>"
python ...\toolkit.py pkg-node-extract --binary "<pkg_node.exe>" --output-dir "<vfs_out>" --manifest "<pkg_manifest.json>"
python ...\toolkit.py ies-extract --source-dir "<ies_dir>" --output-dir "<ies_out>" --manifest "<ies_manifest.json>"
python ...\toolkit.py dx-shader-extract --coverage-report "<coverage.json>" --output-root "<out>" --manifest "<route_run.json>"
python ...\toolkit.py vlisp-extract --coverage-report "<coverage.json>" --extensions ".vlx,.fas,.fsl" --output-root "<out>" --manifest "<route_run.json>"
python ...\toolkit.py dwg-extract --coverage-report "<coverage.json>" --output-root "<out>" --manifest "<route_run.json>"
python ...\toolkit.py pak-extract --coverage-report "<coverage.json>" --output-root "<out>" --manifest "<route_run.json>"
python ...\toolkit.py xls-extract --coverage-report "<coverage.json>" --output-root "<out>" --manifest "<route_run.json>"
python ...\toolkit.py xor-mapfile-decode --coverage-report "<coverage.json>" --output-root "<out>" --manifest "<route_run.json>"
python ...\toolkit.py source-asset-index --coverage-report "<coverage.json>" --output-root "<out>" --manifest "<route_run.json>"
python ...\toolkit.py csmap-csd-extract --input-dir "<geospatial_dir>" --output-dir "<out>" --manifest "<csd_manifest.json>"
python ...\toolkit.py asar-extract --input-dir "<electron_dir>" --output-dir "<out>" --manifest "<asar_manifest.json>"
python ...\toolkit.py lmdb-extract --input "<data.mdb>" --output "<lmdb_dump.json>"
python ...\toolkit.py deflate-dat-extract --input "<uninstall.dat>" --output-dir "<out>" --manifest "<dat_manifest.json>"
python ...\toolkit.py native-decompile-large --binary "<big.dll>" --source-root "<src>" --output-root "<out>" --project-dir "<proj>" --project-name "<name>" --manifest "<route_run.json>" --max-memory 14G --threads 6
python ...\toolkit.py native-decompile-recover --route-manifest "<ghidra_run.json>" --project-search-root "<proj_root>" --fallback-project-root "<fb_proj>" --output-root "<out>" --manifest "<rec_run.json>" --workers 2
python ...\toolkit.py native-decompile-queue --queue-json "<external_native_queue.json>" --output-root "<out>" --project-root "<proj>" --manifest "<ext_ghidra.json>" --ghidra-install "<ghidra>" --workers 2 --threads 2 --max-memory 4G
python ...\toolkit.py external-unpack --baseline-json "<audit.json>" --root "Label=C:\Path" --output-root "<out>" --manifest "<ext_manifest.json>"
python ...\toolkit.py unpack-to-rust --unpacked-root "<unpacked_root>" --source-root "<app_root>" --output-workspace "<rust_workspace>" --manifest "<rust_manifest.json>" --cargo-check
python ...\toolkit.py command-spec-extract --unpacked-root "<unpacked_root>" --source-root "<app_root>" --target-rust-root "<target_rust_repo>" --output-report "<cmd_gap.json>" --emit-rust "<out.rs>"
python ...\toolkit.py command-codegen --parity-json "<cmd_gap.json>" --output-rs "<generated_commands.rs>"
python ...\toolkit.py ui-spec-to-egui --unpacked-root "<unpacked_root>" --source-root "<app_root>" --output-ir "<ui_ir.json>" --emit-egui-rs "<ui_specs.rs>"
python ...\toolkit.py egui-dialog-codegen --ui-ir "<ui_ir.json>" --output-rs "<generated_dialogs.rs>" [--with-egui-adapter] [--emit-egui-window-rs "<bridge.rs>" [--styled-control-prefix "<crate::win32_dlg::>"]]
python ...\toolkit.py cuix-icon-map --cuix-dir "<cuix_unpacked_dir>" --dark-icon-dir "<dark_icons>" --light-icon-dir "<light_icons>" --output-json "<cuix_icon_map.json>" --emit-rust "<generated_cuix_icons.rs>"
python ...\toolkit.py cuix-ribbon-codegen --cuix-dir "<cuix_unpacked_dir>" --icon-map-json "<cuix_icon_map.json>" --output-json "<ribbon_tree.json>" --emit-rust "<generated_ribbon_tree.rs>"
python ...\toolkit.py icon-atlas-packager --cuix-map-json "<cuix_icon_map.json>" --dark-icon-dir "<dark_icons>" --light-icon-dir "<light_icons>" --out-icons-dir "<out_png_dir>" --output-manifest "<icon_atlas.json>" --emit-rust "<parity_icon_atlas.rs>"
python ...\toolkit.py icon-parity-sync --target-icons-dir "<target_icons_dir>" --unpacked-icons-dir "<unpacked_icons_dir>" --source-dirs "<ui_src_dir>" --sync-missing --fallback-opposite-theme --report "<icon_parity_audit.json>"
python ...\toolkit.py stub-closure-auditor --source-dir "<engine_src_dir>" [--emit-action-plan --baseline "<prev_stubs.json>" --fail-on-regression] --output-report "<stub_baseline.json>" # exits 2 if --baseline is missing/malformed or --fail-on-regression lacks --baseline; exits 1 on stub regression
python ...\toolkit.py dialog-binding-auditor --source-dir "<ui_options_dir>" [--include-controls --emit-action-plan --baseline "<prev_report.json>" --fail-on-regression] --output-report "<ui_dead_buttons.json>" # exits 2 if --baseline is missing/malformed or --fail-on-regression lacks --baseline; exits 1 on unwired button/control regression
# Control style audit (opt-in): add `--audit-control-style [--styled-prefix "win32_dlg::" --exclude-style-files "win32_dlg.rs" --only-styled-files --fail-on-legacy-controls]` (`--only-styled-files` skips files that never use the styled prefix, e.g. dark side panels; reports `skipped_non_styled_files`) to report `control_style_consistency` (legacy ui.checkbox/radio calls vs styled wrapper calls, per file); exits 2 on legacy_count>0 with --fail-on-legacy-controls
python ...\toolkit.py sysvar-parity-auditor --source-dir "<sysvars_rs>" "<table_rs>" --catalog "<catalog_rs_or_json>" --options-dir "<ui_options_dir>" [--strict-tables --behavior-scan-dirs "<engine_src>" "<ui_src>" --emit-action-plan --baseline "<prev_sysvar.json>" --fail-on-regression] --output-report "<sysvar_parity.json>" # behavior_candidate_* is a static upper bound; exits 2 on invalid/missing baseline; exits 1 on regression
python ...\toolkit.py real-corpus-verifier --corpus-dir "<real_orig_samples_dir>" --extensions .dwg .dwt .dxf --inspect-cmd "<cli_exe> info {file}" [--baseline "<prev_corpus.json>" --fail-on-regression] --output-report "<corpus_report.json>" # exits 2 if --baseline is missing/malformed/inconsistent or --fail-on-regression lacks --baseline; exits 1 on per-file regression (newly drifted/failed/worse/missing) or drift-key increase
python ...\toolkit.py alias-parity-auditor --alias-file "<acad.pgp>" --cli-cmd "<cli_exe> commands" [--emit-action-plan --baseline "<prev_alias.json>" --fail-on-regression] --output-report "<alias_parity.json>" # exits 2 on missing/invalid baseline; exits 1 on resolved drop or near-miss increase
python ...\toolkit.py parity-dashboard --app-name "AIWCAD vs AutoCAD 2027" --corpus-report "<corpus.json>" --alias-report "<alias.json>" --sysvar-report "<sysvar.json>" [--fail-on-regression] --output-md "<dashboard.md>" # exits 1 when any input report carries regressions
python ...\toolkit.py pe-rsrc-dialog-batch --source-root "<app_root>" --output-root "<fresh_pe_rsrc_dir>" --manifest "<pe_dialog_batch.json>" --workers 8
python ...\toolkit.py binary-asset-rust --source-root "<app_root>" --output-report "<bin_assets.json>" --emit-rust "<generated_binary_assets.rs>"
python ...\toolkit.py asset-i18n-sync --unpacked-root "<unpacked_root>" --target-tsv-dir "<target_i18n_dir>" --locale "zh_tw" --output-report "<i18n_audit.json>" --emit-rust "<i18n_glossary.rs>"
python ...\toolkit.py format-codec-bridge --specimen-root "<app_root>" --output-report "<fmt_audit.json>" --emit-rust "<format_registry.rs>"
python ...\toolkit.py shader-to-wgsl --shader-root "<shaders_dir>" --output-ir "<shader_wgsl_ir.json>" --emit-rust "<generated_shaders_wgsl.rs>"
python ...\toolkit.py dwg-entity-codegen --managed-ir-rs "<managed_ir.rs>" --output-ir "<entity_schema_ir.json>" --emit-rust "<generated_entity_schema.rs>"
python ...\toolkit.py algo-behavior-lifter --code-ir-src-dir "<code_ir_src>" --output-report "<algo_specs.json>" --emit-rust "<subsystem_specs.rs>"
python ...\toolkit.py rust-parity-injector --target-workspace "<target_rust_repo>" --bridge-crate "<bridge_crate>" --output-plan "<inject_plan.json>" --verify-clippy
python ...\toolkit.py parity-oracle-verifier --reports-dir "<reports_dir>" --workspace-manifest "<rust_manifest.json>" --output-scorecard "<scorecard.json>" --emit-rust "<parity_scorecard.rs>"
python ...\toolkit.py parity-pipeline --unpacked-root "<unpacked_root>" --source-root "<app_root>" --target-workspace "<target_rust_repo>" --bridge-crate "<bridge_crate>" --reports-dir "<reports_dir>"
python ...\toolkit.py portability-audit --root "<TOOLKIT_DIR>" --scripts-only --fail-on-hardcoded
python ...\toolkit.py recognize widget-align --ref "<ref.png>" --actual "<actual.png>" --annotated "<diff.png>" --out "<align.json>"
python ...\toolkit.py recognize layout-grid --image "<screen.png>" --out "<grid.json>"
python ...\toolkit.py recognize batch-compare --ref-dir "<ref_dir>" --actual-dir "<actual_dir>" --out "<batch.json>"
```

### 多 AI 同桌面操作與獨立彩色游標

FrameObserver status 輸出會解析 broker 的 `currentInputActor`、`currentInputSequence`、`currentInputElapsedUs` 與全域 queue depth；每 actor queue depth/capacity 從對應 actor row 顯示。舊 operator 缺少新增欄位時保留 `n/a`，不推斷有 active batch。

FrameObserver 的單一 receive pump 重用一個 64 KiB WebSocket scratch buffer，避免每收到一個 frame message 就重新配置 64 KiB 陣列；各完整訊息仍分別保留供 frame/control queue 消費。此項只減少接收 buffer 配置，沒有真實 stream 的 GC 或 latency 前後數據。

2026-12-21 frame telemetry 增量：ready 與每張 frame header 宣告 `protocolVersion=2` 及能力集；observer 比對版本，legacy 缺版本顯示 unknown。frame header 帶 `captureTimestampQpcTicks`／`captureTimestampFrequency`、`screenCopyUs`、`jpegEncodeUs`、`encodedBytesReadUs`；舊 `screenCopyMs`／`jpegEncodeMs` 保留。支援的 actor 可回 `{"type":"frame_ack","sequence":N}`，status 的 `lastFrameCaptureToAckUs` 是 capture-to-ACK 往返時間，不是單程 latency；`pendingFrameAckCount`／`frameAckWindowCapacity` 顯示未回 ACK 數與 32-frame 保留上限。只讀觀測器可用 `dotnet run -c Release --project multi_ai_operator/frame_observer/FrameObserver.csproj -- AI-01`；它讀取本機 actor token、不輸出秘密、不送桌面操作，依 operator ready capability 才 ACK；連線 ready 後立即查詢一次 status，之後按 frame 回報每秒 status。需要連續讀指定視窗的 UIA snapshot 時，可加 `--uia-pid=PID --uia-hwnd=HWND`，選用 `--uia-max-nodes=1..512`、`--uia-refresh-ms=100..5000`（預設250ms）；FrameObserver 以獨立 timer 輪詢，不依賴新 frame，最多保留一筆 in-flight request，輸出每筆 request round-trip，逾時2秒才重試；這是唯讀結構擷取，不送 UIA action。receive pump 對 binary frame 使用容量 1 的 drop-oldest queue，處理落後時保留最新待處理 frame，並以 dropped-item callback 在每秒輸出累計 `coalesced` 數；text control message 走獨立 queue 並優先處理。預設 observer 在 envelope parse 後 ACK；capture-to-ACK 不代表 JPEG 解碼、視覺辨識或模型處理完成。以 `dotnet run -c Release --project multi_ai_operator/frame_observer/FrameObserver.csproj -- AI-01 --ocr` 啟用本機 Windows OCR，可加 `--ocr-region=x,y,w,h`（frame 左上為 0,0）讓 BitmapDecoder 先 crop 指定區域，輸出框座標會加回完整 frame 座標；OCR 明細含 frame sequence、capturedUtc、同機 QPC 可用時含 OCR 完成時 capture age，frame header 有 origin 時另輸出 virtual-screen screenX/screenY；legacy 欄位缺失要回報 n/a/null；sequence/time/age 供 consumer 判讀 stale。可加 `--ocr-max-age-ms=N` 啟用 opt-in fail-closed OCR gate：不可比/缺 QPC 標 unknown 並抑制文字；超齡 frame 在 OCR 前略過，OCR 完成後超齡也只輸出 stale metadata；gate 模式每秒更新 frame age metadata，即使辨識文字不變。這只 gate observer 的 OCR 輸出，尚無模型 consumer 或桌面 action gate。依使用者 profile 語言辨識，文字變更且距前次輸出至少一秒時最多輸出 80 個辨識詞與 frame-relative 像素框；每張 frame 都計入 OCR p50/p95/max。辨識文字僅顯示在本機 console，不寫影格檔；無可用 recognizer 時報錯。此能力僅做畫面文字辨識，不涵蓋圖示/視覺關係/意圖，沒有雲端傳輸；OCR 使用容量 1、DropOldest 背景佇列；frame envelope 解析後先 ACK，再排入 OCR，避免同步 OCR 阻塞 ACK。2026-12-21 新 source 對 installed legacy operator PID 25072 約 10 秒唯讀 live stream：profile 語言 zh-Hant-TW，觀察窗 9 processed frames（1.2 FPS）、OCR p50=809333/p95=809832/max=809832 us（n=2）、coalesced=211；舊 operator 無 ACK/QPC。這只證明能處理真實桌面 stream，未核對文字/框的 ground truth；全螢幕 live OCR p50約809ms、1.2FPS；半畫面 ROI p50約222ms、4.5FPS。兩次不是同條件量測，ROI仍慢於約30FPS；legacy operator gate=500ms live 約8秒/27FPS，QPC缺失故218 frame 標 unknown 並抑制文字，OCR 未執行。畫面為Codex桌面，非AIWCAD/AutoCAD目標，準確率及低延遲目標尚未證實。舊 installed operator 可能沒有新欄位，缺值要顯示 `unknown`／`n/a`，不可推定為 ready、false 或 0。2026-12-21 新 source 已同步到 installed project 並以單一 operator live 驗證 protocol v2、ACK、QPC、takeover 欄位與 uia_raw_snapshot；AIWCAD PID 30596 的 UIA snapshot 以 maxNodes=64 回傳 root「AIWCAD」、64 nodes、truncated=true。修正 WinRT interop 後 operator.log 記錄 Windows.Graphics.Capture monitor=single；唯讀 observer 約 10 秒收 490 frames，多個一秒窗約 44–46 FPS，capture-to-receive p50 約 18–26 ms、capture-to-ACK 約 17–37 ms，busy skip=2、coalesced=0。此非同條件 benchmark 或端到端模型 latency；真人 takeover 未 live 觸發，不得宣稱 parity 或 latency 勝過 SkyDive／Freefall。新 source Release build 的 observer 另以真實 operator live 連線立即收到 status：ready、sent=0、skipped=0、ackPending=0/32；約 10 秒沒有 frame。這證明該次 operator 沒有送出 frame，fresh-QPC OCR 尚未實機驗證；不可把先前約 490 frames 的另一時點觀察外推為持續正常。 後續已對真實 AIWCAD PID 30596/HWND `0x3FF1184` 單次請求 `maxNodes=256`，回覆含 capturedUtc、節點狀態與 bounds、`truncated=false`，同連線仍持續 frame/ACK。AIWCAD 實際畫面 ROI `640,300,640,480` 的 Windows OCR fresh-QPC live 亦成功：54 words、未截斷；一段 7 samples OCR elapsed p50=148,742 µs、p95/max=176,414 µs，OCR 完成 frame age 約 165–333 ms，500ms gate fresh pass；但另見 `3DOSMODE` 被辨成 `3D0sM00`，約 6–7 OCR/s 且在約45 FPS feed 下 coalesced=947，沒有準確率 ground truth，故不宣稱辨識準確或每影格即時。這些 live 證據驗證 observer 可在同一連線做 OCR/UIA 空間候選融合，但沒有語義真值、planner 或桌面 action gate。 FrameObserver source now also emits read-only OCR/UIA spatial candidates: it selects the smallest containing Window at each OCR-word center, scopes matching to that RawView subtree, requires word-box overlap >=0.5, and reports frame/UIA skew, freshness, matched candidates, and unmatched words. A spatial candidate is not semantic ground truth and is not connected to a planner/action gate. Release build succeeded with 0 warnings/errors; FrameObserver.dll SHA256 78982A162B35F60F25AFCAB65F064D4A745E93B2DED5793DB73280509C4638EE. Latest fusion build was live-validated read-only against AIWCAD PID 30596/HWND 0x3FF1184 by using configured actor AI-02 while existing AI-01 observer PID 1184 remained connected. Over about 10 seconds AI-02 received 450 frames and ACKed 450, with frame stream windows about 42.4–45.3 FPS, capture-to-receive p50 about 29.8–38.5 ms, OCR elapsed about 150–285 ms, OCR queue coalesced 388 frames, and UIA snapshots returned 160 nodes with truncated=false about once per second. Nine fusion outputs had fresh UIA/frame skew (about 30–420 ms), 19–20 matched controls and zero unmatched OCR words; visible examples mapped the “說明(H)” OCR region to modal UIA path 0.6.10, and “3D 物件鎖點” to path 0.6.4. A stale sample at 503.9 ms correctly emitted zero matched controls and 53 unmatched words. This does not prove semantic OCR accuracy: OCR still garbled “3DOSMODE” as “300sM00”, and only spatial correspondence was observed. No desktop actions were sent. AI-02 observer was stopped normally; AI-01 PID 1184, operator PID 38576, AIWCAD PID 30596 and AutoCAD PID 40496 were left running. Subsequent Release build SHA256 `EFF03ABBA480BC1A492CBCB98735A53E273BA7D063DDA7765EFC82B809820CD5` adds explicit `canonicalUiLabel` and `canonicalUiLabelSource=uia_control_name` beside preserved `rawOcrTokens`. AI-02 live against the same AIWCAD target showed canonical label “啟用 3D 物件鎖點 (3DOSMODE)” while raw OCR remained `囗用30件點300sM00`; “說明(H)” likewise paired with its UIA label. Seven fresh samples returned candidates; two over-500ms skew samples were stale with zero candidates. This supplies an accessible UIA label alongside OCR, not a correction to the OCR engine. The next Release build SHA256 `364773D7B237A34D2CB9128547107DCE8DFB4A75670CBFFA2587D3819C0EF9B3` also emits fresh-snapshot UIA-only nodes not spatially matched to OCR, scoped to Window subtrees that did receive OCR candidates; each row carries `windowScopePath` and `visibilityEvidence=uia_offscreen_false_occlusion_unknown`, and the envelope sets `uiaOnlyOcclusionKnown=false`. Live AIWCAD samples emitted 99–100 such nodes across root scope `0` and modal scope `0.6`; the root list included “Clean Screen” path `0.3.18` while the settings dialog was active. This demonstrates UIA offscreen=false does not establish unobscured visibility; these entries are observation-only and must not be treated as click targets. Stale samples emitted zero UIA-only nodes. The newest Release build SHA256 `80EAFCB787DABAF8157EF290309CDACB59759580D62577F1025E5EFA269571FA` applies `uiaOnlyScopePolicy=deepest_ocr_observed_window_scopes_only` so a matched nested modal excludes ancestor/root UIA-only nodes. Live AIWCAD fresh samples emitted only 5 UIA-only nodes under modal scope `0.6` (“選取循環”, “頂點 (V)”, “選項(T)...”, “取消”, “確定”), with zero root `Clean Screen` entries; stale samples remained empty. `uiaOnlyOcclusionKnown=false` remains because UIA Offscreen alone cannot verify occlusion. The next Release build SHA256 `28891CF2F357D51BD19928E32E935BC43A1687564BC8ECF2F4E6C2955CFB36CE` retains the latest four UIA snapshots and selects only the newest snapshot whose `capturedUtc` is not later than the OCR frame; outputs include `uiaSnapshotSelection` and `uiaAgeAtFrameMs`, and freshness uses the nonnegative frame-minus-UIA age <=500ms. Live AIWCAD AI-02: first sample had no prior snapshot and was unknown; five fresh samples had UIA age 22–480ms with candidates; four samples aged 597–882ms were stale with matched and UIA-only counts both zero. This prevents future UIA state from being applied to an older frame. The newest Release build SHA256 `FBAA8CAAF144EEB62AFE42E032A6005C0F8480A58C8F8500E297CA056FE12555` adds independent periodic UIA polling (`--uia-refresh-ms`, default 250ms, range 100..5000), one in-flight request at a time, 2-second timeout/retry and request round-trip measurement. In an AIWCAD PID30596/HWND0x3FF1184 static-screen live run, the operator delivered only the initial frame, yet observer received 43 UIA snapshots in about 11 seconds; each returned 160 nodes, truncated=false, first round-trip 166,747us and later samples mostly about 99,000–117,000us. No 2-second timeout was seen. This validates UIA polling independent of new frame events only; no ongoing OCR/fusion was measured in that static run.

`multi_ai_operator/MultiAiOperator.csproj` 是 Windows 多 AI 操作層，透過 `toolkit.py multi-ai-operator` 啟動。每個 AI 有獨立 actor ID、私有 token、固定鮮明顏色與虛擬游標；16 ms 重繪。actor 游標依使用者明確提供的 SVG path `M2 2 L74 59 L23 53 L2 89 Z` 繪製，viewBox=`0 0 76 91`、畫面尺寸 21×25，深色填滿 `#080A0C`、藍色 `#368BFF` 3 SVG-unit 圓角描邊，採 SVG 預設 xMidYMid meet，右側尖點錨定 actor 座標；不再疊加灰色或黑色外描邊。此 source/build 修改尚未載入目前 operator，外觀未 live 驗證。任何已定位 actor 都會顯示游標；只有連線中的 AI actor 在最近一次真人輸入後取得活動時才顯示其名稱、HUD 與藍色內縮四邊漸層；真人輸入立即隱藏 AI 控制標籤與光效，後續 AI 活動才重新顯示。沒有黃／角色色外框，也沒有 HUD 外框；離線 AI 保留位置時在游標旁標「離線」，不標成操作中。`activity=false` 的本機真人游標鏡像仍顯示 actor cursor，但不顯示「ChatGPT」名稱／操作中標籤，也不觸發 HUD 或四邊光效；真人接手也會立即清除之前 AI 活動留下的控制標籤與光效。HUD 與 AI 游標標籤使用 actors.json 的選填 DisplayName（未設定則顯示 actor ID），例如「ChatGPT 操作中」。四邊以 20 層藍色半透明描邊呈現由外向內遞減 alpha 的漸層，越靠內越透明；不繪製黃色外框。operator 本身不隱藏或替換 Windows 原生游標；目前本機 Windows 使用者設定將原生游標角色指向透明游標檔，因此工具 cursor mirror 未連線時沒有可見游標。`WH_MOUSE_LL` 與 `WH_KEYBOARD_LL` 觀察真人滑鼠移動／按鍵／滾輪及鍵盤事件，排除 `SendInput` 注入標記；每次真人接管 episode 的第一個真人事件增加一次世代號；episode 內每次輸入另更新單調時間戳，executor 在每個 AI batch event 前及送入 OS/UIA 前檢查，世代已變更就停止該批次剩餘事件並回報 error；該 actor 後續 AI actions 也暫停，直到 actor 重新觀察桌面並送 `{"type":"resume","observedFrameSequence":42,"observedHumanInputGeneration":3}`。operator 送出 `human_takeover` 通知，`ready`／`status` 含 `humanTakeoverRequired`，resume 回覆目前世代號；resume 必須帶 `observedFrameSequence` 與 `observedHumanInputGeneration`，吻合該 actor 最近成功送達且 `capturedAfterHumanInput=true` 的 frame；frame header 附 `humanInputGeneration` 與 `capturedAfterHumanInput`。這只證明新鮮 frame 已送達且 client 回報序號，不證明模型辨識正確。WebSocket session 保持連線。已開始的同步 UIA 呼叫不能被中途取消，且 Windows hook 可能因系統/權限狀態無法安裝，需看 operator log；搶占尚無 live 驗證或競態量測。Windows `ShowCursor` 的顯示計數是 per-thread，不能用來替換全域原生游標。右下角系統匣可查看狀態、開啟設定檔及停止服務。

首次啟動在 `%LOCALAPPDATA%\DesktopAppToolkit\multi-ai-operator\actors.json` 建立 8 組隨機 token 與預設顏色；可為 actor 設定 `DisplayName` 作為畫面辨識名稱，未設定時使用 actor ID。只把各 actor 自己的 token 交給對應 AI；不要將完整設定檔放進共用記錄或 repo。服務只綁定 `127.0.0.1:47219`，每個 WebSocket 首訊息須以 `{"type":"auth","actor":"AI-01","token":"..."}` 驗證。同一 actor 同時只允許一條連線。

Windows 桌面只提供一條實際滑鼠/鍵盤輸入串流，所以不同 AI 的游標位置可同時存在，但真正輸入仍由單一 OS executor 串行執行。scheduler 為每個 actor 設容量 64 的有界 batch queue，依 actor 輪轉；每次選取一批後，下一輪從下一個 actor 開始，避免單一 actor 的 FIFO 佇列長期排在其他 actor 前。actor queue 滿時立即回 error。executor 重用容量 96 的 `NativeInput` list 與 `SendInput` interop array，每次提交只覆寫有效前綴；每批開始清空 list。每批 1–32 個事件，UIA Invoke/Select/Toggle/SetValue 直接操作指定控制項；move/click/key 以一個連續 `SendInput` 批次處理，批次間不插入人工延遲。每個批次回覆 `queued` 與 `completed`；`completed` 回傳 `brokerLatencyUs`（送入佇列前至執行完成）、`queueWaitUs`（送入佇列前至執行器開始）與 `executorUs`（執行器處理期間），舊欄位 `latencyMs` 保留並由同一 broker 時間換算。`status` 全域回報 `inputQueueDepth` 與目前 `currentInputActor`／`currentInputSequence`／`currentInputElapsedUs`；每個 actor row 回報自己的 `inputQueueDepth` 與 `inputQueueCapacity`，以及最近最多 256 次成功 action 的 brokerLatency／queueWait／executor p50、p95、max 與 sample count；FrameObserver status 顯示這些欄位，legacy operator 缺欄時為 n/a。這些分布只涵蓋 broker 區段，不含 AI 模型生成與外部網路往返，也不是已量測的低延遲保證；新 telemetry 尚未部署或 live 取樣，round-robin 與配置重用也尚無多 actor 公平性或 action allocation 前後數據。SendInput 仍受 Windows UIPI 限制，服務不提升權限或繞過安全桌面。

每條 WebSocket actor 連線重用一個 64 KiB 接收 buffer，分片訊息直接累積至該 buffer 後解碼；超過既有 64 KiB 訊息上限即拒絕。這移除每次訊息建立 4 KiB buffer、MemoryStream 及 `ToArray()` 複製的做法；只減少 broker 收訊配置／複製，尚無實機 action latency 前後數據，不代表端到端響應變快。

WebSocket JSON protocol：

```json
{"type":"cursor","x":800,"y":450}
{"type":"status"}
{"type":"uia_snapshot","requestId":"inspect-1","pid":30596,"hwnd":"0x3FF1184","maxNodes":512}
{"type":"resume","observedFrameSequence":42,"observedHumanInputGeneration":3}
{"type":"actions","events":[
  {"type":"move","x":800,"y":450},
  {"type":"click","button":"left"},
  {"type":"key","vk":13},
  {"type":"uia","pid":30596,"hwnd":"0x3FF1184","path":"0.5.4","name":"3D 物件鎖點","action":"Invoke"}
]}
```

游標與 SendInput 座標使用虛擬桌面實體像素，允許多螢幕負座標。`click.button` 支援 `left`、`right`、`middle`；`key.vk` 使用 Windows virtual-key code。UIA 必須帶精確 PID/HWND、剛擷取的 RawView path、完全相符的控制項名稱及 UIA action；路徑/名稱不符、離屏、停用或 Pattern 不支援時拒絕。operator 另宣告 `uia_raw_snapshot` capability；actor 可送 `uia_snapshot`（精確 PID/HWND，可選 `maxNodes` 1..512，預設 256）取得唯讀 RawView 節點 path/name/AutomationId/control type/enabled/offscreen/bounds，回覆含 capturedUtc 與 truncated。遍歷節點及每層子項都受上限約束，文字欄位最多 512 字元。PID 不符會拒絕；快照可能因應用 UIA provider 延遲而慢，時間戳是回覆擷取時間，並非節點變更時間或畫面 frame 對時；節點路徑仍會變動，動作前需重新檢查。此能力不會執行操作，也不等於圖像/OCR辨識或操作正確性。任何 actor 都不能只憑顏色游標越過 OS 權限限制。

本機多 AI 可各自用 WebSocket client 連線。client 正常送出 WebSocket Close 時，operator 回覆 close handshake 並清除 actor session；live 已確認 `ClientWebSocket.CloseAsync` 完成且連線表歸零。若 AI 執行在另一台電腦，`127.0.0.1` 不可跨主機；需要另外提供經驗證與加密的 relay 才能遠端接入，不能把此服務直接改綁公開網卡。

`resume` 僅解除該 actor 的真人接管暫停；每個 episode 只在第一個輸入增加世代；resume 後的下一個真人事件開始新 episode 並重新暫停。外部 actor client 應先讀取 `human_takeover`／`humanTakeoverRequired`，收到並觀察 `capturedAfterHumanInput=true` 的新 frame 後，帶該 frame 的 sequence 與 generation 明確送 `{"type":"resume","observedFrameSequence":42,"observedHumanInputGeneration":3}`，不可把 resume 當作真人事件或系統搶占的自動確認。

多 AI 操作層持續提供 desktop frames 並共享 JPEG fanout。當只有一台顯示器且 Windows Graphics Capture 可啟動時，使用持續 `Direct3D11CaptureFramePool` 與 D3D11 裝置，讀取時 drain frame pool 並保留最新影格，再用 `SoftwareBitmap`／`BitmapEncoder` 編成 JPEG；WGC 路徑由 `FrameArrived` 事件喚醒，容量 1 的 drop-oldest channel 合併待處理通知；GDI fallback 由 33 ms timer 驅動。多顯示器或 WGC 初始化失敗時回退到 GDI `CopyFromScreen`；僅在第一張成功 WGC 影格前設 2 秒啟動 watchdog；首張成功後靜止期間持續等待事件，不因無新 frame event 切換 GDI，WGC 擷取/readback 例外仍記錄原因並切換 GDI。當沒有 actor 時，每次 WGC frame-ready 會排空並釋放待處理 frame pool 物件；新 actor 的過期快取 snapshot refresh 受單飛 gate 保護，並在取得 gate 後重查 cache，避免同時連線重複做 GDI snapshot。本機 Release build 成功，0 warnings/0 errors。Freefall upstream `Stream::latest` 註明 WGC 只在畫面變更時送新 frame，首張後重用最後影格；本機只做事件驅動更新，沒有定時重送快取影格。2026-12-21 21:14 UTC 真實唯讀雙 actor run：PID 38576 loaded DLL SHA256 `190845B5550B4DC5FDCEBFCF56113BBDAC056A73F3795AB4705338E04BF7F492`，與 installed-source Release build 相符；兩 actor 約 1,198–1,200 frames、42.8–48.6 FPS、共享 sequence 3020 至 4171/4173、capture-to-receive p50 約 21.9–26.6 ms、ACK pending 回 0/32、skipped/coalesced=0。operator log 對同時連線只記一筆 GDI snapshot refresh；兩者斷線後無 client 間隔約 9 秒，再連線 AI-01 立即收到 fresh snapshot（age 約 38 ms）並恢復 WGC stream，約 44–49 FPS，沒有 idle-drain failure。此 live evidence 只適用本機單顯示器及唯讀 observer；不證明慢 client fairness、輸入競爭、更多 actors、模型／辨識或端到端 latency。repo 與 installed skill operator 段落同步；本次沒有重啟 operator、AIWCAD 或 AutoCAD，也沒有送任何桌面輸入。Freefall/SkyDive parity、辨識準確率與更快端到端響應仍未證明。GDI 路徑重用 Bitmap、Graphics、EncoderParameters 和具重用容量的 MemoryStream，並在背景 loop 直接擷取。actor 收到 binary frame：4-byte big-endian JSON header 長度、UTF-8 JSON header（sequence、UTC 時間、尺寸、虛擬桌面原點、capture method、humanInputGeneration、capturedAfterHumanInput、frameReadyWaitUs、capture/encode 耗時）、JPEG bytes。各連線沿用同一 send gate；broker 在建立異步 frame-send 工作前先非阻塞取得 gate，若該連線正在送動作回覆或上一影格尚未送完，就立刻略過並計數，不為忙碌 actor 建立等待工作或過時影格佇列；所有 actor 都忙時也不做新擷取。`status` 回報 sent/skipped/last sequence、最近成功送達影格距擷取時的單調時鐘年齡 `lastFrameCaptureAgeUs`，最近一次 WebSocket frame send 耗時 `lastFrameSendUs`，以及 frame-ready 通知到擷取方法開始間隔 `lastFrameReadyWaitUs`；另列最近送達 frame 的 `lastFrameHumanInputGeneration`／`lastFrameCapturedAfterHumanInput`。未成功送達影格時新欄位為 null。這些是 broker 本機局部量測，不含網路對端接收、模型處理或端到端 input latency。影格只留在記憶體中，不寫入磁碟。研究脈絡見 `references/freefall-skydive-reference-review-2026-12-21.md` 與 `docs/skydive-freefall-capability-matrix-2026-12-21.md`。

使用者要求以 OpenAI SkyDive 與開源 Freefall 作桌面 agent 參考，先完成可觀察能力再深化。SkyDive 官方資料確認持續桌面畫面、即時語音、動作中接收新畫面、真人搶占和 overlay 標註；沒有公開游標圖形規格或私有串流協定。Freefall 原始碼審查記錄 Windows preview 的 Windows.Graphics.Capture/D3D11/WIC、PID+啟動時間 app 綁定、UIA、背景/drive 模式邊界、frame sequence 和六段時鐘；Windows/Linux 原生 draw overlay 仍是 TODO，Windows Drive mode 也拒絕執行。Repo source 已有 Realtime input_image observer 與明確 --allow-actions 的 desktop_actions bridge；沒有真實 API 或桌面 action live 證據。RealtimeScreenAgent 未指定 `--max-fps` 時預設每秒最多送出 10 張影格（可用 1..10 覆寫）；這是送出節流上限，不保證模型實際吞吐或端到端延遲。OpenAI Realtime 公開文件描述音訊、`input_image` 圖片項目與 function calling，但沒有定義 SkyDive 桌面 continuous video track；逐張 JPEG 送入不等於已證明 SkyDive parity。尚未啟用任何雲端桌面/聲音傳輸，完整差異見 `references/freefall-skydive-reference-review-2026-12-21.md`。不得宣稱已達 SkyDive 端到端能力。來源與差異見 `references/freefall-skydive-reference-review-2026-12-21.md`；本機狀態與缺口矩陣見 `docs/skydive-freefall-capability-matrix-2026-12-21.md`；下一優先項是 WGC 與真實 frame delivery，再加 app scope、真人搶占和模型 adapter。

Realtime screen agent 需 `response.done` status=completed，且輸出包含非空 output_text 或 desktop_actions function call，才接受結果。啟動會等 `session.updated` 才接收 frame；設 `--allow-actions` 才啟用逐 response desktop_actions tool。只在 `response.output_item.done` 的 function_call item 自身 status=completed 時讀取完整 arguments/name/call_id，並可在整體 `response.done` 前派送動作；整體 response 之後仍須 completed，但若它後續失敗，已派送動作無法回滾。每張 frame 最多一個 function call、parallel tool calls 關閉；派送前及取得 operator send gate 後都檢查 frame age，過期即略過。需 broker 宣告人類接管/stop capabilities；動作只支援 frame 座標 move/click/key。回報 `functionCallToDispatchUs`、`captureToActionUs`、broker queue/executor 時間。Release DLL SHA256 `8B55071BA61BC121408D9B3C7925620F48E62447C8F13BED22AA122F06F904FF`。桌面分享仍需 `--share-screen-with-openai` 與 `OPENAI_API_KEY`。目前只有 source/Release build 證據，沒有真實 Realtime API/action live；敏感操作限制只寫在 model instructions，沒有程式化 risk gate 或逐次人類確認。

RealtimeScreenAgent 未指定 `--max-fps` 時預設節流上限為 10 FPS（可覆寫 1..10）；`--max-output-tokens` 預設 512，可設 64..4096，並透過 Realtime `response.create.max_output_tokens` 限制單次觀察文字或工具呼叫輸出的 token 上限，以避免無界長輸出；此上限不保證模型回覆更快，需 API live 量測。唯讀觀察模式在等待 response 時若目前請求 frame 已超過 `--max-frame-age-ms`，且收到較新的、QPC 可比且未超齡的 frame，才送 `response.cancel` 中止舊 out-of-band response，等待 `response.done` status=cancelled，再處理最新 frame；先讀 `response.created.response.id`，`response.cancel` 指定該 `response_id` 並帶 client `event_id`，只記錄並忽略可對應的 cancel error，其他 Realtime error 仍停止 adapter；frame 以 `response.create` 的 raw user message/input_image 直接帶入，`conversation:none`，不額外建立或刪除 session item；若 response 已先完成，保留完成結果。單一 frame channel readiness waiter 跨 response 保留並重用，避免上一輪 waiter 尚未完成時重複註冊 reader。`--allow-actions` 模式不取消 response，以免把正在產生或派送的動作與新 frame 交錯。Release build `dotnet build .\toolkit-evolution\desktop-app-toolkit\multi_ai_operator\realtime_screen_agent\RealtimeScreenAgent.csproj --configuration Release` 成功，0 warnings/errors；RealtimeScreenAgent.dll SHA256 `8AC367062A683F7C48B041BC40731184ACB35D40D3F14CD0C69E6830D8F4A25F`。未連真實 API、未傳 frame/action；protocol interop 與回應延遲仍未 live 驗證，串流仍是逐 JPEG input_image，不是 SkyDive continuous video。

### 針對實際視窗執行明確 UIA 動作

CodexSessionAgent 會在每回合取得前景視窗 UIA snapshot，將 PID/HWND、RawView path、name、enabled、offscreen 與 bounds 作為補充上下文。只有 snapshot 中已列出的 enabled 且 offscreen=false 節點可產生 Invoke／Select／Toggle／SetValue；解析時以精確 PID/HWND/path/name 白名單核對，派送前再確認前景 HWND 未變，operator 仍會重新驗證控制項及 Pattern。此功能只有 source/Release build 證據，尚未連真實模型或在真實 app 執行 UIA action；沒有 SkyDive parity 或準確率證據。

`scripts/uia_action.ps1`／`toolkit.py uia-action` 可對真實 UIA 控制項呼叫 `Invoke`、`Select`、`Toggle` 或 `SetValue`。每次操作必須提供精確 PID、HWND、來自即時 UIA RawView 快照的節點路徑，以及完全相符的預期名稱；腳本會驗證 HWND/PID 歸屬、路徑、名稱、可見與啟用狀態，再要求該控制項提供對應 Pattern。路徑或名稱過期、模式不支援、控制項停用/離屏時會拒絕操作。此能力只觸發目標應用本身公開的 UIA 動作，不繞過 UAC、安全桌面或應用權限；動作是否成功仍須重新擷取真實 UIA/畫面與狀態確認。先用 `uia_snapshot.ps1` 取得快照，不要重用過期路徑。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py uia-action `
  --ProcessId <PID> --Hwnd <HWND> --Path "0.5.4" `
  --ExpectedName "3D 物件鎖點" --Action Invoke
```

### 真實桌面視窗盤點與唯一目標選取

`scripts/live_window_inventory.ps1`／`toolkit.py live-windows` 唯讀列出目前可見的頂層視窗，並附上 PID、HWND、標題、程序路徑、執行檔 SHA-256、前景狀態及螢幕矩形。可用程序名稱或完整執行檔路徑篩選；`--RequireSingle` 在符合視窗不是恰好一個時拒絕輸出，避免同名多開時任意選到舊版。此盤點不會啟動、關閉、聚焦或點擊視窗，也不提供對話模型的視覺辨識/操作能力。盤點後應將明確 PID/HWND 傳給 `uia_snapshot.ps1` 或 `toolkit.py duel`；畫面/互動仍須由操作者在真實應用中執行並記錄前後狀態。輸出路徑必須不存在，避免覆寫既有證據。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py live-windows `
  --ProcessName aiwcad --Out "work\aiwcad-windows.json" --RequireSingle
python <TOOLKIT_DIR>\scripts\toolkit.py live-windows `
  --ExePath "<TARGET_WORKSPACE>\target\release\aiwcad.exe" `
  --Out "work\aiwcad-release-window.json" --RequireSingle
```

---

## 工具 1：WiX v5 繁體中文品牌化安裝程式與美術圖生成

### 適用場景
- 需要為 Windows 桌面應用製作繁體中文（`zh-TW`）專屬 MSI 安裝程式，支援使用者自由選擇安裝資料夾（`InstallDirDlg`）與範圍（僅目前使用者 / 所有使用者）。

### 通用工具腳本
- **`scripts/generate_wix_bmps.py`**：將任意品牌 Logo / Splash 圖轉換為符合 Windows Installer 規格的 `dialog.bmp` (493×312, 24-bit BMP) 與 `banner.bmp` (493×58, 24-bit BMP)。
  ```powershell
  python <TOOLKIT_DIR>\scripts\generate_wix_bmps.py `
    --logo "path\to\logo.png" --out-dir "packaging\windows"
  ```

### WiX v5 必備關鍵設定
1. **WXL 繁體中文語系檔命名空間**：必須使用 `xmlns="http://wixtoolset.org/schemas/v4/wxl"`（不可寫 `/wxs/localization`），編譯時傳入 `-culture zh-TW -loc zh-TW.wxl`。
2. **`<Package>` UTF-8 中文支援**：設定 `Language="1028" Codepage="65001"`，字體使用 `Microsoft JhengHei UI`。
3. **自由選擇安裝路徑**：在 `<UI>` 加入 `<Property Id="WIXUI_INSTALLDIR" Value="INSTALLFOLDER" />` 與 `<DialogRef Id="InstallDirDlg" />` / `<DialogRef Id="BrowseDlg" />`，並在 `InstallDirDlg -> Next` 按序綁定 `SetTargetPath`、`WixUIValidatePath_$(sys.BUILDARCHSHORT)`、`InvalidDirDlg` 與目標下一步畫面。

---

## 工具 2：私有倉庫安全更新、背景靜默安裝與單一進度條整合

### 適用場景
- 原始碼必須保密（Private Code Repo），但需讓已安裝使用者免費取得自動更新，且更新過程**不跳出外部安裝視窗、不開瀏覽器手動下載**，進度直接整合於應用程式啟動畫面的單一進度條中。

### 核心架構範式
1. **雙私庫權限隔離**：
   - `code-private`（原始碼私有庫）與 `app-releases`（發佈物私有庫）分離。
   - 用戶端只嵌入僅限 `app-releases` 單一倉庫 `Contents: Read` 權限的 Fine-grained PAT；絕不嵌入寫入或跨庫權杖。
2. **無簽章開發期安全檢查退讓**：
   - 若本機可執行檔具備 Authenticode 簽章，強制要求更新檔同發行商；若為無簽章私有測試版，退讓改為依賴 **HTTPS + SHA-256 校驗和**驗證。
3. **Windows `/qn` 完全背景靜默安裝**：
   - 傳遞 `quiet_msi: true`（`msiexec /qn`），避免出現 `/passive` 進度視窗。
4. **啟動單一進度條匯流**：
   - 背景更新執行緒透過 `Arc<Mutex<Option<JobPhase>>>` 回報 `Downloading { done, total }` / `Verifying` / `Installing` 給啟動畫面。
   - 啟動畫面收到 `hold = true` 時暫緩自動進入主介面，將實際進度覆寫到同一條啟動進度條，達 `Ready` 時自動呼叫退出並由 Helper 於背景更新後重開新版。

---

## 工具 3：逆向解包、跨框架介面藍圖解析與零容差實機對標（融合 REA + Strict Parity）

### 適用場景
- 復刻或重建既有 Windows 桌面軟體（WPF `.baml` / `.xaml`、Win32 `RT_DIALOG` DLU、CUIX `.cui`、Electron `.asar`、原生 PE/DLL），需確保**零骨架／零佔位符（ADR 0003）**、圖示零缺漏、座標零猜測，並量化比較實機畫面與原版參考圖的像素／色碼／UIA 差異。

### 通用工具腳本
- **`scripts/capture_win.py`**：通用 Windows 視窗擷取工具（`--exe`／`--pid`／`--hwnd`／`--title-contains` 精準選窗，非侵入式 `PrintWindow` 背景擷取（空白時自動退回 flag 0）與自動裁切最大化隱形邊框；輸出 `capture.png` 與含 hwnd/title/class/selector/DPI/monitor/時間/SHA-256 的 `capture.json`）。`--list` 先列可見視窗；`--stable-check N` 要求重複擷取逐像素相同；預設偵測全空白／全黑畫面。
  ```powershell
  python <TOOLKIT_DIR>\scripts\capture_win.py --list --exe "<target.exe>"
  python <TOOLKIT_DIR>\scripts\capture_win.py `
    --exe "<target.exe>" --area client --method printwindow --stable-check 2 --out "C:\Temp\parity\ref"
  ```
- **`scripts/deep_pe_rsrc_extractor.py`**：純 Python PE `.rsrc`、匯入／匯出表解析器。JSON 會同時輸出完整 `strings` 與向下相容的 `strings_sample`；`--dump-resources DIR` 會逐個輸出所有有界資源葉節點，並在 JSON 記錄資源層級 ID 路徑、位元組數與 SHA-256；`resource_tree_audit` 回報目錄節點、entry、葉節點及越界錯誤數，明列已解析／未知資源型別。此功能證明單一 PE 容器的葉節點匯出完整度，不代表整個應用解包完整；仍須對每一個 PE、外部資源包與執行期載入資產逐一跑取並對帳。
  ```powershell
  python <TOOLKIT_DIR>\scripts\deep_pe_rsrc_extractor.py `
    --pe "path\to\app.exe" --dump-resources "out\raw-resources" --out "out\resources.json"
  ```
- **`scripts/audit_native_export_coverage.py`**：純標準函式庫唯讀解析安裝樹中的 PE 匯出目錄，逐模組記錄 SHA-256、named/ordinal-only/forwarded 匯出、序號、RVA，並可與舊 `native_exports.json` 按相對路徑或唯一檔名核對。報告需逐一檢查 `parse_error_count` 與 `legacy_index_status`；匯出表只描述宣告符號，不代表函式已反編譯、已 lift 或具備等價行為。
  ```powershell
  python <TOOLKIT_DIR>\scripts\audit_native_export_coverage.py `
    --source "path\to\installed-app" --native-exports "path\to\native_exports.json" `
    --output "work\native-export-coverage.json"
  ```
- **Native PE 批次提升的可追蹤執行**：`batch_rea_lifter.py` 遞迴發現 PE，`--progress-json` 原子更新逐檔與每 100 個 export 的進度、來源檔、符號名稱、錯誤階段及累計狀態。匯出提升僅解析必要 PE 目錄（export；需跨模組 IAT 時再解析 import），避免把無關資源目錄重複剖析。`files_failed`、`pdata_failed` 與 `errors` 必須檢查；Rust 編譯成功不表示全部函式已 lift，`queued_for_rea` 仍是未完成項目。
  ```powershell
  python <TOOLKIT_DIR>\scripts\toolkit.py batch-lift `
    --dir "path\to\installed-app" --out "work\native-lift" --max 0 --max-exports 0 `
    --emit-workspace --progress-json "work\native-lift-progress.json"
  ```
- **`scripts/vision_diff.py`**：零容差像素比對、掃描線幾何量化與 WCAG 對比度工具（整合 `compare` 逐像素 RGBA 差異 + 互動式 4x 近鄰 `index.html`、`scan` 水平/垂直像素邊界量化、`contrast` 色碼對比檢查）。
  ```powershell
  python <TOOLKIT_DIR>\scripts\vision_diff.py `
    compare --ref "ref\capture.png" --actual "dut\capture.png" --out "C:\Temp\parity\diff"
  python <TOOLKIT_DIR>\scripts\vision_diff.py `
    scan --image "ref\capture.png" --axis row --index 60 --out "C:\Temp\parity\scan"
  ```
- **`scripts/uia_snapshot.ps1`**：通用 Windows UI Automation RawView 快照工具（可指定 `-ProcessName`、`-ProcessId` 或精確 `-Hwnd`，在 DPI Awareness `-4` 下輸出所有控制項的 HWND、Bounds、AutomationId、Patterns 與快捷鍵 JSON，並記錄執行檔路徑與 SHA-256）。
  ```powershell
  powershell -ExecutionPolicy Bypass -File <TOOLKIT_DIR>\scripts\uia_snapshot.ps1 `
    -ProcessId <PID> -Out "C:\Temp\parity\ref-uia.json"
  # 已知精確頂層視窗時可同時傳入 -Hwnd，腳本會驗證 HWND 與 PID 屬於同一個程式。
  ```
- **`toolkit.py duel --with-uia` 的實機證據規則**：原版與候選版都以明確 `--ref-pid`／`--dut-pid`（或 HWND）擷取；兩側各自輸出 RawView UIA JSON、SHA-256、PID、HWND、視窗名稱、執行檔路徑與執行檔 SHA-256。熱點報告會列出雙方 UIA 控件；候選端才附原始碼定位。若只用執行檔名稱且命中多個視窗，結果標為 `TARGET_SELECTION_INVALID`，不得當成對標結論。`--stable-check 2` 對每側連續實拍兩次並要求像素一致；遇到真實 UI 閃爍可明確加 `--allow-unstable` 繼續，但報告必須依 `capture.json` 中 `stable=false` 標記不穩定畫面。`--area frame`（預設）比較含標題列的完整視窗框；`--area client` 僅比較客戶區。舊有 `--ref-exe`／`--dut-exe` 仍可用於唯一命中的執行個體。
- **局部畫面 ROI 實機對照**：原版與候選版將對話框分別實作為頂層 HWND 與主視窗內自繪內容時，可用 `--roi X,Y,W,H` 指定兩張 frame 中相同像素範圍；若擷取目標是大小不同或不同視窗的 frame，改用成對的 `--ref-roi X,Y,W,H` 與 `--dut-roi X,Y,W,H`，寬高必須一致、座標各自相對於該端完整擷取影像。工具保留兩側原始完整畫面與雜湊，另存各自 `comparison.png`；各端 ROI 穩定性以 `--stable-check` 次獨立實拍逐像素判定，完整 frame 穩定性另列。ROI 座標超出任一端影像時拒絕比較；單次擷取不會標記穩定。`capture_comparable` 只代表焦點與指定影像範圍符合擷取條件；工具不會因此把不同或未核實的文件／選取／設定標成 `state_comparable`。此量測只涵蓋該畫素範圍，不代表整個應用或功能等價。
- ROI 用法範例（先由實際視窗幾何確認雙端相同位置與大小）：
  ```powershell
  python <TOOLKIT_DIR>\scripts\toolkit.py duel `
    --ref-pid <reference-pid> --ref-hwnd <reference-hwnd> `
    --dut-pid <candidate-pid> --dut-hwnd <candidate-hwnd> `
    --activate-windows --capture-method screen --area frame --stable-check 2 `
    --roi 600,230,720,572 --out "C:\Temp\parity\dialog-roi"
  ```
- 參考端使用獨立對話框 HWND、候選端使用主視窗時，可用雙端座標各自裁切（兩個 ROI 尺寸相同），並明確指定 ref HWND 為實際對話框 HWND：
  ```powershell
  python <TOOLKIT_DIR>\scripts\toolkit.py duel `
    --ref-pid <reference-pid> --ref-hwnd <reference-dialog-hwnd> `
    --dut-pid <candidate-pid> --dut-hwnd <candidate-main-hwnd> `
    --activate-windows --capture-method screen --area frame --stable-check 3 `
    --ref-roi 0,0,720,572 --dut-roi 600,230,720,572 --out "C:\Temp\parity\dialog-window-roi"
  ```
- **焦點相依介面的公平擷取**：預設只讀取目前兩個視窗狀態，不改變焦點；如果一端有前景焦點而另一端沒有，報告會標示 `FOCUS_STATE_MISMATCH`，像素百分比只列為量測值，不可當作同狀態視覺差異。對焦點會改變外觀的桌面程式，指定兩端精確 PID/HWND 後加 `--activate-windows`，工具會依序啟用每個真實視窗、確認前景 HWND，再擷取該端畫面與 UIA；若 Windows 未授予焦點則中止，不輸出像素等價結論。此選項會改變目前焦點與視窗順序，僅在操作者已授權操作視窗時使用。
- **實際螢幕畫素擷取**：`--capture-method printwindow` 維持背景擷取預設；Windows 有些原生或自繪子視窗可能不出現在 PrintWindow 影像中，即使 UIA 表示它可見。此時選 `--capture-method screen` 讀取指定視窗的實際螢幕畫面，且必須同時給兩端精確 PID/HWND 並啟用 `--activate-windows`；該模式會將真實視窗切到前景，可能改變焦點或遮住其他視窗。報告與每端 `capture.json` 應保留實際方法、焦點、穩定性；若畫面不穩，仍不得宣稱視覺等價。擷取方法必須與證據一起記錄，不能混合不同方法的畫面作逐像素結論。
- **實機證據與工具自我檢查不可混為一談**：合成視窗、假資料、自我測試只可檢查工具邏輯，不得當作應用程式畫面、控件或功能相同的證據。宣稱應用程式對齊時，必須保存原版與候選版實際 PID/HWND、程序路徑與雜湊、實拍 PNG、RawView UIA 快照及其來源雜湊；證據需對應正在操作的真實應用與同一個狀態。
- **`scripts/parity_gate.py`**：一鍵式零容差對標與證據閘門（`freeze` 強制雙重自拍 0 差異並鎖定完整正規化 UIA 節點樹；`verify` 逐像素 0 容差 + **逐節點結構化 UIA 比對** control/name/automationId/className/rect/focus/state/patterns；`uia-compare` 可單獨產生結構報告作為證據；`mutate-test` 同時證明 1px 像素與 UIA 名稱、位移、狀態、缺節點變異都會被抓到）。只比 nodeCount 的舊式比對預設拒絕，需明確加 `--allow-legacy-uia-count`，且不視為結構通過。
  ```powershell
  python <TOOLKIT_DIR>\scripts\parity_gate.py mutate-test
  python <TOOLKIT_DIR>\scripts\parity_gate.py freeze --ref "ref\capture.png" --ref2 "ref2\capture.png" --uia "ref-uia.json" --out "baseline.lock.json"
  python <TOOLKIT_DIR>\scripts\parity_gate.py verify --lock "baseline.lock.json" --actual "dut\capture.png" --uia "dut-uia.json" --out "gate_out"
  python <TOOLKIT_DIR>\scripts\parity_gate.py uia-compare --ref ref-uia.json --actual dut-uia.json --out uia_diff.json
  ```
- **`scripts/strict_parity_audit.py`**：獨立分母的嚴格認證／評分器（通用，不綁定特定應用，schema `strict-parity-checklist-v2`）。內建 **12 個必測類別、223 個標準必測項目**，涵蓋：完整盤點、視窗狀態、動態表面、字串與設定盤點、UIA 角色；所有視窗／彈窗／選單／面板／狀態列／拖曳中表面；每顆按鈕六態、鍵盤啟動、雙擊右鍵中鍵、下拉／微調／單選三態／清單樹狀／頁籤／文字編輯／IME／捲軸／選單鍵盤；視覺樣式色彩字型圖示邊框間距與各變體、文字度量、焦點框、禁用唯讀、高 DPI 渲染；**偏移／幾何／對齊／非整數 DPI／多螢幕／互動不位移／區域與次像素偏移**；UIA 結構與 Pattern／狀態、鍵盤焦點、對比、繁中長字串／數字日期／助憶鍵；功能行為／提示／別名／Undo／多文件／指令取消重入／剪貼簿／持久化／啟動參數／無假成功／無副作用；每個對話框逐欄位逐按鈕、初始焦點、Tab 順序、關閉方式、訊息框、進度、巢狀模態；檔案 I/O PDF/DWG/DXF/列印、另存、原子寫入、編碼、大檔、鎖定；錯誤、設定損壞回退、資源壓力、多實例、快速操作；建置測試打包、乾淨 VM、安裝生命週期；證據綁定／唯一性／雜湊鏈／UIA 原始快照／反造假。
  - 分母固定：刪掉困難項目、標成 not_tested 或違規 not_applicable 都不會讓分數變高；缺少標準項目直接失敗並留在分母。標準項目的類別／規則不可被清單竄改。
  - 頂層必須填 `environment_metadata`（OS/版本/dpi/scale/theme/locale/fonts/screen/雙方版本/capture_method；dpi 與 scale 必須一致）與 `inventory`（雙方 surfaces/controls/dialogs/shortcuts/assets/commands，不可空、不可重複、雙方集合一致）。
  - 每個 pass 必須有真實且 SHA-256 相符的證據，且必須有 `item_id` 綁定該項；**同一截圖組／報告／log／檔案不得跨項重用或同項重複**。
  - 視覺項目要求 `screenshot_diff`，審核器會**實際重算兩張 PNG 的 RGBA 四通道逐像素 0 差異**（修正 Pillow RGBA `getbbox()` 只檢查 alpha 的漏檢）、檢查 metrics 的 changed/status/pixels/area/reference/candidate/percent/peak 綁定。
  - UIA 要求 `uia_diff` 報告 passed、節點數與 compared_pairs 相等、無截斷、rect_tolerance 0、ignore_focus false、12 欄位齊全，且必須能從報告的 ref_source/dut_source 重算雜湊、重讀快照、核對節點數與每節點必備欄位。
  - 測試要求 `test_log`、exit_code 0，並解析內容：passed > 0、failed == 0、ignored == 0、skipped == 0；拒絕 FAILED／panicked／no tests ran／0 tests；可加 summary 但必須與 log 計數一致。
  - 分數完全依項目分母計算：`strict_pass_pct = 通過數 / 適用必測總數`，**不加權、不因編譯成功送分、不把命令執行矩陣當 UI 通過**。
  - 可加 `--manifest` 審核舊評分卡，會抓出 NaN/百分比越界、負計數、通過數大於總數、有未實作卻全通過、命令全通過宣稱 UI 通過、加權 strict_ui 高於實際零誤差、未認證卻 FULL_LIFT_VERIFIED、已宣稱認證但 UI 未零誤差或 live baseline 有差異、對話框數字矛盾、主視窗非零差異等。
  ```powershell
  python <TOOLKIT_DIR>\scripts\strict_parity_audit.py checklist --out "C:\Temp\parity\checklist.json" --app "MyApp"
  python <TOOLKIT_DIR>\scripts\strict_parity_audit.py audit --checklist "C:\Temp\parity\checklist.json" --manifest "...\full_compile_manifest.json" --out "C:\Temp\parity\strict_report.json"
  ```
- **`scripts/visual_recognize.py`**：通用視覺辨識與差異聚類工具，補足只看單一 pixel diff 的不足。
  - `compare`：精確逐像素 + MAE/RMSE/PSNR/SSIM/edge IoU；**尺寸不同不崩潰**並明確回報 `size_mismatch`；alpha-only 差異偵測；連通差異區聚類（bbox、面積、MAE、峰值、平均 RGB、kind、severity、edge_density、total/returned/truncated）；`--merge-gap` 合併碎差異；全域整數位移、**次像素位移**、**局部 tile 偏移圖**、**每區元素位移**、**色票差異**與標註 PNG。`--fail-on-diff` 包含尺寸／alpha／色票／局部偏移。
  - `regions`：分群分類差異區與 total/returned/truncated/kind_counts/size_mismatch。
  - `offset`：邊緣匹配找最佳整數位移並回報補償後重疊區殘留；`local-offset` 逐 tile 找局部元素位移（以零位移分數避免週期性內容假位移）；`subpixel` 用 phaseCorrelate 找小數位移。
  - `palette`：精確色票比對，列出只在參考／只在待測出現的顏色與像素佔比。
  - `contrast`：兩色或整張圖／`--box` 的 WCAG 對比稽核（主背景 vs 主要前景色、低對比清單、4.5:1／3:1）。
  - `scale`：偵測 125%／150% 等渲染縮放倍率與 dimension_fit。
  - `inspect`：單張截圖辨識矩形控制項（dialog/panel、button/input、icon/check）、文字區與文字行、分隔線、圖示候選、列欄對齊群組、整體色票與對比；可輸出標註圖。`inventory` 保留主色票、長直線、候選方框與水平帶。
  - `match`：**色彩感知**（RGB MAE ≤ `--color-tolerance`）＋**RGBA 遮罩**＋多尺度匹配＋跨尺度 IoU NMS；模板大於目標或倍率無效安全回傳 0 筆。
  ```powershell
  python <TOOLKIT_DIR>\scripts\visual_recognize.py compare --ref "ref.png" --actual "dut.png" --out-dir "C:\Temp\parity\recog" --merge-gap 2
  python <TOOLKIT_DIR>\scripts\visual_recognize.py offset --ref "ref.png" --actual "dut.png" --max-shift 32
  python <TOOLKIT_DIR>\scripts\visual_recognize.py local-offset --ref "ref.png" --actual "dut.png" --tile-size 64 --max-shift 8
  python <TOOLKIT_DIR>\scripts\visual_recognize.py subpixel --ref "ref.png" --actual "dut.png"
  python <TOOLKIT_DIR>\scripts\visual_recognize.py palette --ref "ref.png" --actual "dut.png"
  python <TOOLKIT_DIR>\scripts\visual_recognize.py contrast --image "ref.png" --box "0,0,800,600" --kind text
  python <TOOLKIT_DIR>\scripts\visual_recognize.py scale --ref "ref.png" --actual "dut.png" --scales 1.0,1.25,1.5
  python <TOOLKIT_DIR>\scripts\visual_recognize.py inspect --image "ref.png" --out inspect.json --annotated inspect.png
  python <TOOLKIT_DIR>\scripts\visual_recognize.py inventory --image "ref.png" --out inv.json --annotated inv.png
  python <TOOLKIT_DIR>\scripts\visual_recognize.py match --target "ref.png" --template "button.png" --scales 1.0,1.25,1.5 --threshold 0.85 --color-tolerance 24
  ```
- **`scripts/audit_ui_pixel_diff.py`**：區域背景色 L1 差與水平分隔線 Y 軸自動偵測腳本（支援 `--ref-crop`）。
- **`scripts/audit_cuix_icons.py`**：掃描按鈕資源目錄與程式圖示對映表，從根源消除空按鈕。

### 工程規範參考文件
- **逆向解包與零骨架重建管線**：詳見 [reverse-engineering-pipeline.md](references/reverse-engineering-pipeline.md)（Route-First 載體分流、Evidence Ledger 區分觀測/推論/未知、ADR 0003 Zero-Skeleton Law）。
- **零差異對標與量測方法論**：詳見 [zero-diff-parity-methodology.md](references/zero-diff-parity-methodology.md)（三大座標系、七份獨立盤點清單、不設深度上限的遞迴展開與修復迴圈）。

### Win32 經典對話框統一樣式規格（`win32_dlg`）
- 白色標題列 (`#FFFFFF`, 高 28px) + `#F0F0F0` 主體 + 1px `#ADADAD` 外框（無圓角）
- 群組框：1px `#D6D6D6` 邊線搭配左上角嵌入標題標籤
- 標準按鈕：75×23px 方角（底色 `#E1E1E1`，懸停 `#E5F1FB` 搭配 `#0078D7` 邊框）

---

## 工具 4：100x 工程品質閘門與三輪打磨循環（融合 `100x-engineer-skill`）

### 適用場景
- 從原型、逆向復刻推進到正式可發佈產品時，確保不殘留未測按鈕、不報假綠燈，並在每個關鍵節點留下實機證據。

### 核心執行規範
- **詳見 [engineering-polish-and-gates.md](references/engineering-polish-and-gates.md)**：
  1. **實機驗證為唯一真相（Prove it works）**：編譯通過不算完成，必須啟動真實執行檔／安裝檔取得實機輸出與畫面。
  2. **三輪打磨循環**：依序執行 **Pass 1 Structure（結構與 DPI）→ Pass 2 Craft（真實資產與全互動狀態）→ Pass 3 Moment（關鍵體驗與全彈窗一致）**。
  3. **Must-Not-Break 與缺陷觸發驗證**：為關鍵流程建立自動化閘門，確認植入缺陷時會報錯、修復後轉綠，且**回報結果必須附上分母總數**。
  4. **禁止只挑想檢驗的項目**：一律先用 `strict_parity_audit.py checklist` 產生完整固定分母清單（按鈕、對話框、風格、功能、偏移、無障礙、檔案、錯誤、證據全部必測），逐項附可驗證證據；任何未測、blocked、缺證據、重複 ID、缺必測類別、清單遭竄改或 manifest 矛盾都不得通過。
  5. **分數必須可追溯**：不使用任意加權平均、不因編譯成功送分、不把命令矩陣執行數當成 UI 或行為通過；`strict_pass_pct = 通過數 / 適用必測總數`。
  6. **偏移、彈窗與樣式個別驗證**：用 `visual_recognize.py compare/offset/local-offset/subpixel/regions/palette/contrast/scale/inspect/match` 抓出尺寸不同、alpha 差異、全域／局部／次像素位移、分離差異區、色票／對比／縮放／矩形／文字／對齊與模板位置；每個彈窗、每顆按鈕狀態都要有獨立截圖證據與 UIA 結構證據，且證據必須綁定 item_id 不得跨項重用。
  7. **詳細作業規範**：見 [strict-parity-audit-and-recognition.md](references/strict-parity-audit-and-recognition.md)。

---

## 工具 5：防禦性安全審計與 `rea` 7.1.0 逆向 CLI/MCP 整合

### 適用場景
- 專案發佈前進行私有憑證防洩掃描、Windows 安裝邊界權限檢查，以及呼叫已安裝的 `rea` (`rea-agents@7.1.0`) 進行 PE/DLL/WPF/Electron 深度靜態逆向。

### 通用工具腳本與指令
- **`scripts/audit_repo_secrets.py`**：掃描專案原始碼與打包設定是否誤嵌 GitHub Admin PAT、私鑰或機敏字串。
  ```powershell
  python <TOOLKIT_DIR>\scripts\audit_repo_secrets.py --root "D:\your-project"
  ```
- **`rea` CLI / MCP 快速檢查**：
  ```powershell
  rea doctor
  rea open-binary "path\to\target.exe"
  ```
- **防禦性安全審計清單**：詳見 [security-hardening-and-audit.md](references/security-hardening-and-audit.md)。

---

## 工具 6：純 Rust 分層架構、Headless Parity 與結構閘門（融合 `craft-anything`）

### 適用場景
- 建置純 Rust 跨平台桌面軟體（`egui` / `eframe` / `winit`），需維持 L0–L6 嚴格分層、GUI 與 CLI/MCP 無頭等價性、無骨架程式碼與完整無障礙焦點控制。

### 通用工具腳本與規範
- **`scripts/audit_rust_architecture.py`**：掃描 Rust 工作區是否殘留 `todo!()` / `unimplemented!()`、未附帶 `// SAFETY:` 註解的 `unsafe` 區塊與鎖使用風險。
  ```powershell
  python <TOOLKIT_DIR>\scripts\audit_rust_architecture.py --root "D:\your-rust-app"
  ```
- **純 Rust 分層與無頭等價規範**：詳見 [layered-rust-desktop-architecture.md](references/layered-rust-desktop-architecture.md)。

---

## 工具 7：全載體智慧路由與本機工具鏈探測（融合 `reverse-skill` + `android-re` + `unpacktools`）

### 適用場景
- 面對未知檔案、Windows 厚客戶端、Android APK/DEX/SO、Electron 或封裝檔時，先探測本機實際可用工具並依靜態優先原則精準分流，避免盲猜命令。

### 通用工具腳本與規範
- **`scripts/probe_toolchain.ps1`**：一鍵探測本機已安裝的逆向、建置與對標工具版本（`node`, `rea`, `python`, `cargo`, `wix`, `gh`, `java`, `jadx`, `frida`, `adb`, `git`）。
  ```powershell
  powershell -ExecutionPolicy Bypass -File <TOOLKIT_DIR>\scripts\probe_toolchain.ps1
  ```
- **全載體智慧路由與跨平台逆向矩陣**：詳見 [master-routing-and-mobile-re.md](references/master-routing-and-mobile-re.md)（包含 Thick-Client 7 項必查清單、`Static-First` APK/SO 升級策略與 `Evidence → Finding → Path` 紀律）。

---

## 多語言轉 Rust 能力現況（依實際程式分支）

AutoLISP `.lsp`/`.mnl` 路由採完整詞法與括號解析，只接受整份檔案由單一主體的 `defun` 組成；本文僅可含參數／數值常數與 `+`、`-`、`*`、`/` 算術。不支援 AutoCAD `C:` 命令、AutoCAD API、局部變數、多主體、字串或其它 Lisp 形式時，整份檔案拒絕輸出；命令名稱清單不算函式轉譯。數值統一輸出 Rust `f64`，整數型別、錯誤處理、AutoLISP 動態語義及 AutoCAD host API 均未映射，因此即使 rustc 建置成功也不代表語義等價。2026-12-19 對真實安裝來源的初次批次發現 `.lsp` 路由曾只抽出 `C:` 命令名稱而仍回報已編譯；`Support/acadinfo.lsp` 的輸出只有命令名稱常數。該批 73 個成功產物不列為功能轉譯證據，已收緊轉譯器並將以真實來源重新盤點。詳見 `docs/toolkit-evolution/autocad-lisp-rust-source-review-2026-12-19.md`。

`polyglot_to_rust.py` 目前不是任意程式語言的完整等價編譯器。它按副檔名分流：C/C++/C#、AutoLISP/DCL、XAML/BAML、TypeScript/JavaScript、Python 與 Zig 各走不同的窄轉譯器；TypeScript/JavaScript 路由只接受完整來源檔均由受限介面宣告或有型別參數/回傳值的簡單函式構成，型別與函式本文未支援、或任何來源片段未被消耗時會拒絕整個檔案，不輸出空模組或局部假成功；它不支援一般 JavaScript bundle，也不代表 JS runtime 語義可等價映射。`.scr`、`.bat`、`.cls`、`.vbp`、JSON/XML/HTML/`.htt`/CSS 及 `.txt`/`.log`/`.prp`/`.prv`/`.encoding`/`.udl`/`.rtf` 文字資源路徑會把完整解碼來源文字與所有邏輯行保存成 Rust 靜態資料；`.htt` 使用 HTML 靜態資源分支；這些路徑都不會執行或重建原格式的 runtime、格式化呈現或應用行為。未帶 BOM 的非 UTF-8 檔案必須明確用 `--encoding` 指定來源編碼，嚴格解碼失敗即拒絕，不得忽略位元組。`.fxo` 只輸出 DXBC chunk 資訊；`.vlx`/`.dvb` 只列可見符號。DCL 分支會保留 tile 樹、父子層級、所有屬性原文與 `@include` 引用，產物仍只是資料描述，不含 DCL runtime 或行為。XAML 分支保留原始來源字串、XML 節點的命名空間/父節點/文字/尾端文字、元素屬性及 XML 註解/處理指令（namespace prefix 宣告由來源全文保留），產物仍是資料描述，不會執行 WPF 資源、繫結、事件或互動；XML 格式錯誤會拒絕輸出。BAML 分支僅在完整走到 DocumentEnd 且索引表嚴格解碼成功時，輸出可逆來源位元組表示、記錄 spans 與 Assembly/Type/Attribute/String 索引表；不實作 WPF 載入、版面、資源繫結、事件或 UI 行為。C/C++ 等轉譯器也不應因輸出或 Cargo 編譯成功就視為語義等價。


2026-12-20 真實 AutoCAD 解包 C# 批次 v13：轉譯器僅新增無 initializer、非 static/readonly、受支援 scalar 型別欄位（bool/byte/int/uint/long/ulong/float/double/string）的保守辨識。對 9,993 個實際 C# 來源逐檔翻譯並以 rustc 編成獨立 library，v12→v13 為 4,280→4,281 compiled subset、5,697→5,696 translation rejects、rustc rejects 仍為 16；既有成功輸出無 hash 變化，來源清單與來源 hashes 相同。唯一新增成功為 `acmgd/Autodesk.AutoCAD.MacroRecorderUi/UnitSysvars.cs`。完整逐檔證據見 `docs/toolkit-evolution/polyglot-batch-csharp-real-source-2026-12-20-v13.md` 與同名 JSON。這只證明受限轉譯輸出可編譯，沒有建立 C#/.NET 語義、跨檔依賴、AutoCAD 執行期、ABI 或產品等價；5,696 拒絕與 16 rustc 失敗仍未解。沒有跑測試套件或合成輸入。

2026-12-20 v16：另支援單行簡單 `static string Name => "literal";` C# property 作 Rust associated string constant，僅限無跳脫字串 literal 並保留名稱/值；Rust 取值語法與 C# property 不同，其他運算/型別不接受。真實 AutoCAD `MigrationCategoryNameGlobalStrings.cs` 的 11 個名稱與值逐一相同，並以 rustc 編譯。真實解包 9,993 個 C# v15→v16 全批次 4,286→4,287 個 compiled subset (+1)、5,691→5,690 translation rejects (-1)、rustc rejects 16 不變；既有成功產物 hash 無變化。逐檔證據見 `docs/toolkit-evolution/polyglot-batch-csharp-real-source-2026-12-20-v16.md` 與同名 JSON。

2026-12-20 v15 對直接繼承 `EventArgs` / `System.EventArgs` 的受限 C# class 子集，使用 Rust `CSharpEventArgs` marker trait 表達型別分類；只接受現有 class member parser 可完整消耗的 body，EventArgs 欄位/自動屬性型別必須已在 `CS_TYPE_MAP` 有明確對應，未知參考型別 fail closed。這不實作 CLR EventArgs、反射、delegate/event dispatch、跨組件相容或 AutoCAD 執行期。對真實 AutoCAD 解包 9,993 個 C# 來源逐檔轉譯/rustc：相較 v13，4,281→4,286 compiled subset (+5)、5,696→5,691 translation rejects (-5)、rustc rejects 仍16；既有成功 Rust 輸出 hash 均未變。完整逐檔證據見 `docs/toolkit-evolution/polyglot-batch-csharp-real-source-2026-12-20-v15.md` 與同名 JSON。

單檔 `--raw-bytes` 可將無法確定文字編碼的真實來源原樣輸出為 Rust `&[u8]` 常數，並附來源 SHA-256 與長度；它不做字元解碼、格式解析或功能轉譯，不能當作已解包語義。此模式不接受 `--encoding`，避免同時宣稱原始位元組與文字解碼。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py polyglot `
  --raw-bytes --input "path\to\real-source-file" --out "work\raw-source.rs"
```

C# 轉譯器新增固定大小 `StructLayout(LayoutKind.Sequential, Size=...)` 結構子集：僅接受已支援基本數值欄位、受支援的 `Pack`、`NativeCppClass`/`UnsafeValueType` 標記及可表示的結構大小；以 Rust `repr(C)`/`packed` 和明確尾端填補保留已聲明佈局。聯集、顯式偏移、參照/指標、複合欄位、未知屬性與無法精確表示的大小仍會拒絕。此路由只建立資料佈局，不能視為 C++/CLI、CLR、原生 ABI 互通或方法行為等價；實際來源轉譯及 Rust 函式庫編譯僅證明該子集可輸出與編譯。

C# enum 若巢狀於受支援的 struct，會攤平成 `<Struct>__<Enum>` Rust 名稱；`CSHARP_NESTED_ENUM_MAP_n` 只記錄原巢狀名稱與攤平名稱的對照，enum attribute 也只保存來源字串。這不是 CLR 巢狀型別、C++/CLI ABI 或執行語義等價。實際 AutoCAD 2027 解包 C# 來源 v9 批次（9,993 檔）相較 v8 新增 553 個可編譯子集；舊 3,675 個成功檔全部保留且輸出 SHA-256 不變，仍有 5,749 個轉譯拒絕和 16 個 rustc 拒絕。詳見 `docs/toolkit-evolution/polyglot-batch-csharp-real-source-2026-12-20-v9.md` 與逐檔 manifest。此為真實來源編譯證據，不代表功能、ABI、runtime 或產品等價；不得以合成案例或測試套件替代真實應用驗證。

C# enum 成員上的 `Description` 與 `XmlEnum` 僅將原始 attribute 字串保存至 `CSHARP_ENUM_MEMBER_ATTRIBUTES_n`，並記下對應 enum/member 名稱；不實作 .NET 設計階段描述、XML 序列化或反序列化。實際 AutoCAD 2027 解包來源 v11 批次在 v10 基礎上新增 34 個單檔 Rust 編譯成功，原先 4,230 個成功檔全部保留且輸出 SHA-256 不變，仍有 5,713 個轉譯拒絕和 16 個 rustc 拒絕。證據見 `docs/toolkit-evolution/polyglot-batch-csharp-real-source-2026-12-20-v11.md` 與逐檔 manifest。

`TypeConverter` enum attribute 以及 enum 成員的 `InternalUseOnly` / `Obsolete` 也只保留原始字串於相同 metadata 表。v12 真實來源批次相較 v11 新增 16 個單檔 Rust library 編譯成功；舊 4,264 個成功檔全部保留且輸出 SHA-256 不變，仍有 5,697 個轉譯拒絕和 16 個 rustc 拒絕。這不實作 TypeConverter、Obsolete 編譯診斷或內部 API 政策。證據見 `docs/toolkit-evolution/polyglot-batch-csharp-real-source-2026-12-20-v12.md` 與逐檔 manifest。

Windows 批次輸出若超過 220 字元安全路徑長度，會改寫到 `__long_paths__/<source-relative-path-sha256>.rs`，Rust library 使用相同來源路徑 SHA-256 命名；manifest 保留完整來源相對路徑、縮短策略和輸出/產物對應。仍無法安全表示的路徑或檔案系統寫入錯誤會逐檔記錄並繼續處理，不會中止整批。

真實 AutoCAD DCL 範例轉譯（依來源編碼明確指定；輸出為資料描述，不是可執行對話框）：
```powershell
py -3 <TOOLKIT_DIR>\scripts\polyglot_to_rust.py --input "<UNPACKED_ROOT>\support\acad.dcl" --encoding cp950 --out "C:\Temp\acad-dcl.rs"
py -3 <TOOLKIT_DIR>\scripts\polyglot_to_rust.py --input "<UNPACKED_ROOT>\install_assets\Express\yes_no.dcl" --encoding cp1252 --out "C:\Temp\yes-no-dcl.rs"
```

目錄批次轉譯/編譯使用既有 `toolkit.py polyglot` 路由；會遞迴逐檔處理支援副檔名、保留來源相對路徑、來源/輸出 SHA-256 與每檔狀態。對未支援語法及 Rust 編譯失敗分別記錄並以非零結束碼回報。輸出目錄必須新建或為空，且不得與來源樹重疊；manifest 必須放在來源樹之外。`--extensions` 可限定本輪檔案類型；manifest 分別列出不支援的副檔名與本輪被篩選排除的支援副檔名。未指定時涵蓋腳本所列全部可辨識副檔名。這仍是逐檔受限語法轉換，不會把所有語言語義合併成可執行的原應用。

```powershell
py -3 <TOOLKIT_DIR>\scripts\toolkit.py polyglot `
  --input-dir "<UNPACKED_ROOT>" `
  --out-dir "C:\Temp\autocad-rust-sources" `
  --manifest "C:\Temp\autocad-rust-sources.json" `
  --compile-rust
```

同日真實 BAML → Rust 資料路由：`--extensions .baml --compile-rust` 對解包內 466 個 `.baml` 全數輸出與個別編譯；每份 Rust 保存原始 BAML 的十六進位表示、連續記錄範圍，以及 assembly/type/attribute/string 索引。已逐檔由輸出十六進位重建來源 bytes 並重算來源/Rust/rlib SHA-256：466/466 精確回復、799,666 筆 spans 全數連續至 DocumentEnd，0 mismatch。證據 `docs/toolkit-evolution/baml-rust-real-source-2026-12-19.md`、`baml-rust-real-source-manifest-2026-12-19.json` 和 `baml-rust-real-source-integrity-2026-12-19.json`。這只證明真實 BAML 資料無損封裝及 Rust 可編譯，不是 WPF 執行期或 AutoCAD UI 等價；未跑測試套件或合成樣本。

真實 AutoCAD 2027 解包來源批次紀錄（2026-12-19）：enum 掃描改為詞法括號配對以避開大量 assembly attribute 導致的正規表示式回溯。全量 9,993 個 C# 中 359 份受限語法被轉譯、354 份獨立 Rust library 編譯成功、5 份編譯拒絕、9,634 份轉譯拒絕；非 C# 選定來源 176 份中，94 份轉譯/編譯、82 份因嚴格解碼拒絕。逐檔證據在 AIWCAD repo `docs/toolkit-evolution/polyglot-batch-csharp-real-source-2026-12-19-v2.json` 及 `polyglot-batch-noncsharp-real-source-2026-12-19.json`。這些是受限轉譯管線數據，尚未構建或執行 AutoCAD 等價應用；不能宣稱全語言或功能等價。
2026-12-20 C# enum 子集擴充：移除空 enum 拒絕，因 Rust transparent newtype 保留 enum 底層整數型別和可承載值，空 enum 沒有 named constant 時不需輸出常數。真實解包 9,993 個 C# 全量轉譯及逐檔 rustc：3,691 translated、3,675 compiled、16 rustc rejected、6,302 translation rejected；相較 v7 新增 109 個 compiled。新增來源、Rust 與 rlib hash 重讀差異為 0，既有成功檔退化和 Rust 輸出 hash 變更為 0。此前以 empty enum 為首個拒絕原因的 321 筆中，109 成功，212 仍因同檔其他不支援語法而拒絕。單檔編譯不代表跨檔建置、CLR/.NET 行為或應用等價；證據見 `docs/toolkit-evolution/polyglot-csharp-real-source-2026-12-20-v8.md` 及逐檔 manifest `polyglot-batch-csharp-real-source-2026-12-20-v8.json`。

Python 分支遇到未處理的運算式、比較、敘述、函式簽名、非單參數 `range`、超出 signed `i64` 的整數常數或未能保證每條路徑回傳整數時回報 `REJECTED`，不再以 `0i64` 代替未知運算式或靜默略過敘述。C# 分支的簡單 enum 現可映射八種合法基礎整數型別及其 `System.*` 名稱，保留有號／無號寬度、數值範圍、隱含遞增值與同值別名，並以 Rust newtype 產生轉換及位元運算；支援數值字面值的 `u/l/ul/lu` 後綴。`[Flags]` 的位元運算可表示，但 .NET enum 字串格式化不等價；`PublicApi`、`PrivateUseOnly` 只記為來源中繼資料註解。未支援的 enum 屬性、常數運算式、巢狀型別或其他類別成員必須拒絕；簡單屬性與 expression-bodied 方法的支援仍有限，因此單獨的 `AssemblyInfo.cs` 不會再變成空模組。真實 `QuickAccessToolBarBorders.cs`、`QuickAccessStandardCommands.cs` 均已轉譯並由 rustc 編譯，證據見 AIWCAD 倉庫的 `docs/toolkit-evolution/csharp-enum-underlying-rust-2026-12-19.md`；只證明兩個真實 enum 子集能編譯，不證明 .NET 執行期或整個 C# 行為等價。此前真實 `SICHINTF.cs` enum 證據仍見 `docs/toolkit-evolution/csharp-real-source-2026-12-19.md`。所有成功輸出均標記 `TRANSLATED_SUBSET_UNVERIFIED`。Python 參數/整數採 `i64`、加減乘使用 wrapping 運算，任意精度及 overflow 語義等價尚未建立，位移也不支援。其他語言轉譯器尚未完成同等語義覆蓋率與 fail-closed 審核，因此「所有語言完整轉 Rust」仍未達成。後續必須逐語言建立語法/語義涵蓋表、明確拒絕未支援構造、實際轉譯真實來源並在真實應用行為中對帳；不能用合成測試或單次 Rust 編譯宣稱準確。

對 C# enum，`NativeCppClass`、`CLSCompliant`、`Wrapper`、`InternalUseOnly`、`CompilerGenerated` 等已知屬性會連同原始 `[attribute(...)]` 文字寫入 `CSHARP_ENUM_ATTRIBUTES_n` 靜態資料，並繼續生成 enum 數值表示；這只保留文字資料，不執行 CLR/C++/CLI 屬性語意。未知屬性仍 fail-closed。這些 enum 子集即使可由 rustc 編譯，仍不等於原始型別 metadata 或執行期相容。

### Managed ECMA-335 ClassLayout 唯讀盤點

`scripts/audit_managed_class_layout.ps1` 使用執行中的 .NET SDK `System.Reflection.Metadata` 讀取真實 PE/CLI metadata，輸出 `ClassLayout`/`FieldLayout` 數量、TypeDef token、class size、packing size、欄位 token/offset 與原始 signature bytes/hash。它不載入或執行目標 assembly，也不產生合成來源。可用 `-TypeName` 限定精確 metadata type name，省略時輸出該 assembly 所有有明確 ClassLayout row 的型別；`-OutFile` 只接受不存在的新路徑，拒絕覆寫。Size/Pack 與欄位 signature 是布局證據，不單獨證明 C/C++ ABI、執行期物件大小或方法語意。

```powershell
& '<TOOLKIT_DIR>\scripts\audit_managed_class_layout.ps1' `
  -AssemblyPath '<APP_ROOT>\acdbmgd.dll' `
  -TypeName '$_TypeDescriptor$_extraBytes_33' `
  -OutFile 'work\acdbmgd-managed-layout.json'
```

### Managed method body 原始 CIL 保存

`scripts/extract_managed_cil_bodies.ps1` 以 .NET `System.Reflection.Metadata` 從真實 PE/CLI assembly 擷取每筆 MethodDef 的原始 CIL bytes，按 metadata token 分檔，並在 manifest 記錄來源 SHA-256、型別/方法名稱、RVA、body 狀態、長度與 SHA-256。它不載入或執行目標 assembly，不反編譯 native 方法，也不解碼 opcode 或 token 語義。混合 C++/CLI 中有 RVA 但不能由 PEReader 解讀為 CIL 的方法會保留為 `unresolved` 與錯誤文字，不會偽裝成 IL；無 RVA 的方法標為 `no-rva`。輸出目錄必須不存在。

```powershell
& '<TOOLKIT_DIR>\scripts\extract_managed_cil_bodies.ps1' `
  -AssemblyPath '<APP_ROOT>\MaterialLibraryParser.dll' `
  -OutputDirectory 'work\material-library-parser-cil' `
  -ManifestPath 'work\material-library-parser-cil.json'
```

### Managed assembly 與反編譯來源模組盤點

`scripts/decompile_managed_assembly.py` 提供 `managed-decompile` 通用路由，透過既有 ILSpy `ilspycmd` 對單一真實 PE/CLI assembly 產生 C# project，並保留來源 SHA-256、工具版本、每個輸出檔的大小與 SHA-256，以及 `Not supported` 等輸出標記數。輸出資料夾和 manifest 都必須是新路徑，避免覆寫。需要先有 ILSpy `ilspycmd`；可用 `--ilspycmd` 指定現有命令路徑。這只證明對指定 assembly 產生可追溯的反編譯輸出，不是原始碼復原保證。混合 C++/CLI assembly 的 native methods、ABI 與初始化行為可能不在 C# 輸出內，必須另做 native/managed 邊界分析；不得將 ILSpy 輸出直接當成完整、可執行或語義等價來源。

```powershell
python '<TOOLKIT_DIR>\scripts\toolkit.py' managed-decompile `
  --assembly '<APP_ROOT>\AcDxUi.dll' `
  --output-dir '<UNPACKED_ROOT>\source_managed_decompile_20261220\AcDxUi' `
  --manifest '<UNPACKED_ROOT>\source_managed_decompile_20261220\AcDxUi.manifest.json'
```

`managed-decompile-batch` 對明確 JSON 清單中的多個實際 assembly 逐一呼叫相同的單檔路由。清單可為路徑字串陣列，或 `{ "assemblies": [...] }`；相對路徑必須同時指定 `--assembly-root`。批次輸出根目錄和 batch manifest 都必須是新路徑。每完成一個 assembly 就原子更新 batch manifest，保留來源大小/SHA-256、單檔 manifest 路徑及雜湊、工具輸出與 exit code；中斷時已完成項目仍可追溯。此批次只對清單中的檔案執行 ILSpy，不能將路由候選數或批次成功數解讀成 assembly 語義、native ABI、功能或 UI 等價。

```powershell
python '<TOOLKIT_DIR>\scripts\toolkit.py' managed-decompile-batch `
  --assembly-list '<UNPACKED_ROOT>\managed-modules-to-decompile.json' `
  --assembly-root '<APP_ROOT>' `
  --output-root '<UNPACKED_ROOT>\source_managed_decompile_batch_20261220' `
  --manifest '<UNPACKED_ROOT>\source_managed_decompile_batch_20261220.manifest.json'
```

`scripts/audit_managed_assembly_source_coverage.ps1` 用執行中的 .NET `System.Reflection.Metadata` 讀取指定安裝樹的 DLL PE/CLI metadata，並按 DLL 檔名 stem 對照反編譯來源根目錄下的模組資料夾，列出 managed assembly、TypeDef 數、來源 C# 檔數、未配對模組與掃描錯誤。此工具不載入或執行目標 assembly、不呼叫應用 UI、不產生合成來源；`-OutFile` 僅接受不存在的新路徑。可選 `-ProcessId` 只讀取作業系統回報的該程序模組路徑，再用安裝目錄內 DLL 完整路徑精確對照來源目錄；結果只代表該程序當下快照。名稱/資料夾相符只證明模組層級有來源目錄，不證明逐型別/方法完整反編譯、語義轉譯或執行期等價。若目錄配對缺失，需回到安裝檔、解包 manifest 與來源資產逐項追查，不能直接推論該功能可刪除。

```powershell
& '<TOOLKIT_DIR>\scripts\audit_managed_assembly_source_coverage.ps1' `
  -AssemblyRoot '<APP_ROOT>' `
  -DecompiledRoot '<UNPACKED_ROOT>\decompiled_dotnet' `
  -ProcessId (Get-Process -Name acad | Select-Object -First 1 -ExpandProperty Id) `
  -OutFile 'work\autocad-managed-assembly-source-coverage.json'
```

### Managed TypeDef 與反編譯 C# 宣告逐名對帳

`scripts/audit_managed_typedef_source_coverage.ps1` 使用 Roslyn 靜態解析真實反編譯 C# 宣告，並使用 `System.Reflection.Metadata` 讀取指定安裝樹 DLL 的 PE/CLI TypeDef 名稱；不載入或執行目標 assembly、不呼叫 UI、不產生合成來源，也不執行測試。以來源資料夾與 DLL stem 作嚴格邊界，只有同一邊界中的精確 metadata type name 才列為命中；跨模組同名宣告只記候選，不計入命中。JSON 保留逐檔 SHA-256、Roslyn 語法錯誤、TypeDef 與來源宣告明細。這是名稱層級盤點，不是反編譯完整度分數：C++/CLI 編譯器產生型別、ILSpy 名稱轉換、重複 DLL stem 與無效反編譯語法都可能造成未配對；不得把未配對直接解讀成來源/功能遺失。命中也不證明成員、簽章、方法本文、資源或執行行為等價。

```powershell
& '<TOOLKIT_DIR>\scripts\audit_managed_typedef_source_coverage.ps1' `
  -AssemblyRoot '<APP_ROOT>' `
  -DecompiledRoot '<UNPACKED_ROOT>\decompiled_dotnet' `
  -OutFile 'work\autocad-managed-typedef-source-coverage.json'
```

## Wave 61–70：即時 UI 視覺／無障礙樹對標（14 維度儀表板）

- `visual-parity-auditor`（第 13 維度）新增旗標：`--pairs-json`（批次多畫面）、`--crop-diff-zones-dir`（每區 reference/candidate/4x diff 長條圖）、`--top-hotspots N`（前 N 個差異能量叢集）、`--hotspot-border-margin`（忽略四邊像素，預設 8）、`--annotate-hotspots-dir`（輸出標註熱點方框的 `<name>_hotspots.png`，需 `--top-hotspots > 0`）、`--baseline-report`（與前次稽核比較，產生 `delta_vs_baseline`）。
- `live-ui-capture`：依 `--plan-json` 啟動並操作兩個執行中的應用程式，擷取 UI 截圖與元素樹，輸出 `--out-json` 摘要清單，供視覺與無障礙稽核使用。
- `a11y-tree-auditor`（第 14 維度）：`--input-json <accessibility tree / ui.elements>`、`--viewport WxH`、`--out-json/--out-md`、`--fail-on-issues`；檢查未標示名稱的互動元素、缺角色、重複 id、退化矩形、超出視埠，並計算 `a11y_health_pct` 與 `critical_defects`。
- `parity-dashboard` 現為 14 維度：新增 `--a11y-report`，區段 `a11y_tree` 與「Accessibility Tree」列；搭配 `--baseline-dashboard` 時，`a11y_health_pct` 下降或 `critical_defects` 增加即視為回歸。
- `parity_pipeline.py`：新增 `--a11y-input-json`（與選用 `--a11y-viewport WxH`），自動執行 `a11y-tree-auditor` 並把報告交給儀表板；視覺維度沿用 `--visual-pairs-json`。

## Wave 71–79：待辦分域、主題對比修正、實機擷取與儀表板防線

- `stub_closure_auditor.py`：新增 `--group-by-domain` 與輸出欄位 `domain_breakdown`（依領域彙整佔位數）；每個佔位附上外圍 `fn` 定位（enclosing function）；新增 `analysis_geometry`、`render_visual` 兩種分類，以區分分析幾何與渲染視覺類待辦。
- `theme_parity_auditor.py`：對不達 WCAG 2.1 AA 的前景色，以最小位移演算法產生 `suggested_fg_hex`（4.5:1 文字／3:1 控制項）；新增 `--output-md` 輸出 Markdown 報告。
- `live_ui_capture.py`（計畫 JSON 步驟）：`wait_ready`（等待應用就緒後才擷取）；`click_element` 支援 `any_contains`（名稱含任一子字串即匹配）與 `optional`（找不到時略過而非失敗）；`crop_rect`（固定矩形裁切）與 `crop_to_bounds_of`（依指定元素邊界裁切）。
- `parity_dashboard.py`：新增 Edge 相似度回歸防線（Edge 分數低於基線即視為回歸）、`input_reports` 清單（記錄各維度輸入報告來源）、`--inherit-from-baseline`（缺少的維度報告沿用基線值）、「Engine Backlog by Domain」迷你表。
- `parity_pipeline.py`：新增 `--live-capture-plan`（先以 `live_ui_capture.py` 實機擷取，再餵入視覺與無障礙稽核）與 `--inherit-from-baseline`，端到端執行 14 維度。

## Wave 81–84：基線進步總覽與穩定差量

- `a11y-tree-auditor --inputs-json`：多畫面批次無障礙樹稽核。
- `parity-dashboard`：新增 `Improvements vs Baseline` 進步總覽。
- `stub-closure-auditor --baseline-report`：輸出 `Closure Delta vs Baseline`（新關閉的佔位／partial 清單）。
- `parity-pipeline --stub-baseline-report <json>`：搭配 `--stub-source-dir`，自動轉傳 `--baseline-report` 並寫出 `<reports-dir>/<prefix>_stubs.md`。

## Wave 85–97：獨立視窗擷取、快捷鍵診斷、整體評分與增量管線

- `a11y-tree-auditor --inputs-json <list.json>`：多畫面批次稽核，每個畫面各自產出 `a11y_health_pct` 與 `critical_defects`，並彙整成單一報告。
- `live-ui-capture`：
  - 新步驟 `capture_os_window`：以 `title_pattern`（視窗標題比對）定位任一 OS 頂層視窗；`client_area_only` 只擷取用戶區；以 `PrintWindow` 擷取，失敗時退回 `ImageGrab`；程序啟用 DPI 感知，座標與像素一致。
  - `--out-dir`：指定截圖輸出目錄，計畫內相對路徑皆以此為根。
  - 計畫根層 `"channel": false`：不啟動控制通道，僅擷取獨立 OS 視窗或次要對話框（無 `--control` 的應用程式也可用）。
- `menu-shortcut-parity-auditor`：
  - 每筆快捷鍵記錄來源 `file:line`。
  - 新診斷表 `## Own Shortcut Conflicts`（自身重複綁定）與 `## Missing Reference Accelerators`（參考端有、目標端缺的加速鍵）。
  - 通用 `ui.<id>` / `<id>` 包裝對分類為 `own_shortcut_wrapper_pairs`，不再誤報為衝突。
  - `--profile-zone`（Wave 93）：依區域設定檔限縮稽核範圍。
  - 執行期 `KeyboardShortcut` 表（`(sc(<mods>, Key::X), "cmd_id")`）擷取納入自身快捷鍵（Wave 94）。
  - 別名感知正規化（Wave 95）：記錄引擎 `.alias(&[...])` 的 `alias -> canonical_cmd_id`，`canonical_base` 去除 `ui.` 後再經別名解析（如 `redo` ↔ `mredo` 同綁 `CTRL+Y` 歸入 `own_shortcut_wrapper_pairs`）；兩個相異命令的真衝突仍列於 `own_shortcut_conflicts`。
- `visual-parity-auditor --align-search-radius <N>`：對各區域做完整 2D `(dx, dy)` 對齊網格搜尋，建議輸出 `best_dx_px`、`best_dy_px`、`edge_gain_pct` 與 `rgb_gain_pct`；`parity-dashboard` 於 Action Plan 顯示如 `titlebar dx=+0px dy=-1px (+8.25% edge)`，缺少 `best_dx_px`／`rgb_gain_pct` 的舊報告維持原格式。Wave 148：新增同義旗標 `--align-max-shift`（等同 `--max-shift-px`，預設 3）；當最佳偏移撞到搜尋邊界，`alignment_diagnostics` 該分區標記 `shift_saturated: true`（並記錄 `search_radius_px`），建議字串尾端補 ` [saturated at ±Npx; consider --align-max-shift]`，避免把飽和值誤當真實偏移。Wave 149：`parity_pipeline.py` 新增 `--visual-align-max-shift N`（正整數），於所有視覺審計步驟（含 `--live-capture-plan` 擷取後與 `--visual-pairs-json` 批次）透傳 `--align-max-shift N`。
- `stub-closure-auditor`（Wave 96）：相鄰的 `.params(...)` 呼叫繼承 `external_service` 範圍，不再把外部服務命令的參數宣告誤判為本地 stub。
- `sysvar-parity-auditor`（Wave 97）：參考目錄中含 `*` 的萬用字元項目（如 `*_TOOLPALETTEPATH`，對應帶設定檔前綴的登錄鍵）以 `fnmatch.fnmatchcase` 或去除前導 `*` 後的字尾比對已實作系統變數；命中項計入 `implemented_in_catalog`、不再列為缺漏，並於 JSON `wildcard_matched_vars`（萬用項 → 命中變數清單）透明記錄。
- `stub-closure-auditor --baseline-report <prev.json>`：新增 `closed_hard_stubs`、`closed_honest_partials`（相對基線已關閉的清單與計數）。
- `parity-dashboard`：
  - 有基線時自動輸出 `Improvements vs Baseline` 橫幅。
  - `overall_summary`：14 維度加權 `overall_parity_pct`、`dimensions_at_100_pct`、`dimension_scores`，以及依差距排序的 `remaining_gaps` 表。
- `parity-pipeline`：
  - `--stub-baseline-report <json>` 轉傳為 `stub-closure-auditor --baseline-report`。
  - 增量模式 `--inherit-from-baseline`：未變動的維度直接沿用基線，此時不需 `--unpacked-root`、`--source-root`、`--target-workspace`、`--bridge-crate`，只重跑有輸入的維度。

## Wave 98–99：多畫面視覺稽核批次模式

- `visual_screenshot_parity_auditor.py --batch-manifest <manifest.json>`（Wave 98）：manifest 為 `[{screen_id, reference, candidate, zones?, align_search_radius?}, ...]`（或 `{"screens": [...]}`），相對路徑以 manifest 所在目錄解析；逐畫面執行單對稽核，單一畫面失敗只記錄為 `status: "failed"`，不中斷整批。輸出 `mode: "batch"`、`screens_compared`、`screens_failed`、`mean_rgb_similarity_pct`、`mean_pixel_match_within_tol_pct`、`mean_edge_similarity_pct`、`worst_screen`、`per_screen`；不可與 `--pairs-json`、單對輸入、`--profile-zone`、`--baseline-report` 併用。
- `parity_dashboard.py --visual-report`（Wave 99）：同時接受單畫面報告、`--pairs-json` 批次報告與 `--batch-manifest` 批次報告。manifest 批次以各畫面平均值作為 `visual_parity` 的主指標（基線回歸規則照常適用），並以最差畫面作為 `worst_zone`；另輸出 `Visual Parity (Multi-Screen)` 列、`screen_count`、`screens_failed`、`min_rgb_similarity_pct` 與 `screens`；對齊建議以 `<screen_id>/<zone>` 標示。單畫面報告行為不變。

## Wave 100：管線整合批次視覺稽核

- `parity_pipeline.py --visual-batch-manifest <manifest.json>`：執行 `visual-parity-auditor --batch-manifest`，輸出 `<reports-dir>/<prefix>visual_batch_parity.json` 與 `.md`，並自動接入 dashboard 的 `--visual-report`。與 `--visual-pairs-json`、`--visual-ref-png/--visual-cand-png` 互斥；已給 `--visual-report` 時不重跑。既有單對流程與 `--inherit-from-baseline` 行為不變。

## Wave 101：邊界細線診斷

- `visual_screenshot_parity_auditor.py --profile-zone <zone>`（Wave 101）：每個區域額外輸出 `border_strip_diagnostics`（`top_0`、`top_1`、`bottom_0`、`left_0`、`right_0` 共 5 條 1px 邊界），各含 `mean_abs_rgb_diff`、`pct_over_tol`、`ref_median_hex`、`cand_median_hex`；Markdown 的 `## Zone Pixel Profile: <zone>` 下新增對應精簡表，可立即看出 1px 視窗框／chrome 邊框不一致。

## Wave 102：視窗外框 1px 自動診斷

- `visual_screenshot_parity_auditor.py`（Wave 102）：每次整圖稽核自動輸出 `window_frame_diagnostics`（整張圖最外圍 `top` y=0、`bottom` y=H-1、`left` x=0、`right` x=W-1 共 4 條 1px 邊），各含 `mean_abs_rgb_diff`、`pct_over_tol`、`ref_median_hex`、`cand_median_hex`、`mismatch`（`mean_abs_rgb_diff > tol`）；任一邊 mismatch 時 Markdown 自動加入 `## Window Frame 1px Border Diagnostics` 表，無需 `--profile-zone`。

## Wave 103：多畫面逐屏可行動診斷

- `visual_screenshot_parity_auditor.py --batch-manifest`（Wave 103）：每個 `per_screen` 項目新增 `window_frame_mismatches`（`count` + `sides` 清單，含 ref/cand hex）與 `color_calibration_suggestions`（最多前 3 筆）；批次 Markdown 新增 `## Per-Screen Actionable Findings`，彙整有對位位移建議、外框不一致或色差的畫面。

## Wave 104：可選擷取步驟

- `live_ui_capture.py`（Wave 104）：計畫中任一步驟可設 `"optional": true`；該步驟失敗（例如乾淨啟動時沒有啟動復原彈窗）時於步驟紀錄標記 `"skipped_optional": true`，不寫入頂層 `errors`、不影響 manifest `ok`；未標記 optional 的步驟行為完全不變。

## Wave 105：依新增元素裁切對話框

- `live_ui_capture.py`（Wave 105）：`screenshot` 步驟（需 `capture_a11y: true`）可設 `"crop_to_new_elements_from": "<先前步驟 name>"` 與選填 `"crop_pad": [左, 上, 右, 下]`（預設 `[12, 32, 12, 12]`）；以元素 ID 與該步驟基準比對，將截圖原地裁切為新增元素外框（加邊距並夾在圖像範圍內），步驟紀錄 `cropped_bbox`、`new_elements_count`；無新增元素時保留完整截圖並記 `crop_note: "no new elements"`。

## 已累積技術清單（持續擴充）
| 技術模組 | 類型 | 位置 |
|---|---|---|
| WiX v5 品牌 BMP 產生器 | Python 腳本 | `scripts/generate_wix_bmps.py` |
| 通用 Windows 視窗背景/前景擷取器 (`PrintWindow`) | Python 腳本 | `scripts/capture_win.py` |
| 零容差像素比對、掃描線量化與對比度檢視器 | Python 腳本 | `scripts/vision_diff.py` |
| 一鍵式鎖檔、驗證與 1px 變異測試閘門 | Python 腳本 | `scripts/parity_gate.py` |
| **像素差異 × UIA × 原始碼自動根因定位引擎** | Python 腳本 | `scripts/parity_doctor.py` |
| **自動位移 `(dx, dy)` 與 RGB 色碼差反推引擎** | Python 腳本 | `scripts/smart_fix_advisor.py` |
| **雙端實機前景／背景擷取對標戰情引擎 (`PrintWindow` / 實際螢幕)** | Python 腳本 | `scripts/live_duel.py` |
| **自進化工程記憶庫 (`record` / `recall`)** | Python 腳本 | `scripts/evolve_brain.py` |
| **自我演化閉環主引擎 (掃描→蒸餾知識→循環)** | Python 腳本 | `scripts/evolution_loop.py` |
| **C/C++・PE `DIALOGEX`・CUIX 直接轉譯 Rust 程式碼引擎** | Python 腳本 | `scripts/c_to_rust_transpiler.py` |
| **多格式／部分語法轉 Rust 引擎（語義覆蓋仍待逐語言證明）** | Python 腳本 | `scripts/polyglot_to_rust.py` |
| Managed assembly／反編譯來源目錄唯讀對帳器 | PowerShell 腳本 | `scripts/audit_managed_assembly_source_coverage.ps1` |
| Managed TypeDef／反編譯 C# 型別宣告逐名唯讀對帳器 | PowerShell + Roslyn | `scripts/audit_managed_typedef_source_coverage.ps1` |
| **端到端 PE + C → 獨立 Rust `.exe` 成品重建引擎** | Python 腳本 | `scripts/app_rebuilder.py` |
| **Phoenix Forge 全自動鍛造引擎 (解包→轉譯→編譯→啟動實拍驗證)** | Python 腳本 | `scripts/phoenix_forge.py` |
| **Apex Evolver 全域自主普查×跨界對帳×自我演化總腦** | Python 腳本 | `scripts/apex_evolver.py` |
| **全產品 UI 幾何藍圖＆千顆控制項批次 Rust 生成器 (`blueprint`)** | Python 腳本 | `scripts/batch_ui_blueprint.py` |
| **三合一全 UI 自動重建引擎 (DIALOGEX + CUIX + BAML, `ui-reconstruct`)** | Python 腳本 | `scripts/universal_ui_reconstructor.py` |
| **OS 系統色票與真實字型檔 SHA-256 同步器 (`theme-sync`)** | Python 腳本 | `scripts/sync_os_theme_to_egui.py` |
| **原版 vs Rust 行為錄製與擾動重播對標引擎 (`rust-anything`)** | Python 腳本 | `scripts/behavior_replay_gate.py` |
| **純 Python PE `.rsrc` (`DIALOGEX`/選單/快捷鍵/圖示/IAT/EAT) 解析器** | Python 腳本 | `scripts/deep_pe_rsrc_extractor.py` |
| **PE 全媒體資源無損匯出器 (BMP/PNG/ICO/Manifest, `pe-dump`)** | Python 腳本 | `scripts/pe_full_asset_dumper.py` |
| **PE Export x86-64 機器碼直讀轉 Rust 橋接器 (`bin2rust`)** | Python 腳本 | `scripts/binary_to_rust_bridge.py` |
| **x86-64 CFG 符號反編譯轉 Rust × FFI 差分驗證器 (`cfg-lift`)** | Python 腳本 | `scripts/x86_64_cfg_rust_lifter.py` |
| **REA 佇列派送 × PE IAT/字串解析偽 Rust 產生器 (`rea-dispatch`)** | Python 腳本 | `scripts/rea_decompile_dispatcher.py` |
| **原生目錄批量函式提升與 REA 佇列建置器 (`batch-lift`)** | Python 腳本 | `scripts/batch_rea_lifter.py` |
| **Qt `.qm`・Chromium `.pak`・Color Book `.acb` 二進位解碼器** | Python 腳本 | `scripts/deep_cad_formats.py` |
| **通用 Color Book (`.acb`) 解碼與 Rust 色票表匯出器 (`acb-decode`)** | Python 腳本 | `scripts/acb_color_decoder.py` |
| **通用編碼熵值・XOR 週期與明密對照解碼推導器 (`format-infer`)** | Python 腳本 | `scripts/format_cipher_correlator.py` |
| **抗量子密碼審計 (Shor/Grover) 與純 Rust LWE 格密碼原型 (`pqc-audit`)** | Python 腳本 | `scripts/pqc_crypto_auditor.py` |
| **防禦性安全 Crew Playbook × OCSF 遙測 × Shadow 知識圖譜 (`sec-crew`)** | Python 腳本 | `scripts/security_crew_playbook.py` |
| **無頭自動化回歸驗收總跑手 (`regress`)** | Python 腳本 | `scripts/headless_regression_runner.py` |
| **四合一端到端對標編排總管線 (`e2e-pipeline`)** | Python 腳本 | `scripts/e2e_parity_pipeline.py` |
| **全引擎跨界融合總匯流排 (`synergy`)** | Python 腳本 | `scripts/synergy_fusion_bus.py` |
| **WPF / .NET `.resources` 與 `.baml` 萃取器** | Python 腳本 | `scripts/deep_dotnet_baml_extractor.py` |
| **WPF `MSBAML` 完整記錄索引及無損 Rust 資料封裝（不含 WPF runtime）** | Python 腳本 | `scripts/polyglot_to_rust.py`、`scripts/deep_baml_decompiler.py` |
| **WPF BAML DataBinding/Command 轉 `egui` 狀態機生成器 (`baml-egui`)** | Python 腳本 | `scripts/baml_to_egui_state.py` |
| **Frida GDI/Menu 執行期解密資產擷取與 Rust 常數表匯出器 (`runtime-harvest`)** | Python 腳本 | `scripts/runtime_asset_harvester.py` |
| **Win32 HMENU/WM_COMMAND 次級彈窗自動走訪爬蟲 (`crawl-ui`)** | Python 腳本 | `scripts/ui_state_crawler.py` |
| **背景 DLL 原版實例化 × Rust 逐像素比對引擎 (`visual-align`)** | Python 腳本 | `scripts/auto_visual_align_loop.py` |
| **實機 Win32 `PrintWindow` 閉環像素座標收斂引擎 (`visual-align-loop`)** | Python 腳本 | `scripts/visual_align_closed_loop.py` |
| **Rust 遷移遙測、LTO 效能與 A/B 差分等價評估引擎 (`migrate-eval`)** | Python 腳本 | `scripts/migration_telemetry_engine.py` |
| **極速 Magic-Byte 跨架構偵察與 Needle 切片引擎 (`lean-recon`)** | Python 腳本 | `scripts/lean_recon_engine.py` |
| **邊界與 SplitMix64 差分模糊測試預言機 (`fuzz-oracle`)** | Python 腳本 | `scripts/differential_fuzz_oracle.py` |
| **MSVC C++ RTTI 類別與 Rust Trait 自動重組引擎 (`rtti-recover`)** | Python 腳本 | `scripts/cpp_rtti_reconstructor.py` |
| **著色器漸層 Stops × 動畫時間軸曲線擬合引擎 (`anim-parity`)** | Python 腳本 | `scripts/shader_anim_parity_engine.py` |
| **Electron `app.asar` 原生解包與 IPC/API 掃描器** | Python 腳本 | `scripts/deep_asar_unpacker.py` |
| **Android APK/DEX/SO 免 JADX 直讀器** | Python 腳本 | `scripts/deep_apk_inspector.py` |
| **二進位 DLU 規格 × Rust 原始碼跨界對帳引擎** | Python 腳本 | `scripts/spec_to_code_reconciler.py` |
| **跨界修復對標計畫自動生成器 (`patch_plan.md`)** | Python 腳本 | `scripts/auto_patch_generator.py` |
| **Magic-Byte 智慧識別與 REA 自動調度引擎** | Python 腳本 | `scripts/smart_unpack.py` |
| **發佈前全自動總閘門 (架構+防洩+變異；未附 checklist 不宣稱 parity)** | Python 腳本 | `scripts/evolve_gate.py` |
| **原始安裝樹與解包輸出逐檔覆蓋率稽核 (`coverage`)** | Python 腳本 | `scripts/audit_unpack_coverage.py` |
| **獨立分母嚴格認證／評分器 (223 必測項 × 12 類別，證據綁定／唯一性／反造假)** | Python 腳本 | `scripts/strict_parity_audit.py` |
| **視覺辨識、差異區聚類、全域/局部/次像素位移、色票/對比/縮放/結構盤點與色彩遮罩模板匹配** | Python 腳本 | `scripts/visual_recognize.py` |
| **零容差像素 + 逐節點結構化 UIA 鎖定/驗證閘門 (`parity-gate`)** | Python 腳本 | `scripts/parity_gate.py` |
| 通用 UIA RawView 控制項樹快照器 | PowerShell 腳本 | `scripts/uia_snapshot.ps1` |
| 實機截圖 Y 軸與色碼 Diff 工具 | Python 腳本 | `scripts/audit_ui_pixel_diff.py` |
| 按鈕圖示與資產零缺檔檢查器 | Python 腳本 | `scripts/audit_cuix_icons.py` |
| 倉庫與發佈物憑證防洩掃描器 | Python 腳本 | `scripts/audit_repo_secrets.py` |
| Rust 分層與零骨架 / Unsafe 檢查閘門 | Python 腳本 | `scripts/audit_rust_architecture.py` |
| 本機逆向/建置/對標工具鏈一鍵探測器 | PowerShell 腳本 | `scripts/probe_toolchain.ps1` |
| 逆向解包與零骨架重建工程規範 (REA + ADR 0003) | 參考文件 | `references/reverse-engineering-pipeline.md` |
| 零差異桌面對標與量測方法論 | 參考文件 | `references/zero-diff-parity-methodology.md` |
| **嚴格認證、反造假、視覺辨識與偏移聚類通用規範** | 參考文件 | `references/strict-parity-audit-and-recognition.md` |
| 100x 工程品質閘門與三輪打磨循環 | 參考文件 | `references/engineering-polish-and-gates.md` |
| 桌面應用與私有倉庫防禦性安全審計清單 | 參考文件 | `references/security-hardening-and-audit.md` |
| 純 Rust 分層架構與無頭等價工程規範 (`craft-anything`) | 參考文件 | `references/layered-rust-desktop-architecture.md` |
| 全載體智慧路由與跨平台逆向矩陣 (`reverse-skill`) | 參考文件 | `references/master-routing-and-mobile-re.md` |

## 通用完整來源編譯器：預設來源建置

`universal_full_compiler.py` 是多格式抽取與 Rust 原始碼／函式庫建置管線，不是可保證任意語言語義等價的通用編譯器。預設只編譯從真實來源抽取的 Rust 函式庫；合成 UI／PE 應用殼、合成外掛、圖檔探針、命令／選單／快捷鍵矩陣、CLR 與變數探針一律略過。只有明確提供 `--with-internal-probes` 才會啟用，且探針結果不得作為應用功能、操作或畫面對標證據。Rust 編譯成功只表示產生的來源可編譯，不代表功能、互動或視覺等價。未支援語法及來源覆蓋缺口必須保留為未解項目，不得宣稱任意語言已完整轉成 Rust。

2026-12-19 意外執行合成探針事件及證據界線記錄於 [interrupted-full-compiler-probes-2026-12-19.md](../../docs/toolkit-evolution/interrupted-full-compiler-probes-2026-12-19.md)。該次輸出明確排除於證據之外。

### ZIP 封裝逐成員抽取（`scripts/extract_zip_containers.py`，`toolkit.py zip-extract`）

此工具用於已確認為 ZIP 的真實應用封裝；逐封裝記錄來源路徑與雜湊、每個成員的 CRC-32／大小／SHA-256，先在既有解包樹中找逐位元組相同成員，只將缺少者寫入一個全新補充目錄。輸出保留來源封裝相對路徑及封裝內路徑，避免同名封裝成員互相覆寫。ZIP 成員名稱未標 UTF-8 時，可用 `--metadata-encoding` 指定已核實的 legacy 編碼，例如 CP932；不可只因解碼後「看起來正常」就推定編碼。封裝錯誤、危險路徑、重複大小寫不敏感路徑、連結／特殊檔和加密成員都令該批次拒絕發佈；逐成員讀取至 EOF 以觸發 ZIP CRC 驗證。manifest 必須位於來源樹與解包樹之外，destination 必須是解包樹內尚不存在的新目錄。精確成員位元組只證明資料保存，不證明封裝語義、外部引用、runtime 或應用完整性。

路由盤點另辨識檔頭為 `(DWF Vxx.xx)` 後接 ZIP local-file header 的 `.dwf`；這類檔可明確傳入 `.dwf` 走同一逐成員抽取器。這只解開 ZIP 成員，不解碼 DWF 圖面／頁面語義、外部引用或 Design Review／AutoCAD 顯示行為。

ZIP 成員抽取器也可用於副檔名不是 `.zip`、但已由真實檔案內容確認為 ZIP 的封裝。AutoCAD 2027.1.1 實際更新包中的 `.adix` 是一個已驗證的例子：先用內容辨識／路由盤點確認 ZIP，再以 `--extensions .adix` 抽取；不可只憑副檔名推定格式。這仍只驗證封裝成員位元組，不推定安裝映射或執行期行為。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py zip-extract `
  --source "<APP_ROOT>" --unpacked "<UNPACKED_ROOT>" `
  --extensions .dwf --destination "<UNPACKED_ROOT>\source_container_members_dwf_20261219" `
  --manifest "work\dwf-member-extraction.json"
```

當真實 ZIP 的 member name 沒有 UTF-8 flag，且從封裝原始位元組／產品語系來源確認為 CP932 時，可在同一命令加入 `--metadata-encoding cp932`。工具仍會拒絕含反斜線或 Windows 不相容元件的路徑；不得先替路徑字串做模糊替換。

### TAR／TAR.XZ 安全逐成員抽取（`scripts/extract_tar_containers.py`，`toolkit.py tar-extract`）

對真實 TAR/TAR.XZ 安裝快取逐封裝記錄來源大小／SHA-256，逐成員保存路徑、宣告大小和實際 bytes SHA-256；每個檔案讀取至 EOF，實際位元組數必須等於 TAR 宣告大小。TAR 不具通用成員 CRC 欄位，故使用 outer TAR SHA-256 與 member SHA-256 保存來源證據。拒絕絕對或 traversal 路徑、反斜線／磁碟機路徑、重複大小寫不敏感路徑、連結及非 regular 成員。只將新成員寫到解包樹內全新補充目錄；若整批遇到錯誤，撤銷暫存輸出並記錄 withheld 狀態。既有解包樹內只有大小與 SHA-256 都相同的檔案才算 exact reuse。此工具抽取 TAR 成員位元組，不解讀 MSI／EXE／ADIX 等內層容器語義或 installer/runtime 行為。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py tar-extract `
  --source "C:\Autodesk\WI" --unpacked "<UNPACKED_ROOT>" `
  --extensions .tar .tar.xz `
  --destination "<UNPACKED_ROOT>\source_odis_tar_members" `
  --manifest "work\odis-tar-member-extraction.json"
```

### PE SFX 內嵌 7z 封裝抽取（`scripts/extract_7z_pe_sfx.py`，`toolkit.py pe-7z-sfx`）

需要 Python `pefile` 與 `py7zr`。工具只讀取 PE overlay，要求在憑證表前恰好找到一個 7z signature；驗證 7z start-header 與 next-header CRC-32 和封裝邊界；預檢成員路徑、大小寫不敏感重複名稱與 symlink；抽取到新的暫存目錄，逐檔回讀大小／CRC-32／SHA-256 後再發佈至新目錄。它不啟動 SFX、Setup.exe、封裝內 7za.exe 或其他成員。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py pe-7z-sfx `
  --source "<APP_INSTALL_DIR>\Autodesk_AutoCAD_2027_1_1_Traditional_Chinese_zh-TW_setup_webinstall.exe" `
  --unpacked "<UNPACKED_ROOT>" `
  --destination "<UNPACKED_ROOT>\source_webinstall_sfx_members_20261220" `
  --manifest "<TARGET_WORKSPACE>\docs\toolkit-evolution\autocad-webinstall-sfx-extraction-2026-12-20.json"
```

### MSI 內嵌 CAB 唯讀抽取（`scripts/extract_msi_cabinets.py`，`toolkit.py msi-cabinets`）

只透過 Windows Installer Database API 以 `MSIDBOPEN_READONLY` 讀取 MSI 的 `Media` 與 `_Streams`，依 Media 表中 `#cabinet.cab` 名稱逐位元組匯出相符的內嵌 CAB stream，並記錄 MSI／CAB 大小與 SHA-256。會檢查 CAB `MSCF` 簽章；缺少 Media 所指 stream 或讀取位元組不完整即回報錯誤。Media 中不以 `#` 開頭的外部 CAB 只列為 unresolved，不會猜測路徑或讀取安裝來源。不執行 MSI、custom action、管理安裝或 EXE；CAB 內容尚需獨立解壓與核對，此工具不解析 MSI table 語義或安裝行為。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py msi-cabinets `
  --input "<UNPACKED_ROOT>\source_odis_all_tar_container_members_20261220" `
  --output "<UNPACKED_ROOT>\source_odis_msi_embedded_cabinets_20261220"
```

### CAB 逐成員安全盤點與抽取（`scripts/extract_cab_containers.py`，`toolkit.py cab-extract`）

Windows-only 路由，先用系統 `expand.exe -D` 讀真實 CAB 成員清單，再拒絕磁碟機／絕對／traversal／空元件／大小寫不敏感重複路徑，通過後才呼叫 `expand.exe` 抽取到新的隔離目錄。每個 CAB 與成員保留 SHA-256／大小；回讀輸出的相對路徑集合必須與盤點清單相符。只解 CAB 成員，不依 MSI File／Component／Directory 表推導最終安裝路徑，不執行內含 EXE 或 MSI。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py cab-extract `
  --source "<UNPACKED_ROOT>\source_odis_msi_embedded_cabinets_20261220" `
  --output "<UNPACKED_ROOT>\source_odis_msi_cab_members_20261220"
```

### MSI File table 到真實 payload 對帳（`scripts/audit_msi_payload_mapping.py`，`toolkit.py msi-payload-map`）

以只讀 Windows Installer API 取得 `File`、`Component`、`Directory` 與可用的 `MsiFileHash` 表。內嵌 CAB 的資料列依 File primary key／FileSize 對應已抽出的 CAB member；無 CAB 的資料列依長檔名／FileSize 對應外層 ODIS TAR 成員。每個唯一候選都重讀大小、SHA-256，若 MSI `MsiFileHash` 有 MD5 則再重算比對；空檔案的全零 hash sentinel 會單獨標記，不視為 MD5 不符。Directory 鏈保留成 symbolic root property + raw/default target segments，不解析安裝屬性、不執行 MSI actions；資料列不唯一或雜湊不符會使命令失敗。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py msi-payload-map `
  --input "<TARGET_WORKSPACE>\work\nested-msi-inputs-v2-2026-12-20" `
  --cab-manifest "<UNPACKED_ROOT>\source_odis_msi_cab_members_20261220\cab-extraction-manifest.json" `
  --tar-manifest "<TARGET_WORKSPACE>\docs\toolkit-evolution\autocad-odis-all-tar-container-extraction-2026-12-20.json" `
  --unpacked "<UNPACKED_ROOT>" `
  --output "<UNPACKED_ROOT>\source_odis_msi_payload_mapping_20261220"
```

### MSI 自訂動作與執行序列唯讀盤點（`scripts/audit_msi_install_actions.py`，`toolkit.py msi-actions`）

只讀開啟真實 MSI 資料庫，保留 `CustomAction` 的原始 Type／Source／Target、基本型別、可辨識的 in-script／rollback／commit／async／continue 位元，以及 Execute、UI、Admin、Advertise sequence 的 Action／Condition／Sequence。序列動作連結至同名 CustomAction 定義；其餘列為 Windows Installer 標準動作或未解析項目。可選 `--payload-map` 串接 MSI File key 到已核實的 CAB/TAR 真實 payload；Binary 表 Data stream 直接透過 MSI 唯讀 API 匯出，並逐筆重讀大小與 SHA-256。條件與動態屬性不求值，不執行 MSI、custom action、EXE 或 DLL；因此此盤點不證明實際安裝分支或動作結果。輸出目錄必須不存在，避免覆寫既有證據。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py msi-actions `
  --input "<TARGET_WORKSPACE>\work\nested-msi-inputs-v2-2026-12-20" `
  --payload-map "<UNPACKED_ROOT>\source_odis_msi_payload_mapping_v5_20261220\msi-payload-mapping-manifest.json" `
  --output "<UNPACKED_ROOT>\source_odis_msi_install_actions_20261220"
```

### MSI 登錄元件安裝路徑與 payload 位元組核對（`scripts/audit_msi_installed_component_paths.py`，`toolkit.py msi-installed-paths`）

Windows-only 唯讀盤點。輸入先前的 `msi-payload-map` manifest、其中一筆 MSI 相對路徑及明確 ProductCode。工具核對 Windows Installer 登錄快取 MSI 的 SHA-256，讀取登錄 Transform，對唯讀資料庫 handle 套用 Transform，查詢轉換後的 File／Component 表，再呼叫 `MsiGetComponentPathW` 與 `MsiQueryComponentStateW` 查詢 component path/state 及 per-user managed、per-user unmanaged、per-machine context state。回傳路徑及由檔案型 Component key path 推導的同目錄 sibling 候選都逐檔重算 SHA-256；manifest 保留 Installer 狀態碼、context API error/state、原始 component path、候選推導方法與未解析狀態。輸出檔不得已存在。

這只盤點目前機器上的已登錄產品／元件狀態；`INSTALLSTATE_NOTUSED` 表示 Windows Installer 回報該元件在電腦上停用，不能推論來源 payload 不存在或已從封裝移除。只有檔案型 Component key path 可用於同目錄 sibling 推導，非檔案 key path 不猜檔案位置。工具不執行 MSI install／repair／remove、CustomAction、EXE 或 AutoCAD。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py msi-installed-paths `
  --payload-map "<UNPACKED_ROOT>\source_odis_msi_payload_mapping_v5_20261220\msi-payload-mapping-manifest.json" `
  --msi-relative-path "11676114835709963329/x64/zh-TW/acadps/acadps.msi" `
  --product-code "{28B89EEF-A101-0404-2102-CF3F3A09B77D}" `
  --out "D:\Temp\acadps-component-paths.json"
```

### ONNX 計算圖與權重抽取（`scripts/extract_onnx_models.py`，`toolkit.py onnx-audit`）

需要 Python `onnx` 套件。工具依 ONNX protobuf schema 載入模型但不執行圖，遞迴索引 ModelProto 的欄位／子訊息，並將所有內嵌 `TensorProto.raw_data` 逐位元組輸出為獨立權重檔；manifest 保留來源模型雜湊、graph/node/opset 統計、tensor 路徑與每個輸出雜湊。外部 tensor data 只記錄宣告位置，不追讀模型樹以外的檔案；未以 `raw_data` 儲存的 tensor 數值維持在 protobuf 欄位索引中。這不執行模型、不產生 Rust 推論 runtime，也不證明呼叫端如何使用模型。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py onnx-audit `
  --source "<APP_ROOT>" --unpacked "<UNPACKED_ROOT>" `
  --destination "<UNPACKED_ROOT>\source_onnx_payloads_20261219" `
  --manifest "work\onnx-extraction-20261219.json"
```

### 解包路由覆蓋盤點（`scripts/audit_extraction_route_coverage.py`）

此工具唯讀掃描真實安裝來源，依目前明確列出的 PE 靜態盤點、CAD 格式、通用 CFBF stream、CFBF VBA 專案來源、DGN V7/ISFF 記錄與 V8 頁面抽取、DWF ZIP 容器、ONNX protobuf、CUIX、BAML、ASAR、APK、OpenType／WOFF 字型、點陣影像、Polyglot 副檔名與 ZIP 成員抽取／識別路徑，逐檔列出路由可用性、來源雜湊及覆蓋報告提供的精確位元組候選。DGN 專用路由另要求 `.dgn` 副檔名及辨識出的 V7/ISFF 或 CFBF 檔頭；CFBF stream 路由以 CFBF 檔頭辨識，不限副檔名；CFBF `.dvb` 和 `.xls` 另有 VBA source route；DWF 路由必須同時符合 `.dwf` 副檔名、版本檔頭及緊接其後的 ZIP local-file header；ONNX 以副檔名提供候選路由，由解析器實際讀取 protobuf schema。對 `.config` 副檔名，含 XML declaration 的來源會優先分類為 `APPLICATION_CONFIG_XML`，再列出 `application-config-parser`，避免被一般 `XML_DOCUMENT` 分類截走。它不執行抽取器，不證明路由已實際運行、抽取完整、轉譯等價或功能等價。`asset-bytes-rust` 與 `zero-byte-resource-preserver` 分類為 `preservation_only`：只能證明/提供原始位元組保存，不算格式解析路由。報告會分開列出 `files_with_only_preservation_routes`、`files_without_non_preservation_route_candidate` 及每個檔案的兩種路由候選；因此 `files_with_no_route_in_this_catalog=0` 不能解讀為所有檔案都有可解析路由。`files_with_no_route_in_this_catalog` 僅表示此報告明列的路由目錄未辨識，不可推論為整個技能包都沒有相關工具或檔案已遺失。搭配來源相同且 `sha256_checked=true` 的覆蓋報告可避免重算來源雜湊；工具會核對來源路徑、檔案數、每個相對路徑與檔案大小，任何差異都列為 stale/inconsistent。
XML 路由除已知目錄型格式外，也依 UTF-8/ASCII 或 UTF-16 XML declaration 識別，與副檔名無關；此識別只提供 `xml-resource-tree-parser` 候選，實際 well-formedness 仍由 XML parser 判定。
路由盤點另會依標準 NRBF SerializedStreamHeader 辨識 `safe-nrbf-record-extractor`，並將零位元組檔案標為 `zero-byte-resource-preserver`；兩者都是路由候選，不代表所有內容都已轉譯。MicroStation RSC 依已知檔頭而非副檔名辨識，因此具 `MicroStation Resource File - Version 5.0` 的 `.mui` 亦會列出靜態索引路徑。
PE 來源會讀取 `e_lfanew`、COFF/Optional Header、CLR data-directory entry 與 section table；帶 CLR metadata 的 PE 不列為 native，無 `IMAGE_SCN_MEM_EXECUTE` section 的 native PE 標為 `PE_MZ_NATIVE_NO_EXECUTABLE_SECTION` 並保留 `pe-static-inventory`，只有無 CLR metadata 且至少有一個 executable section 的 PE 才列出 `ghidra-native-static-decompiler`、normalized p-code 和 raw p-code 候選。ELF 與 Mach-O/universal-binary signature 也列出 Ghidra 候選路由。這些都只是工具路由可用性；Ghidra 不保證每個函式均可分析。

### COM 型別庫 metadata 抽取（`scripts/extract_com_typelib_metadata.ps1`）

對 `MSFT` 檔頭的 `.tlb` 使用 Windows `oleaut32!LoadTypeLibEx` 的 `REGKIND_NONE` 讀取 `ITypeLib`／`ITypeInfo`，不註冊型別庫、不啟動 COM server。可用 `-SourcePath` 處理單檔，或以 `-SourceListJson` 傳入真實檔案絕對路徑的 JSON 字串陣列批次處理。輸出 library/type/GUID/version、coclass/interface 關聯、member IDs、方法/欄位、參數名稱、方向旗標、巢狀 VARTYPE 描述，並 byte-exact 複製來源及 SHA-256 對帳。x64 的 32-bit `HREFTYPE` 依 union 低 32 位元解碼，避免 `IntPtr.ToInt32()` 溢位。常數 VARIANT 值、完整 COM ABI/marshaling、伺服器實作與應用行為不包含在此 metadata 擷取範圍。此路由可用於解析，不表示功能已轉 Rust 或已接入 AIWCAD。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py com-typelib-index `
  -SourcePath "D:\path\to\real-library.tlb" -OutDir "work\com-typelib-index"

# 以 UTF-8 JSON 字串陣列處理多個真實來源；來源檔名必須互異：
python <TOOLKIT_DIR>\scripts\toolkit.py com-typelib-index `
  -SourceListJson "work\real-typelib-paths.json" -OutDir "work\com-typelib-batch"
```

```powershell
python <TOOLKIT_DIR>\scripts\audit_extraction_route_coverage.py `
  --source "<APP_ROOT>" `
  --coverage-report "path\to\coverage-current-rechecked.json" `
  --json "work\extraction-route-coverage.json" --md "work\extraction-route-coverage.md"
```

也可透過統一入口 `toolkit.py extraction-route-coverage` 呼叫同一個唯讀盤點器；這個入口不執行各格式抽取器，也不把可用路由計為已完成抽取：

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py extraction-route-coverage `
  --source "D:\path\to\installed-app" --coverage-report "work\coverage-current.json" `
  --json "work\extraction-route-coverage.json" --md "work\extraction-route-coverage.md"
```

`extraction-run-evidence` 把實際路線執行的標準 JSON manifest 接回逐檔 route inventory，並重算來源、工具腳本及每個輸出檔的大小與 SHA-256。manifest schema 為 `toolkit-extraction-run-v1`，必須包含 `run_id`、`route_id`、相同的 `source_root`、一個或多個 `tools[]`（每項 `path`/`sha256`）、存在的 `output_root`，以及 `records[]`；每筆 record 提供 `source_relative_path`、`source_size_bytes`、`source_sha256`、runner 宣告的 `status` (`complete`/`partial`/`failed`)、具體 `scope` 和 `outputs[]`（相對於 output_root 的 `path`、`size_bytes`、`sha256`）。目前檔案與 manifest 宣告 SHA-256 不同時，若儲存庫歷史含有完全相符的工具位元組，會記錄驗證到的 Git commit；同 run_id 只有在來源、工具、處理記錄與輸出雜湊相同時才合併副本，內容不同仍列為衝突。例：

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py extraction-run-evidence `
  --coverage-report "work\extraction-route-coverage.json" `
  --run-manifest "work\one-real-route-run.json" `
  --json "work\extraction-run-evidence.json" --md "work\extraction-run-evidence.md"
```

可重複傳入多個 `--run-manifest`。如需把批次清單或其它必要的上游證據綁入 run，可選填 `supporting_root` 與 `supporting_files[]`；每項使用相對於 supporting_root 的 `path`、`size_bytes`、`sha256`，稽核器會重新計算並將其結果納入該 run 的驗證。`VERIFIED_RUN_OUTPUTS` 僅表示該筆來源、所列工具當下位元組、支持檔與列出的輸出位元組重雜湊相符，而且 route id 存在於該來源列；manifest 的 `status`/`scope` 仍是 runner 宣告，並非完整語義證明。若原始執行記錄沒有保存工具雜湊，事後記錄的目前工具雜湊不能證明歷史執行時使用的二進位完全相同。缺少 manifest 的來源會明列為無執行證據。即使所有輸出驗證成功，整體應用解包完整度仍標 `NOT_PROVEN`；這不是測試套件或應用等價驗收。

### 解包覆蓋率工具 v3（`scripts/audit_unpack_coverage.py`）

報告分開記錄大小寫不敏感的相對路徑命中、跨目錄同檔名候選、跨目錄 SHA-256 位元組相同，以及未映射相對路徑。未映射相對路徑不等於已證實遺失；同名不等於相同內容。對重新分層／反編譯輸出，不能用單一計數宣稱完整度，必須逐容器對帳原始模組、資源 ID 與解碼輸出。SHA-256 只證明位元組一致，不證明功能等價。根目錄的 JSON 對帳報告不會被重讀成原始 manifest；`--resource-reconciliation-report` 可指定同一 source/output scope 的 `resource-manifest-reconciliation-v1` 報告，依 manifest、module 與 resource ID 唯一 join，逐筆列出來源資源內容匹配結果、source candidate paths 與同名候選歧義。這只驗證該報告聲明的 dialogs/menu 引用範圍，不外推到未引用資源或全應用。

SHA-256 掃描前後會重新盤點來源樹與輸出樹，逐項比較相對路徑、大小和 `mtime_ns`。只有大小等於至少一個安裝來源檔的輸出檔才需計算 SHA-256；不同大小不可能與來源逐位元組相同，但仍完整列入路徑、名稱和數量盤點。若掃描期間有新增、刪除或修改，報告會標示 `scan_stability.stable=false` 並以非零狀態結束；不得把這份結果交給 extraction-route-coverage 當作穩定覆蓋證據，應待樹內容固定後重跑。

輸出若含 `native_exports.json` 和 `decompiled_dotnet/`，v3 另按 PE 模組 stem 對照原生匯出模組鍵與已辨識的程式來源副檔名（C/C++、C#、Rust、Python、JS/TS、Go、Java、Kotlin、Swift、VB/F#）。報告列出匯出鍵、來源檔 stem、聯集映射與逐模組未映射清單。這是名稱索引，不證明完整解包、語義等價或執行期載入；資源 ID、重新命名內容與 runtime 資產仍須另行對帳。可用 `--native-exports`、`--decompiled-dir` 覆寫自動偵測路徑。保留 `unmapped_modules` 清單供逐項追查，不能將其直接稱為已遺失檔案。

### 原始安裝來源檔精確位元組盤點與補入（`scripts/supplement_exact_source_files.py`）

將安裝來源與解包目錄分開掃描，按 SHA-256 找候選，再逐位元組確認；清單保留相對路徑、大小、雜湊、同名候選與精確命中路徑。唯讀模式不改動任何來源。補入模式必須明確指定副檔名和一個位於解包目錄內、尚不存在的補充目錄；`--include-no-extension` 可將無副檔名來源納入明確副檔名清單。工具只複製在整個解包樹內都沒有完全相同位元組的來源檔，保留來源相對路徑，逐檔驗證後再以目錄重新命名完成。既有檔案不會覆寫。來源樹、解包樹必須互斥，manifest 必須放在兩者之外。此工具只證明選定副檔名檔案的原始位元組是否存在／已補入，不證明轉換資產語義、資源 ID 關聯、執行期載入或應用功能完整性。

```powershell
# 唯讀盤點指定的真實來源類型：
python <TOOLKIT_DIR>\scripts\toolkit.py exact-source-supplement `
  --source "<APP_ROOT>" `
  --unpacked "<UNPACKED_ROOT>" `
  --extensions .js .lsp .mnl .dcl .xml .xaml .html .css `
  --out "C:\Temp\autocad-source-exact-audit.json"

# 只將上述來源類型中缺少完全相同位元組的檔案複製到全新目錄：
python <TOOLKIT_DIR>\scripts\toolkit.py exact-source-supplement `
  --source "<APP_ROOT>" `
  --unpacked "<UNPACKED_ROOT>" `
  --extensions .js .lsp .mnl .dcl .xml .xaml .html .css `
  --copy-missing-to "<UNPACKED_ROOT>\installed_source_exact_20261219" `
  --out "C:\Temp\autocad-source-exact-supplement.json"
```

### 兩份檔案清單對照已安裝位元組（`scripts/reconcile_file_manifests.py`）

唯讀讀取兩份 JSON 檔案清單，以正規化完整路徑欄位連接資料列，逐一重新雜湊更新清單列出的實際安裝檔，輸出兩版來源大小／SHA-256、安裝檔大小／SHA-256、版本差異轉移、缺少路徑與來源清單雜湊。可用 `--left-filter`、`--right-filter` 篩選例如套件來源，並以 `--path-prefix` 限定 VFS 子樹；欄位名稱可用 CLI 參數指定。工具不修改來源清單、來源套件或安裝檔；雜湊差異只代表位元組不同，不能推斷安裝原因或功能影響。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py manifest-reconcile `
  --left "baseline-install-map.json" --right "update-install-map.json" `
  --path-prefix "VFS/" --right-filter "package_archive=x64/acadshared/acadshared.adix" `
  --out "work\baseline-update-installed-reconciliation.json"
```

### AppxBlockMap 靜態索引（`scripts/extract_appx_blockmap.py`，`toolkit.py appx-blockmap`）

只讀解析 `AppxBlockMap.xml`，保存來源 XML 的大小與 SHA-256、成員路徑、未壓縮大小、local-file-header 大小、每個壓縮區塊的大小與 SHA-256，以及可選的整檔 `FileHash`。嚴格檢查 XML 根節點、路徑安全性、重複路徑、Base64 SHA-256 長度和數值欄位。區塊雜湊屬於壓縮封裝區塊，不可當成解壓後檔案雜湊；缺少 `FileHash` 時必須保留為未知，不可推測。此工具不讀取或抽取相應封裝 payload，也不證明安裝時間順序。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py appx-blockmap `
  --blockmap "C:\ProgramData\Autodesk\ODIS\metadata\AdIX\{package-id}\AppxBlockMap.xml" `
  --out "work\appx-blockmap-index.json"
```

### PE 對話框／選單資源 manifest 對帳工具（`scripts/audit_resource_manifest.py`）

逐筆把 `dialogs.json`、`menus.json` 對到真實來源 PE 資源樹，核對資源 type/ID 是否存在，並比對解析後的對話框尺寸、控制項 ID/樣式/文字/位置，以及選單樹文字與命令 ID。報告保存來源 PE 雜湊、各資源 payload 雜湊、語言 variant、多重同名來源候選及失敗。它只驗證 manifest 引用的 dialog/menu 項目，不代表未引用資源或整個應用解包完整。索引會雜湊真實 payload，但不寫出 payload 檔案。

```powershell
python scripts\audit_resource_manifest.py `
  --source "<APP_ROOT>" `
  --unpacked "<UNPACKED_ROOT>" `
  --out "work\resource-manifest-reconciliation.json"
```

### 全 PE 資源葉位元組覆蓋盤點（`scripts/audit_pe_resource_coverage.py`）

對來源樹內所有 PE 候選檔逐一解析資源樹，將每個有界資源葉的路徑、大小及 SHA-256 與解包樹內全部檔案逐一核對。報告保留來源模組 SHA-256、非 PE 候選、無 `.rsrc` 模組、解析錯誤、每個精確命中及未命中 payload。可選 `--dump-dir` 將完整原始 payload 匯出到一個全新目錄，按來源模組相對路徑和資源 ID 分層；每個匯出檔會再次驗證大小及 SHA-256，且不覆蓋現有檔案。之後可帶 `--verify-existing-dump` 重讀來源並驗證既有補充包，這個模式不寫入 payload。基線比對會排除補充包本身，避免把新增內容誤算成原解包已有內容。此工具只回答「原始 payload 位元組是否仍存在」，不能把未命中當成遺失：解碼、反編譯、重組、改名轉換的資料必須使用格式專屬解析器及來源 ID 對帳。它是靜態來源盤點，不操作應用程式，也不產生合成資料。

```powershell
python <TOOLKIT_DIR>\scripts\audit_pe_resource_coverage.py `
  --source "<APP_ROOT>" `
  --unpacked "<UNPACKED_ROOT>" `
  --out "work\autocad-all-pe-resource-coverage.json" `
  --dump-dir "<UNPACKED_ROOT>\source_pe_resources_raw"
# 對既有資源補充包重新驗證，禁止寫入：
python <TOOLKIT_DIR>\scripts\toolkit.py pe-resource-coverage `
  --source "<APP_ROOT>" `
  --unpacked "<UNPACKED_ROOT>" `
  --out "work\autocad-all-pe-resource-coverage-verified.json" `
  --dump-dir "<UNPACKED_ROOT>\source_pe_resources_raw" --verify-existing-dump
```

### 全 PE 資源類型的結構解碼路由覆蓋（`scripts/audit_pe_resource_decode_coverage.py`）

此盤點器要求前述完整 `pe-resource-payload-coverage-v1` 報告，會重讀實際來源 PE 並核對模組 SHA-256，再執行 `deep_pe_rsrc_extractor.py` 的既有 parser。parser 會保留所有標準及 custom root type 的 resource ID 路徑、大小和 SHA-256；盤點器將每筆路徑與前述來源 PE resource coverage manifest 精確對帳，記錄缺漏、額外、重複及 payload 差異。輸出逐模組／資源類型計數，明確區分目前有結構解碼輸出的 dialogs、menus、string entries、accelerators、version、toolbar、REGISTRY 與圖示資源連結，及只由原始 payload 保全但此 parser 沒有結構解碼器的類型。這只證明 resource leaf inventory/provenance 和工具目前的解碼路由，不宣稱資料已完整解碼或與應用行為等價；不得將 parser 輸出筆數直接當成語義完整率。

可選 `--icon-output` 會啟用既有 group-icon→`.ico` 匯出器，要求輸出目錄為新目錄或空目錄，並逐一記錄來源資源路徑、語系、image resource IDs、內含影像數、檔案大小及 SHA-256 readback；來源 `RT_ICON` 依資源語系精確連結，缺少來源圖像時整組不輸出並以非零結束。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py pe-resource-decode-coverage `
  --source "<APP_ROOT>" `
  --coverage "<TARGET_WORKSPACE>\work\all-pe-resource-leaf-audit-verified-2026-12-20.json" `
  --icon-output "<TARGET_WORKSPACE>\work\pe-resource-icons-new-run" `
  --out "<TARGET_WORKSPACE>\work\pe-resource-decode-coverage-icons-v4-2026-12-20.json"
```

### 解碼 PE resource payload 內的點陣影像（`scripts/audit_pe_resource_images.py`）

此路由直接讀取完整 PE resource coverage manifest 所指向的原始 payload，不依賴輸出檔副檔名；逐筆重核安裝模組 SHA-256 以及 payload size/SHA-256，再交給通用 raster parser 解碼。它會保存來源 PE 相對路徑、resource path 和影像 metadata。加上 `--export-dir` 時，會把每個已解碼影格轉成 RGBA PNG，逐筆核對輸出 PNG 雜湊及解碼後的 RGBA 像素雜湊；此轉換保留解碼器輸出的像素，不保留來源容器 metadata、ICC 資料或動畫封裝。解碼失敗的項目會列在錯誤清單並令指令非零結束。影像解碼只證明 payload 可讀及其像素資料，不證明 UI 用途或畫面等價。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py pe-resource-images `
  --coverage "<TARGET_WORKSPACE>\work\all-pe-resource-leaf-audit-verified-2026-12-20.json" `
  --resource-types "#10" `
  --export-dir "<TARGET_WORKSPACE>\work\pe-resource-rcdata-png-new-run" `
  --out "<TARGET_WORKSPACE>\work\pe-resource-rcdata-image-decode-new-run.json"
```

### 從 PE resource payload 解碼 DIB（`scripts/audit_pe_resource_dib.py`）

PE `#2` RT_BITMAP 常見 payload 是沒有 `BM` file header 的 DIB。`pe-resource-dib` 僅接受有界 `BITMAPINFOHEADER` 40-byte 格式，按 header 宣告檢查平面、尺寸、色深、壓縮、調色盤／遮罩和像素資料範圍；只在記憶體加上 BMP file header 後交給 Pillow 解碼，再匯出逐影格 PNG。報告逐項記錄來源模組雜湊、資源路徑、payload 大小／雜湊及每個 PNG 的回讀雜湊。尚未支援的 DIB header 或壓縮格式會明確列為錯誤，解碼結果不證明圖像的 UI 用途或 Rust 呈現等價。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py pe-resource-dib `
  --coverage "<TARGET_WORKSPACE>\work\all-pe-resource-leaf-audit-verified-2026-12-20.json" `
  --out-dir "<TARGET_WORKSPACE>\work\pe-resource-bitmaps-new-run" `
  --manifest "<TARGET_WORKSPACE>\work\pe-resource-bitmaps-new-run.json"
```

### 解析 PE resource 內的 Adobe PDFL 字型 metrics（`scripts/audit_pe_resource_font_metrics.py`）

`pe-resource-font-metrics` 掃描所選 PE 資源 payload；只有前 64 bytes 是與 resource name 相符的 ASCII 名稱、NUL 結尾且補零的項目才視為格式候選。解析 Adobe PDFL 的 0x68-byte metrics header、signed 16-bit 欄位、first-glyph/count/record-format 欄位、glyph-name base-3 hash、width，以及固定 4-byte 或變長 glyph-name records。每筆來源 PE 與 payload size/SHA-256 都逐項回核；不符合候選簽章的 payload 保留路徑、大小和 SHA-256 並列計數，不猜測格式。已觀察的格式來自 AutoCAD 2027 `DL210pdfl.dll` Ghidra 靜態讀取路徑，僅可推論此已證實格式，不代表所有 Adobe PDFL 版本或其他產品完全一致。報告不把未有明確語義的 header 欄位自行命名，也不表示 PDF 輸出或字型渲染行為已重建。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py pe-resource-font-metrics `
  --coverage "<TARGET_WORKSPACE>\work\all-pe-resource-leaf-audit-verified-2026-12-20.json" `
  --resource-types "#10" `
  --out "<TARGET_WORKSPACE>\work\pe-resource-pdfl-font-metrics-new-run.json"
```

### 解碼 Adobe PDFL WXE 字元分類表（`scripts/audit_pe_resource_wxe_encoding_info.py`）

`pe-resource-wxe-encoding-info` 以已解包真實 `DL210pdfl.dll` 的 reader evidence 為版本鎖：來源 SHA-256 必須為 `1cc3d8820dd54961b419006bc2168c57428ed9f9f1563e7ae3a39384fe432a7d`。reader 對 resource index 25/26 載入 `WXEENCINFO` 與 `WXEPDFDOCENCINFO`，各為 512 bytes；路由依 256 個 little-endian u16 值逐 byte 輸出 bit table、來源大小／hash及資源路徑。`PDWordFilterString` 與 `PDWordSplitString` 的 reader 直接以輸入 byte 索引該表，並使用 `0x0008/0x0010/0x0020/0x0100/0x0200/0x0400/0x4000` 等 mask；報告保留原始 flags，不為尚未證明的 bit 指派名稱。版本或 reader SHA 不符時拒絕宣稱解碼。這是字元分類資料結構，不等於 PDFL 分詞、文字 shaping 或 PDF 輸出功能已移植。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py pe-resource-wxe-encoding-info `
  --coverage "<TARGET_WORKSPACE>\work\all-pe-resource-leaf-audit-verified-2026-12-20.json" `
  --resource-types "#10" `
  --out "<TARGET_WORKSPACE>\work\pe-resource-pdfl-wxe-encoding-info-new-run.json"
```

### 從 PE resource payload 解析 XML（`scripts/audit_pe_resource_xml.py`）

此路由直接檢查資源 payload 的 XML prolog/root 標記，不依賴副檔名；辨識前會略過 BOM、空白及連續完整的前置 XML comment。對所選資源類型逐筆重核 PE 模組 SHA-256 及 payload size/hash，再使用通用 XML resource parser 建立節點／屬性／文字樹。非 XML payload 只計數略過，XML 候選解析錯誤會保留來源路徑並令指令非零結束。解析樹不代表資源載入端或 UI 行為已重建。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py pe-resource-xml `
  --coverage "<TARGET_WORKSPACE>\work\all-pe-resource-leaf-audit-verified-2026-12-20.json" `
  --resource-types "#10" `
  --out "<TARGET_WORKSPACE>\work\pe-resource-rcdata-xml-new-run.json"
```

若同一模組名稱找到多個來源，必須逐筆檢視 `source_candidate_evidence`，確認正確語系來源，而不能只依任一候選命中判定。

### 從 PE resource payload 盤點 HTML（`scripts/audit_pe_resource_html.py`）

此路由先核對來源 PE module SHA-256 及每筆原始 payload 大小／SHA-256，再依 HTML 開頭標記辨識 HTML。它使用 Python `HTMLParser` 輸出含行列位置的 tag、attribute、text、entity、comment 與 declaration event stream；非 HTML payload（例如資源型別下的影像資料）只計數略過。編碼只接受 BOM 或 payload 內的 `charset` 聲明，無聲明時按 UTF-8 嚴格解碼；無法解碼會保留來源路徑並使命令非零結束。`--include-xmlish-markup` 可選擇把 XML prolog、root 或前置註解後的 XML-like payload 也輸出為 tolerant event stream；這不取代嚴格 XML parser 的語義樹，解析差異仍須分開記錄。`--lossless-byte-map-fallback` 可對無 BOM／charset 且 UTF-8 無效的 payload 以 Latin-1 U+00XX 逐 byte 可逆映射產生標記事件；此時文字編碼／語義仍標為 unresolved，raw bytes 才是權威內容。事件索引不宣稱瀏覽器呈現、CSS 排版、腳本行為或 Rust UI 等價。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py pe-resource-html `
  --coverage "<TARGET_WORKSPACE>\work\all-pe-resource-leaf-audit-verified-2026-12-20.json" `
  --resource-types "#23" `
  --out "<TARGET_WORKSPACE>\work\pe-resource-html-real.json"
```

### PE cursor 群組與 cursor payload 對帳（`scripts/audit_pe_resource_cursors.py`）

此路由對實際 PE coverage manifest 中的 `RT_GROUP_CURSOR`（`#12`）及 `RT_CURSOR`（`#1`）逐筆核對來源模組雜湊、payload 大小與 SHA-256。群組的 `RESDIR` 依 Microsoft 格式讀取 WORD width/height、planes、bit count、payload size 與 resource ID；cursor payload 開頭的 `LOCALHEADER` 提供 hotspot，後續影像 bytes 原樣放入 `.cur`。關聯鍵為同一來源 PE、cursor resource ID 與語系；輸出會重新讀取並核對每個 `.cur` image slice。無法完整配對或回讀不一致時回傳非零。此路由不判定 cursor 的 UI 用途或 runtime 顯示結果。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py pe-resource-cursors `
  --coverage "<TARGET_WORKSPACE>\work\all-pe-resource-leaf-audit-verified-2026-12-20.json" `
  --export-dir "<TARGET_WORKSPACE>\work\pe-cursors-real" `
  --out "<TARGET_WORKSPACE>\work\pe-cursors-real.json"
```

### PE DXBC shader 資源結構解包（`scripts/audit_pe_resource_dxbc.py`）

此路由預設只做第一階段解包：盤點名為 `SHADER` 的 PE resource payload，重核來源 PE SHA-256、payload size/hash、DXBC 宣告總長、chunk directory、各 chunk 邊界與相互重疊；完整容器、各 chunk payload/span 與未歸屬 gap 均以 SHA-256 命名輸出並逐檔回讀驗證，保留每筆 PE module/resource ID provenance。預設不得產生 Rust；只有完成解包審查後明確加入 `--emit-rust` 才產生 `dxbc_resources.rs`，該選項屬第二階段。此路由不反組譯 shader instructions、不翻譯 HLSL/DXBC 為 WGSL，也不證明 GPU execution/render parity。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py pe-resource-dxbc `
  --coverage "<TARGET_WORKSPACE>\work\all-pe-resource-leaf-audit-verified-2026-12-20.json" `
  --export-dir "<TARGET_WORKSPACE>\work\pe-dxbc-rust-data" `
  --out "<TARGET_WORKSPACE>\work\pe-dxbc-rust-data.json"
```

產生的 module 可直接以 Rust compiler 建置（`include_bytes!` 會從 module 同目錄載入 `payloads`）：

```powershell
rustc --crate-name autocad_dxbc_resources --crate-type lib --edition=2024 `
  "<TARGET_WORKSPACE>\work\pe-dxbc-rust-data\dxbc_resources.rs" `
  -o "<TARGET_WORKSPACE>\work\pe-dxbc-rust-data\libautocad_dxbc_resources.rlib"
```

### DWG／DWT 版本標頭盤點（`scripts/deep_cad_formats.py`）

`cad-unpack` 的 `.dwg`／`.dwt` 路由讀取並回報六位元組版本簽章及已知 release 對照。此路徑不解析圖面實體、字典、object stream、圖層、文字或 DWG 加密／壓縮資料。`cad-header-batch` 對真實來源逐檔執行此標頭盤點，輸出每檔資料及 `toolkit-extraction-run-v1` 來源／工具／輸出雜湊；所有記錄明確標為 header-only partial route，不代表 DWG 內容完整解包。建置工具／轉譯器不可將此標頭摘要當成圖面內容完整抽取。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py cad-header-batch `
  --source "<APP_ROOT>" `
  --output-root "<UNPACKED_ROOT>\cad-header-records" `
  --manifest "<UNPACKED_ROOT>\cad-header-records.route-run.json"
```

### OpenType／WOFF 字型 metadata 與 cmap 盤點（`scripts/audit_font_metadata.py`）

`font-audit` 使用 fontTools 讀取 WOFF2、WOFF、TrueType、OpenType 的 family/subfamily/full/PostScript/version 名稱、table tags、glyph 數、cmap Unicode codepoint 範圍、OS/2 度量、固定寬度標記、variation axes 與色彩／SVG glyph table tags；逐檔記錄來源 SHA-256、大小及解析錯誤。加 `--run-manifest` 會另輸出逐檔 metadata JSON 和來源／工具／輸出雜湊 route evidence，解析失敗逐檔標為 partial。此解析不導出每個 glyph outline，不驗證 shaping、hinting、fallback、rasterization 或應用中的實際文字呈現；輸出不等於 Rust 字型引擎或 UI 等價。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py font-audit `
  --source "<APP_ROOT>" --extensions .woff2 .woff .ttf .otf `
  --out "work\font-metadata.json" `
  --run-manifest "work\font-metadata.route-run.json"
```

### 點陣影像 metadata、頁格與解碼盤點（`scripts/audit_raster_image_metadata.py`）

`image-audit` 使用 Pillow 解碼 PNG、JPEG、GIF、BMP、TIFF，使用有界 RGBE 掃描線解析器解碼 Radiance HDR；DDS 目前只驗證標準 128-byte 標頭並保留未解碼狀態。記錄真實來源相對路徑、大小、SHA-256、寬高、模式、frame/page 數、動畫時長／disposal、透明資訊、ICC profile hash 與 EXIF 欄位 ID。加 `--run-manifest` 會產生逐檔 metadata JSON 和來源／工具／輸出雜湊證據；DDS 標頭-only 和解析錯誤保留為 partial。它不解析 SVG／向量內容、不推斷圖示應用位置或互動用途，也不證明 AutoCAD/AIWCAD 的畫面呈現等價。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py image-audit `
  --source "<APP_ROOT>" `
  --extensions .png .jpg .gif .bmp .tif .dds .hdr `
  --out "work\raster-image-metadata.json" `
  --run-manifest "work\raster-image-metadata.route-run.json"
```

### AutoCAD 繪圖驅動設定解析（`scripts/audit_cad_driver_assets.py`）

`cad-driver-audit` 解析真實來源 `.drc` JSON 的完整結構並以原始位元組保存 `.json`；解析 `.pc3`、`.ctb`、`.stb`、`.pmp` 及 `.pss` PIA v2 header、zlib stream 與宣告壓縮／解壓長度，解壓文字 payload 到逐來源路徑的 `.txt`，也解析 PC3 v3 JSON。PSS 使用 `PIAFILEVERSION_2.0,plotstampcompress` 標頭。每個輸出保留來源和產物 SHA-256。壓縮 PIA 內層設定 grammar 尚未建模，因此文字輸出是無損 payload extraction，不代表完整設定語義或繪圖驅動 runtime 等價。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py cad-driver-audit `
  --source "<APP_ROOT>" `
  --out-dir "<UNPACKED_ROOT>\cad_driver_assets_20261219_v2" `
  --manifest "work\cad-driver-assets.json"
```

### AutoCAD #LID 拼字字典解析（`scripts/audit_dictionary_assets.py`）

`dct-audit` 依實際 `#LID` magic/header 辨識文字型 `.dct`，嚴格以 CP1252 解碼及 CRLF 邊界解析每筆字典紀錄，保存原始 byte-for-byte `.dct.txt` 與含原文、詞項、tab 欄位、行號及 record bytes 的 JSON 索引。Header 中 count-like 數值與實際筆數分開記錄；不一致時列為待釐清的欄位候選，不自行推定欄位意義。加 `--coverage-report` 會只處理清冊中宣告的 `dct-text-dictionary-parser` 來源；`--run-manifest` 會逐檔保留來源／工具／輸出雜湊，未解析項標為 partial。零位元組 placeholder 與非 `#LID` 二進位 morphology 變體不當作文字字典；本工具不實作拼字或形態分析 runtime。

`ssce-dct-audit` 依 `W\0\x05\x01` 真實簽章解析 SSCE compressed lexicon 外層 section framing，保留逐段 payload、兩個 type-3 NUL 分隔字串區塊，並按 type-4 descriptor 表建立 type-5 segment key/offset/size 索引；按 Ghidra 反編譯的 `FUN_180010e20` grammar 解開前綴重用、literal 與 suffix/token 控制碼，輸出逐字典 `.words.tsv` 的原始 word bytes 和 byte-preserving Latin-1 顯示欄。會 fail closed 檢查段落長度、key mode、索引界限、segment 重疊/缺口、控制碼/索引範圍與資料是否完整到 EOF；所有原始 payload 仍同時保存。顯示欄不宣稱 locale/codepage 轉換，也不實作 SSCE 拼字、形態分析 runtime 或 AutoCAD 功能。真實來源盤點、獨立逐字典對帳與限制見 `docs/native-ghidra-autocad-2027-2026-12-19.md`。
`audit_extraction_route_coverage.py` 也以此簽章將 `.dct` 分派到 `ssce-compressed-lexicon-parser`；該盤點只列出路由可用性，不代表已執行抽取或已完整解包。

### LM4 Morphology 字典（reader-checked header 與原始 payload 保留）

`lm4-morphology-preserve` 接受符合實際 AutoCAD `.dct` 的 `Morphology:` 標籤、copyright 行、零填補、offset 64 的八個 little-endian u16 原值、兩字元 locale code，以及 offset 84 的 `LM4` 標記。另按真實 `libspel.dll` reader 的反編譯條件檢查 256-byte fixed header：offset 84 `LM`、offset 86 flags、offset 88 u32 值、offset 116/117 兩個 checksum 與對應限制式；並以 raw hex、SHA-256 和 64 個位置索引保留 reader 讀取的後續 128-byte metadata block，未知欄位不賦予語義。Schema v4 依 reader 的 count/offset 算式拆出七段串流與分頁 u32 table，分別輸出原始 bytes、offset、長度、count、SHA-256，要求區段連續重建到 EOF。Schema v5 再把 reader allocation/pointer 算式映射成 stream 1 位移參照及 stream 2–7 的型別子區間；slot 以 native reader offset 命名，保留未知語義，並記錄反編譯函式中可見的 accessor 關係。Schema v6 另將分頁 u32 table 依實際查詞程式的 bit operations 輸出逐筆 TSV：原始 u32、low-6 view、有號負值條件、bits 6–25 的 20-bit index view、bits 16–26 的重疊 11-bit view；這些是觀察到的位元操作，不表示完整 morphology 語義。它仍輸出原檔、84-byte 前綴、marker 起至 EOF 的原始 bytes。八個 u16 與七段串流/table entry 不命名未證實語義，LM4 morphology 行為不解碼；靜態 caller 路徑不證明 runtime 成功載入或功能已復刻，`acspl26_dll` resolver 對應仍未確認。未知/不匹配檔案保留為未解，不會強行分類。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py lm4-morphology-preserve `
  --source-dir "<APP_ROOT>\Support" `
  --out-dir "<UNPACKED_ROOT>\source_morphology_lm4_reader_regions_NEW" `
  --manifest "<UNPACKED_ROOT>\morphology_lm4_reader_regions_NEW_manifest.json"
```

### libspel.dll spell_init locale/codepage map

`libspel-codepage-maps` is a version-locked static extractor for the analyzed `libspel.dll` SHA-256 `BDDA3E8FFDCBDF1F123299EE5A7C8D33CC3A396907950801D48AFC93F4181D14`. It reads the DLL's locale profile strings and replays the 0x700-byte character-map initialization writes observed in `spell_init`, emitting one 1,792-byte map for each profile 1250/1251/1252. It does not load the DLL or decode dictionary records. The AutoCAD `accore.dll` caller table maps the three LM4 files to those profiles: `cat.dct`→1252, `csy.dct`→1250, `rus.dct`→1251. This establishes the byte/codepage layer used before morphology lookup; it does not establish word or morphology semantics.

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py libspel-codepage-maps `
  --module "<APP_ROOT>\libspel.dll" `
  --out-dir "<UNPACKED_ROOT>\source_libspel_codepage_maps_NEW" `
  --manifest "<UNPACKED_ROOT>\libspel_codepage_maps_NEW_manifest.json"
```
```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py ssce-dct-audit `
  --source "<APP_ROOT>" `
  --coverage-report "<TARGET_WORKSPACE>\docs\toolkit-evolution\autocad-extraction-route-coverage-2026-12-20-v30.json" `
  --out-dir "<UNPACKED_ROOT>\source_ssce_lexicon_20261221" `
  --manifest "<UNPACKED_ROOT>\source_ssce_lexicon_20261221.manifest.json" `
  --run-manifest "<UNPACKED_ROOT>\source_ssce_lexicon_20261221.route-run.json"
```

`native-decompile` 透過已安裝 Ghidra headless 對指定的真實 native binary 做靜態分析，輸出逐函式反編譯 C、函式清單與 Ghidra 偵測到的字串。需要傳入 `--binary`、新的 `--output` 目錄、保留用的 `--project-dir`、`--project-name`；可傳 `--ghidra-install` 或設 `GHIDRA_INSTALL_DIR`。大型 binary 可加 `--max-memory 8G` 設定 Ghidra heap（透過 `GHIDRA_HEADLESS_MAXMEM` 傳入）；不加則沿用 Ghidra 預設。每個函式的反編譯逾時預設 60 秒，可用 `--decompile-timeout-seconds 300` 對耗時的真實函式提高到 1–3600 秒；`NATIVE_AUDIT_RESULT` 日誌會記錄採用的 timeout，未能完成的函式仍標為 unavailable 並保留錯誤原因。每次執行用 Ghidra headless `-log` 寫入輸出目錄同層的 `<output-name>.ghidra.log`，避免多個 Ghidra 程序共用 user `application.log` 時混淆進度；輸出目錄同名 sidecar 已存在時拒絕覆寫。輸入若含 PE CLR metadata，預設拒絕送入 native Ghidra 路由；受控的混合模式分析才加 `--allow-managed-pe`，並須把 managed IL 反編譯另交 managed decompiler。`functions.tsv` 另外輸出 `contains_managed_clr_marker` 與 `contains_bad_instruction_marker`，並在結尾計數；這些只是 C pseudocode 文字中的警示標記，命中時不得當作有效原生語義，未命中也不證明分析正確。輸出目錄不得已存在，避免覆寫既有證據。函式輸出檔以唯一 entry address 為前綴，函式名稱只作描述並截短到 96 字元，避免長名稱超過 Windows 路徑/檔名限制；索引仍保留完整函式名。此功能只收集反編譯結果，不是原始碼復原保證、不執行目標程式、不代表函式語義/ABI/runtime 已被理解；Ghidra 未辨識或反編譯失敗的函式仍須明列。AutoCAD 2027 實際 native 模組盤點及限制見 `docs/native-ghidra-autocad-2026-12-20.md`。
```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py native-decompile `
  --binary "<APP_ROOT>\AcSpellEng.dll" `
  --output "D:\Temp\AcSpellEng-decompile" `
  --project-dir "D:\Temp\ghidra-projects" --project-name AcSpellEng `
  --ghidra-install "D:\tools\ghidra-12.2\ghidra_12.2_PUBLIC" --max-memory 8G
```

`pe-section-inventory` 先依 coverage 清單逐檔核對真實 PE 的大小與 SHA-256，再讀 PE/COFF 標頭及每個 section 的 code/executable flags，輸出 machine、section 大小/位址/旗標與是否存在 `IMAGE_SCN_MEM_EXECUTE` 區段。這是 Ghidra native route 的適用性證據；沒有 executable section 不代表檔案沒有資源、壓縮/嵌入程式碼或執行期用途，也不代表解包完成。它只做靜態盤點，不執行應用、不做測試。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py pe-section-inventory `
  --coverage-report "<UNPACKED_ROOT>\autocad-extraction-route-coverage-v31.json" `
  --out "<UNPACKED_ROOT>\autocad-pe-section-inventory.json"
```

`pe-resource-batch` 讀取 `pe-section-inventory` 的真實來源清單，`--selection no-executable`（預設）處理沒有 PE executable section 的 Ghidra 候選；`--selection executable` 處理有 executable section 的 PE；`--selection all` 處理清單內全部 PE。逐檔重新核對來源 size/SHA-256，再呼叫 `pe-rsrc` 匯出 PE resource tree 與 raw leaf payload。可重複傳入 `--completed-run-manifest`，僅當來源與先前完整路線所有輸出雜湊重新核對成功時才略過該來源。每個來源完成後把 report、資源 payload、stdout/stderr 的大小與 SHA-256 checkpoint 到 `toolkit-extraction-run-v1` manifest；可用相同 section inventory、selection、工具版本、既有完成 manifest、輸出路徑和本次 manifest 加 `--resume`。批次不把「沒有 executable section」解讀成無程式碼或無載荷；資源樹輸出也不等於應用語義還原。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py pe-resource-batch `
  --section-inventory "<UNPACKED_ROOT>\source_pe_code_section_inventory_20261221.json" `
  --selection all `
  --completed-run-manifest "<UNPACKED_ROOT>\source_pe_resource_batch_20261221.manifest.json" `
  --output-root "<UNPACKED_ROOT>\source_pe_resource_all_batch_20261221" `
  --manifest "<UNPACKED_ROOT>\source_pe_resource_all_batch_20261221.manifest.json"
```

`native-decompile-batch` 讀取 `extraction-route-coverage-v1` 的實際來源清單，先逐檔核對來源 size/SHA-256，再依序呼叫上述 native Ghidra 路線。需要 `--coverage-report`、新建的 `--output-root`、新建且獨立的 `--project-root`、根目錄外 `--manifest` 和 `--ghidra-install`。可用 `--decompile-timeout-seconds` 設定 1–3600 秒的逐函式逾時（預設 60 秒），此值會納入 checkpoint configuration；用 `--resume` 時必須保持一致。每一檔完成後 checkpoint batch manifest；stdout/stderr 及每模組獨立的 Ghidra `-log` sidecar 另存並雜湊，failed run 也保留 Ghidra log。PE CLR gate 由單檔路線逐檔執行。可重複傳入 `--completed-run-manifest`；工具只在重新核對來源與所有既有輸出大小/SHA-256 後跳過 `status=complete` 的來源。若中斷，以相同路徑、coverage、工具與參數加 `--resume`，已 complete/partial 的來源保留；failed 或中斷中的來源以新 attempt 目錄重跑。每筆保留函式 status 與 CLR/bad-instruction marker 計數；任一函式不可用或 marker 欄位缺漏會標成 partial。批次狀態完成只表示候選清單都走到 terminal route result；partial/failed 不可算完整。不要把輸出 C pseudocode 當原始碼或語義完成證據。例：
可選 `--oom-retry-memory 8G` 僅在 stdout/stderr/Ghidra log 明確出現 Java heap OOM 標記時重試一次，且要求明確指定更小的 `--max-memory`。首次 attempt 的目錄、日誌、退出碼及逐檔雜湊留在 `attempt_history`，最終 manifest 的 `outputs` 同時列出首次與重試產物；不會把其他錯誤類型當 OOM 重試。此設定納入 checkpoint configuration。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py native-decompile-batch `
  --coverage-report "<UNPACKED_ROOT>\route-coverage.json" `
  --output-root "<UNPACKED_ROOT>\native-ghidra-batch" `
  --project-root "D:\tools\ghidra-projects\autocad-native-batch" `
  --manifest "<UNPACKED_ROOT>\native-ghidra-batch.manifest.json" `
  --ghidra-install "D:\tools\ghidra-12.2\ghidra_12.2_PUBLIC" `
  --completed-run-manifest "<UNPACKED_ROOT>\native-route-evidence.json" `
  --max-memory 8G
```

`native-decompile-parallel` 以多個彼此隔離的 Ghidra batch worker 平行處理同一份真實來源清冊；依來源大小平衡分片，每個 worker 使用獨立 project、output 和 checkpoint。預設兩個 worker、每個 4G heap，CPU 上限預設為 logical CPU 數除以 worker 數；可用 `--workers`、`--max-memory-per-worker`、`--max-cpu-per-worker` 調整。可重複 `--reuse-complete-batch`、`--reuse-complete-run`，但只有來源、工具版本與所有輸出大小/SHA-256 都通過驗證的 complete 來源才會重用；找不到歷史工具版本時會重新處理。每個 worker 另輸出 route-run manifest，可供 `audit_extraction_run_evidence.py` 合併核對。Ghidra headless 支援 `-max-cpu`，此路線沒有 GPU/CUDA 後端。範例：
可選 `--oom-retry-memory-per-worker 8G` 將此 heap 傳給 worker 的 `--oom-retry-memory`，只重試明確 Java heap OOM；parallel 會以 retry heap 上限計算 worker RAM reserve，避免同時配置超出可用記憶體。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py native-decompile-parallel `
  --coverage-report "<UNPACKED_ROOT>\route-coverage.json" `
  --output-root "<UNPACKED_ROOT>\native-parallel" `
  --project-root "C:\ghidra-projects\native-parallel" `
  --manifest "<UNPACKED_ROOT>\native-parallel.manifest.json" `
  --ghidra-install "D:\tools\ghidra-12.2\ghidra_12.2_PUBLIC" `
  --workers 2 --max-memory-per-worker 4G --max-cpu-per-worker 8
```

`literal-references` 使用 `scripts/audit_literal_references.py` 對指定真實來源或解包目錄逐檔做唯讀 byte-literal 搜尋，預設掃描 ASCII 與 UTF-16LE，輸出每檔大小／SHA-256、命中 byte offset、完整命中數及讀取錯誤。可重複 `--root`、`--literal`；加 `--include-extension .cs`（可重複）可按不分大小寫的副檔名限制掃描檔案，避免把同目錄中的盤點 JSON 或其他旁證當成反編譯原始碼。未加篩選時會掃描所有一般檔案。輸出 JSON 必須位於所有掃描根目錄之外。這只證明所選檔案與編碼中的 byte-literal 命中範圍；沒有命中不能排除動態組字、轉換／壓縮／加密或間接讀取。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py literal-references `
  --root "<UNPACKED_ROOT>\source_managed_decompile_example" `
  --literal ".mlm" --literal "admigrator.mlm" --include-extension .cs `
  --output "D:\Temp\managed-source-literal-references.json"
```

`ghidra-resource-refs` 把已核對的 PE 數值資源 ID 搜尋至既有 Ghidra `functions.tsv` 和逐函式 C 匯出，支援十進位與十六進位常量，輸出函式位址/名稱、行號、命中片段、函式檔 SHA-256、索引 SHA-256，以及被分析 PE 和資源所屬 PE 的各自 SHA-256。`--resource-type` 是操作者提供的標籤；工具不解析 resource tree、不確認該 ID 是否存在於 `--resource-pe`，也不判斷 DLL handle、呼叫是否執行或資源語義。`literal_near_resource_api_candidate` 只表示同一行及相鄰行出現已知資源 API 名稱，所有命中都只是定位候選，必須回到原生指令、handle 來源及資源樹逐項核對。需要 `--analyzed-pe`、`--ghidra-output`、至少一個 `--resource-id` 及新的 `--out`；`--resource-pe` 可附上實際資源模組的雜湊來源。此路由不執行目標應用，也不替代 Ghidra。
```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py ghidra-resource-refs `
  --analyzed-pe "<APP_ROOT>\accore.dll" `
  --ghidra-output "<TARGET_WORKSPACE>\work\ghidra-output-cli\accore.full" `
  --resource-pe "<APP_ROOT>\zh-TW\acadres.dll" `
  --resource-type RT_RCDATA --resource-id 26585 --resource-id 26586 `
  --resource-id 26587 --resource-id 26588 --resource-id 26589 `
  --resource-id 26590 --resource-id 26591 --resource-id 26592 `
  --resource-id 26593 --resource-id 26594 `
  --out "work\acadres-resource-ref-candidates.json"
```

`packed-vector-strokes` 的步進規則來自來源 reader 對 RT_RCDATA #26586 的靜態分析：一般座標 code 每次前進兩 bytes，遇 `0xF0` 筆畫分隔符後前進一 byte，`0xFE` code 由 reader 映射為零點，`0xFF` 結束資源；其他 code 拆成兩個 0–15 座標 nibble。其他資源 ID 只在符合相同結構時輸出，工具不聲稱它們已找到直接 reader。它逐筆核對資源來源 PE 與 raw payload 的雜湊，輸出保留 raw bytes 的 JSON provenance 報告及 Rust 靜態資料。此 decoder 不推定畫面方向、縮放、配色、資源用途或執行期等價；不符合觀察到的格式會拒絕，不可當成任意 RCDATA decoder。
```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py packed-vector-strokes `
  --coverage "<TARGET_WORKSPACE>\work\all-pe-resource-leaf-audit-verified-2026-12-20.json" `
  --source-file "zh-TW/acadres.dll" --resource-type "#10" `
  --resource-id 26585 --resource-id 26586 --resource-id 26587 `
  --resource-id 26588 --resource-id 26589 --resource-id 26590 `
  --resource-id 26591 --resource-id 26592 --resource-id 26593 --resource-id 26594 `
  --language-id 1028 --out "work\acadres-packed-stroke-report.json" `
  --rust-out "work\acadres-packed-strokes.rs"
```

`opaque-assets` 是跨應用只讀二進位初勘：對真實來源檔記錄逐檔 SHA-256、大小、前綴位元組、可列印 ASCII 片段、位元組熵、共前綴群組及完全相同檔案群組。它只協助將未知資產分族、建立可追溯的逆向待辦；相似前綴、可讀字串與熵值均不是格式解析或應用語義證據。不要把它當成解碼器或測試工具。
需要初步檢視單 byte XOR 假設時可加 `--probe-single-byte-xor`，取得最高可列印位元組比例的 key 候選與預覽；若多個 key 同分，工具列出候選數並截短 key 清單。此啟發式不能證明資料使用 XOR、選定正確 key、還原明文或辨認格式，仍須以真實 reader、呼叫鏈或可核對結構確認。
```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py opaque-assets `
  --source "path\to\real\application\assets" --extensions .dct,.bin `
  --prefix-bytes 16 --min-string 5 --output "C:\Temp\opaque-assets.json"
```
加上 `--no-extension` 可在副檔名白名單外同時納入沒有副檔名的真實資產；`--only-no-extension` 只掃描無副檔名檔案且不能與 `--extensions` 併用。若不傳 `--extensions` 或兩個無副檔名選項，預設掃描來源目錄全部一般檔案。

`cmap-audit` 依 Adobe CMap Resource magic 掃描（包括無副檔名來源），解析資源標頭、CIDSystemInfo、usecmap 依賴、codespace 與 bfchar/bfrange、cidchar/cidrange、notdefchar/notdefrange 記錄，保留壓縮 range 宣告及來源行號；同時輸出每個來源的逐位元組 `.cmap` 原文和 JSON 索引。加上 `--run-manifest` 會為每個來源與輸出記錄 `toolkit-extraction-run-v1` 雜湊證據，以便納入跨路線對帳。這不執行 PostScript，也不展開 usecmap，不能據此宣稱字型排版或渲染等價。
```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py cmap-audit `
  --source "path\to\real\application" --out-dir "path\to\new\cmap-output" `
  --manifest "path\to\cmap-manifest.json"
```

`dst-audit` 將 AutoCAD Sheet Set `.dst` 的已確認 byte-substitution 映射解碼成 UTF-8 XML，要求根節點為 `AcSmDatabase`，輸出逐檔 XML 原文與有 parent/child 索引的元素、屬性、文字、註解及 processing-instruction 結構。映射根據公開的 [dst-codec](https://github.com/Bedz01/dst-codec) 實作與實際來源交叉核對；未確認 cipher block、非 UTF-8 或非良構 XML 一律拒絕。它不解析 DWG/DWT 引用的目標、不實作 Sheet Set Manager 執行期或發布行為。
```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py dst-audit `
  --source "<APP_ROOT>" `
  --out-dir "<UNPACKED_ROOT>\sheetset_dst_decoded" `
  --manifest "path\outside\source\dst-manifest.json"
```

`unicode-map-audit` 依 `##Adobe File Version:` 標頭與十六進位映射列辨識 Adobe encoding/Unicode mapping text，不依副檔名單獨判斷。保留 UTF-8 原文、行號、原始列、註解、來源碼與一對多目的碼序列；一欄來源列保留為 source-only/undefined mapping。加上 `--run-manifest` 會記錄每個來源、工具及實際索引輸出的 `toolkit-extraction-run-v1` 雜湊證據；解析錯誤另輸出來源對應的錯誤紀錄並標為 partial。它不套用轉碼、推定重複碼優先序或宣稱 AutoCAD/字型執行期等價。
```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py unicode-map-audit `
  --source "<APP_ROOT>" `
  --out-dir "<UNPACKED_ROOT>\adobe_unicode_mapping_indexes" `
  --manifest "<UNPACKED_ROOT>\adobe_unicode_mapping_indexes.manifest.json" `
  --run-manifest "<UNPACKED_ROOT>\adobe_unicode_mapping_indexes.route-run.json"
```

`xml-resource-audit` 使用標準 XML parser 保存來源 bytes，並建立完整的 element/comment/processing-instruction 樹索引，包含 namespace-qualified tag、原始屬性順序、text/tail、parent/child indexes。預設解析 `.atc`；可用 `--extensions` 指定其它實際 XML 資源，`--coverage-report` 會限縮為清冊中明確列有此 route 的來源，`--run-manifest` 會記錄逐檔來源、工具、原文／索引輸出雜湊；解析錯誤留下 partial 證據。索引 XML declaration 編碼時支援 UTF-16LE/BE BOM。只允許 XML prolog 中單一不含 system/public ID 或內部子集的裸 DOCTYPE 根名稱，並核對其名稱與文件根元素；原始 bytes 原樣交給 XML parser 並完整保存。外部 DTD、內部子集及 ENTITY 宣告拒絕。AutoCAD 2027 的三個 `.xbel` 主題檔及 UTF-16LE `acad-etw.man` ETW manifest 使用此路由。格式樹不代表應用 bindings、事件、渲染或 UI 操作已重建。
```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py xml-resource-audit `
  --source "<APP_ROOT>" `
  --extensions .xml .acb .atc .xaml .xbel .xsl .man .swidtag .config .update .fdc .aws `
  --coverage-report "<TARGET_WORKSPACE>\docs\toolkit-evolution\autocad-extraction-route-coverage-2026-12-20-v30.json" `
  --out-dir "<UNPACKED_ROOT>\source_xml_resource_indexes" `
  --manifest "<UNPACKED_ROOT>\source_xml_resource_indexes.manifest.json" `
  --run-manifest "<UNPACKED_ROOT>\source_xml_resource_indexes.route-run.json"
```

AutoCAD 2027 ETW manifest 的真實來源命令：

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py xml-resource-audit `
  --source "<APP_ROOT>" `
  --extensions .man `
  --out-dir "<UNPACKED_ROOT>\source_xml_manifests" `
  --manifest "<UNPACKED_ROOT>\source_xml_manifests_manifest.json"
```

`lisp-project-audit` 依 Visual LISP project V2.0 header 辨識 `.prj`，保存完整來源並輸出 S-expression AST 索引，節點記錄符號、字串、清單、quote、offset/行列位置/parent-child，以及行註解。加上 `--run-manifest` 會逐檔登錄來源、工具、byte-exact copy、AST 輸出與 hash；解析錯誤會保存獨立錯誤紀錄並標為 partial。它不建置 FAS/VLX、不載入依賴 LSP，也不代表 Visual LISP 執行期行為。
```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py lisp-project-audit `
  --source "<APP_ROOT>" `
  --out-dir "<UNPACKED_ROOT>\visual_lisp_project_indexes" `
  --manifest "path\outside\source\lisp-project-manifest.json"
```

`layer-record-audit` 依實際 `.lay` 資料特徵辨識 legacy layer records，保存來源 bytes，並逐層索引帶引號的記錄名稱、group code、字串／整數值與來源行。加 `--run-manifest` 會逐檔記錄來源、工具、原始來源副本與索引輸出 SHA-256；尚未對未文件化欄位編碼作語義推測，也不實作 Layer Manager 還原／匯入操作。
```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py layer-record-audit `
  --source "<APP_ROOT>" `
  --out-dir "<UNPACKED_ROOT>\source_legacy_layer_record_indexes_20261221" `
  --manifest "<UNPACKED_ROOT>\source_legacy_layer_record_indexes_20261221.manifest.json" `
  --run-manifest "<UNPACKED_ROOT>\source_legacy_layer_record_indexes_20261221.route-run.json"
```

`.lin` 線型與 `.pat` 填充圖樣使用 `pattern-definition-audit` 逐行索引定義名稱、說明 bytes、數值欄位與來源行號，並保留整份原始來源。來源編碼不猜測，格式不符或不完整資料行會產生明確錯誤；這不代表線型／填充渲染、設定載入或 AutoCAD 行為已移植。
```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py pattern-definition-audit `
  --source "<APP_ROOT>" `
  --out-dir "<UNPACKED_ROOT>\source_pattern_definitions" `
  --manifest "path\outside\source-pattern-definitions-manifest.json"
```

`.pgp` 資產依 BOM 偵測 UTF-8 或 UTF-16LE，再逐行保存命令別名／同義詞兩欄、外部命令五欄及註解模板；不假定相同副檔名就代表相同編碼或資料類型。`pgp-record-audit` 保留完整來源並輸出行索引，未實作別名優先序、命令執行、同義詞或自動更正執行期。
```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py pgp-record-audit `
  --source "<APP_ROOT>" `
  --out-dir "<UNPACKED_ROOT>\source_pgp_records" `
  --manifest "path\outside\source-pgp-records-manifest.json"
```

`.config` 設定依內容辨識 XML 或 JSON：XML 使用嚴格節點樹索引，JSON 保留物件鍵順序/重複鍵和數字原文；兩者都保存逐位元組原始檔。`config-record-audit` 不推論 .NET/SDK 設定執行語義，也不代表應用已載入設定。
```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py config-record-audit `
  --source "<APP_ROOT>" `
  --out-dir "<UNPACKED_ROOT>\source_config_records" `
  --manifest "path\outside\source-config-records-manifest.json"
```

`.ini` 使用 byte-level 行索引，辨識 section、`key=value`、`#`／`;` 註解與空行；保留每行原始 bytes、section 上下文和逗號子欄位，不猜測 CP950 等舊式文字編碼。AutoCAD `bigfont.ini` 註解樣板也會完整保留並標記為無設定資料列。此路由不實作字型映射行為。
```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py ini-record-audit `
  --source "<APP_ROOT>" `
  --out-dir "<UNPACKED_ROOT>\source_ini_records" `
  --manifest "path\outside\source-ini-records-manifest.json"
```

`support-record-audit` 依內容簽章處理 AutoCAD `.mln` 多線樣式 group-code 記錄、`.fmp` 字型名稱對照、`.unt` 單位定義運算式、`.cus` 自訂拼字詞表。來源行、原始位元組和未文件化欄位均保留；不渲染多線、不載入字型、不計算單位、不執行拼字查找。
```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py support-record-audit `
  --source "<APP_ROOT>" `
  --out-dir "<UNPACKED_ROOT>\source_support_records" `
  --manifest "path\outside\source-support-records-manifest.json"
```

`type1-font-audit` 處理 Type 1 字型 `.pfb` 分段、`.pfm` 文件化標頭／度量表和 `.afm` 行／字元度量記錄；完整來源位元組另存並以 SHA-256 核對。此抽取不解密或繪製字形，不執行 shaping、fallback 或字型安裝。
```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py type1-font-audit `
  --source "<APP_ROOT>" `
  --out-dir "<UNPACKED_ROOT>\source_type1_font_assets" `
  --manifest "path\outside\source-type1-font-assets-manifest.json"
```

`adobe-font-catalog-audit` 索引 Adobe `.lst` 字型目錄和 Type 1 `.inf` 鍵值記錄；`.mmm` 保存原始位元組，並將 DL210CoolType 靜態讀取路徑的初始 gate、gate 後引用的 offset 200／348 欄位及 32-byte 候選記錄分開輸出。若來源位元組未通過 gate，後段欄位只代表候選結構，不能宣稱原程式已讀取該檔。只把 NUL 前可讀 ASCII 當描述文字；軸名稱、單位、masters、metrics、kerning 與數值尺度仍未解，不可把此結構索引當成完整 MMM 格式解析。
```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py adobe-font-catalog-audit `
  --source "<APP_ROOT>" `
  --out-dir "<UNPACKED_ROOT>\source_adobe_font_catalogs" `
  --manifest "path\outside\source-adobe-font-catalogs-manifest.json"
```

`chm-extract` uses the full `7z.exe` command-line build (not the reduced `7za.exe`) to inventory and extract Microsoft Compiled HTML Help archives. It records each source SHA-256, archive member path/method/size, extracted-file SHA-256, and missing/extra/size-mismatch counts. The output directory and manifest must be new paths. This extracts container members only; it does not interpret HTML/JavaScript, navigation behavior, or the HTML Help runtime.

`slb-extract` reads AutoCAD Slide Library 1.0 files using the 32-byte library header and 36-byte directory entries. It validates bounded little-endian slide addresses, preserves each original library, each SLD byte range, and any bytes after an SLD end record as a separate inter-member byte range without assigning those bytes a meaning. For Release 9+ SLDs it indexes the 31-byte header and all documented vector, offset-vector, fill, color, and end records, retaining record bytes and offsets. Unsupported or legacy SLD forms remain byte-preserved with an explicit parse status. This does not render graphics or implement AutoCAD slide-library behavior.

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py slb-extract `
  --source "<APP_ROOT>\Support\zh-TW" `
  --out-dir "<UNPACKED_ROOT>\source_slb_members" `
  --manifest "<UNPACKED_ROOT>\source_slb_members_manifest.json"
```
```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py chm-extract `
  --source "<APP_ROOT>\Help" `
  --seven-zip "path\to\7z.exe" `
  --out-dir "<UNPACKED_ROOT>\source_chm_members" `
  --manifest "path\outside\chm-extraction-manifest.json"
```

`icu-dat-extract` reads ICU Common Data (`CmnD`) version-1 `.dat` packages. It validates the endian-aware DataHeader and sorted ToC, checks member names, offsets and 16-byte data alignment, writes each exact indexed member byte range, retains an exact source-package copy, and records package/member SHA-256 values. It indexes package members only; individual ICU resources and runtime behavior remain outside this route.

`icu-object-audit` inventories standalone `.cnv` ICU DataHeader objects, validates the endian-aware common header and optional four-byte data-format tag, preserves exact source bytes, and records per-object SHA-256 values. It does not decode converter tables or establish ICU conversion behavior.

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py icu-object-audit `
  --source "<APP_ROOT>\APDFL_RESOURCE\Unicode\icu" `
  --out-dir "<UNPACKED_ROOT>\source_icu_data_objects" `
  --manifest "<UNPACKED_ROOT>\source_icu_data_objects_manifest.json" `
  --expected-format cnvt
```
```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py icu-dat-extract `
  --source "<APP_ROOT>" `
  --out-dir "<UNPACKED_ROOT>\source_icu_common_data" `
  --manifest "path\outside\icu-common-data-manifest.json"
```

`binary64-stream-audit` 僅在來源呈現 8-byte 對齊且 finite little-endian IEEE-754 數值時逐字保留 64-bit word、offset 和可讀數值；可選 big-endian。此 primitive decoder 不推定 header、欄位邊界、座標軸或應用語義。
```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py binary64-stream-audit `
  --source "<APP_ROOT>" `
  --extensions .map `
  --byte-order little `
  --out-dir "<UNPACKED_ROOT>\binary64_stream_indexes" `
  --manifest "path\outside\binary64-stream-manifest.json"
```

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py dct-audit `
  --source "<APP_ROOT>" `
  --coverage-report "<TARGET_WORKSPACE>\docs\toolkit-evolution\autocad-extraction-route-coverage-2026-12-20-v30.json" `
  --out-dir "<UNPACKED_ROOT>\dct_text_dictionaries_20261221" `
  --manifest "<UNPACKED_ROOT>\dct_text_dictionaries.manifest.json" `
  --run-manifest "<UNPACKED_ROOT>\dct_text_dictionaries.route-run.json"
```

### Qt QM 完整訊息目錄解析（`scripts/deep_cad_formats.py`）

`cad-unpack` 的 `.qm` 路由以 Qt section 長度、訊息 opcode、UTF-8／UTF-16BE 與 Hashes offset 邊界解析整個訊息區，保留全部翻譯（含複數形式）、語系及非 Messages section payload；遇到截斷、未知 opcode、錯誤編碼或越界 offset 時拒絕該檔。`cad-qm-tree` 對真實來源樹的全部 `.qm` 執行此 parser，逐檔輸出完整 JSON 訊息／section 索引及 `toolkit-extraction-run-v1`，記錄來源、批次器／parser／CLI dispatcher 三個工具檔、解析輸出與 aggregate report 的 SHA-256。只輸出解包索引，不執行 QTranslator、不生成 Rust，也不證明 UI 行為等價。真實 AutoCAD 安裝的 83 個 `.qm` 先前已解析，合計 51,286 筆訊息與 51,286 筆 Hashes 記錄；此批次命令提供可重跑的全量來源與輸出證據。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py cad-qm-tree `
  --source "<APP_ROOT>" `
  --out-dir "<UNPACKED_ROOT>\source_qm_indexes_20261221_v2" `
  --run-manifest "<UNPACKED_ROOT>\source_qm_indexes_20261221_v2.route-run.json"
```

### Chromium／QtWebEngine PAK 資源索引（scripts/deep_cad_formats.py）

PAK v4/v5 解析會檢查 header、encoding、資源表／alias 表邊界、排序、payload offsets 與 alias 目標，逐項記錄 resource ID、offset、大小和 SHA-256；alias 會保留其 ID 並映射到實際資源項。可選 --out 將唯一資源 payload 寫成 resource_<id>.bin 並核對大小及雜湊，輸出目錄必須不存在。真實 AutoCAD 來源 18 個 .pak 全部是 v5；盤點結果 159,399 資源、31,853 aliases，實際 payload 總量 22,822,858 bytes。另將 18 個原始封包補入解包樹並逐項 hash 對帳；資源 payload、alias 目標及來源封包複核錯誤皆為 0。原始封包保留於 D:/AutoCAD2027_unpacked/chromium_pak_exact_supplement_20261219。資料索引不實作 Chromium／QtWebEngine runtime，也不證明網頁 UI 行為等價。格式以 Chromium DataPack 原始碼為依據：[data_pack.cc](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/ui/base/resource/data_pack.cc)。

### CFBF／OLE 結構儲存容器串流抽取

`scripts/extract_cfbf_streams.py` 讀取 FAT／DIFAT、目錄樹、MiniFAT 與大小型 stream，對邊界、配置鏈及目錄循環採 fail-closed。輸出保留來源相對路徑、原始巢狀 stream 路徑、entry ID、配置類型、大小及 stream SHA-256；來源相對路徑會分別保留在 `streams/` 與 `indexes/` 樹，避免不同來源檔同名時互相覆蓋，並在寫入前檢查安全路徑正規化後的大小寫不敏感碰撞。Windows 不允許的 stream 名稱字元會在實體輸出路徑百分比編碼，manifest 保留原始路徑。輸出目錄必須是新目錄，拒絕覆寫。這只抽取容器 stream bytes，不解碼 stream schema 或應用語義。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py cfbf-extract `
  --input "<APP_ROOT>\UserDataCache\Template" `
  --output "C:\Temp\cfbf-streams"
```

此路由適用所有具 CFBF 檔頭且符合支援 sector layout 的容器（例如 `.dgn`、`.dvb`、`.xls`、`.cdc`），不是 DGN 專用路由。真實 AutoCAD 2027 安裝中的四個 V8 DGN 種子檔先前完成容器解析及 stream 抽取：共 49 streams、81 個非空目錄項。通用 stream 抽取不解碼各應用的 OLE schema、VBA 行為、試算表語義或 DGN 元素。

### OLE VBA 專案模組來源抽取（`scripts/extract_vba_project_sources.py`，`toolkit.py vba-projects`）

需要 Python `oletools`；靜態 P-code 反組譯另需要 `pcodedmp`，manifest 會記錄其版本及每個專案的輸出狀態。掃描 CFBF 檔頭的 `.dvb` 和 `.xls` 候選；沒有 VBA 的 `.xls` 會記錄為略過。從 VBA 模組 stream 解壓並輸出 `oletools` 解碼的程式文字，並在安裝 `pcodedmp` 時靜態反組譯 VBA P-code，輸出 `VBA_P-code.txt`；manifest 分別記錄原始專案 SHA-256、OLE stream path、來源模組 UTF-8 輸出大小與 SHA-256，以及每個專案 P-code 輸出狀態、大小與 SHA-256。P-code 未產生時明確記錄 dependency missing、empty/unavailable 或 error，不把來源文字抽取成功等同 P-code 完整。原始壓縮模組 bytes 仍由通用 `cfbf-extract` stream manifest／輸出保存。此路由不執行 macro、不保證能恢復未儲存來源、不保證 P-code 反組譯完整或語義等價，也不實作 VBA/AutoCAD runtime 語義。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py vba-projects `
  --source "<APP_ROOT>" --unpacked "<UNPACKED_ROOT>" `
  --destination "<UNPACKED_ROOT>\source_vba_modules_20261219" `
  --manifest "work\vba-project-sources-20261219.json"
```

`scripts/extract_dgn_v8_streams.py`／`toolkit.py dgn-v8-extract` 往下一層解壓已辨識的 V8 streams；對 `Dgn^C`、`Dgn^G`、`Dgn^Nm` 標準頁核對頁面版本、記錄數、前綴、元素宣告長度及完整消耗，逐筆輸出原始元素 bytes 與 SHA-256。共同前綴只按已識別欄位解碼；type 95/96 不套用通用 display-header 欄位。長度受界限檢查，完整原始元素與 linkage bytes 均保留。屬性區以宣告 offset 和 linkage 長度走訪；只進一步解碼已識別的 `0x56D2` 字串 linkage，以及 type-95 level table（table 1）、font table（table 2）與 type-96 table header 欄位。非 ASCII 字串維持原始 bytes，不猜測編碼。未知 type/flag/日期/linkage 語義不推論；`Dgn^NmA` 等輔助頁只膨脹保存，未知 streams 保持 opaque。真實四個 AutoCAD V8 種子共 9 個標準頁（1 空、8 非空）、151 筆標準元素記錄；重新讀取來源並核對元素、linkage、type-specific 欄位均零差異，8 個非空頁重組逐位元組一致，四個來源 SHA-256 一致。樣本解出 50 個字串 linkage、4 筆 `Default` level entries 及 4 筆 font 1025／`Arial` entries。此結構解析不代表 DGN 元素語義、圖面渲染或操作功能已實作。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py dgn-v8-extract `
  --input "<APP_ROOT>\UserDataCache\Template" `
  --output "C:\Temp\dgn-v8-records"
```

`scripts/extract_dgn_v7_records.py`／`toolkit.py dgn-v7-extract` 依 V7/ISFF 四位元組檔頭與逐筆 word length 讀取 sequential element records；在 record boundary 上辨識 `0xffff` terminator，將 terminator 及後續 bytes 一併輸出，不丟棄或解讀 trailer。每筆保留 offset、原始 level/type flag、declared words、bytes 及 SHA-256；另限於已確認布局解析 level-8 type-9 TCB（含 VAX D-float 視圖矩陣、視圖轉換值與全域原點）、type-10 level-symbology 的 word 12、14–76、77 raw u16 位置、type-5 level-2 字型庫名稱、type-5 level-1 256 色表及一般 display-header 欄位。type-10 rendering semantics 不推論；VAX 原始 bytes 與 IEEE-754 數值並存；屬性鏈結僅抽出 raw bytes/hash，不解析其內部格式。十個真實 AutoCAD V7 DGN 共 228 筆；獨立讀回逐筆雜湊、type-10 切片與 VAX 數值，並串接所有記錄及尾端區，10/10 還原來源原始 bytes；比對 720 個矩陣值、80 個視圖轉換值、30 個原點值，未發現 raw-field 或來源重建不符。payload 專屬欄位、幾何語義、複合元素關聯及應用行為仍未解碼。

`scripts/index_microstation_rsc_static.py` 及 `toolkit.py microstation-rsc-index` 僅為已辨識的 MicroStation RSC 標頭建立靜態索引：記錄來源 SHA-256／大小、signature、前 128 bytes 原始值，以及長度至少 4 的可列印 ASCII 字串和 byte offset。會索引所有 `.rsc` 候選及任何副檔名但具已知 RSC 標頭的檔案；AutoCAD 樣本中的 `DgnPlatform5.dll.mui` 就以 `MicroStation Resource File - Version 5.0` 開頭。signature 不匹配的 `.rsc` 不會因此被認定為非 RSC。這不是資源解碼器：尚未解析目錄表、資源邊界、字型 glyph、線型圖形或其語義；索引不得當成完整解包或 Rust 轉譯證據。此命令是針對真實檔案的靜態盤點，不是測試。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py microstation-rsc-index `
  --source "<APP_ROOT>" `
  --output "<UNPACKED_ROOT>\microstation_rsc_static_index_20261219.json"
```

`scripts/extract_autocad_shp_definitions.py`／`toolkit.py autocad-shp-index` 對 `.shp` 候選逐一記錄來源 hash，僅在前 256 行找到 AutoCAD `*number,defbytes,...` 或 `*UNIFONT,...` 標頭後，才以嚴格 ASCII 索引定義區塊、原始標頭、註解 byte offset、原始行、括號 tuple/scalar 規格碼及其十進位／0 前綴十六進位值。逐一定義同時回報原始規格值數與依 opcode 參數長度計算的 `source_encoded_byte_count`；Unicode SHP 的 opcode 7 子圖形編號計為 2 bytes，零前綴 Unicode 圖形 ID 以十六進位正規化。兩種計數分欄呈現，不把原始值數量差異直接稱作錯誤。檔案層報告解析錯誤與超過 128 byte 的行。此工具建立 SHP 語法/位元組帳目，尚未執行所有 opcode 或重建繪圖幾何。格式參考：[AutoCAD 2027 SHP 編譯說明](https://help.autodesk.com/view/ACD/2027/ENU/?guid=GUID-BC8EFEAC-D640-410A-8EC8-2EBB38DE6563)、[Shape Descriptions](https://help.autodesk.com/cloudhelp/2025/ENU/AutoCAD-Customization/files/GUID-DE941DB5-7044-433C-AA68-2A9AE98A5713.htm)、[Unicode Font Descriptions](https://help.autodesk.com/view/ACD/2027/ENU/?caas=caas%2Fdocumentation%2FACD%2F2014%2FENU%2Ffiles%2FGUID-D38A5A7B-1877-46B3-8120-32DA5F7430D1-htm.html)、[Special Codes Reference](https://help.autodesk.com/view/ACD/2027/ENU/?caas=caas%2Fdocumentation%2FACD%2F2014%2FENU%2Ffiles%2FGUID-06832147-16BE-4A66-A6D0-3ADF98DC8228-htm.html)。

`deep_cad_formats.py` 的 `.shx` 路由只索引已確認的 `AutoCAD-86 shapes 1.0` 目錄：little-endian 首末 shape ID、數量、逐項 ID/長度、payload offset/hash 與尾隨 bytes；不執行繪圖 opcode。真實 AutoCAD Core Console 對解包的 `ltypeshp.shp` 成功編譯後，解析其 130-byte `ltypeshp.shx` 得 6 個目錄項目（ID 130–135），payload 結束於 offset 127，保留 `EOF` 尾碼。真實 `gdt.shp` 編譯成 5,126-byte `AutoCAD-86 unifont 1.0`，但其目錄尚未由獨立證據確認，因此解析器明確回報 `opaque_unsupported_layout`；BigFont 亦保持 opaque。此能力是有界目錄索引，非 SHX 全面解碼或 Rust/runtime parity。

對通用 Rust 轉譯器/編譯器的驗收，優先使用目標應用實際安裝或解包的來源檔，並由原版應用產生參考產物；再用 Rust 產品路徑生成候選產物，逐位元組比較大小與 SHA-256。遇到差異時，需定位到來源語法/規格與產物欄位後修正並重跑同一真實來源。此證據只涵蓋該來源的轉譯/編譯輸出，不能外推到其他語言、功能語義、UI 或整個應用等價；不得以合成 fixture 或測試套件替代產品操作證據。

`scripts/extract_autocad_sysvdlg.py`／`toolkit.py autocad-sysvar-catalog` 讀取真實 `Express/sysvdlg.dat`，逐筆保存 `!`/`#` 標記、四欄標頭、來源行與完整說明，同時輸出 JSON 索引與對應的 Rust 靜態紀錄。解析器要求嚴格 UTF-8、交替標頭/說明行、四欄標頭及唯一名稱；Rust emitter 對非 ASCII 內容 fail closed。此路由是系統變數目錄資料保存，不實作 AutoCAD 系統變數行為或 UI。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py autocad-sysvar-catalog `
  --source "<APP_ROOT>\Express\sysvdlg.dat" `
  --json-out "<UNPACKED_ROOT>\autocad_sysvdlg_index.json" `
  --rust-out "<UNPACKED_ROOT>\autocad_sysvdlg_catalog.rs"
```

`scripts/extract_autocad_sysvar_svf.py`／`toolkit.py autocad-svf-catalog` 將 AutoCAD 的 SVF 系統變數設定檔逐行保存為 JSON 與 Rust 靜態資料；來源 token、原始值（包含空值與尾端空格）、行尾和 byte offset 均保留。工具只解析 ASCII 的 `_VARIABLE<separator><raw value>` 行，不推斷型別或套用設定。AutoCAD 文件說明 `defaults.svf` 可供 SYSVDLG 還原系統變數；索引/編譯結果本身不等於 AIWCAD 行為支援。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py autocad-svf-catalog `
  --source "<APP_ROOT>\Express\defaults.svf" `
  --json-out "<UNPACKED_ROOT>\autocad_defaults_svf_index.json" `
  --rust-out "<UNPACKED_ROOT>\autocad_defaults_svf.rs"
```

`scripts/extract_autocad_pgc_catalog.py`／`toolkit.py autocad-pgc-catalog` 對真實 AutoCAD Express `.pgc` 來源逐行分類註解、include、引號項目與裸項目，保存原行文字、行尾與來源 byte offset，輸出 JSON 索引及含完整來源字串的 Rust 靜態資料。只接受觀察到的 ASCII 行法；不解釋清單項目代表的命令行為。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py autocad-pgc-catalog `
  --source "<APP_ROOT>\Express\alias.pgc" `
  --json-out "<UNPACKED_ROOT>\autocad_alias_pgc_index.json" `
  --rust-out "<UNPACKED_ROOT>\autocad_alias_pgc.rs"
```

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py autocad-shp-index `
  --source "<APP_ROOT>" `
  --output "<UNPACKED_ROOT>\autocad_shp_source_index_20261219.json"
```

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py dgn-v7-extract `
  --input "<APP_ROOT>\UserDataCache\Template" `
  --output "C:\Temp\dgn-v7-records"
```

### ATLAST/Forth 來源保全索引

`scripts/extract_atlast_forth_source.py` 僅對具 ATLAST DXF 規則簽章的真實 ASCII 檔，逐位元組保留來源並索引冒號定義的行界與 byte offsets；遇到未閉合或巢狀定義即停止。配合 `audit_extraction_route_coverage.py` 的候選路由使用。這不是 Forth parser、Rust 轉譯器或執行期重建；索引成功不能證明 stack semantics 或 DXF 行為等價。透過 `toolkit.py atlast-index` 呼叫。

```powershell
python <TOOLKIT_DIR>\scripts\extract_atlast_forth_source.py `
  "<APP_ROOT>\atlast.dxt" `
  "<UNPACKED_ROOT>\source_atlast_forth_20261220"
```

### ISO BMFF / MP4 容器結構索引

`scripts/extract_iso_bmff_structure.py` 依實際 `ftyp` 簽章核對 box 長度、extended size、UUID header 與已知容器的子 box 邊界；輸出各 box offset/size/SHA-256 並逐位元組保留來源。無法界定或越界的 box 會拒絕，不會跳過損壞區段。codec bitstream、影格解碼與播放行為不在索引器範圍。透過 `toolkit.py iso-bmff-index` 呼叫。

```powershell
python <TOOLKIT_DIR>\scripts/extract_iso_bmff_structure.py `
  "<APP_ROOT>\Help\markup_import_toolclip.mp4" `
  "<UNPACKED_ROOT>\source_iso_bmff_20261220"
```

### AutoCAD PostScript font map (`.psf`)

`scripts/extract_autocad_psf.py` 保留完整 ASCII 來源，解析 `*fonts` 區段中啟用的兩欄/三欄字型映射列，並記錄全檔 `*section` 名稱與 byte spans。之後的 PostScript prolog、sample、ISO font 與 fill 程式保留原文，但不解析其執行語義。透過 `toolkit.py autocad-psf-index` 呼叫。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py autocad-psf-index `
  "<APP_ROOT>\UserDataCache\Support\acad.psf" `
  "<UNPACKED_ROOT>\source_autocad_psf_20261220"
```

### Flat UI geometry/label records

`scripts/extract_ui_geometry_label_list.py` recognizes UTF-8 BOM, tab-delimited control names, integer rectangles (`[x,y widthxheight]`), and optional labels. It requires every non-empty source line to match, preserves exact source bytes, and records order, byte offset and source-line hash. It does not infer a UI tree, scaling, live state, or interaction semantics. Call it through `toolkit.py ui-geometry-index`.

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py ui-geometry-index `
  "<APP_ROOT>\管理\apmenu.txt" `
  "<UNPACKED_ROOT>\source_apmenu_geometry_20261220"
```

### Visual LISP FSL opaque envelope index

`scripts/extract_visual_lisp_fsl.py`／`toolkit.py visual-lisp-fsl-index` recognizes only the observed optional initial newline plus `#1Y#` header, preserves the full real source byte-for-byte, and indexes header/body offsets and hashes. It does not assign meaning to the remaining header fields, decrypt or disassemble the body, execute it, or translate Visual LISP behavior to Rust. The `.fsl` extension alone is not enough for recognition; a signature mismatch is rejected. The route auditor labels this capability `visual-lisp-fsl-opaque-preserver`, not a decompiler.

The two AutoCAD 2027 files `videinit.fsl` and `vlinit.fsl` have this marker. Third-party FAS/FSL disassembler documentation describes FSL as encrypted; that reference is not validation of a complete FSL format specification. A high byte-entropy result also cannot distinguish encryption from compression.

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py visual-lisp-fsl-index `
  "<APP_ROOT>\vlinit.fsl" `
  "<UNPACKED_ROOT>\source_visual_lisp_fsl_v1"
```

### Microsoft Jet 4.0 MDB table and saved-query extraction

`scripts/extract_jet_mdb.ps1`／`toolkit.py jet-mdb-extract` recognizes the `Standard Jet DB` marker at byte offset 4, opens through 32-bit `ADODB` + `Microsoft.Jet.OLEDB.4.0` in read-only mode, exports local `TABLE` rows with ADO type/size/attribute metadata and reads view SQL from `adSchemaViews`. It also stores and rehashes an exact MDB source copy. Binary values are Base64; scalar values are serialized with invariant text and retain their ADO-derived value kind. The route requires 32-bit Windows PowerShell and the Jet 4.0 provider; unsupported providers fail instead of silently falling back.

This is logical table/query-definition extraction only. It does not reconstruct Access UI, macros, saved-query execution behavior, all relationships, system-table internals, engine behavior, or an MDB-equivalent Rust runtime. Real-source evidence for the AutoCAD sample is in `docs/toolkit-evolution/autocad-jet-mdb-real-extraction-rust-2026-12-20.md`.

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py jet-mdb-extract `
  -InputPath "<APP_ROOT>\Sample\Database Connectivity\db_samples.mdb" `
  -OutputDirectory "<UNPACKED_ROOT>\jet_mdb_db_samples"
```

### V8 context snapshot segmentation and Rust static data

`scripts/extract_v8_context_snapshot.py`／`toolkit.py v8-snapshot-extract` is gated on the exact `14.0.365.10` version string in the 64-byte V8 snapshot header. It reads the context count, observed header fields, read-only/shared-heap offsets, and context offsets; checks bounds and strictly increasing segment ranges; preserves the whole input; emits startup, read-only, shared-heap and per-context byte slices with SHA-256; and emits a Rust module using `include_bytes!` for the source and slices. The startup range begins at the 8-byte-aligned end of the context-offset table, following the version-matched V8 snapshot layout. Unsupported versions and malformed bounds are rejected. Header checksum values are recorded but not recomputed.

This route preserves and indexes binary segments; it does not deserialize the V8 object graph, interpret JavaScript, implement V8, or establish AutoCAD behavior. Rust compilation proves that the static byte module is accepted by `rustc`, not that the snapshot runs in an equivalent runtime. Real AutoCAD source evidence and exact limitations are recorded in `docs/toolkit-evolution/autocad-v8-context-snapshot-real-extraction-2026-12-20.md`.

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py v8-snapshot-extract `
  "<APP_ROOT>\resources\v8_context_snapshot.bin" `
  "work\v8-context-snapshot-14.0.365.10"
```

### Safe NRBF record extraction

`scripts/extract_nrbf_records.py` 與 `decode_nrbf_records.ps1` 使用已安裝的 `System.Formats.Nrbf.NrbfDecoder` 安全記錄 API，將真實 NRBF 序列化內容轉成 JSON record tree；不載入序列化型別、不建構應用程式物件，也不呼叫 `BinaryFormatter`。輸出保留來源 SHA-256、大小、尾端位元組數、記錄型別/ID、欄位和陣列值；限制來源 128 MiB、巢狀 128 層、20 萬記錄/陣列元素與 1 MiB 字串。需要 PowerShell 7 及含該程式庫的 Windows Desktop runtime。這是容器結構抽取，不等同還原型別語義、遷移邏輯或應用功能；未知/未解析欄位不得推定為空或無效。透過 `toolkit.py nrbf-records` 執行，僅對實際來源做靜態解碼。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py nrbf-records `
  --input "path\to\real-payload.dxe" --output "work\payload-records.json"
```

### 索引 PE 中的 PostScript 資源（`scripts/audit_pe_resource_postscript.py`）

`pe-resource-postscript` 只接受通過 PE module SHA-256 及 raw payload size/SHA-256 對帳的資源。它嚴格要求 ASCII，逐 byte 記錄 PostScript 註解、字面字串、hex string、名稱／atom 與括號結構 token 的 offset、結尾 offset、行號及原文；未配對括號、錯誤 hex string 或非 ASCII 位元組會列為解析錯誤。每個唯一 payload 以原始 `.ps` bytes 輸出並回讀核對，另產生有來源檔、資源路徑、模組／payload SHA-256 的 Rust `include_bytes!` 靜態綁定。這只是 lexical index 和 byte binding，不會執行 PostScript、解析 PDF 行為或重建 AutoCAD 功能。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py pe-resource-postscript `
  --coverage "<TARGET_WORKSPACE>\work\all-pe-resource-leaf-audit-post-managed-2026-12-20.json" `
  --resource-types PSPROCSET `
  --export-dir "<TARGET_WORKSPACE>\work\pe-resource-postscript-real-2026-12-20" `
  --out "<TARGET_WORKSPACE>\work\pe-resource-postscript-real-2026-12-20.json"
```

### 索引 PE 中的 `#1Y#` opaque envelope（`scripts/audit_pe_resource_fsl_envelopes.py`）

`pe-resource-fsl-envelope` 以已觀察到的 `#1Y#` 行界定 envelope header/body，並逐筆重新核對來源 PE module SHA-256、raw payload 大小及 SHA-256。它輸出 header bytes、行尾型態、body offset/length/hash，以及精確原始 payload；產生的 Rust 綁定保留來源模組／資源路徑與 payload/body provenance。header 剩餘欄位不命名，body 保持 opaque；此路線不解密、不反組譯、不執行，也不把 bytes 包裝宣稱為 Rust 功能實作。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py pe-resource-fsl-envelope `
  --coverage "<TARGET_WORKSPACE>\work\all-pe-resource-leaf-audit-post-managed-2026-12-20.json" `
  --resource-types "#1212" `
  --export-dir "<TARGET_WORKSPACE>\work\pe-resource-fsl-envelope-real-2026-12-20" `
  --out "<TARGET_WORKSPACE>\work\pe-resource-fsl-envelope-real-2026-12-20.json"
```

### 解析 PE 中的 COM type library（`scripts/audit_pe_resource_typelibs.py`）

`pe-resource-typelib` 先核對來源 PE module hash 與所選 resource payload 大小／SHA-256。直接 `MSFT` payload 交給既有 `extract_com_typelib_metadata.ps1`，以 `LoadTypeLibEx(REGKIND_NONE)` 只讀型別描述，不註冊 COM server。若 `TYPELIB` resource payload 本身是 MZ/PE，路線會再用 `deep_pe_rsrc_extractor.py` 匯出和回核巢狀 resource leaves，並只對其中明確 `MSFT` 的 `TYPELIB` leaf 讀 metadata。其它簽章保留為 unresolved。輸出含外層與巢狀資源路徑、所有 bytes/hash、COM type/function/variable metadata，及 Rust `include_bytes!` 靜態資料綁定。這不實作 COM ABI、marshaling、server/runtime 或 AutoCAD 功能。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py pe-resource-typelib `
  --coverage "<TARGET_WORKSPACE>\work\all-pe-resource-leaf-audit-post-managed-2026-12-20.json" `
  --resource-types TYPELIB `
  --export-dir "<TARGET_WORKSPACE>\work\pe-resource-typelib-real-2026-12-20" `
  --out "<TARGET_WORKSPACE>\work\pe-resource-typelib-real-2026-12-20.json"
```


## PE HLSL/PC_SHADER 真實資源編譯與 Rust 綁定

`pe-resource-hlsl` 接受已核對的 `pe-resource-payload-coverage-v1` 報告，逐筆複核來源 PE 模組與原始 payload 的大小及 SHA-256，嚴格解碼 UTF-8，忽略註解／字串後辨識名稱以 `_VS`、`_GS`、`_PS` 結尾的函式入口。它呼叫本機 DXC 編譯所有辨識入口；路徑含 `DX11` 且提供 FXC 時再以 shader model 5.0 編譯。成功的原始 HLSL 與編譯輸出保留原 bytes，並由 Rust `include_bytes!` 靜態綁定。編譯失敗會逐入口記錄 compiler/profile/exit code/診斷；來源、hash 或編譯錯誤皆使命令回傳非零，並保留可用輸出與完整診斷。入口辨識是命名慣例，不代表已證明 runtime 使用集合；編譯或 byte binding 不實作 GPU runtime 或 AutoCAD 行為。

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py pe-resource-hlsl `
  --coverage "<UNPACKED_ROOT>\<verified-coverage-report>.json" `
  --dxc "C:\Program Files (x86)\Windows Kits\10\bin\<version>\x64\dxc.exe" `
  --fxc "C:\Program Files (x86)\Windows Kits\10\bin\<version>\x64\fxc.exe" `
  --export-dir "D:\output\pc-shader" --out "D:\output\pc-shader.json"
```


## Exact source asset bytes to Rust static binding

`asset-bytes-rust` takes an explicit source root and exact relative paths, rejects path escapes and source/output overlap, copies only selected real source files into a new package directory, rereads each copy byte-for-byte, and emits a Rust `include_bytes!` table with source path, size and SHA-256 provenance. It does not infer a file format or decode payload semantics; use a format-specific route when one is known.

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py asset-bytes-rust `
  --source-root "<APP_ROOT>" `
  --files "Migrator/admigrator.mlm" `
  --output-root "<UNPACKED_ROOT>\source_exact_supplement_mlm_20261220" `
  --out "D:\audit\admigrator-mlm-rust-binding.json"
```

## Ghidra normalized high-p-code supplemental extraction

The extraction route catalog declares `native-normalized-pcode` for native PE, ELF, and Mach-O candidates. Availability is per binary; each run still requires an explicit function entry and its evidence scope must name that entry. A completed p-code export does not clear a separate unavailable C-like decompilation record.

`native-normalized-pcode` exports one selected native function using Ghidra's `normalize` simplification style and writes the normalized high-p-code operations to `pcode.tsv`. This is a supplemental dataflow representation, not valid C source and not a semantic-equivalence claim. It is intended for preserving evidence when standard C decompilation fails, such as a function-level forced-merge error. For an already analyzed Ghidra project, pass `--reuse-project`; the route opens the existing binary with `-process` and `-noanalysis`, avoiding a second full auto-analysis. The route rejects PE files with CLR metadata.

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py native-normalized-pcode `
  --binary "<APP_ROOT>\accore.dll" `
  --entry "1807d3abc" `
  --output "<UNPACKED_ROOT>\source_native_normalized_accore_1807d3abc" `
  --project-dir "D:\tools\ghidra-projects\autocad-native-batch-20261221\0040_accore" `
  --project-name "0040_accore" `
  --reuse-project `
  --ghidra-install "D:\tools\ghidra-12.2\ghidra_12.2_PUBLIC"
```

## Ghidra instruction-level raw p-code

The `native-raw-pcode` route is cataloged for native PE, ELF, and Mach-O candidates. It exports each instruction's bytes, disassembly text, and raw p-code operations for one explicitly selected function entry. It uses Ghidra's instruction decoder and does not invoke the function decompiler, so it can preserve instruction-level evidence when a function-level C-like decompilation times out. This is still an analysis representation, not recovered source or proof of function semantics. Instructions with no p-code are explicitly recorded as `NO_PCODE` and counted; `complete=true` means the function's instruction walk finished with zero instruction errors, not that every instruction emitted an operation or that the function's semantics are complete.

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py native-raw-pcode `
  --binary "<APP_ROOT>\AcLMVExport.crx" `
  --entry "1800e4ff0" `
  --output "<UNPACKED_ROOT>\source_native_raw_pcode_AcLMVExport_1800e4ff0_20261221_v2" `
  --project-dir "D:\tools\ghidra-projects\autocad-native-batch-20261221\0125_AcLMVExport" `
  --project-name "0125_AcLMVExport" `
  --reuse-project `
  --ghidra-install "D:\tools\ghidra-12.2\ghidra_12.2_PUBLIC"
```


## Native raw p-code batch route

`native-raw-pcode-batch` reads an explicit JSON array/object (`entries`) or newline-separated list of hexadecimal function entries, runs them sequentially against an existing Ghidra project, and atomically checkpoints a `toolkit-extraction-run-v1` manifest after each entry. The entry list and any repeated `--supporting-file` inputs must be existing files under `--output-root`; the manifest binds their sizes and hashes. It refuses existing per-entry outputs, records a log and hashes for each result, and reports complete/partial/failed counts. The batch only covers the listed entries; `complete` remains an instruction-walk result, not semantic or whole-module completeness.

```powershell
python <TOOLKIT_DIR>\scripts\toolkit.py native-raw-pcode-batch `
  --source-root "<APP_ROOT>" `
  --binary "<APP_ROOT>\OGSDevices.dll" `
  --entries "<UNPACKED_ROOT>\source_native_raw_pcode_batch_OGSDevices_20261221\entries.json" `
  --output-root "<UNPACKED_ROOT>" `
  --manifest "work\ogsdevices-raw-pcode-batch-route-run.json" `
  --supporting-file "<UNPACKED_ROOT>\source_native_ghidra_parallel_v45_20261221_ssdproj_output\worker_01\exports\0004_OGSDevices\functions.tsv" `
  --project-dir "<APP_INSTALL_DIR>_native_ghidra_parallel_v45_20261221\worker_01\0004_OGSDevices" `
  --project-name "0004_OGSDevices" `
  --ghidra-install "D:\tools\ghidra-12.2\ghidra_12.2_PUBLIC" `
  --max-memory "2G"
```

Overlay z-order：operator 在現有 16 ms paint timer 中以 `SetWindowPos(HWND_TOPMOST, SWP_NOACTIVATE)` 重申最上層，不改變前景焦點；WinEvent 若偵測可見視窗排在 overlay 前方且覆蓋目前指標，會在事件回呼中立即再次重申置頂，並記錄遮擋視窗程序/class、前後 Z-order 與呼叫結果。manifest 保持 `uiAccess=false`，只在一般互動桌面內置頂。已檢視 [Windows UIAccess 指引](https://learn.microsoft.com/en-us/windows/win32/winauto/uiauto-securityoverview)：此功能限 assistive technology 情境，且不應只為蓋過其他程式而用；它會跨 UIPI，違反本工具不繞過 OS 權限的要求，因此不採用，也不部署先前隔離簽章 build。UAC／secure desktop 仍不可由此 overlay 覆蓋；事件重申置頂需以 Release build 與當下真實彈窗操作驗證，不能由 source 或 build 宣稱有效。

WGC 系統授權彈窗游標備援：每 100 ms 檢查前景視窗；若視窗屬於 `PickerHost`、可見且矩形有正面積，就以工具黑藍箭頭替換系統 `OCR_NORMAL` 游標；離開時恢復透明系統箭頭。判斷依據是程序、可見狀態和矩形，不綁定特定 class 名稱。它只讓 Windows 系統游標在該 UI 顯示，不能把 toolkit overlay 疊到 secure system UI/UAC 上方；要以 Release build 和真實 PickerHost 操作驗證 fallback 是否觸發與可見。

2026-12-21 執行狀態核對：operator PID 30716 實際載入 DLL SHA-256 `E3735958931B10C6F32B1FD31D74D227578E9037FED4F22FD714642162FDDA6E`；含彈窗覆蓋游標即時重申的 Release DLL SHA-256 `BE76CD61B9F6B46653BF70AC8256C31FCF29A7039ABC46292379CC68EF9CD8B1` 未載入，因此目前執行程序尚未套用該修補。使用者所見彈窗種類及遮擋層級仍未確認。

2026-12-21 後續 Release/operator 核對見 `docs/toolkit-evolution/overlay-popup-runtime-verification-2026-12-21.md`：operator PID 59780 載入的 DLL SHA-256 `89E48C38E802B601E578B219A0505DE15F210CDB0842EFF5BD55E2F47D147CC2` 與 Release output 相同，WinEvent hooks 已安裝、AI-01 已 ready。真實使用者彈窗仍未重現，因此遮擋是否解除尚未驗證；切換停頓約 8.2 秒。
診斷 Z-order 時不可只看 `GetTopWindow`：它可能先回傳不可見 HWND 或尺寸為 1×1 的 shell/helper window，不能據此推斷 overlay 被遮住。列舉時需略過不可見及無實際面積的視窗，並記錄新視窗矩形；只有即時可見視窗的層級及幾何證據才能支援遮擋判斷。WinEvent window-show hook 與 build 成功仍不是 live popup overlap 證據。
每個 `EVENT_OBJECT_SHOW` 對象需依可見且大於 1×1 的 top-level HWND 列舉計算 window/overlay Z 序索引，並記錄 `onscreen` 和矩形；只有 `shown_window_above_overlay` 且與桌面座標範圍相交才支持該視窗在 overlay 上方，不可用全域首位窗口替代此比較。
WinEvent 診斷監看 `EVENT_OBJECT_SHOW`、`EVENT_SYSTEM_FOREGROUND` 和 `EVENT_OBJECT_LOCATIONCHANGE`，以捕捉彈窗顯示、切到前景或移動到游標上的情況；事件記錄程序名稱、矩形、可見視窗 Z 序與即時指標。另監看 `EVENT_SYSTEM_DESKTOPSWITCH`，只記錄桌面切換事件，不嘗試跨桌面操作；operator 每 250 ms 以唯讀 `OpenInputDesktop` 取樣輸入桌面名稱，狀態變更時記錄名稱或 Win32 錯誤，不開啟其他桌面輸入控制。show/foreground 事件都記錄，location-change 僅記錄碰到指標或排在 overlay 上方的視窗；若 `SetWindowPos` 回報成功但第一個可見視窗不是 overlay，額外記錄該視窗 HWND/PID/程序/class/矩形與指標重疊。同一事件也應記錄 `GetCursorPos`、彈窗矩形是否包含 pointer，以及 `covers_pointer_above_overlay`；只有 pointer 落在視窗矩形內且該視窗 Z 序在 overlay 前方時，才標記可能遮住工具游標。
overlay 只繪製 `Connected=true` 且 `LastActivityAt > lastHumanInputAt` 的 AI actor 游標；真人接管後隱藏舊 AI 位置，actor 初始預設位置不能殘留成第二支箭頭。被動 AI-01 mirror 只更新並顯示跟隨 Windows `GetCursorPos` 的 YOU 游標，不會繪製 AI-01 預設位置或「YOU」文字標籤。

## Wave 106：對話框分區預設

- `visual_screenshot_parity_auditor.py`（Wave 106）：新增 `--zone-preset main|dialog`（預設 `main`，既有 5 區輸出完全不變）與 `--batch-manifest` 每筆 `"zone_preset": "dialog"`；`dialog` 將截圖切為 `dialog_titlebar` 0–8%、`dialog_body` 8–88%、`dialog_buttons` 88–100%；明確的 `--zones-json` / 內嵌 `zones` 優先於預設。

## Wave 107：尺寸差異可行動診斷

- `visual_screenshot_parity_auditor.py`（Wave 107）：單圖與 `--batch-manifest` 每筆結果新增 `dimension_delta_px: [cand_w - ref_w, cand_h - ref_h]`（批次另含 `reference_size`/`candidate_size`）；非 `[0, 0]` 時 Markdown（單圖與 `## Per-Screen Actionable Findings`）輸出 `size mismatch: candidate WxH vs reference RWxRH (dw=+Xpx, dh=+Ypx)`。

## Wave 108：截圖清單輸出

- `live_ui_capture.py`（Wave 108）：摘要 manifest 頂層新增 `screen_inventory`，每個成功的 `screenshot` / `capture_os_window` 步驟一筆 `{name, out_png, size:[w,h]（裁切時用 cropped_size）, cropped, a11y_elements（未擷取則 null）}`，供下游批次視覺／a11y 稽核器直接取用。

## Wave 109：直接消費截圖清單

- `visual_screenshot_parity_auditor.py`（Wave 109）：新增 `--capture-manifest <live_ui_capture manifest>` + `--reference-map <json>`（`screen_name` -> 參考 PNG 路徑，或 `{reference, zone_preset, zones, align_search_radius}`；相對路徑以 map 檔目錄解析），自動比對 `screen_inventory` 中名稱命中者並走與 `--batch-manifest` 相同的 `audit_manifest`／Markdown 流程；與 `--batch-manifest`/`--pairs-json`/`--reference-png`/`--candidate-png` 互斥，且必須搭配 `--reference-map`。

## Wave 110：流水線串接截圖清單

- `parity_pipeline.py`（Wave 110）：新增 `--visual-capture-manifest <manifest>` + `--visual-reference-map <json>`（未給 `--visual-report` 時）呼叫 `visual-parity-auditor --capture-manifest/--reference-map`，輸出 `<prefix>visual_capture_parity.json/.md` 並以其 JSON 餵給 dashboard `--visual-report`；兩旗標須成對，且與 `--visual-batch-manifest`/`--visual-pairs-json`/`--visual-ref-png`/`--visual-cand-png` 互斥；既有旗標與 `--inherit-from-baseline` 行為不變。

## Wave 111：次級 OS 視窗擷取

- `live_ui_capture.py`（Wave 111）：`capture_os_window` 新增 `title_regex`（嚴格正規表示式，不分大小寫，無效時回報錯誤；優先於 `title_pattern`），可與主視窗在同一計畫穩定擷取次級／子對話框而不受在地化或動態標題後綴影響；`width`/`height` 改由已存 PNG 的 IHDR 讀取，確保 `build_screen_inventory()` 的 `size` 準確。

## Wave 112：多畫面 batch 與單畫面 baseline 的公平比對

- `parity_dashboard.py`（Wave 112）：batch 視覺報告的 `visual_parity` 新增 `main_screen_score_pct`（及 `main_screen_pixel_match_within_tol_pct`／`main_screen_edge_similarity_pct`、`main_screen_name`）與 `batch_screen_count`。與 baseline 的畫面數不同時，於該維度註記 `comparison_mode`（`batch_vs_single` 或 `batch_count_changed`）與 `baseline_screen_count`，回歸判定改以主畫面分數比對，不再把含對話框的 batch 平均誤判為單一主畫面回歸；實際平均分數仍如實顯示。

## Wave 113

`live_ui_capture.py` 的 screenshot 步驟新增選填 `"auto_trim_border": true`（搭配 `crop_to_new_elements_from`）：以 a11y 差異 bbox 加擴大的搜尋邊界（`crop_pad` 與 `trim_search_pad`，預設 48px 取較大者）作為初始區域，再與 baseline 步驟已存的 PNG 逐像素比對（`max(|ΔR|,|ΔG|,|ΔB|) > trim_diff_threshold`，預設 8），裁切到差異像素的精確外接矩形。baseline PNG 缺失、尺寸不同或無差異時安全退回原 a11y bbox + `crop_pad` 裁切。結果記錄 `auto_trimmed` 與最終 `crop_box`。

## Wave 114

`rust_generators/i18n_parity_auditor.py`（`python -m scripts.rust_generators.i18n_parity_auditor`，重用 `asset_i18n_sync` 的掃描與 TSV 載入）：參數 `--audit-ui-dir`/`--tsv`/`--output-report` 與 `asset-i18n-sync --audit-ui-dir` 相同；新增 `--extra-source-dirs`（可重複或逗號分隔）與 `--label-regex`（預設 `label:\s*"([^"]+)"` 的等價式，需一個捕獲群組），將引擎/後端指令規格的 `label` 也納入待翻譯清單。報告分開回報 `missing_ui_keys` 與 `missing_command_labels`（另有各自計數與 `missing_command_labels_by_file`），`missing_keys_count`/`coverage_pct` 為兩類聯集。未傳 `--extra-source-dirs` 時輸出與舊報告完全相同（schema 與欄位不變）。

## Wave 115

`i18n_parity_auditor.py` 的 `asset_i18n_sync` 匯入新增 fallback（`__package__` 為空時把腳本目錄加入 `sys.path`），同時支援 `python .../i18n_parity_auditor.py` 與 `python -m scripts.rust_generators.i18n_parity_auditor`。`toolkit.py` 新增 `i18n-parity-audit` 子指令，轉發至該稽核器，參數同 Wave 114。


## Wave 116

`live_ui_capture.py` 的 `capture_os_window` 同時接受 `out_png` 與 `output`（優先 `out_png`），與 `screenshot` 步驟介面一致。成功時回傳同時含 `output`、`out_png` 與 `valid_png: true`，主流程 `screenshots` 計數與 `screen_inventory` 皆納入成功擷取的次級視窗；找不到符合 `title_regex`/`title_pattern` 的視窗時，錯誤回傳附 `visible_titles`（前 15 個非空可見頂層視窗標題）以利診斷。


## Wave 117

`i18n_parity_auditor.py` 的 `--label-regex` 改為可重複傳入（`action="append"`）；未傳時預設兩組通用模式：`label: "..."` 欄位，以及建構子呼叫 `XxxSpec::new("id", "Label", ...)` 的第二個字串。新增選填 `--menu-array-regex`（預設 `.menu(&["Top", "Sub"])` 型態），擷取陣列內每個非空雙引號字串併入指令/選單待翻譯清單。JSON 報告新增 `label_regexes`（列表）與 `menu_array_regex`，舊欄位 `label_regex`（取第一組）與其餘欄位保持相容。


## Wave 118

`live_ui_capture.py` 的 `capture_os_window` 成功回傳在步驟指定 `"name"`（例如 `"options_dialog"`）時一併寫入 `name`，行為比照 `screenshot` 步驟。`build_screen_inventory()` 與 `visual_screenshot_parity_auditor --capture-manifest --reference-map` 可直接以邏輯名稱匹配次級 OS 視窗，不再退回檔名。


## Wave 119

`i18n_parity_auditor.py` 新增通用重複鍵偵測：讀取 TSV 時找出重複的 `(context, key)`（兩欄格式 context 視為空），JSON 報告新增 `duplicate_keys_count` 與 `duplicate_keys`（含 `context`、`key`、`lines` 行號清單，最多 50 筆）。選填旗標 `--fail-on-duplicates`（預設關閉，向後相容）開啟時若重複數 > 0 則 exit 1。


## Wave 120

`parity_pipeline.py` 的 i18n 階段整合 `i18n_parity_auditor.py`：新增選填 `--i18n-extra-source-dirs`（可重複或逗號分隔，額外掃描引擎/指令原始碼目錄的 label 與選單陣列）與 `--i18n-fail-on-duplicates`（TSV 有重複鍵時該步驟失敗）。任一旗標提供時改呼叫同目錄的 `rust_generators/i18n_parity_auditor.py`；皆未提供時維持原本 `asset-i18n-sync --audit-ui-dir` 行為，完全向後相容。


## Wave 121

`parity_dashboard.py` 的 Markdown 報告強化：i18n v2 報告（含 `total_command_labels`、`missing_command_labels_count`、`duplicate_keys_count`）會在 UI Localization 備註欄顯示 `cmd_labels=N, dups=N`；visual 為多畫面 batch（超過 1 個畫面）時，新增 `## Multi-Screen Visual Breakdown` 表格逐畫面列出 resolution_matched、rgb_similarity_pct、pixel_match_within_tol_pct、edge_similarity_pct。舊版報告缺少這些欄位時行為不變。


## Wave 122

`visual_screenshot_parity_auditor.py` 的多畫面批次報告（`--batch-manifest`、`--capture-manifest` + `--reference-map`）新增 `summary` 尺寸精準度統計：`resolution_matched_count`、`resolution_match_rate_pct`（兩位小數）、`size_mismatched_screens`（每項含 `screen`、`candidate_size`、`reference_size`、`dw_px`、`dh_px`，供自動化流程直接取得修正量）；Markdown 頂部摘要新增 `resolution_match_rate_pct: N (matched/total)` 一行。


## Wave 123

`parity_dashboard.py` 消費 Wave 122 的批次 `summary` 新欄位：`visual_parity` 區段新增 `resolution_match_rate_pct` 與 `size_mismatched_screens`（欄位不存在時略過，向後相容）；`## Action Plan` 在有尺寸不合畫面時新增 `- **Size mismatches**: ...` 一行，逐一列出 `screen (dw=..., dh=...)`。


## Wave 124

`parity_dashboard.py` 的 `_extract_visual_manifest_batch` 同樣讀取 `summary.resolution_match_rate_pct` 與 `summary.size_mismatched_screens`（`--capture-manifest` + `--reference-map` 報告），因此 `## Action Plan` 的 `- **Size mismatches**: ...` 對此類報告也會自動顯示；總表 Visual Parity (Multi-Screen) 細節欄在欄位存在時附上 `res_match=<pct>

## Wave 124

`parity_dashboard.py` 的 `_extract_visual_manifest_batch` 同樣讀取 `summary.resolution_match_rate_pct` 與 `summary.size_mismatched_screens`（`--capture-manifest` + `--reference-map` 報告），因此 `## Action Plan` 的 `- **Size mismatches**: ...` 對此類報告也會自動顯示；總表 Visual Parity (Multi-Screen) 細節欄在欄位存在時附上 `res_match=<pct>%`。


## Wave 125

修正 `parity_dashboard.py` 視覺報告分派契約：Wave 122 起 manifest batch 報告同時含 `per_screen` 與 `summary`，舊邏輯因 `summary` 存在而誤派到 `_extract_visual_batch`（報 `screens must be a list of objects`）。現在 `_extract_visual` 依序判斷：`per_screen` 為 list → `_extract_visual_manifest_batch`；`screens` 為 list（或 `mode == "batch"`）→ `_extract_visual_batch`；其餘走單一畫面提取。


## Wave 126

`visual_screenshot_parity_auditor.py` 新增 `--emit-diff-dir <dir>`（選填，僅限 `--batch-manifest` 與 `--capture-manifest` + `--reference-map` 批次模式）：自動建立目錄，為每個比對成功的畫面輸出 `<screen>_diff.png`（Reference | Candidate | 4x 差異，沿用單畫面 `--output-diff-png` 的同一熱圖邏輯），並在該畫面的 `per_screen[]` 條目記錄 `diff_image` 路徑；失敗畫面不產生圖檔。


## Wave 127

`parity_pipeline.py` 新增選填 `--visual-emit-diff-dir <dir>`：在批次視覺模式（`--visual-batch-manifest`，或 `--visual-capture-manifest` + `--visual-reference-map`）下自動轉發 `--emit-diff-dir <dir>` 給 `visual_screenshot_parity_auditor.py`，產出逐畫面 `<screen>_diff.png` 差異熱圖；未搭配批次模式時報錯。

`parity_pipeline.py` 另新增選填 `--capture-fail-on-size-mismatch`（需搭配 `--live-capture-plan`）：透傳 `--fail-on-size-mismatch` 給 `live_ui_capture.py`，任一步驟 `size_match` 為 false 即以 exit 2 中止（manifest 仍先寫出，並先印出 `capture_size_mismatches` 明細）。管線結尾 `SUMMARY` 區段會在 stdout 記錄 `capture_size_mismatches` 數量，以及視覺報告中的 `size_mismatched_screens` 與 `diff_gallery` 路徑（若存在）。


## Wave 128

`visual_screenshot_parity_auditor.py` 批次模式使用 `--emit-diff-dir <dir>` 且至少產出 1 張差異圖時，會自動在該目錄寫出 `diff_gallery.md`：以純相對檔名 `<screen>_diff.png` 內嵌圖片，依 RGB 相似度由低到高排序（最需修的在最前），並列出分數與尺寸匹配狀態；報告 `summary.diff_gallery_md` 記錄其路徑（無差異圖則不產生）。


## Wave 129

`diff_gallery.md` 每個畫面段落新增 `Pixel match`、`Edge similarity` 兩項百分比，並在該畫面有最差區域時加上 `Worst zone: <zone> (<pct>%)`；仍維持純相對檔名與依 RGB 相似度由低到高排序。


## Wave 130

視覺稽核新增通用網格熱區定位 `compute_top_diff_regions(ref_arr, cand_arr, grid=4, top_k=3)`（僅 numpy 路徑）：將影像切成 grid×grid 子格，計算每格平均絕對 RGB 差異 `mad` 與超出容差像素比例 `over_tol_pct`，回傳 mad 最高的前 top_k 個 `{grid_cell, bbox, mad, over_tol_pct}`。單畫面結果寫入 `top_diff_regions`（無 numpy 則略過），批次 `per_screen` 保留前 2 個，`diff_gallery.md` 每個畫面附 `- Top hotspot: bbox=[x1,y1,x2,y2] (mad=...)`。


## Wave 131

`parity_dashboard.py` 消費視覺稽核器的 `top_diff_regions`（通用欄位，相容 `box`/`bbox`）：單畫面與批次（`per_screen`）皆彙整成 `visual_parity.top_hotspots`（依 `mad` 降冪前 5 筆，含 `screen`、`box`、`mad`、`over_tol_pct`），並在 Markdown `## Action Plan` 以 `- **Top visual hotspots**: ...` 列出前 3 筆。

## Wave 132

`live_ui_capture.py` 的 `screenshot` 與 `capture_os_window` 步驟新增選填欄位 `"expected_size": [w, h]`。成功擷取後以實際尺寸（裁切時用 `cropped_size`，否則 `[width, height]`）比對，並在步驟結果與 `screen_inventory` 條目寫入 `expected_size`、`size_match`、`size_delta_px`（實際減預期）。未提供時行為不變。


## Wave 133

`parity_dashboard.py` 的 `## Multi-Screen Visual Breakdown` 表格新增第 6 欄 `top_hotspot`。每個 `visual_parity.screens` 條目附帶 `top_hotspot` 字串（該畫面 `top_diff_regions` 中 `mad` 最大者，例如 `[245,110,368,219] (mad=60.2)`），無 `top_diff_regions` 時為 `n/a`。


## Wave 134

`live_ui_capture.py` 新增 `--fail-on-size-mismatch`（預設關閉）。結果 JSON 新增 `size_mismatches`（所有 `size_match` 為 false 的畫面之 `name`、`expected_size`、`size_delta_px`）。開啟旗標且清單非空時，先寫完 JSON，再把摘要印到 stderr 並以 exit code 2 結束，讓 CI 在擷取當下擋下對話框尺寸漂移。

`parity_pipeline.py`（Wave 144）：新增選填 `--dialog-audit-control-style`（full-UI dialog 稽核步驟透傳 `--audit-control-style`）、`--dialog-only-styled-files`（透傳 `--only-styled-files`）與 `--dialog-styled-prefix <prefix>`（透傳 `--styled-prefix`）；後兩者僅在前者啟用時生效。報告含 `control_style_consistency` 時，`SUMMARY` 區段多印一行 `control_style_consistency: XX.XX% (styled=N, legacy=M)`。未給旗標時行為不變。

`visual_screenshot_parity_auditor.py`（Wave 151）：新增選填 `--probe-accent-rect`（預設關閉，向下相容）。於底部 18% 以 `B - R > 60 且 B > 120` 搜尋強調色像素，取最大連通群的外接矩形（忽略寬 <20px 或高 <10px 的雜訊）；參考圖與候選圖皆偵測到時，單圖與批次（`--pairs-json`／`--batch-manifest`／`--capture-manifest`）結果寫入 `primary_button_probe: {reference, candidate, delta_xywh: [dx, dy, dw, dh]}`，Markdown 印一行 `primary_button_probe`。任一側找不到則省略（回傳 `None`）。可用來一次量出主按鈕（如 AutoCAD 2027 標準 19px 高）的位置與尺寸差。

`dialog_binding_auditor.py` 的靜態 WCAG 輸入掃描器涵蓋 TextEdit、DragValue、ComboBox、Slider、Checkbox、Radio；可用 `--audit-all-static-a11y` 一次掃描全部六種控制項，或用 `--fail-on-all-static-a11y` 同時掃描並在發現未標記控制項時失敗。`parity_pipeline.py` 提供 `--dialog-audit-all-static-a11y` 與 `--dialog-fail-on-all-static-a11y` 對應轉發旗標。`visual_screenshot_parity_auditor.py --detect-global-shift` 會偵測整張截圖的全域位移並輸出位移診斷。
Rust 靜態品質與安全掃描可用 `--audit-all-rust-safety` 一次啟用 deprecated egui、panic safety、unsafe code 與 scroll shrink 四項檢查；`--fail-on-all-rust-safety` 會啟用全部四項並在任一項有違規時失敗。`parity_pipeline.py` 提供 `--dialog-audit-all-rust-safety` 與 `--dialog-fail-on-all-rust-safety` 對應轉發旗標。
Wave 258–260 擴充非測試 Rust 靜態掃描：`--audit-deprecated-egui`、`--audit-panic-safety`、`--audit-unsafe-code` 分別列出 deprecated egui API、unwrap/expect/panic 類呼叫與 unsafe block/function/impl/trait 或 `allow(unsafe_code)`；各自的 `--fail-on-deprecated-egui`、`--fail-on-panic-safety`、`--fail-on-unsafe-code` 會在命中時失敗。`parity_pipeline.py` 對應提供 `--dialog-audit-deprecated-egui` / `--dialog-fail-on-deprecated-egui`、`--dialog-audit-panic-safety` / `--dialog-fail-on-panic-safety`、`--dialog-audit-unsafe-code` / `--dialog-fail-on-unsafe-code`。

Wave 263：`i18n_parity_auditor.py --audit-cmd-labels-dir DIR` 遞迴檢查 Rust `CommandSpec::new` 顯示標籤與 `.menu(&[...])` 路徑片段（排除 `#[cfg(test)]`），並輸出 `cmd_labels_total`、`cmd_labels_translated`、`cmd_labels_missing_count` 和完整排序的 `cmd_labels_missing`。`--fail-on-missing-cmd-labels`（必須搭配掃描目錄）可在有缺漏時失敗；pipeline 旗標為 `--i18n-audit-cmd-labels-dir`／`--i18n-fail-on-missing-cmd-labels`。Dashboard 對有此欄位的報告新增 `Engine command/menu i18n 100%` gate，缺漏數必須為 0。

`parity_pipeline.py`（Wave 153）：新增 `--visual-probe-accent-rect`（`store_true`，預設關閉），於所有視覺審計步驟（capture-manifest、batch-manifest、pairs-json、單圖配對）透傳 `--probe-accent-rect`，報告帶出 `primary_button_probe`。

`visual_screenshot_parity_auditor.py`（Wave 154）：新增選填 `--probe-layout-boxes`（預設關閉，向下相容）。`probe_groupbox_rects(rgb_arr)` 偵測灰線 GroupBox／Tab Page 細框線（與上下 2px 外背景灰階差 15..95、連續水平／垂直長度 >= 60px），回傳前 8 個 `{x,y,w,h}`（依 `(y, x)` 排序）；參考圖與候選圖以中心距離最小且寬高相近配對，輸出 `layout_box_probes: [{reference, candidate, delta_xywh: [dx, dy, dw, dh]}]` 並於 Markdown 列精簡表，一輪校準整張對話框所有 GroupBox 座標與寬高。單圖與批次模式皆支援。

`parity_pipeline.py`／`parity_dashboard.py`（Wave 155）：pipeline 新增 `--visual-probe-layout-boxes`（`store_true`，預設關閉），於 4 種視覺審計模式透傳 `--probe-layout-boxes`。dashboard 批次視覺區段保留各畫面的 `primary_button_probe`，並在 Key Health Indicators 新增 `- Primary Button Alignment (|dx|,|dy|<=1px): K/N`（`abs(dx)<=1 and abs(dy)<=1` 的畫面數／有探針的畫面數）；無該欄位時省略，向下相容。

## Wave 262

`menu_shortcut_parity_auditor.py` 新增 `--audit-unbound-shortcuts`／`--fail-on-unbound-shortcuts`（搭配可重複之 `--exclude-unbound-shortcut "KEY:ID"`），驗證所有 engine `CommandSpec` 與 `UI_COMMANDS` 顯示的快捷鍵皆已於 `builtin_shortcuts()` 綁定；`parity_pipeline.py` 轉發 `--menu-audit-unbound-shortcuts`／`--menu-fail-on-unbound-shortcuts`／`--menu-exclude-unbound-shortcut`；`parity_dashboard.py` 新增第 18 道零迴歸閘門 `Menu shown shortcuts 100% bound`。

## Wave 264

`dialog_binding_auditor.py` 新增 `--audit-unwired-status-notes`、`--max-unwired-status-notes INT`、`--fail-on-unwired-status-notes`，掃描非測試 Rust 字串中的 `not yet wired`、`not yet implemented`、`coming soon` 執行時狀態提示；`parity_pipeline.py` 對應轉發 `--dialog-audit-unwired-status-notes`、`--dialog-max-unwired-status-notes`、`--dialog-fail-on-unwired-status-notes`。Dashboard 有計數欄位時新增零迴歸閘門 `UI unwired runtime notes 0`。

## Wave 265

`i18n_parity_auditor.py` 新增可重複的 `--extra-tsv PATH`，單次稽核可同步檢查多個語系 TSV 的重複鍵、UI 鍵覆蓋率，以及搭配 `--audit-cmd-labels-dir` 時的引擎指令／選單標籤缺漏，並輸出 `extra_tsvs`、`extra_tsvs_total_duplicates` 與 `extra_tsvs_total_missing_cmd_labels`；`parity_pipeline.py` 對應新增可重複的 `--i18n-extra-tsv PATH` 轉發至 `--extra-tsv`。


## Wave 266

`portability_audit.py` 新增 `--audit-encoding`，掃描 `.py`、`.md`、`.rs`、`.tsv`、`.json`、`.toml` 的無效 UTF-8、U+FFFD 與連續四個以上問號；`--fail-on-encoding-corruption` 會啟用稽核，並在發現損壞時回報失敗。編輯文字檔請使用 Python `pathlib.Path.write_text(..., encoding='utf-8')` 寫入，避免 Windows PowerShell ANSI 寫入導致文字損壞。

## Wave 267

`dialog_binding_auditor.py` 新增通用的「全對話框視覺覆蓋」稽核，確保與參考應用 1:1 對齊時不漏任何對話框：`--audit-dialog-visual-coverage` 以與 `--menus-rs` 相同的 `"<id>" =>` 分派抽取器，自 `--dialogs-rs`（未給時為掃描目錄下的 `dialogs.rs`）取出所有已註冊對話框 ID，並與 `--visual-report`（`visual_screenshot_parity_auditor.py` 批次報告）中的畫面名稱比對（不分大小寫，可省略 `_dialog` 後綴，例如 `units_dialog` 涵蓋 `units`）。報告新增 `dialog_visual_coverage`：`total_registered_dialogs`、`visually_audited_count`、`missing_visual_audit_count`、`coverage_pct`、`audited_dialogs`、`missing_visual_audit_dialogs`。`--emit-missing-capture-plan PATH` 會為每個尚未覆蓋的對話框輸出一個 `live_ui_capture.py` 可直接執行的步驟（`name`、`command`、`wait_ms: 400`）；`live_ui_capture.py` 的 `screenshot` 步驟因此新增選用欄位 `command`（先經 `cmdline.input` 開啟對話框，等待 `wait_ms` 後再截圖）。

`parity_pipeline.py` 對應新增 `--dialog-audit-visual-coverage`、`--dialog-emit-missing-capture-plan PATH`、`--dialog-dialogs-rs PATH`，並自動帶入管線的 `--visual-report`（或既有的 `<prefix>visual_*.json`）。`parity_dashboard.py` 在 `dialog_visual_coverage` 存在時，於摘要與 Markdown 報告顯示 `dialog_visual_coverage_pct` 與 `missing_visual_audit_count`。

## Wave 268

`interactive_click_parity_auditor.py`（`toolkit.py interactive-click-parity-auditor`）：透過執行中應用的控制通道（`--port`／`--host`／`--token`）對真實彈出視窗做互動點擊稽核。`--spec-json` 提供互動案例清單（或以 `--emit-default-spec-from-dialogs PATH` 由對話框清單產生預設規格；`--dry-run-plan` 僅輸出計畫），每案以 `--trigger-method`（預設 `cmdline.input`）開啟、`--state-method`（`ui.inspect`）與 `--a11y-method`（`ui.elements`）檢查狀態與尺寸（`--size-tol-px`）、`--click-method`（`ui.click`）點擊，並以 `--key-method`（`ui.key`）作為關閉後備。報告輸出 `total_cases`、`passed_cases`、`failed_cases`、`pass_rate_pct`；`--fail-on-mismatch` 於任一案失敗時回傳非零。

## Wave 269

`typography_icon_parity_auditor.py`（`toolkit.py typography-icon-parity-auditor`）：通用的字級與圖示尺寸稽核，掃描 `--source-dir` 下的 UI 原始碼，依 `--allowed-font-sizes`（標準字級表）、`--icon-sizes`（標準圖示尺寸）與 `--expected-dialog-font-px`（預設 12）找出非標準值。報告輸出 `font_size_histogram`、`font_size_outliers_count`、`icon_size_histogram`、`icon_size_outliers_count`、`dialog_font_conformity_pct`；`--fail-on-outliers` 於發現離群值時回傳非零。

## Wave 270

將 Wave 268／269 的兩個稽核器正式接入儀表板與管線，成為第 20、21 道零迴歸閘門。`parity_dashboard.py` 新增選用的 `--interactive-click-report PATH` 與 `--typography-icon-report PATH`（亦可由 `--inherit-from-baseline` 繼承）：前者寫入 `sections["interactive_click_parity"]`（`total_cases`、`passed_cases`、`failed_cases`、`pass_rate_pct`），後者寫入 `sections["typography_icon_parity"]`（`font_size_outliers_count`、`icon_size_outliers_count`、`dialog_font_conformity_pct`）；基線迴歸規則新增 `("interactive_click_parity", "failed_cases", "up_bad")` 與 `("typography_icon_parity", "font_size_outliers_count", "up_bad")`；閘門清單新增第 20 道 `Live interactive popup parity 100%`（`failed_cases == 0`）與第 21 道 `UI typography standard scale 100%`（`font_size_outliers_count == 0`），未提供報告時不產生對應閘門。`parity_pipeline.py` 新增 `--typography-source-dir DIR`（執行 `typography_icon_parity_auditor.py` 並自動帶入 `--typography-icon-report`）、`--typography-fail-on-outliers`（轉發 `--fail-on-outliers`，須搭配 `--typography-source-dir`）與 `--interactive-click-report PATH`（轉發至儀表板）。

## Wave 271

`interactive_click_parity_auditor.py` 升級為可對照參考應用實測視窗尺寸，一次檢查全部對話框並產出逐對話框修復工單：

- `--reference-sizes-json PATH`：`{對話框名稱或 id: [寬, 高]}`（取自 AutoCAD 2027 實測），自動為 `--spec-json` 中未寫死 `expected_size` 的案例補上期望尺寸。
- `--command-map-json PATH`：`{dialog_id: 觸發指令}`；另可用 `--menus-rs` / `--engine-cmd-dir` 自動掃描推斷，於 `--emit-default-spec-from-dialogs` 產生規格時填入真正開啟對話框的指令，找不到則退回 `dialog_id`。
- `--emit-fix-workorders-md PATH`：將失敗對話框依 `failed_to_open`、`size_mismatch`、`unlabeled_buttons`、`clipped_widgets`、`failed_to_close` 分組，列出實測與期望 `[w, h]` 及差值 `[dw, dh]`，供工程師或 AI 代理批次修復。

## Wave 272

- `live_ui_capture.py` 的 `screenshot` 步驟新增 `"close_after": true`（預設 false）：截圖後自動關閉由 `"command"` 開啟的對話框並等待 150ms（`close_wait_ms` 可調），避免批次擷取時對話框堆疊。預設以 `ui.key` 送出 Escape；可用 `"close_command"`（經 `command_method` 送出）或 `close_method`／`close_params` 覆寫。關閉失敗只記錄 `close_error`，不使截圖失敗。
- 新增 `"capture_window": true`：沿用 PID 感知的 `capture_os_window`，另行擷取原生 Win32 子視窗，輸出預設為 `<out_png>_window.png`（`window_out_png` 可覆寫），結果記於 `window_capture`；標題比對預設取 `command`，亦可給 `title_regex`／`title_pattern`。
- `dialog_binding_auditor.py --emit-missing-capture-plan` 產生的每個缺漏對話框步驟皆帶 `"close_after": true`，數十個對話框的擷取計畫可一次連續執行、零人工介入。

## Wave 273

- 新增 `scripts/rust_generators/os_window_probe.py`（`toolkit.py os-window-probe`）：以 stdlib + ctypes Win32 API 列舉任一執行中程序的所有可見視窗，零寫死路徑；非 Windows 主機以 exit 2 明確告知。
- 以 `--process-name NAME`（如 `acad.exe`、`aiwcad.exe`）或 `--pid INT` 指定程序，`--title-regex REGEX` 可再過濾特定對話框；`--list` 逐行輸出 `{hwnd, pid, process_name, title, class_name, rect: [x,y,w,h], client_size: [cw,ch]}`。
- `--record-key KEY --reference-sizes-json PATH` 將符合視窗的 `[w, h]` 合併寫入 `{dialog_key: [w, h]}` 對照表（保留其他鍵、原子取代），可直接交給 `interactive_click_parity_auditor.py --reference-sizes-json` 驗證 1:1 尺寸一致；`--size-source client` 可改記錄 client 尺寸（預設為視窗外框）。
- `--screenshot-png PATH` 以 PrintWindow 擷取符合視窗存成 PNG（純 stdlib 編碼）；`--output-json PATH` 輸出完整 JSON 報告（`count`、`windows`、`selected`、`recorded`）。無符合視窗而要求記錄或截圖時 exit 1。

## Wave 274

- 新增 `scripts/rust_generators/reference_app_batch_harvester.py`（`toolkit.py reference-app-batch-harvester`）：純 stdlib + Win32 ctypes，重用 `os_window_probe.py` 的視窗列舉、尺寸合併與截圖函式；非 Windows 主機以 exit 2 明確告知。
- 以 `--process-name NAME`（如 `acad.exe`）與 `--commands-json PATH`（`{name, command, wait_ms?, close_keys?}` 清單，或 `["UNITS", "PLOT", ...]` 純字串清單）自動驅動任一執行中的參考應用程式：每個指令先送兩次 Escape 回到閒置狀態，以 `SetForegroundWindow`（失敗時以 Alt 輕點後備）聚焦主視窗，再以 `SendInput` 的 `KEYEVENTF_UNICODE` 送出指令文字與 Enter（不受鍵盤配置／IME 影響）。
- 等待 `wait_ms`（預設 `--wait-ms 800`）期間輪詢偵測新出現的可見視窗（HWND 不在基準快照內，優先 `#32770` 對話框類別，否則取 `w >= 120 and h >= 80` 的非主視窗），將其 `[w, h]` 原子合併寫入 `--reference-sizes-json`，並以 `os_window_probe.screenshot_window` 將 PNG 存為 `--out-dir/<name>.png`；`--reference-map-json` 同步寫出 `{name: 絕對 PNG 路徑}`，可直接交給 `visual_screenshot_parity_auditor.py --reference-map`。
- 每個指令於 `try ... finally` 內送出 Escape（或 `close_keys`）並等待 250ms 關閉對話框，單一指令失敗不中斷後續批次；`--output-json` 輸出 `{total, harvested, failed, results: [...]}`，任一指令失敗時 exit 1。
- `--dry-run` 只驗證計畫並列出目標程序的視窗，不送出任何鍵盤輸入。

## Wave 275

- 實機驗證 AutoCAD 2027 發現：背景主控台的 `SetForegroundWindow` 會被 Windows 前景鎖擋下，`SendInput` 因此到不了 `acad.exe`，已開啟的 `#32770` Options 對話框也無法靠 Escape 關閉。`reference_app_batch_harvester.py` 升級為可從非前景終端機可靠驅動任何執行中的 Win32 參考應用程式。
- **可靠關閉對話框**：每個指令開始前先對該程序所有既存 `#32770` 對話框（如殘留的 Options）以 `PostMessageW(hwnd, WM_CLOSE, 0, 0)` 直接關閉；擷取後於 `try ... finally` 內對該對話框 HWND 送出 `WM_CLOSE`，等待 250ms，若仍可見則改送 `WM_KEYDOWN/WM_KEYUP VK_ESCAPE` 訊息（皆不需前景焦點）；結果寫入 `closed` 與 `stale_dialogs_closed`。
- **可靠送出指令 `--input-mode {auto,sendinput,com,wm_char}`（預設 `auto`）**：`auto` 在有 `--com-progid` 時走 COM，否則走 `sendinput`；`com` 以 PowerShell 三行小程式呼叫 `Marshal.GetActiveObject(PROGID)` 的 `ActiveDocument.SendCommand`（指令與 ProgID 經環境變數傳遞，避免引號注入；零第三方 Python 套件，不需前景視窗）；`wm_char` 以 `PostMessage WM_CHAR` 直接投遞到主視窗。`--com-progid PROGID`（如 `AutoCAD.Application`）供 `com` 與 `auto` 使用，`com` 缺少 ProgID 時 exit 2。
- **強化 `focus_window`**：`Keyboard.focus` 以 `AttachThreadInput`（目前執行緒 + 前景視窗執行緒 + 目標視窗執行緒）搭配 `BringWindowToTop` 與 `SetForegroundWindow`，結束後解除附加，Alt 輕點僅作最後後備，使 `--input-mode sendinput` 對非 COM 應用程式也更可靠。

## Wave 276

- `interactive_click_parity_auditor.py` 可自動啟動全新的目標應用程式實例並完成全部 68+ 個對話框點擊／彈窗稽核，不需手動先開啟應用程式。
- 新增 `--launch-cmd CMD`（字串或 JSON 清單，含 `{port}` 佔位符，如 `target\release\aiwcad.exe --sample --control {port}`）、`--cwd DIR`、`--startup-timeout-sec FLOAT`（預設 20.0，等待控制通道可連線）與 `--quit-method METHOD`（預設 `app.quit`）。`--port` 為 0 或省略時以 `socket.bind(('127.0.0.1', 0))` 自動挑選空閒埠；若指定埠已有程序在監聽則拒絕啟動，絕不碰既有的使用者程序。
- 稽核結束（含例外）時於 `finally` 先呼叫 `--quit-method` 優雅關閉，逾時再 `terminate`／`kill`，且只處理本工具自己啟動的子程序；啟動後提前結束或逾時未就緒則 exit 2。
- 不帶 `--launch-cmd` 時，`--port PORT` 連線既有執行中應用程式的行為完全不變。

## Wave 277

- 實測 Wave 276 對真實 `aiwcad.exe` 稽核時發現：有控制通道的桌面應用程式啟動時會寫入每埠的驗證權杖檔（如 `{localappdata}\aiwcad-control-{port}.token`），而 `interactive_click_parity_auditor.py` 只接受靜態 `--token`。
- 新增 `--token-file TEMPLATE`，支援 `{port}`、`{localappdata}`、`{temp}` 佔位符；於連線前（以 `--startup-timeout-sec` 為上限輪詢）等待展開後的權杖檔出現且內容非空，以 UTF-8（容忍 BOM）讀取並去除前後空白後傳入 `Channel(...)`。與 `--launch-cmd` 併用時，若子程序在權杖檔出現前結束則立即失敗；未啟動子程序（`--port` 連線既有應用程式）時同樣會等待權杖檔。指定 `--token-file` 時優先於 `--token`。
- 新增 `--wait-ready-min-elements INT`（預設 0＝不等待）：大於 0 時，在執行第一個對話框案例前輪詢 `--a11y-method`（預設 `ui.elements`），直到可見元素數量達到 INT，上限為 `--startup-timeout-sec`，行為對齊 `live_ui_capture.py` 的 `wait_ready`；逾時則關閉本工具啟動的子程序並 exit 2。
- 權杖檔逾時、子程序提前結束或未就緒皆以 exit 2 回報；不帶新參數時行為與 Wave 276 完全相同。

## Wave 278

- 實測 Wave 277 對真實 `aiwcad.exe` 時發現：`--wait-ready-min-elements 30` 曾回報 `0 < 30 visible elements`。比對 `crates/ui-egui/src/control.rs` 的 `ui.elements`（回覆為 `{"ok":true,"result":[{id,label,role,rect,enabled,visible,...}]}`，`result` 直接是陣列）後確認 `element_list` / `is_visible` 的解析本身與真實綱要相符；根因是 `wait_ready` 沿用 `--timeout-ms`（預設 3000）的單次逾時，並把 RPC 逾時／錯誤靜默吞掉而只剩 0 計數。
- `wait_ready` 改為：每次輪詢使用至少 10 秒的單次逾時（`Auditor.rpc` 新增 `timeout` 參數）、記錄並於逾時訊息附上 `last error`、並在每輪先檢查 `proc.poll()`，子程序已結束即以 `wait-ready aborted: launched app exited with code N` 立即中止。`is_visible` 另容忍字串或數字形式的 `visible`。
- 新增 `--dismiss-startup-label TEXT`（可重複）：在第一個案例前點擊含該文字的可見按鈕，用於關閉遮蔽後續對話框的啟動期強制回應視窗（例如自動儲存復原提示的「稍後」）。
- 實測限制：`units`、`dsettings` 於 `ui.inspect` 顯示 `dialog` 已開啟，但 `ui.elements` 不回報其控制項（截圖亦未見視窗），屬應用程式端缺口，稽核器會如實回報「dialog did not open」；`about` 可正常開啟並關閉。

## Wave 279

- 實測 Wave 278 對真實 `aiwcad.exe` 的 68 個對話框稽核，發現 `interactive_click_parity_auditor.py` 兩個通用缺陷：`clipped_widgets` 在 egui 對話框上大量誤報，以及對話框無法可靠關閉、原生視窗被誤判為 `failed_to_open`。
- 修正誤報：原本以「最大單一新元素」當對話框外框，egui 沒有外層 `role=="dialog"` 元素時會把按鈕或標籤當外框，使其餘控制項全被判為被裁切。現改為優先採用 `role` 為 `dialog`／`window`／`pane` 且面積達新元素聯集 80% 以上的容器，否則以所有新可見元素的聯集外框為框；裁切改對照視窗邊界（`ui.inspect` 的 `window`），並檢查 `x<-2`、`y<-2`、超出右／下邊界與零尺寸（`w<=0` 或 `h<=0`）矩形，每筆附 `why`，報告新增 `frame_kind`。
- 可靠關閉：`close` 每一步（`ui.dialog.close`、`ui.key Escape`、`cmdline.key Escape`）後都驗證對話框是否真的消失；Escape 無效時自動在新出現的按鈕中尋找 `Close`、`Cancel`、`OK`、`關閉`、`取消`、`確定`、`×` 並以 `ui.click` 點擊，再次驗證。
- 原生視窗偵測：控制項未出現於 `ui.elements` 時，改查 `ui.inspect` 的 `dialog` 欄位（`result.ui.dialog`）；若相較觸發前已改變，記錄 `opened_as_native_viewport: true` 與 `dialog`，關閉後確認 `dialog` 清空，不再誤報 `failed_to_open`。
- `trigger_command` 以 `ui.` 開頭時，依 `crates/ui-egui/src/control.rs` 改用 `ui.menu.invoke`（`{command}`，會呼叫 `menus::activate` 派送 UI-only 指令）觸發；新增 `--ui-command-method` 可覆寫。

## Wave 280

- `interactive_click_parity_auditor.py` 單次實測即可同時為每個對話框截圖並產出可直接餵給 `visual_screenshot_parity_auditor.py --capture-manifest` 的清單，不需另跑 `live_ui_capture.py`。
- `--screenshot-out-dir DIR`：對話框成功開啟時（主視窗內或原生 OS 視窗）擷取 PNG 至 `DIR/<safe_name>.png`（名稱淨化為 `[A-Za-z0-9_.-]`），並在每筆稽核紀錄加入 `screenshot_path`；擷取失敗不影響稽核結果（僅記錄 `screenshot_error`）。
- `--screenshot-method METHOD`（預設 `ui.screenshot`）：主視窗截圖 RPC，先以 `{"path": PNG}` 呼叫；若未寫檔而回傳 `image_base64`／`png_base64`／`data`，則解碼後自行寫入。
- `--screenshot-native-win32`（設定 `--screenshot-out-dir` 且為 Windows 時預設啟用，可用 `--no-screenshot-native-win32` 關閉）：偵測到 `opened_as_native_viewport` 或 RPC 截圖失敗時，改以同層 `os_window_probe.capture_window_png` 擷取目標程序（`--launch-cmd` 啟動者以 PID，否則以對話框標題）的 Win32 視窗；`os_window_probe.py` 新增 `capture_window_png()`，延遲匯入，非 Windows 或缺少模組時靜默略過。
- `--emit-capture-manifest PATH`（須搭配 `--screenshot-out-dir`）：寫出 `{"shots": [{name, path, trigger_command, dialog_rect}], "screen_inventory": [{name, out_png}]}`；`screen_inventory` 為 `visual_screenshot_parity_auditor.py --capture-manifest` 實際讀取的欄位，`shots` 為完整中繼資料。

## Wave 281

- `reference_app_batch_harvester.py` 的 COM 派送改為非阻塞：實測 AutoCAD 2027 COM 的 `SendCommand` 開啟 modal 對話框時會同步阻塞，直到對話框關閉才返回。`com_send()` 改用 `subprocess.Popen` 並回傳 Popen 控制代碼，harvester 可立即輪詢新對話框視窗、記錄精確尺寸、擷取 PNG，再送 `WM_CLOSE` 解除 modal 阻塞。
- 對話框關閉後（`finally`）由 `com_finish()` 等待 COM 程序最多 3 秒自然結束，逾時則 `terminate`、再 `kill`；若 COM 程序在任何對話框出現前即以非 0 結束，`com_error()` 會擷取 stderr 並回報真正的 COM 錯誤（而非「no new dialog window detected」）。
- 適用於所有以同步 modal 阻塞 `SendCommand` 的宿主程式；Wave 280 修正：截圖檔名淨化後撞名時自動加 `_2`、`_3`…（`interactive_click_parity_auditor.py`），`os_window_probe.screenshot_window` 對 GDI 控制代碼做 null 檢查並於 `finally` 逐一防護釋放。

## Wave 282

- `reference_app_batch_harvester.py` 的 `close_dialog` 改為迭代式由上而下關閉 Win32 對話框／MessageBox：實測 AutoCAD 2027 的 modal `#32770` 收到 `WM_CLOSE` 可能再彈出子 MessageBox，或直接忽略 `WM_CLOSE`，需改送 `WM_COMMAND`。
- 新增 `close_new_windows()`：最多 12 輪（每輪 150ms），每輪列出目標程序中「不在 `baseline_hwnds` 內」的可見視窗（`EnumWindows` 順序＝z-order，最上層優先）；無剩餘即立即結束。否則對最上層視窗先 post `WM_COMMAND(IDCANCEL=2)`，80ms 後仍開啟則再 post `WM_COMMAND(IDOK=1)` 與 `WM_CLOSE`（`0x0010`），非 `#32770` 視窗仍未關閉時退回 Escape 按鍵。
- `harvest_one` 的 `finally` 傳入 `process_name` 與觸發前基準視窗集合；未提供時維持舊的 `WM_CLOSE`＋Escape 行為，迭代後仍有殘留且為 SendInput 模式時才送 `close_keys`。`Keyboard` 新增 `post_command()`。

## Wave 283

- `reference_app_batch_harvester.py` 以常駐 COM worker `ComSession` 取代「每個步驟啟動一次 `powershell.exe`」：批次開始時只啟動一個 `powershell.exe -NoProfile -NonInteractive`，取得一次 `GetActiveObject($env:HARVEST_PROGID)`，之後迴圈以 `[Console]::In.ReadLine()` 讀一行指令、呼叫 `SendCommand`（沿用 `RPC_E_CALL_REJECTED`／`RPC_E_SERVERCALL_RETRYLATER` 重試），完成後輸出 `OK` 或 `ERR:<msg>` 並 flush。實測每次冷啟動約 2 秒，會讓指令晚到並錯位到下一步的視窗擷取。
- Python 端寫入 `"<seq>\t" + prefix + command + "\n"`（每行帶單調遞增整數 seq，worker 回 `<seq>\tOK` 或 `<seq>\tERR:<msg>`，`read_status()` 忽略 seq 不符的過時回覆）後立即返回（非阻塞），輪詢對話框、截圖、關閉（解除 `SendCommand` 阻塞），再經讀取執行緒＋佇列以 3 秒逾時讀回一行狀態，絕不永久阻塞；逾時或 worker 意外結束時標記 dirty，下一步乾淨重啟；`main()` 的 `finally` 關閉 stdin 並 terminate／wait。結果新增 `com_status`。
- 新增 `--com-prefix TEXT`（預設空；支援反斜線跳脫，如 `\x03\x03` 先取消待處理指令）與 `--post-close-ms MS`（預設 500）：關閉對話框後暫停並再執行一次 `close_new_windows`，清掉遲到的子彈窗。
- commands JSON 新增選填 `expected_title_regex`：新偵測到的對話框標題若不符合 `re.search(regex, title, re.I)` 則關閉並忽略（記入 `ignored_titles`），不會錯記在下一個步驟的鍵名下。全程不含任何特定應用程式字串。

## Wave 284

- `interactive_click_parity_auditor.py` 的 `run_case()` 在記錄 `baseline` 與觸發前先做「乾淨起點重置」：呼叫 `self.rpc(close_cmd)`（預設 `ui.dialog.close`，可由案例 `close_command` 覆寫）與 `self.rpc("cmdline.key", {"key": "escape"})`（目標應用未實作時忽略錯誤），再 sleep 0.1 秒，避免前一案例殘留的對話框或指令提示污染後續案例。
- `trigger()` 回傳 `ok` 為真、但 `result` 是帶 `error` 的 dict 時，立即記錄 `trigger returned error: <error>`，不再等到誤導性的 timeout。
- spec 案例支援 `skip_reason`（例如會阻塞 GUI 執行緒的 OS 原生檔案選擇器 `rfd`）：該案例標記 `skipped: true`、`ok: true` 並保留 `skip_reason`；報告新增 `skipped_cases`（`passed_cases` 與 `failed_cases` 皆不含跳過者，`pass_rate_pct` 以非跳過案例為分母），Markdown 報告也列出，跳過不會讓 `--fail-on-mismatch` 失敗。

## Wave 286

- 修正 Wave 280 原生對話框 PNG 擷取誤抓主視窗（1936x1048）而非新開子對話框（如 490x438）的問題。`os_window_probe.capture_window_png()` 新增 `exclude_hwnds: Optional[set]`（先排除既有 HWND）與 `prefer_smallest: bool`（在 `w >= 120 and h >= 80` 的候選中依面積由小到大選取）。
- `interactive_click_parity_auditor.py` 的 `run_case()` 於觸發前以 `snapshot_hwnds()` 記錄目標 PID 的可見 HWND（`base_hwnds`），`native_dialog` 擷取時傳入 `exclude_hwnds=base_hwnds`、`prefer_smallest=True`，並在子視窗尚在建立時最多輪詢 0.5 秒。

## Wave 285

- `visual_screenshot_parity_auditor.py` 新增 `--emit-visual-workorders-md PATH`（僅限 `--batch-manifest`／`--capture-manifest`）：由既有稽核結果產生精簡、依優先序且互斥的 Markdown 工單清單，分四組：`theme_or_chrome_mismatch`（參考與候選整體中位數／平均亮度一淺一深，淺 >= 180、深 <= 90；列 rgb %、雙方 hex 與解析度差）、`resolution_mismatch`（候選 `[w, h]`、參考 `[w, h]` 與 `[dw, dh]`）、`pixel_alignment_shifts`（解析度相符且區域有 `dx != 0 or dy != 0` 對齊建議；列區域、dx/dy 與邊緣相似度增益）、`color_and_border_deltas`（其餘 RGB 相似度 < 96% 者，列最差區域的參考 vs 候選 hex）。
- `audit()` 新增 `reference_tone`／`candidate_tone`（整圖亮度中位數／平均與中位數 hex），per_screen 新增 `zone_colors`。純 stdlib 與既有依賴，無硬編碼路徑或應用程式字串。

## Wave 287

- `scripts/rust_generators/os_window_probe.py`：新增通用視窗外框動作 `window_chrome_action(pid, op, hwnd=None)`，`op ∈ minimize|maximize|restore|close`，以 `PostMessageW(WM_SYSCOMMAND, SC_*)` 送出；並提供 `window_state(hwnd)`（`IsIconic`／`IsZoomed`），回傳 `before`／`after` 狀態與 `effective`，可驗證最小化／最大化／還原確實生效。
- `scripts/rust_generators/interactive_click_parity_auditor.py`：spec case 支援 `steps: [...]` 多步工作流（於 `trigger_command` 之後執行，或省略 `trigger_command` 時獨立執行）：`rpc`（任意 JSON-RPC，如先改變狀態再測關閉確認）、`click`（依 label 點擊，可 `expect_popup`／`screenshot_name`／`wait_ms`，檢查巢狀彈窗未標示按鈕與裁切並截圖）、`key`（`ui.key`／`cmdline.key`）、`win32_chrome`（呼叫 `window_chrome_action`，驗證狀態變更或擷取 `close` 觸發的未存檔確認彈窗；需 `--launch-cmd` 以取得 pid）。步驟截圖寫入 `--screenshot-out-dir` 並納入 `--emit-capture-manifest`。
- 新增 `--auto-probe-tabs`：對話框開啟後自動偵測所有可見 `role == "tab"`，逐一點擊並檢查裁切／未標示按鈕，另存 `<dialog>__tab_<safe_tab>.png` 至擷取清單。
- 全程通用：無應用程式專屬字串、無硬編碼路徑。

## Wave 289

- `scripts/rust_generators/os_window_probe.py`：`window_chrome_action` 在檢查 PID／送出 `WM_SYSCOMMAND` 前先以 `user32.IsWindow(hwnd)` 驗證視窗有效；`ok` 現在等於 `effective`，未生效或逾時的外框操作回傳 `ok=False`。
- `scripts/rust_generators/interactive_click_parity_auditor.py`：啟用 `--screenshot-out-dir` 與 `screenshot_native_win32` 時，截圖前先偵測啟動 PID 是否出現「新的」可見子 Win32 視窗（`exclude_hwnds=base_hwnds`），有則擷取該原生子視窗，否則才退回主視窗 `ui.screenshot`（修正同時註冊主視窗元素的原生對話框被誤截成整個主視窗）。
- 全程通用：無應用程式專屬字串、無硬編碼路徑。
- 修正：`win32_chrome` 步驟的 `close` 操作可能因未存檔確認彈窗而使視窗仍存在（`effective=False`），故步驟僅在回傳 `error` 時判定失敗；非 `close` 操作仍以 `effective` 驗證。


## Wave 290

`interactive_click_parity_auditor.py` 新增主視窗全分頁巡檢（通用、僅標準庫、無應用特定字串）：

- `steps` 新動作 `{"action": "probe_all_tabs", "screenshot_prefix": "...", "max_tabs": 20}`：列出目前視窗所有可見 `role == "tab"` 控制項（例如主視窗 Ribbon 分頁），依序點擊，每個分頁檢查未標示按鈕與超出視埠的元件；設定 `--screenshot-out-dir` 時擷取 `<prefix>_<safe_tab>.png` 並併入 `--emit-capture-manifest`。找不到任何分頁時該步驟失敗。
- CLI 旗標 `--audit-main-tabs`：自動於案例最前面插入 `main_window_tabs` 案例（純 steps，無需 trigger_command）。
## Wave 291

`interactive_click_parity_auditor.py` 新增意外關閉／當機復原彈窗稽核（通用、僅標準庫、無應用特定字串）：

- `steps` 新動作 `{"action": "crash_relaunch", "screenshot_name": "...", "expect_popup": true, "wait_ms": 2500, "popup_labels": ["recover","restore","discard","later"]}`：需 `--launch-cmd`；以 `proc.kill()` + `proc.wait()` 強制終止（不走正常退出），等 0.5 秒後用同一個 `--launch-cmd` 在新連接埠重啟，等待控制通道就緒後檢查復原彈窗（主視窗 a11y 按鈕比對 `popup_labels`，否則退而擷取原生 Win32 子視窗），稽核按鈕標示與裁切，並截圖併入 `--screenshot-out-dir` 與 `--emit-capture-manifest`。
- 稽核器的 `proc`／`ch`／`pid`／`base_hwnds` 會被乾淨更新，結束時關閉的是重啟後的新行程。
- 沒有 `--launch-cmd` 時該步驟明確失敗；`expect_popup` 為 true/false 時驗證有無彈窗。

## Wave 292

修正 `crash_relaunch` 誤判：預設 `popup_labels` 的 `"restore"` 會命中主視窗標題列的最大化／還原按鈕。

- 預設 `popup_labels` 改為 `["recover", "discard", "later", "recovery"]`（移除 `"restore"`）。
- 偵測主視窗內復原彈窗時，排除標題列區帶（`y < 36`）的按鈕。


## Wave 293

`interactive_click_parity_auditor.py` 三項修正：

- `Channel.call`：接受 `reply.get("id") in (None, req_id)`，無 ID 回覆的伺服器可正常運作；不同 ID 仍視為過期回覆丟棄。
- `probe_tabs`：原生對話框（如 `options_dialog`）各分頁的 `clipped_widgets` 以對話框自身外框（`_dialog_rect`）判斷，不再以主視窗 viewport 判斷。
- `crash_relaunch_step`：重啟後以 `base_hwnds` 排除該 PID 最大視窗（主視窗），主視窗不再被誤判為復原彈窗，無復原檔時 `expect_popup: false` 可通過。

## Wave 294

`os_window_probe.window_chrome_action`：`WM_SYSCOMMAND`（minimize / maximize / restore）送出後若視窗狀態未改變（例如 winit `with_decorations(false)` 的無邊框自繪標題列視窗忽略 `SC_MINIMIZE`），自動退回 `ShowWindowAsync(hwnd, SW_MINIMIZE/SW_MAXIMIZE/SW_RESTORE)` 並再輪詢驗證；結果 JSON 以 `fallback: "ShowWindowAsync"` 標示。`close` 不套用後備。完全通用，與目標程式無關。
`interactive_click_parity_auditor.probe_tabs`：原生對話框分頁探測時，排除對話框開啟前即存在的主視窗元素（`baseline`），不再把主視窗按鈕拿去對照對話框自身外框而誤報「clipped」。另：`chrome_minimize_restore` 失敗的根因可能是前次 crash 測試遺留的復原彈窗擋住主視窗最小化——稽核請用乾淨設定目錄（如 `AIWCAD_CONFIG_DIR`）隔離。
同函式另排除原點完全落在對話框外框之外的元素（晚到的主視窗 toast／通知），並在每個分頁記錄中輸出 `clipped_detail`（前 5 筆被裁切元素的 label/rect/原因）方便定位。

# Window-scoped capture 實機驗證（2026-12-21）

## 範圍

本次只驗證 toolkit operator 對一個明確 HWND 的 WGC 擷取與本機 frame/ACK 傳送。沒有透過該視窗執行 click、keyboard、UIA action，也沒有把畫面送到模型或外部服務。

Freefall upstream checkout `work/freefall-upstream-main-20261221` 的 HEAD 為 `67d375713405aab12cea4bc5eadab121d822af71`。Windows capture source 在 `clients/windows/src/win/capture.rs`：full-screen 路徑用 monitor item；target 路徑列舉指定 PID 的 top-level windows 並核對 process start time。這是 source review，沒有執行 Freefall。

## 本機 source 與 build

`multi_ai_operator/Program.cs` 新增可選命令列：

```text
MultiAiOperator.exe --capture-window <PID> <HWND_HEX> <PROCESS_CREATION_FILETIME>
```

operator 對綁定 HWND 呼叫 `CreateForWindow`，檢查 HWND 可見性、owner PID、process creation FILETIME 和視窗範圍。影格擷取前後若視窗範圍改變就丟棄該影格；scope 初始化或 WGC 失敗時不回退 GDI 全桌面。frame header 的 `originX`／`originY` 使用視窗位置。

window-scoped action safety follow-up 已加入 source：capture 失敗後拒絕 actions；UIA snapshot/action 必須對應綁定 PID/HWND；滑鼠位置必須落在視窗範圍內；executor 在每個事件及輸入提交前確認綁定視窗仍有效且所屬 app 仍在前景。此 guard 只有 source/build 證據，沒有送出任何 action 做 live 驗收。

Release build 命令：

```powershell
dotnet build D:\aiwcad-private\toolkit-evolution\desktop-app-toolkit\multi_ai_operator\MultiAiOperator.csproj --configuration Release --output D:\aiwcad-private\work\window-scope-action-guard-release-20261221
```

結果：成功，0 warnings、0 errors。`MultiAiOperator.dll` SHA256 `573A7196178700EFAEE19B9E8DC6CBC669FF780687A516B21619D2CF9016FE2B`；`MultiAiOperator.exe` SHA256 `B6565C1D00C73BE751BE7C585855071E146AF83873523E605C0DD0B2F1772B7C`。此 guard build 未部署到當前全桌面 operator。

## 真實視窗 capture run

使用既有 ChatGPT Windows 主視窗作唯讀目標：PID `33920`、HWND `0x9D0796`、process creation FILETIME `134420527683287094`。臨時以唯一 operator PID `54472` 執行 window-scoped mode，AI-01 使用 `--cursor-mirror` 被動 ACK。

operator log 記錄 `capture_backend Windows.Graphics.Capture scope=window pid=33920 hwnd=0x9D0796 creationFileTime=134420527683287094 fallback=disabled`。約 1.8 秒窗口中送出並 ACK 71 frames，`framesSkippedBusy=0`、`pendingFrameAckCount=0`；rolling ACK p95 約 43.553 ms。這是同機 local capture-to-ACK，不含模型推論或 action latency，也不是與 Freefall/SkyDive 的同條件效能比較。

完成後停止臨時 operator/client，supervisor 恢復預設 full-desktop operator PID `66440` 與 AI-01 cursor mirror PID `59564`。AIWCAD PID `30596`、AutoCAD PID `40496` 未停止或操作。

## 未完成／未證明

- 沒有查看或保存捕獲 frame 內容，故 frame 像素和 origin mapping 未獨立核對。
- 本機只綁一個 HWND；尚未提供 Freefall 類似的同程序多個 top-level windows 收集與合成，也沒有 password-field masking。
- window-scoped action safety guard 尚未部署；沒有真實 UI action 操作證據。
- 沒有模型 adapter、SkyDive parity、辨識準確率、端到端 model/action latency 或近零延遲證據。

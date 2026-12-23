# Operator 彈窗與游標備援執行狀態（2026-12-21）

## 部署版本

- Release 命令：`dotnet build .\toolkit-evolution\desktop-app-toolkit\multi_ai_operator\MultiAiOperator.csproj --configuration Release --output .\work\overlay-system-dialog-fallback-20261221`
- 結果：成功，0 warnings、0 errors。
- 已部署到 `%LOCALAPPDATA%\DesktopAppToolkit\multi-ai-operator-system-dialog-fallback-20261221`。
- `MultiAiOperator.dll` SHA-256：`01956870C9C2DFE4AD237E6E1E2E7383064755CFD944500C59BDF0F37746DF35`。
- `MultiAiOperator.exe` SHA-256：`DB0CF3E081744E842BECDED07840F7145B78307A323893B42A8F64E72BCC01A2`。
- supervisor 目錄切換提交：`1b8a9fb 部署系統彈窗游標備援版本`。

## 執行證據

2026-12-21 13:08 UTC 以 supervisor 受控切換，沒有重啟 CAD：

- `MultiAiOperator.exe` PID `55868`，從上述新部署目錄啟動；實際 binary 與 DLL SHA-256 符合本次 Release 輸出。
- `CodexSessionAgent.exe` PID `61348`，以 `--cursor-mirror --actor AI-01 --replace-existing` 啟動。
- `session-startup.log` 記錄 operator 啟動後約 1072 ms listener ready、約 585 ms 後 AI-01 ready。
- `operator.log` 記錄 `actor_connected AI-01`、`actor_ready AI-01`、`capture_backend Windows.Graphics.Capture monitor=single`。
- 啟動後觀察到約 40.3–42.5 FPS；最近 256 samples 的 WebSocket send p95 約 0.57–0.64 ms、capture-to-ACK p95 約 53.3–61.0 ms，ACK pending=0、busy skip=0。這是單 actor 本機 frame transport，不包含模型、遠端網路、OCR 或應用操作反應時間。
- AIWCAD PID `30596` 與 AutoCAD PID `40496` 保持執行，沒有重啟。

## 彈窗限制與未驗證項目

前次日誌辨識到的遮擋視窗是 `PickerHost / Shell_SystemDialog`，Z-order 對一般 desktop overlay 回報 unavailable，並伴隨全桌面 `Shell_SystemDim`。現行 source 在 PickerHost dialog 成為前景視窗時，透過 `SetSystemCursor` 暫時顯示黑藍 Windows 系統箭頭；離開時切回透明系統游標。這是 OS 游標備援，不是讓一般 overlay 越過 Windows 系統 UI。

本次部署後沒有新的 PickerHost 授權彈窗，日誌沒有 fallback 觸發事件。因此 fallback 的真實彈窗效果仍未驗證。一般應用彈窗的 overlay Z-order 重申也不代表可覆蓋 secure desktop、UIPI 邊界或所有 Windows 系統 UI。

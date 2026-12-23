# 嚴格認證、反造假與視覺辨識規範

這份規範適用任何桌面應用復刻（Win32、WPF、egui、Qt、Electron、macOS 等），不綁定特定專案。
目標：讓「按鈕、彈窗、風格、功能、偏移」全部可被獨立分母與可驗證證據檢查，避免只挑自己想測的項目或給假綠燈。

## 1. 嚴格認證規則（`strict_parity_audit.py`，schema `strict-parity-checklist-v2`）

### 固定分母（12 類、223 個必測項）
每個應用都用同一份 canonical 目錄，涵蓋：
1. 完整盤點：頂層視窗、所有對話框、所有控制項、選單／快捷鍵／右鍵、指令別名與參數、資產與來源、所有表面、所有視窗狀態與幾何、動態表面、字串與翻譯鍵、設定儲存與預設值、UIA 角色／Pattern、快捷鍵衝突與保留鍵。
2. 表面：主視窗、每頁籤／面板／展開、每個對話框、選單／下拉／右鍵／多層子選單、彈窗相對錨點與邊界翻轉、面板停靠浮動、狀態列／命令列、啟動與結束畫面、模型配置與視埠、視窗各狀態、標題列系統選單、工具提示通知、拖曳中狀態、最小尺寸、無空殼。
3. 控制項：每顆按鈕點擊、六態與預設鈕、雙擊右鍵中鍵、懸停、按下、禁用、勾選頁籤、焦點外框、輸入欄位、下拉搜尋、數字微調、單選三態、清單表格樹狀、頁籤切換、文字編輯剪貼簿、IME 組字、捲軸、選單鍵盤導覽、快捷鍵衝突、工具提示 F1、捲動縮放、拖曳放置。
4. 樣式：色票、字型字級行高、圖示來源與對齊、邊框圓角陰影、間距對齊、互動狀態、按鈕變體、輸入變體、清單樹狀、頁籤選單、提示彈窗、文字度量與換行、焦點框、禁用唯讀、游標選取、視窗外框、無截斷重疊、高 DPI 渲染、深淺／高對比。
5. 偏移：全域 (0,0)、表面 bbox、控制項 bbox、列欄對齊與累積漂移、對話框置中、DPI 與非整數縮放、縮放錨點與夾限、差異區聚類、文字基線、圖文間距、局部元素位移、彈窗錨點、捲動位置、多螢幕負座標、互動不位移、次像素與抗鋸齒。
6. 無障礙／在地化：UIA 逐節點結構、UIA Pattern、UIA 狀態同步、純鍵盤、焦點順序、角色名稱狀態、讀屏公告、焦點不逃脫與歸還、4.5:1／3:1 對比、繁中完整無截斷、數字日期在地化、助憶鍵衝突、Unicode 編碼、錯誤提示工具提示。
7. 功能：每指令實際結果、互動提示流程、別名、Undo/Redo 分組、選取夾點、動態輸入、繪圖修改、圖層性質、剪貼簿格式、設定持久化、啟動參數、檔案關聯與拖放、多文件、指令取消重入、工作區、視圖精度、列印匯出、狀態回饋、失敗無副作用、文件矩陣、無假成功。
8. 對話框：唯讀與初始焦點、每顆按鈕逐點、Enter／Esc／X／Alt+F4、欄位驗證範圍、確認後套用、檔案與系統對話框、模態阻止背景、巢狀模態、長文縮放、Tab 順序、擁有者置中、控制項狀態、訊息框、進度取消、重複開關不洩漏。
9. 檔案：DWG、DXF、PDF／列印、列印對話框、圖片與外部參考、Unicode／長路徑／唯讀、損壞輸入、最近檔案／自動儲存／復原、另存新檔、原子寫入不毀原檔、編碼 BOM、大型檔案、鎖定與網路共享、格式匯出矩陣、路徑邊界。
10. 錯誤：非法輸入、非法數值、非法下拉、空文件、大文件、缺檔權限、磁碟滿配額、網路更新授權、損壞設定回退、資源壓力、多實例鎖定、快速重複操作、崩潰復原、失敗無半套、錯誤可複製與日誌。
11. 品質：release 建置、全部測試、0 failed／0 ignored/skipped、靜態檢查分層、無 stub／假成功／未授權 unsafe、安裝升級修復移除、版本中繼資料、保護流程與既有修改、乾淨交付、可重現離線建置、當機日誌、系統需求。
12. 證據：真原版來源、雙次截圖穩定、每筆證據綁定 item_id、同項證據不可跨項重用、來源快照雜湊鏈、UIA 雙方原始快照、截圖中繼資料、清單不可竄改、每項欄位完整、manifest 數值範圍與關係、可獨立重算。

### 固定分母與清單格式
- 標準項目不得刪除或降級；刪掉仍以 `not_tested` 留在分母並直接 FAIL。
- 標準項目的 `category/title/requirement/evidence_rule/allow_na` 不可在清單中修改，否則 FAIL。
- 只有 `sty.themes_high_contrast` 與 `acc.high_contrast_os` 允許 `not_applicable`，且必須填 `not_applicable_reason`。
- 頂層必須有 `environment_metadata`（OS、版本、dpi、scale、theme、locale、fonts、screen、雙方版本、capture_method）；`dpi` 與 `scale` 必須一致（96 dpi ≈ scale 1.0）。
- 頂層必須有 `inventory`（reference/candidate 的 surfaces、controls、dialogs、shortcuts、assets、commands）；不得為空、不得重複、雙方集合必須完全相同。
- 每筆證據必須有 `item_id` 且等於該項目 ID；同一個截圖組、報告、log 或檔案不得跨項重用，也不得在同項重複。

### 證據規則（每個 pass 都必須符合）
- `artifact`：至少一份存在、非空、SHA-256 與清單一致的檔案證據。
- `screenshot_zero_diff`：`screenshot_diff` 證據，含 reference PNG、candidate PNG、metrics JSON 與三者 SHA-256。審核器會重新開啟兩張 PNG，逐一檢查 RGBA 四個通道是否完全相同（不可只用只檢查 alpha 的 bbox）；metrics 必須 `changed == 0`、`status == "MATCH"`、`pixels == 寬×高`、`reference`／`candidate` 雜湊與 PNG 一致、`area` 為完整影像、`bounds_xywh` 為 null、`peak_rgba` 全 0、`percent == 0`。
- `uia_structural`：`uia_diff` 報告（由 `parity_gate.py uia-compare` 產生）且 `passed == true`、missing/extra/mismatches 為空、missing_count/extra_count/mismatches_count 為 0、`ref_nodes == dut_nodes == compared_pairs > 0`、`details_truncated == false`、`rect_tolerance == 0`、`ignore_focus == false`、`fields_compared` 包含全部 12 個欄位。報告必須附 `ref_source/dut_source` 路徑與 `ref_sha256/dut_sha256`，審核器會重算雜湊、重讀原始快照、核對節點數並確認每個節點都有 12 個必備欄位。
- `test_pass`：`test_log` 檔案、SHA-256 正確、`exit_code == 0`，且內容必須可解析出「passed > 0、failed == 0、ignored == 0、skipped == 0」；出現 `test result: FAILED`、`[ FAILED ]`、`panicked at`、`no tests ran`、`0 tests` 都 FAIL。可加結構化 `summary`，但若 log 有計數必須一致；log 無計數時才可由 `summary` 提供且仍需 exit 0。
- 任何證據檔案缺失、空檔、SHA-256 不符、未知 kind 都不算通過。

### 認證閘門
`strict_certified` 只有在下列全部為 true 才成立：
- schema 正確、環境中繼資料有效、盤點完整且雙方一致、有項目、標準分母完整、12 類別都存在、無重複 ID、狀態合法。
- 所有 pass 項目證據有效且符合規則、全部綁定 item_id、每項證據唯一不重用。
- 所有適用必測項目都 pass，沒有 fail、not_tested、blocked。
- 沒有高嚴重度問題（含清單竄改、證據無效、manifest 矛盾）。

### 分數政策
- `strict_pass_pct = 通過適用項目 / 適用必測項目`，不合成其他分數。
- `coverage_pct = (pass+fail) / 適用項目`。
- `pass_rate_of_tested_pct` 僅供參考，不能代表整體通過率。
- 禁止：加權平均、編譯成功送分、圖示覆蓋率當 UI 分數、命令執行矩陣當 UI/功能通過。

### Manifest 矛盾審核（`--manifest`）
出現以下情況列為 high finding，整個認證失敗：
- JSON 含 NaN/Infinity、百分比不在 0..100、計數為負、通過數大於總數。
- `commands_passed == commands_tested` 且有 `commands_unimplemented > 0`。
- `commands_passed == commands_tested == 全部通過`，但嚴格認證未通過或 UI 零誤差表面 < 100%。
- `strict_ui_parity_pct` 高於 `ui_pixel_zero_diff_surfaces_pct`（加權／送分膨脹）。
- `parity_status == FULL_LIFT_VERIFIED` 但 `strict_100pct_parity_certified` 不是 true。
- `all_commands_vs_ui_passed == true` 但微互動 < 99.9% 或未認證。
- `strict_100pct_parity_certified == true` 但 UI 零誤差 < 100%、`live_baseline` 有差異或有 `_passed` 子項 false。
- UI 零誤差表面 100% 但 `live_baseline` 仍有 changed_pixels。
- `ui_zero_pixel_mae_passed == true` 但零誤差表面 < 100%。
- 對話框已測數超過總數、已收斂數超過已測數。

## 2. 視覺辨識與偏移工具（`visual_recognize.py`）

### compare
輸出：
- 精確逐像素：changed_pixels、changed_pct、peak_channel_delta；**尺寸不同不崩潰**，以 `size_mismatch`、`ref_size`、`cand_size`、`size_delta`、`size_mismatch_pixels` 明確回報並只比對重疊區，`exact_zero_diff` 必為 false。
- Alpha 差異：`alpha_diff` 檢查只有 alpha 改變的差異（RGB 相同也可能 FAIL）。
- 誤差：MAE、RMSE、PSNR、SSIM（灰階 Gaussian）、edge IoU（Canny）。
- 差異區域聚類：8 連通元件；含 bbox、中心、面積、changed_pixels、區內 MAE、峰值差、平均 RGB、平均 RGB 差、佔全圖比例、`kind`（line_or_border／line_or_bar／panel_or_background／text_or_icon_detail／control_or_icon）、`severity`（aa_or_pixel_noise／minor／major）、`edge_density`；`regions_total` 與 `regions_returned` 分開，截斷時 `regions_truncated == true`；`--merge-gap N` 可合併相距 ≤2N px 的碎差異。
- 全域整數位移：最佳 (dx, dy)、method、match_score、補償後重疊區殘留 changed_pixels / MAE。
- 次像素位移：`subpixel_offset` 使用 phaseCorrelate 回報小數 dx/dy 與 response。
- 局部區塊位移：`local_offsets` 以 tile 為單位找每個區域的 dx/dy、分群 bbox／tile 數／分數；平坦或週期性內容以 zero-shift 分數比較避免假位移；`all_local_offsets_zero` 必須為 true 才算無局部偏移。
- 區域位移：`region_offsets` 對每個差異區抓參考 patch 在待測圖附近搜尋，回報該元素實際位移；`local_offset_zero` 為 null 表示低紋理無法判定。
- 色票差異：`palette_diff` 回報只在參考／只在待測出現的顏色、像素數、百分比、共用色數、Jaccard；`palette_equal` 必須為 true 才算完全一致。
- 標註圖 `annotated.png` 依 severity 著色並標出區域數、全域／次像素偏移、局部群數。
- `--fail-on-diff` 只要不是精確零差異（含尺寸不同、alpha 不同、色票不同、局部偏移）就 exit 1。

### offset
- 使用邊緣圖匹配（`edge_ccoeff_normed`），避免大片純色背景讓傳統相關性鎖到角落；無足夠邊緣時退回灰階 SQDIFF。
- 正 dx = candidate 內容相對 reference 向右；正 dy = 向下。`max_shift` 限制搜尋範圍。
- 回報補償位移後重疊區殘留；殘留高表示不是單純整體位移，而是局部錯位或內容不同。
- 應用：對話框整體偏幾 px、功能區整體下移、面板錯位；多區不同位移搭配 `local-offset` 與 `regions` 逐區檢查。

### local-offset
- 逐 tile 模板匹配並以零位移分數驗證，避免相同／週期性條紋被誤報為位移；輸出每個 tile 的 bbox、dx、dy、score、zero_shift_score、textured，以及 `offset_clusters` 與 `distinct_shifts`。
- 可分辨「全窗整體偏移」與「只有某個按鈕／圖示偏掉」。

### subpixel
- `phaseCorrelate` + Hanning window 回報小數位移與 response；平面圖回報 undefined、response 0。用於抗鋸齒與縮放造成的亞像素偏移。

### regions
- 只輸出分群後的差異區，含 total/returned/truncated、kind_counts、size_mismatch；`--tolerance` 可容忍微小色差但嚴格認證仍用 0。

### palette
- 直接比較兩張圖的精確色票差異，抓出錯背景色、錯主題 token、少一階 hover 色；`--fail-on-diff` 可在色票不同時 exit 1。

### contrast
- `--fg #RRGGBB --bg #RRGGBB` 直接算 WCAG 對比；`--image`（可加 `--box x,y,w,h`）從截圖主色自動找主背景與主要前景色，回報每個顏色的對比、是否達文字 4.5:1／控制項 3:1、低對比顏色清單；`--fail-on-low` 可 exit 1。最多取 top 顏色與 min_pixels 過濾，避免把單一 anti-alias 雜點當主色。

### scale
- 測試候選縮放倍率候選清單（預設含 1.0、1.25、1.5、1.75、2.0、0.75、0.5 與尺寸估計值），將待測圖除以倍率後與參考圖比對 SSIM、overlap_frac、size_error，回報 `best_scale`、`dimension_fit`；用於 125%／150% DPI 造成的整體放大縮小。

### inspect
- 單張截圖完整盤點：主色票、UI 候選方框、線段、水平帶、**矩形控制項**（輪廓＋四邊邊緣覆蓋率，分類 dialog_or_panel／button_or_input／icon_or_check／box）、**文字區**（梯度連通元件＋中心填充率排除空框與實心色塊，再合併成詞）、**文字行**、**分隔線**（長水平／垂直線並去重）、**圖示候選**、**列欄對齊**（left/right/center_x/top/bottom/center_y 群組與 spread）、整體對比摘要。
- `--annotated` 輸出綠色矩形、藍色文字區、黃色分隔線標註圖。

### inventory
- 既有快速盤點：主色票、Hough 長直線、候選方框、水平內容帶。

### match
- 色彩感知：灰階相關分數後仍要檢查 RGB MAE ≤ `--color-tolerance`（預設 24，255 可關閉），避免形狀相同但顏色錯的按鈕被當成匹配。
- 支援 RGBA 模板遮罩（alpha ≥128 的像素才比對），使用遮罩面積正規化的 SQDIFF，保留亮度敏感度且精確匹配為 1.0。
- 多尺度匹配（尺度可逗號指定）、跨尺度 IoU NMS；模板大於目標或倍率無效時安全回傳 0 筆。

### 建議流程（任何應用）
1. 原版與待測版固定 DPI、視窗大小、主題、關閉動畫後各截兩張，確認雙次 0 差異；用 `capture_win.py --stable-check 2 --list` 驗證。
2. 對每個表面先跑 `strict_parity_audit checklist` 建 v2 清單（填 environment_metadata 與 inventory），逐項記錄 ID。
3. 每個表面跑 `visual_recognize compare`；只要 `exact_zero_diff` false，查看 `size_mismatch`、`alpha_diff`、`palette_diff`、`regions`、`offset`、`subpixel_offset`、`local_offsets`、`region_offsets` 分類問題。
4. 對所有控制項用 `inspect` 盤點矩形／文字區／對齊／對比，再用 `match` 核對圖示位置與顏色。
5. UIA 用 `uia_snapshot.ps1` 兩邊抓 RawView，再 `parity_gate uia-compare` 逐節點比對；有差異就修到 0。
6. 把每項證據（PNG、metrics、UIA 報告、測試 log）綁定 item_id、唯一化並以 SHA-256 寫入清單，跑 `strict_parity_audit audit --manifest ...`。
7. 只有 `strict_certified == true` 才能宣稱通過；否則把 fail/not_tested 清單逐項修正並重跑。

## 3. UIA 結構閘門（`parity_gate.py`）
- 節點正規化嚴格檢查 12 個欄位都存在且型別正確：字串欄位不得為 null、四個布林欄位必須是真正 bool、rect 必須是 4 個有限數字或 null、patterns 必須是字串陣列；缺欄位或型別錯誤直接拒絕整份快照，不再默默補預設值。
- `freeze` 預設要求 `--ref2` 兩次截圖 0 差異；未提供除非加 `--allow-unverified-reference`，否則拒絕。lock 內嵌完整節點樹與 `uia_nodes_sha256`。
- `verify` 會核對 lock 內像素尺寸與參考 PNG 實際尺寸一致；預設要求 PNG 逐像素 0 差異、若 lock 有 UIA 就必須提供 DUT UIA 並逐節點結構相等。任何缺節點／多節點／欄位不同／rect 超出容差都 FAIL。
- 舊式只比 nodeCount 的 lock 預設拒絕；`--allow-legacy-uia-count` 僅供除錯且報告標明非結構驗證。
- `uia-compare` 可獨立比較兩份 UIA JSON 並輸出含雙方來源路徑、SHA-256、節點數、compared_pairs、details_truncated、fields_compared 的報告，供 `strict_parity_audit` 當證據。
- `mutate-test` 證明：1px 像素變異、UIA 名稱／rect 1px／enabled／focus／offscreen／accessKey／patterns／缺節點、以及缺欄位／錯誤型別的快照全部會被捕捉或拒絕。

## 4. 擷取與操作工具（`capture_win.py` / `ui_state_crawler.py` / `behavior_replay_gate.py`）
- `capture_win.py`：可用 `--exe/--pid/--hwnd/--title-contains` 精準選窗，`--list` 先列出所有可見視窗與 hwnd／標題／類別／PID／rect／前景狀態；輸出中繼資料含 hwnd、title、class、selector、候選數、DPI、monitor/work area、時間、SHA-256。`--stable-check N` 重複擷取並要求逐像素相同，預設偵測全空白／全黑畫面與 PrintWindow 空白備援（改試 flag 0）；`--self-test` 會自開測試視窗驗證捕捉、穩定、非空白與中繼資料。
- `ui_state_crawler.py`：預設**不再自動關閉**新彈窗（需 `--close-popups` 才送 WM_CLOSE）；若一開始已有模態對話框或觸發後開啟模態且未加 `--allow-modal`，立即停止剩餘觸發並記錄原因。觸發器去重，報告含 menu/button 總數、已觸發、未觸發清單、覆蓋率百分比、是否完整覆蓋、彈窗 left_open/closed/is_modal_dialog 狀態。
- `behavior_replay_gate.py`：沒有 oracle（`--c`／`--dll`）或 oracle 建置／載入失敗時不得宣稱等效（exit 2）；輸入去重、子程序執行逾時 10 秒、輸出筆數不符視為 BEHAVIOR_MISMATCH；`--self-test` 驗證比較器對等值、差異、截斷、空輸出與缺 oracle 的判定。

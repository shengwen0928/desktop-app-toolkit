# Toolkit 實機對標版本鏡像

此目錄保存安裝於 `C:\Users\ad565\.gemini\config\skills\desktop-app-toolkit` 的相關版本，以便 AIWCAD 倉庫追蹤通用工具演進。執行工具時以該技能目錄為準；此鏡像不自動同步。

本次能力更新：
- 可用 PID 或 HWND 精確指定參考程式與候選程式；檢查 HWND/PID 關係，防止同名程序誤選。
- UIA 快照包含程序路徑、SHA-256、PID/HWND、視窗標題與類別，並支援兩側快照。
- 對標支援完整 frame / client area、連續實機畫面穩定性欄位及雙端 UIA 熱點映射。
- PowerShell 5.1 使用 .NET SHA256 API，避免依賴缺席的 `Get-FileHash`。

此版本以本倉庫工作目錄中的真實 AutoCAD 2027 與 AIWCAD 視窗實際執行。這不是合成視窗或假資料的應用程式準確性證明。

本次能力更新（2026-12-18）：新增雙端視窗焦點核對與授權後依序啟用指定 HWND 的實拍流程；對焦點不一致或畫面不穩時，報告明確拒絕將像素差解讀為等價結果。已在實際 AutoCAD 2027 與新編譯 AIWCAD 視窗上採集驗證。

本次能力更新（2026-12-19）：實際 AutoCAD 2027 的 `CommandLineControl` 在 UIA 顯示可見，但 PrintWindow 畫面缺少命令列；改用 `capture_win.py --method screen` 前景實拍後確認該區域實際存在。因此 `live_duel.py` 新增 `--capture-method {printwindow,screen}`，screen 模式強制使用明確 PID/HWND 與 `--activate-windows`，並將方法寫入報告；此功能已用兩個實際應用視窗採集，不能把不穩定擷取當作等價結論。

本次能力更新（2026-12-19）：將已安裝的 `polyglot_to_rust.py` 與必要 C 轉譯相依檔納入版本鏡像。程式碼審查確認多格式入口包含字串表／符號抽取等非行為轉譯路徑；Python 分支現在對未支援 AST 明確拒絕，C# 分支對未辨識的成員與頂層程式碼拒絕，避免空模組或漏掉敘述仍回報成功。成功狀態標為 `TRANSLATED_SUBSET_UNVERIFIED`；Python 任意精度與 Rust `i64` wrapping 的等價尚未建立。已用 AutoCAD 解包中的真實 `SICHINTF.cs` 轉成 enum 並以 rustc 編譯，詳細來源、工具與產物雜湊見 `docs/toolkit-evolution/csharp-real-source-2026-12-19.md`；這只證明單一 enum 編譯，不代表其餘來源或行為等價。AutoCAD 解包目錄沒有 Python 來源，完整任意語言等價轉譯仍未具備；沒有使用合成輸入或合成測試作準確度證據。

本次能力更新（2026-12-19）：根據 AutoCAD 解包中的實際 C# enum 擴充 `polyglot_to_rust.py`：支援八種 CLR enum 整數底層型別與 `System.*` 寫法、界限檢查、`u/l` 數字後綴、隱含遞增值與別名，輸出可承載底層整數的 Rust newtype 與 bitwise traits；未知 attributes/語法仍 fail closed。真實 `QuickAccessToolBarBorders.cs` 和帶 `[Flags]` 的 `QuickAccessStandardCommands.cs` 皆已轉譯並由 rustc 編譯；CLR flags 格式化、其他 attributes、任意 enum 常數運算式及巢狀型別仍未映射。詳見 `docs/toolkit-evolution/csharp-enum-underlying-rust-2026-12-19.md`。這是兩個真實來源的受限語法證據，不代表 C# 通用等價編譯。

本次能力更新：加強 `polyglot_to_rust.py` 的 XAML 路徑，保留來源全文、元素父子序、命名空間、文字/尾端文字、所有屬性及 XML 註解/處理指令；無法解析的 XML 現在拒絕輸出，不再回傳只有警告的成功產物。Rust 輸出仍是靜態資料描述，不執行 WPF 資源、繫結、事件或 UI 行為。以 AutoCAD 2027 解包內 5 個真實 XAML 檔轉換並逐個 rustc 編譯；結果與來源/產物 SHA-256 另見 `docs/toolkit-evolution/xaml-rust-real-source-2026-12-19.md`。

本次能力更新：擴充既有 `toolkit.py polyglot` 路由支援目錄遞迴批次轉 Rust，可選擇逐份生成來源 `.rs` 並以 rustc 編譯成獨立 library，留下來源/產物雜湊與逐檔拒絕原因；輸出採來源路徑避免撞名，工具不支援及本輪篩選排除的副檔名分開統計，無法讀取、語法不支援、rustc 拒絕會分別留在 manifest 並令命令非零結束。以 AutoCAD 解包內 5 個真實 XAML 檔透過 toolkit 路由執行批次編譯；詳細 manifest 另見 `docs/toolkit-evolution/polyglot-batch-real-source-2026-12-19-v3.json`。這只證明所選真實來源的轉換/編譯管線，不代表全部 9993 個 C# 或其他程式語言已受支援，也不代表語義/應用等價。全量 9993 個 C# 的真實來源批次曾在約 399 個來源回報後持續無新進度而中止；只有部分產物，未形成全量 manifest，不能視為完成，見 `docs/toolkit-evolution/polyglot-batch-csharp-interrupted-2026-12-19.md`。該次失敗已定位為 enum attribute regex 回溯並修正；後續全量重跑的現況與逐檔證據見 `docs/toolkit-evolution/polyglot-real-source-batch-review-2026-12-19.md`。

本次能力更新（2026-12-19）：稽核 `universal_full_compiler.py` 發現舊預設會產生並啟動合成應用殼、ARX 外掛及 DWG/DXF，並執行命令／選單／快捷鍵矩陣與其他探針。一次對真實解包來源的中斷執行已意外跑到這些探針；結果已排除於準確度證據，事件紀錄見 `docs/toolkit-evolution/interrupted-full-compiler-probes-2026-12-19.md`。現已將探針改為明確 opt-in，預設只編譯來源抽取函式庫、不產生或啟動合成 app shell，且略過狀態與編譯錯誤分開記錄。這些護欄尚未經新的完整來源建置驗證；不得把 Rust 編譯成功等同功能或視覺等價。

本次能力更新（2026-12-19）：將 `audit_unpack_coverage.py` 升級為 `unpack-coverage-v2`，分開輸出相對路徑命中、跨目錄同名、跨目錄 SHA-256 相同與未映射相對路徑；刪除重複來源雜湊讀取。以實際 AutoCAD 2027 安裝樹對 `D:\AutoCAD2027_unpacked` 稽核：來源 2,614 檔、輸出 17,716 檔、4 個相對路徑且 SHA-256 相同、567 個跨目錄 SHA-256 相同。因解包重新分層且許多二進位被反編譯，這不代表 567/2614 是完整度分數；逐容器／資源 ID 對帳仍缺。詳見 `docs/toolkit-evolution/autocad-unpack-coverage-2026-12-19.md`。

全 PE 資源葉位元組盤點工具 `scripts/audit_pe_resource_coverage.py` 已新增，用來源資源 payload SHA-256 對整個解包輸出樹做精確命中索引，並可將全部 payload 無損匯入一個全新補充目錄、逐檔驗證 hash；模組 SHA-256 與資源 ID 路徑一併進入 manifest，`--verify-existing-dump` 可安全重驗且不寫入 payload。實際 AutoCAD 2027 資源補充包已匯出 23,567 個 payload（103,543,496 bytes），重驗全數 hash 相符。它與 dialog/menu manifest 對帳互補：前者涵蓋所有 PE 資源葉原始位元組，後者核對特定 manifest 的解析語義。SHA-256 未命中不表示資料遺失，轉換資產仍須做格式專屬來源對帳。實際執行結果記錄於 `docs/toolkit-evolution/autocad-unpack-coverage-2026-12-19.md`。

本次能力更新（2026-12-19）：真實 AutoCAD C# 批次曾被 enum 前置 attribute regex 在 `AssemblyInfo.cs` 上的災難性回溯卡住；已改用詞法大括號配對定位 enum，避免跨整份檔案回溯。全量 9,993 個 C#（62,926,073 bytes）逐檔處理結果：359 份轉譯、354 份以 rustc 編譯、5 份編譯拒絕、9,634 份語法拒絕；5 份 Rust 拒絕均包含未解析跨型別或不支援的 .NET 型別，逐檔編譯不等於 assembly 可建置。另有 176 個選定的真實非 C# 來源：94 份轉譯並編譯、82 份因未知/非 UTF-8 編碼拒絕。逐檔來源/產物雜湊與拒絕理由見 `docs/toolkit-evolution/polyglot-batch-csharp-real-source-2026-12-19-v2.json`、`docs/toolkit-evolution/polyglot-batch-noncsharp-real-source-2026-12-19.json` 及 `docs/toolkit-evolution/polyglot-real-source-batch-review-2026-12-19.md`。這是窄語法子集的實際覆蓋盤點，不代表 AutoCAD 功能、.NET 執行期、UI 或應用等價；9,634 個 C# 語法拒絕與 82 個非 C# 編碼拒絕仍未解決。

本次能力更新（2026-12-19）：新增無外部相依的 `scripts/audit_native_export_coverage.py`，對實際 PE 匯出目錄做邊界檢查，保留來源 SHA-256、匯出名稱、ordinal-only、forwarder、RVA，並以路徑核對舊 `native_exports.json`。以 AutoCAD 2027 的 86 個真實 `.crx` 執行：21,084 個匯出表項目成功解析、錯誤 0；舊索引有 85 個模組吻合，巢狀 `Express/RText.crx` 的 18 個命名匯出漏列，另 4,269 項只有 ordinal。這只補上符號盤點與索引覆蓋證據，不代表原生函式已反編譯或轉為 Rust。REA 確認目前環境沒有 Ghidra/IDA，因此此項未產生函式偽碼。逐模組清單見 `outputs/unpack-audit-2026-12-19/autocad-crx-export-symbol-coverage-v1.json`。

本次能力更新（2026-12-19）：新增唯讀 `audit_extraction_route_coverage.py`，對真實來源逐檔盤點明列的 PE、CAD、CUIX、BAML、ASAR、APK、OpenType／WOFF、ZIP 與 Polyglot 副檔名路由；可引用 `unpack-coverage-v3` 的逐檔雜湊與候選命中，並嚴格核對來源、相對路徑及大小。影像路由加入前的初始掃描為 2,031/2,614 檔有路由、583 檔未對應；更新後 2,115 檔有路由、499 檔未對應。來源 SHA-256 全樹命中 2,614/2,614。報告明確標示解包完整度 `NOT_PROVEN`；有路由不代表已執行抽取，無路由也不等於整個技能包沒有其他專用工具或資料遺失。最新真實掃描報告見 `outputs/unpack-audit-2026-12-19/extraction-route-coverage-current-v2.md` 與 JSON。

本次能力更新（2026-12-19）：新增 `audit_raster_image_metadata.py` 並接入 `toolkit.py image-audit`，對真實來源的 PNG/JPEG/GIF/BMP/TIFF、Radiance HDR 與 DDS 進行有界格式解析。實際 84 個影像素材中，76 個解碼成功（包含 GIF 影格、metadata 及 HDR RGBE 掃描線資料），8 個 DDS 的 128-byte 標準標頭解析成功但其像素 FourCC 113 尚未解碼，結構解析錯誤 0。影像路由加入後，逐來源路由清冊為 2,614 檔／113 種副檔名，其中 2,115 檔對應至少一條明列路由、499 檔尚未對應；SHA-256 精確副本 2,614/2,614，完整度仍 `NOT_PROVEN`。影像 manifest 與重跑路由清冊見 `outputs/unpack-audit-2026-12-19/raster-image-metadata-real-source-2026-12-19-v2.json`、`extraction-route-coverage-current-v2.json`。影像資料解碼不等同 UI 用途、引用關係、圖示呈現或像素等價。

本次能力更新（2026-12-19）：新增 `audit_cad_driver_assets.py` 並接入 `toolkit.py cad-driver-audit`。實際解析 10 個 `.drc` JSON、10 個 `.pc3` v2、1 個 `.pc3` v3 JSON、9 個 `.ctb`、4 個 `.stb`、2 個 `.pmp`；36/36 payload 抽取成功，輸出 SHA-256 逐項回讀核對成功。壓縮 PIA 內層設定 grammar 尚未建模，故只計為 payload extraction。更新後路由清冊有 2,151/2,614 檔對應明列路由，463 檔無路由；整體完整度仍 `NOT_PROVEN`。最新逐檔 manifest 見 `outputs/unpack-audit-2026-12-19/cad-driver-assets-real-source-2026-12-19-v2.json`。

本次能力更新（2026-12-19）：新增 `audit_dictionary_assets.py`／`toolkit.py dct-audit`，依真實 `#LID` header 和 CRLF 記錄格式解析 14 個文字 DCT 詞典，共索引 12,053 筆，CP1252 解碼及結構錯誤 0；原始 bytes 與逐筆 JSON index 的 SHA-256 28/28 回讀相符。另 18 個二進位 DCT 變體未解析、1 個為零位元組 placeholder；5 個 header count-like 欄位與記錄筆數不同，保留為待釐清欄位，不宣稱為損壞或詞數。最新路由清冊為 2,165/2,614 檔有路由、449 檔無路由；整體仍 `NOT_PROVEN`。完整 manifest 見 `outputs/unpack-audit-2026-12-19/dct-audit-real-source-2026-12-19-v2.json`。

本次能力更新（2026-12-19）：`deep_cad_formats.py` 將 `.dwt` 範本導向既有 DWG 六位元組版本標頭解析。使用實際 AutoCAD 22 個 `.dwt` 檔經 `toolkit.py cad-unpack` 逐檔處理，22/22 成功；18 個標頭為 AC1032、4 個為 AC1021。此路徑只盤點版本簽章，不解析圖面實體、字典、資源或語義。逐檔來源雜湊與輸出見 `outputs/unpack-audit-2026-12-19/dwt-real-source-header-route-2026-12-19.json`。

本次能力更新（2026-12-19）：新增 `audit_font_metadata.py` 並加入 `toolkit.py font-audit` 路由；以 AutoCAD 真實來源解析 162 個 WOFF2、30 個 OTF、8 個 TTF，200/200 成功、解析錯誤 0。逐檔輸出名稱、字型表、glyph 數、cmap 範圍、字重、變體軸及來源 SHA-256；辨識出 25 個 family 名稱。此為字型 metadata／字元覆蓋盤點，不抽取全部 glyph 實作，也不證明文字 shaping、fallback、rasterization 或 UI 字型等價。`fontTools` 4.63.0 與 Brotli 1.2.1 使用當前環境已安裝版本，未安裝新套件；完整 manifest `outputs/unpack-audit-2026-12-19/font-metadata-real-source-2026-12-19.json`。

本次能力更新（2026-12-19）：`supplement_exact_source_files.py` 新增 `--include-no-extension`，使明確副檔名篩選可涵蓋無副檔名來源。以 AutoCAD 2027 真實安裝來源 2,614 檔對 `D:\AutoCAD2027_unpacked` 全樹比對，先前已有 1,044 個位元組精確副本，將缺少的 1,570 檔（1,487,351,344 bytes）補入全新 `source_files_exact_supplement_all_20261219` 目錄並逐檔驗證；之後 `audit_unpack_coverage.py --sha256` 全樹重核為 2,614/2,614 來源檔存在精確 SHA-256 副本。這是原始來源位元組保存，不代表容器內資源、程式語義或應用功能均已解出；整體完整性仍為 `NOT_PROVEN`。詳見 `outputs/unpack-audit-2026-12-19/source-byte-supplement-review-2026-12-19.md`。

本次能力更新（2026-12-20）：新增通用唯讀 `manifest-reconcile`，以完整正規化路徑連接兩份 JSON 檔案清單，對照版本來源大小／SHA-256 並重新雜湊真實安裝目標，可依套件欄位和 VFS 前綴篩選。使用真實 AutoCAD 2027 baseline／1.1.1 shared package manifests 產生 709 路徑的對照；結果為 660 exact、46 hash mismatch、3 size mismatch。此能力只提供位元組來源對帳，不解釋安裝差異、不證明語義或功能等價；未執行合成測試。

本次能力更新（2026-12-20）：新增通用唯讀 `appx-blockmap`（`extract_appx_blockmap.py`），索引 AppxBlockMap 的成員路徑、未壓縮大小、封裝壓縮區塊雜湊，以及可選整檔 SHA-256，並記錄原始 XML 雜湊。以 AutoCAD 2027 ODIS 留存的真實 AutoCAD Shared、RealDWG Shared、Inventor Interoperability 三份 BlockMap 盤點 49 個差異檔：34 筆套件 metadata 有整檔雜湊，其中 17 筆 RealDWG Shared 雜湊與目前安裝 bytes 相同，對應 17 筆 AutoCAD Shared metadata 雜湊與更新包 bytes 相同；32 個檔案在兩份登錄中都沒有整檔雜湊，仍未判定。Block 雜湊只代表壓縮區塊；套件 metadata 的雜湊符合只證明位元組一致，不證明實際寫入時間或解包完整度。未執行測試套件或合成輸入。

本次能力更新（2026-12-20）：新增通用 `tar-extract`（`extract_tar_containers.py`），逐一核對 TAR/TAR.XZ 外層 SHA-256、正規成員路徑、regular 檔案型別、宣告大小及每個解壓成員 SHA-256；拒絕 traversal、連結、特殊檔與重複大小寫不敏感路徑，以整批暫存後發布避免部分輸出。TAR 沒有通用 member CRC 欄位，工具不宣稱 CRC 驗證。此能力用於本機 Autodesk 安裝快取的 54 個真實封裝；抽取數量與輸出回讀結果見 `docs/toolkit-evolution/autocad-odis-all-tar-container-extraction-2026-12-20.md`。工具只抽取外層 TAR 成員，不解析 MSI／EXE／ADIX 內層語義或安裝行為；未執行測試套件或合成資料。

本次能力更新（2026-12-20）：新增通用唯讀 `msi-cabinets`（`extract_msi_cabinets.py`），透過 Windows Installer Database API 以 `MSIDBOPEN_READONLY` 查詢 MSI `Media`／`_Streams`，按 Media 表精確 stream 名稱抽取內嵌 CAB 並核對 `MSCF` magic、大小及 SHA-256；外部 CAB 僅明列為 unresolved，不猜測來源路徑。已用本機 ODIS 外層 TAR 的 10 個真實 MSI 作為後續實際來源擷取目標；詳細報告將記錄逐包結果。此路由不執行安裝、custom action、管理安裝或 EXE，也不解釋 MSI 安裝語義；未執行測試套件或合成資料。

本次能力更新（2026-12-20）：新增 Windows-only `cab-extract`（`extract_cab_containers.py`），先用 `expand.exe -D` 盤點實際 CAB 成員，再拒絕絕對／磁碟機／traversal／重複路徑後抽到隔離目錄，逐成員回讀路徑、大小與 SHA-256。這只保留 CAB 內部路徑，不根據 MSI 表推導最終安裝位置，不執行抽出的程式。已套用到真實 ODIS 內嵌 CAB，結果另見本次 MSI/CAB extraction audit；未執行測試套件或合成資料。

本次能力更新（2026-12-20）：新增唯讀 `msi-payload-map`（`audit_msi_payload_mapping.py`），將每個 MSI `File` row 依 primary key／大小對到已抽 CAB member，或依 long filename／大小對到 ODIS TAR 成員；保留 Component/Directory symbolic path chain，並對存在的 `MsiFileHash` 逐檔重算 MD5。以實際 10 個 ODIS MSI 為來源，確認所有 923 File rows 皆有唯一候選來源；完整報告同時標示每筆可用 hash、symbolic path 與未解析的安裝 property 根，不執行 MSI／actions。此來源對帳不宣稱解析自訂安裝動作、property 展開或實際安裝路徑。未執行測試套件或合成資料。

本次能力更新（2026-12-20）：修正 `extract_com_typelib_metadata.ps1` 在 x64 對 `TYPEDESC` 內 32-bit `HREFTYPE` 使用 `IntPtr.ToInt32()` 時的溢位，並新增 UTF-8 JSON 路徑陣列批次輸入。使用 AutoCAD 2027 真實 installed/update shared 套件全部 45 組非精確 TLB：原始來源和 raw copy 雜湊不符 0；逐項 COM metadata 除文件字串與 help path 外其餘欄位 45/45 相同。這只證明擷取到的型別庫結構等價，不證明完整 COM ABI、實作或執行期行為。證據見 `docs/toolkit-evolution/autocad-acadshared-tlb-installed-update-metadata-reconciliation-2026-12-20.json`。

本次實際來源追查（2026-12-20）：desktop-app-toolkit 既有 `font-audit` 解析 AutoCAD shared 套件兩組 installed/update 字型，發現已安裝 AIGDT 1.006/143 glyph 對更新包 1.005/139 glyph；AMGDT 1.002/124 glyph/122 Unicode 字元對更新包 1.001/103 glyph/101 Unicode 字元。這是字型內部 metadata 觀察，不是 glyph 外形、字型 fallback 或實際畫面等價證明；來源差異原因仍未確認。逐檔記錄在 `docs/toolkit-evolution/autocad-acadshared-font-installed-update-metadata-reconciliation-2026-12-20.json`。

本次能力更新（2026-12-19）：新增通用 ZIP 成員逐筆對帳／抽取器 `extract_zip_containers.py` 並加入已安裝技能包 `toolkit.py zip-extract` 路由。從 AutoCAD 真實來源簽章識別 8 個 ZIP 結構封裝（6 個 CUIX、1 個 XPS、1 個 OGSF），2,737 個成員均以 CRC、SHA-256、大小及現有輸出逐項對帳；70 個成員已存在位元組完全相同輸出，另外 2,667 個缺失成員（21,209,405 bytes）抽至 `D:\AutoCAD2027_unpacked\zip_container_members_all_20261219`，之後逐筆從來源封裝回讀比對，2,737/2,737 成功、錯誤 0。主 `acad.CUIX` 的 4 個缺失成員另見 `outputs/unpack-audit-2026-12-19/cuix-member-extraction-review-2026-12-19.md`。工具保留來源封裝相對路徑和內部成員路徑，拒絕危險路徑及特殊成員。這只證明目前這 8 個 ZIP 結構封裝的成員位元組對帳，不推廣到其他容器或 UI 行為；全量 manifest `outputs/unpack-audit-2026-12-19/zip-member-extraction-all-2026-12-19.json`。

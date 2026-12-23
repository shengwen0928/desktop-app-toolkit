"""Strict, denominator-locked desktop parity audit (generic, evidence-verified).

This tool removes cherry-picking and score inflation:
  * Every application gets the SAME canonical mandatory checklist (all controls,
    all dialogs, styles, functions, offsets, accessibility, i18n, files, errors,
    quality and evidence provenance).
  * The denominator is fixed by the canonical catalog. Deleting a hard item,
    skipping it or marking it not-applicable does not remove it from the
    independent denominator unless the catalog explicitly allows N/A.
  * A pass needs a real artifact whose SHA-256 matches. Visual parity items
    need a screenshot_diff whose pixels are re-checked for exact zero diff.
    UIA items need a structural uia_diff report. Tests need exit_code 0.
  * Compilation, command execution or weighted composites never certify parity.
  * Optional manifest audit flags overclaims and contradictions in old scorecards.

Subcommands:
  checklist  Write a full strict checklist template.
  audit      Audit a completed checklist (+ optional manifest) and exit 1 unless certified.
  self-test  Prove every negative and positive certification rule with synthetic fixtures.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from PIL import Image, ImageChops


SCHEMA = "strict-parity-checklist-v2"
VALID_STATUS = ("pass", "fail", "not_tested", "blocked", "not_applicable")
FILE_KINDS = {
    "file", "command_output", "test_log", "uia_snapshot", "screenshot",
    "metrics", "report",
}
RULES = ("artifact", "screenshot_zero_diff", "uia_structural", "test_pass")
UIA_REQUIRED_FIELDS = (
    "control", "name", "automationId", "className", "rect",
    "focus", "focusable", "enabled", "offscreen", "accessKey", "accelerator", "patterns",
)
INVENTORY_KEYS = (
    "reference_surfaces", "candidate_surfaces",
    "reference_controls", "candidate_controls",
    "reference_dialogs", "candidate_dialogs",
    "reference_shortcuts", "candidate_shortcuts",
    "reference_assets", "candidate_assets",
    "reference_commands", "candidate_commands",
)
ENV_REQUIRED_STRINGS = (
    "os", "os_version", "theme", "locale", "screen",
    "reference_version", "candidate_version", "capture_method",
)
ENV_REQUIRED_NUMBERS = ("dpi", "scale")
INVENTORY_PAIRS = (
    ("surfaces", "reference_surfaces", "candidate_surfaces"),
    ("controls", "reference_controls", "candidate_controls"),
    ("dialogs", "reference_dialogs", "candidate_dialogs"),
    ("shortcuts", "reference_shortcuts", "candidate_shortcuts"),
    ("assets", "reference_assets", "candidate_assets"),
    ("commands", "reference_commands", "candidate_commands"),
)


def _i(cat, iid, title, req, rule="artifact", allow_na=False):
    return {
        "id": iid,
        "category": cat,
        "title": title,
        "requirement": req,
        "evidence_rule": rule,
        "allow_na": allow_na,
        "status": "not_tested",
        "evidence": [],
        "notes": "",
        "not_applicable_reason": "",
    }


CATEGORIES = [
    ("inventory", "完整盤點（不可抽樣）"),
    ("surfaces", "全部介面表面（視窗、面板、彈窗、選單）"),
    ("controls", "全部按鈕與控制項互動"),
    ("style", "視覺樣式、圖示、字型與狀態"),
    ("offset", "偏移、幾何、對齊與 DPI"),
    ("a11y_i18n", "無障礙、鍵盤操作與在地化"),
    ("functions", "功能行為、指令、提示與持久化"),
    ("dialogs", "每個對話框逐欄位逐按鈕"),
    ("files", "檔案輸入輸出、格式與匯入匯出"),
    ("errors", "錯誤、邊界、復原與穩定性"),
    ("quality", "建置、測試、打包與發佈"),
    ("evidence", "證據來源、完整性與反造假"),
]

CATALOG = [
    # 1. inventory
    _i("inventory", "inv.top_windows", "主視窗與所有頂層視窗盤點",
       "列出原版與待測版所有頂層視窗、類別、標題、開關時機與數量，兩邊清單一致。"),
    _i("inventory", "inv.dialogs", "全部對話框盤點",
       "從資源、原始碼與實機走訪列出所有對話框（含隱藏、錯誤、檔案、設定），不得只列常見彈窗。"),
    _i("inventory", "inv.controls", "全部控制項盤點",
       "每個視窗、功能區、面板、選單、狀態列、工具列的所有按鈕、輸入框、下拉、勾選、清單與頁籤都要有 ID、位置與數量。"),
    _i("inventory", "inv.menus_shortcuts", "全部選單、右鍵選單與快捷鍵盤點",
       "所有選單樹、子選單、右鍵選單、加速鍵、工具提示與快捷鍵對照表完整且兩邊一致。"),
    _i("inventory", "inv.commands", "全部指令、別名與參數盤點",
       "引擎與 UI 指令都要列出名稱、別名、提示流程、可用條件；不可拿執行矩陣覆蓋率抵 UI 互動。"),
    _i("inventory", "inv.assets", "全部資產盤點與來源",
       "圖示、游標、字型、主題色票、點陣圖、版面配置與範本列出來源、數量、SHA-256。"),
    _i("inventory", "inv.surfaces_all", "所有表面零遺漏",
       "原版所有可顯示表面（含動態提示、下拉、右鍵、浮窗、說明）都必須進入待測分母，不可只挑主視窗。"),

    # 2. surfaces
    _i("surfaces", "surf.main_window", "主視窗初始狀態逐像素零差異",
       "原版與待測版主視窗在相同環境、相同 DPI、相同大小下逐像素 RGBA 零差異。", "screenshot_zero_diff"),
    _i("surfaces", "surf.ribbon_tabs", "功能區每個頁籤逐像素零差異",
       "每個功能區頁籤都分別截圖比對，零差異；不可只看第一個頁籤或平均誤差。", "screenshot_zero_diff"),
    _i("surfaces", "surf.ribbon_panels", "功能區每個面板與展開狀態零差異",
       "每個面板、收合／展開、溢出選單、面板標題與分隔線都零差異。", "screenshot_zero_diff"),
    _i("surfaces", "surf.every_dialog_visual", "每個對話框視覺零差異",
       "所有對話框逐一截圖，含標題列、外框、背景、群組框、按鈕與控制項，0 像素差。", "screenshot_zero_diff"),
    _i("surfaces", "surf.popups_menus", "選單、下拉、右鍵與浮動提示零差異",
       "所有選單列、子選單、右鍵選單、下拉清單、溢位選單逐項截圖零差異。", "screenshot_zero_diff"),
    _i("surfaces", "surf.palettes", "各面板與停靠視窗零差異",
       "圖層、性質、工具選項板、檔案總管、圖塊等面板的停靠、浮動、收合與內容都零差異。", "screenshot_zero_diff"),
    _i("surfaces", "surf.statusbar_cmdline", "狀態列與命令列零差異",
       "狀態列所有開關、座標、註解比例、工作空間與命令列（含動態輸入提示）零差異。", "screenshot_zero_diff"),
    _i("surfaces", "surf.start_splash", "啟動、歡迎與版本資訊畫面零差異",
       "啟動畫面、歡迎頁、版本資訊、更新進度與結束畫面零差異。", "screenshot_zero_diff"),
    _i("surfaces", "surf.model_layout", "模型與配置頁籤、視埠零差異",
       "模型／配置頁籤、視埠控制、UCS 圖示、ViewCube、導覽列與格線顯示零差異。", "screenshot_zero_diff"),
    _i("surfaces", "surf.no_empty_shell", "沒有任何空殼按鈕或裝飾假面",
       "所有可見按鈕、選單、欄位皆有作用或如原版禁用，不存在只畫外觀而無行為的空殼。"),

    # 3. controls
    _i("controls", "ctl.every_button_click", "每個按鈕逐一點擊並比對結果",
       "每個按鈕的觸發命令、開啟視窗、切換狀態與原版一致；截圖與狀態紀錄都要有。", "screenshot_zero_diff"),
    _i("controls", "ctl.button_hover", "按鈕懸停狀態一致",
       "每個按鈕懸停顏色、邊框、游標、工具提示與原版一致。", "screenshot_zero_diff"),
    _i("controls", "ctl.button_pressed", "按鈕按下狀態一致",
       "按下時的填色、位移、邊框、光暈與原版一致。", "screenshot_zero_diff"),
    _i("controls", "ctl.button_disabled", "按鈕禁用狀態與條件一致",
       "禁用外觀、透明度、游標與啟用條件和原版一致。", "screenshot_zero_diff"),
    _i("controls", "ctl.toggle_checked", "勾選、開關與頁籤選取狀態一致",
       "核取方塊、開關、頁籤、切換鈕的選取／未選取外觀與狀態同步一致。", "screenshot_zero_diff"),
    _i("controls", "ctl.focus_state", "焦點外框與焦點移動一致",
       "鍵盤焦點外框、焦點順序、焦點不陷阱且移動後狀態正確。"),
    _i("controls", "ctl.inputs_fields", "所有輸入框、下拉、清單可編輯",
       "每個欄位可輸入、選擇、清除、驗證，數值與原版接受範圍一致。"),
    _i("controls", "ctl.shortcuts", "每個快捷鍵與加速鍵實際生效",
       "所有快捷鍵逐一傳送並比對結果，不與原版衝突或漏綁。"),
    _i("controls", "ctl.context_menus", "每個右鍵選單項目實際生效",
       "每個右鍵選單的項目、啟用條件、圖示與點擊結果和原版一致。", "screenshot_zero_diff"),
    _i("controls", "ctl.tooltips_help", "工具提示與 F1 說明完整一致",
       "所有控制項工具提示文字、快捷鍵提示、F1 說明可取得且與原版翻譯一致。"),
    _i("controls", "ctl.scroll_resize", "捲動、調整大小與清單虛擬化一致",
       "清單捲動、欄寬、分割器拖曳、視窗縮放、內容裁切與原版一致。", "screenshot_zero_diff"),
    _i("controls", "ctl.drag_drop", "拖曳操作與放置行為一致",
       "命令列拖曳、工具列、面板、視埠操作與拖放結果和原版一致。", "screenshot_zero_diff"),

    # 4. style
    _i("style", "sty.colors", "全部主題色票逐色一致",
       "背景、文字、邊框、選取、警告、禁用等色票與原版逐色一致並附量測。", "screenshot_zero_diff"),
    _i("style", "sty.fonts", "字型、字級、字重與行高一致",
       "所有文字使用相同字型檔、字級、字重、行高、基線與字距。", "screenshot_zero_diff"),
    _i("style", "sty.icons", "全部圖示原版來源且逐像素一致",
       "每個圖示使用原版資產或同一向量來源，尺寸、位置、色調與原版一致；禁止自製替代圖示。", "screenshot_zero_diff"),
    _i("style", "sty.borders_radius", "邊框、圓角、陰影與鋸齒一致",
       "控制項邊框粗細、圓角、陰影、鋸齒與標題列外框和原版一致。", "screenshot_zero_diff"),
    _i("style", "sty.spacing_alignment", "間距、內距與對齊一致",
       "每個控制項的 padding、margin、圖文間距、水平垂直對齊和原版一致。", "screenshot_zero_diff"),
    _i("style", "sty.hover_pressed_states", "全部互動狀態樣式一致",
       "正常、懸停、按下、禁用、勾選、焦點、拖曳等完整狀態配色與原版一致。", "screenshot_zero_diff"),
    _i("style", "sty.cursor_selection", "游標、選取、框選與橡皮筋外觀一致",
       "十字游標、選取高亮、框選、追蹤線、橡皮筋與原版一致。", "screenshot_zero_diff"),
    _i("style", "sty.window_chrome", "視窗外框、標題列與系統按鈕一致",
       "主視窗與所有對話框的標題列、關閉／最大化／最小化按鈕、圓角與焦點框一致。", "screenshot_zero_diff"),
    _i("style", "sty.no_clipping", "無文字截斷、重疊或鋸齒缺陷",
       "所有解析度下文字不截斷、控制項不重疊、圖片不模糊且無預期外鋸齒。", "screenshot_zero_diff"),
    _i("style", "sty.themes_high_contrast", "深淺主題與高對比模式一致",
       "支援的主題、高對比與系統色彩模式切換後外觀和原版一致。", "screenshot_zero_diff", True),

    # 5. offset
    _i("offset", "off.global_zero", "全窗位移為 (0,0)",
       "對參考圖做全域位移與模板比對，最佳位移必須是 dx=0、dy=0，無殘留位移區域。"),
    _i("offset", "off.surface_bboxes", "每個表面外形尺寸與位置零偏移",
       "每個視窗、面板、對話框的 x/y/寬/高與原版完全一致，程式化量測並附報告。"),
    _i("offset", "off.control_bboxes", "每個控制項邊界框零偏移",
       "所有按鈕、欄位、文字、圖示、分隔線的 bbox 與原版差為 0；逐項列出而非只算平均。"),
    _i("offset", "off.layout_rows_cols", "列對齊與行對齊零漂移",
       "同一列的 y 與高度一致、同一欄的 x 與寬度一致，間距累積誤差為 0。"),
    _i("offset", "off.dialog_owner_center", "對話框相對擁有者位置與置中一致",
       "對話框相對主視窗的座標、置中、多螢幕擺放與原版一致。"),
    _i("offset", "off.dpi_scaling", "DPI 縮放無偏移",
       "100%、125%、150%、200% 縮放時位置、尺寸、字型與圖示皆和原版一致且無累積漂移。"),
    _i("offset", "off.resize_anchor", "縮放視窗時錨點與伸縮正確",
       "視窗放大縮小、最大化還原時控制項伸縮與錨點和原版一致，不出現錯位或溢位。", "screenshot_zero_diff"),
    _i("offset", "off.region_clusters", "差異區域聚類為零",
       "用視覺辨識把差異連通區域、bbox、面積、主色與幅度聚類；不得只報單一像素總數，殘留區域必須為 0。"),

    # 6. a11y_i18n
    _i("a11y_i18n", "acc.uia_tree", "UIA 樹逐節點結構一致",
       "逐節點比對 control、name、automationId、className、bounds、state、patterns；不可只比節點數。", "uia_structural"),
    _i("a11y_i18n", "acc.keyboard_only", "全功能可用鍵盤完成",
       "不用滑鼠即可操作所有按鈕、選單、對話框與欄位，焦點可見且不逃脫。"),
    _i("a11y_i18n", "acc.focus_order", "焦點順序與原版一致",
       "Tab 順序、焦點記憶、模態限制與關閉後焦點歸還和原版一致。"),
    _i("a11y_i18n", "acc.roles_names", "所有控制項有正確角色、名稱、狀態",
       "每個控制項與繪製表面提供角色、翻譯名稱（以可見標籤開頭）、狀態、可編輯性。"),
    _i("a11y_i18n", "acc.live_region", "焦點變化與狀態變更可被讀屏公告",
       "焦點離開或狀態變更透過 live region 公告，不只有視覺提示。"),
    _i("a11y_i18n", "acc.contrast", "文字 4.5:1、控制項 3:1 對比",
       "所有文字與控制項邊界對比達標，且顏色不是唯一訊號。"),
    _i("a11y_i18n", "i18n.zh_tw", "繁體中文翻譯完整且無截斷",
       "所有使用者可見文字走翻譯系統，與原版繁體中文一致、無英文殘留、無亂碼、無截斷。"),
    _i("a11y_i18n", "i18n.error_messages", "錯誤、提示與工具提示文字一致",
       "每個錯誤訊息、確認訊息、工具提示、說明文字與原版一致並可複製。"),

    # 7. functions
    _i("functions", "fn.every_command_behavior", "每個功能實際操作結果一致",
       "以真實 UI 或自動化介面逐指令執行，比對輸出、文件狀態、畫面與原版；不可只算命令矩陣通過數。"),
    _i("functions", "fn.command_prompts", "互動提示流程與輸入驗證一致",
       "每個互動指令的提示文字、預設值、關鍵字、選項、取消行為與原版一致。"),
    _i("functions", "fn.aliases", "所有別名與快捷指令一致",
       "所有別名解析到相同功能，大小寫、未知指令與空白處理和原版一致。"),
    _i("functions", "fn.undo_redo", "復原與重做狀態完整一致",
       "多步操作、取消、復原、重做後的圖面與 UI 狀態一致。"),
    _i("functions", "fn.selection_handles", "選取、夾點與控制點操作一致",
       "點選、框選、窗選、夾點編輯、 grips 顯示與操作和原版一致。"),
    _i("functions", "fn.dynamic_input", "動態輸入與自動完成一致",
       "動態輸入提示、候選清單、座標提示、關鍵字提示外觀與行為和原版一致。", "screenshot_zero_diff"),
    _i("functions", "fn.draw_modify", "繪圖與修改功能結果一致",
       "線、圓、弧、聚合線、填充、文字、標註、修改等結果、精度與顯示一致。"),
    _i("functions", "fn.layers_properties", "圖層、性質與面板同步一致",
       "圖層切換、開關、凍結、鎖定、顏色、線型、線寬與面板同步和原版一致。"),
    _i("functions", "fn.clipboard_exchange", "剪下複製貼上與跨檔交換一致",
       "剪貼簿、複製貼上、性質刷、跨文件操作與原版一致。"),
    _i("functions", "fn.settings_persist", "設定變更即時生效並保存",
       "所有選項、面板配置、工作空間、最近檔案於重啟後保留且與原版一致。"),
    _i("functions", "fn.view_navigation", "縮放、平移、視圖與導覽一致",
       "滑鼠滾輪、平移、視埠縮放、ViewCube、重置視圖與原版一致。"),
    _i("functions", "fn.no_fake_behavior", "沒有假成功、空操作或只改 UI 狀態",
       "所有功能真的改變引擎狀態並有可驗證輸出；不支援時必須明確回報，不得假成功。"),

    # 8. dialogs
    _i("dialogs", "dlg.readonly", "每個對話框唯讀欄位與焦點順序一致",
       "每個對話框的初始焦點、唯讀欄位、預設選取、Tab 順序和原版一致。", "screenshot_zero_diff"),
    _i("dialogs", "dlg.every_button", "每個對話框的每顆按鈕逐一點擊",
       "確定、取消、套用、說明、關閉、瀏覽、新增、移除等每顆按鈕的結果和原版一致。"),
    _i("dialogs", "dlg.default_cancel_escape", "預設鈕、取消鈕、Enter、Esc 行為一致",
       "Enter、Esc、雙擊標題列、關閉 X 與 Alt+F4 行為和原版一致且不誤存。"),
    _i("dialogs", "dlg.validation", "欄位驗證、範圍與錯誤提示一致",
       "空值、非法值、超範圍、重複名稱等錯誤訊息、紅框與修正流程和原版一致。", "screenshot_zero_diff"),
    _i("dialogs", "dlg.apply_result", "對話框確認後實際套用結果",
       "確定後引擎狀態、畫面與設定真的更新；不可只關閉視窗而無效果。"),
    _i("dialogs", "dlg.file_dialogs", "檔案開啟、儲存與資料夾對話框一致",
       "檔案對話框格式篩選、副檔名、初始目錄、覆寫確認與 Unicode 路徑和原版一致。", "screenshot_zero_diff"),
    _i("dialogs", "dlg.modal_blocking", "模態對話框阻止背景操作並正確回到焦點",
       "模態期間不可操作擁有者，關閉後焦點與狀態還原，非模態不誤擋。"),
    _i("dialogs", "dlg.localization_layout", "長文與縮放不擠壓或截斷對話框",
       "繁體中文與不同 DPI 下按鈕不重疊、文字不截斷、尺寸和原版一致。", "screenshot_zero_diff"),

    # 9. files
    _i("files", "io.dwg_open_save", "DWG 開檔、儲存與再開一致",
       "多版本 DWG 開啟後的實體、圖層、標註與儲存再開結果和原版一致。"),
    _i("files", "io.dxf_roundtrip", "DXF 匯入匯出無損失一致",
       "ASCII／二進位 DXF 匯入匯出、編碼、圖層、線型與實體內容一致。"),
    _i("files", "io.pdf", "PDF 匯入、匯出與列印一致",
       "PDF 匯入頁面、旋轉、圖層、匯出與列印預覽／輸出和原版一致。", "screenshot_zero_diff"),
    _i("files", "io.images_embed", "圖片與外部參考匯入顯示一致",
       "圖片、OLE、外部參考、字型與材質載入、路徑解析和顯示一致。"),
    _i("files", "io.plot_dialog", "列印／出圖對話框逐項功能一致",
       "印表機、紙張、範圍、比例、預覽、性質與確定輸出皆和原版一致。", "screenshot_zero_diff"),
    _i("files", "io.unicode_paths", "Unicode、長路徑與唯讀檔案處理一致",
       "繁體中文、空白、長路徑、唯讀與網路路徑錯誤處理和原版一致。"),
    _i("files", "io.corrupt_input", "損壞或不支援檔案安全拒絕",
       "損壞、截斷、錯格式、超大檔案不崩潰，顯示和原版一致的錯誤且不破壞原檔。"),
    _i("files", "io.recent_files", "最近檔案、自動儲存與復原一致",
       "最近檔案清單、自動儲存、異常結束後復原提示和原版一致。"),

    # 10. errors
    _i("errors", "err.invalid_input", "非法輸入顯示正確錯誤不崩潰",
       "非法座標、負數、錯關鍵字、超長文字等皆安全拒絕並顯示原版錯誤。"),
    _i("errors", "err.empty_document", "空白文件各功能安全處理一致",
       "無選取、空圖層、空圖塊、空配置操作不出錯且與原版提示一致。"),
    _i("errors", "err.large_document", "大型文件效能與狀態不退化",
       "大型圖面操作有合理時間、不凍結、不洩漏、不遺失資料並記錄量測。"),
    _i("errors", "err.missing_file_io", "缺檔、權限不足與磁碟錯誤一致",
       "所有檔案錯誤有正確訊息、不覆寫原檔、不卡住對話框。"),
    _i("errors", "err.api_network_failure", "網路、更新、授權與外部服務失敗可復原",
       "離線、逾時、錯誤內容、伺服器失敗時有清楚訊息且應用仍可使用。"),
    _i("errors", "err.recovery_no_data_loss", "崩潰、關閉與取消操作不遺失資料",
       "關閉未存確認、取消繪圖、復原程序與異常終止皆不遺失或誤寫資料。"),
    _i("errors", "err.rapid_interaction", "快速重複操作、雙擊與連點穩定",
       "連點、雙擊、快速切換、重複開關不重入、不重複套用、不崩潰。"),

    # 11. quality
    _i("quality", "qa.release_build", "正式發佈建置成功且可獨立啟動",
       "release 建置成功，產物可在乾淨環境啟動，不依賴開發目錄。", "test_pass"),
    _i("quality", "qa.tests_pass", "專案測試全部通過且無跳過",
       "所有單元、整合、UI 測試實際執行通過，無 ignored、跳過或刪弱測試。", "test_pass"),
    _i("quality", "qa.clippy_layers_assets", "Clippy、分層、資產與 WASM 檢查通過",
       "專案要求的靜態檢查、分層、資產歸屬與目標平台建置全部通過。", "test_pass"),
    _i("quality", "qa.no_stub_unsafe", "無 placeholder、todo、未授權 unsafe",
       "非測試程式碼無 todo/unimplemented/空殼，unsafe 僅在允許模組且有 SAFETY 註解。", "test_pass"),
    _i("quality", "qa.installer_update", "安裝程式、更新與版本資訊一致",
       "安裝、升級、解除安裝、靜默更新、版本號與檔案資訊和原版要求一致。", "test_pass"),
    _i("quality", "qa.no_workflow_tamper", "未改動受保護流程與使用者既有修改",
       "受保護的 CI 工作流程與使用者既有修改未被更動，變更範圍正確。", "test_pass"),
    _i("quality", "qa.clean_ports_logs", "無殘留程序、偵錯埠與暫存檔案",
       "交付前關閉測試程序、移除暫存腳本與截圖，不遺留偵錯埠。", "test_pass"),
    _i("quality", "qa.reproducible_build", "建置可重現且無網路隱藏依賴",
       "鎖檔完整、離線建置成功、產物雜湊與版本可追溯。", "test_pass"),

    # 12. evidence
    _i("evidence", "ev.reference_real_original", "參考證據來自真正的原版程式",
       "截圖、UIA、資源與文字確實取自原版執行檔或原版資源，並記錄版本與雜湊。", "screenshot_zero_diff"),
    _i("evidence", "ev.double_capture_stable", "參考截圖兩次擷取零差異",
       "隱藏游標、時鐘與動畫後，原版兩次截圖零差異，證明基準穩定。", "screenshot_zero_diff"),
    _i("evidence", "ev.hashes_bound", "每份證據都有可驗證 SHA-256",
       "所有通過項目證據檔案存在、非空、SHA-256 與清單一致，審核器可重算。"),
    _i("evidence", "ev.environment_metadata", "環境與座標系中繼資料完整",
       "記錄 OS、DPI、縮放、主題、字型、視窗大小、多螢幕與前景狀態。", "artifact"),
    _i("evidence", "ev.per_item_coverage", "逐項證據不得用彙總掩蓋缺口",
       "每個必測項目都有獨立證據；不可用總平均、總數或單張主視窗圖代表所有表面。", "screenshot_zero_diff"),
    _i("evidence", "ev.manifest_no_contradiction", "評分資料前後一致且不誇大",
       "manifest 中宣稱與子項數據不得矛盾；命令通過不得宣稱 UI 通過，編譯不得送分。"),

    # ===== 13. 細節擴充：狀態、動態表面、輸入法、無障礙、檔案與證據 =====
    _i("inventory", "inv.window_states", "所有視窗狀態與幾何盤點",
       "正常、最大化、還原、最小化、失焦、作用中、關閉中與多螢幕狀態都要列出位置與尺寸。"),
    _i("inventory", "inv.dynamic_surfaces", "動態表面盤點",
       "工具提示、右鍵選單、下拉、子選單、溢位、通知、進度與尋找列都要列入待測分母。"),
    _i("inventory", "inv.strings_translations", "所有可見字串與翻譯鍵盤點",
       "標題、標籤、按鈕、選單、提示、錯誤與說明文字都要列出鍵值、翻譯與來源。"),
    _i("inventory", "inv.settings_storage", "設定儲存位置與預設值盤點",
       "設定檔／登錄檔位置、所有鍵、型別、預設值、範圍與版號遷移路徑完整列出。"),
    _i("inventory", "inv.uia_roles", "UIA 角色與 Pattern 盤點",
       "每個節點預期的 ControlType、Name、AutomationId、ClassName 與可用 Pattern 都要列出。"),
    _i("inventory", "inv.shortcut_conflicts", "快捷鍵、別名與保留鍵衝突盤點",
       "所有快捷鍵、助憶鍵、指令別名與保留鍵都要檢查重複、衝突與不可達組合。"),

    _i("surfaces", "surf.window_states", "所有視窗狀態外觀零差異",
       "正常、最大化、還原、最小化、失焦與作用中狀態逐一截圖比較，0 像素差。", "screenshot_zero_diff"),
    _i("surfaces", "surf.titlebar_system_menu", "標題列圖示、系統選單與右鍵選單零差異",
       "視窗圖示、標題文字、系統選單與標題列右鍵選單外觀和位置零差異。", "screenshot_zero_diff"),
    _i("surfaces", "surf.tooltips_notifications", "工具提示、通知與進度訊息零差異",
       "工具提示、氣泡、通知、進度與狀態訊息的外觀、位置、換行與圖示零差異。", "screenshot_zero_diff"),
    _i("surfaces", "surf.submenus_cascade", "多層子選單與展開方向零差異",
       "多層子選單、展開方向、捲動箭頭、勾選與鍵盤選取外觀零差異。", "screenshot_zero_diff"),
    _i("surfaces", "surf.popup_placement", "彈窗相對錨點與邊界翻轉位置零差異",
       "下拉、右鍵、選單與提示在錨點上／下方、螢幕邊界翻轉與裁切行為和原版一致。", "screenshot_zero_diff"),
    _i("surfaces", "surf.drag_states", "拖曳中游標、幽靈影像與插入指示零差異",
       "拖曳門檻、游標、幽靈影像、插入線、放置結果與取消拖曳外觀零差異。", "screenshot_zero_diff"),
    _i("surfaces", "surf.min_size", "最小視窗尺寸下無截斷與溢位",
       "縮到最小允許尺寸時所有面板、工具列、文字與控制項不重疊、不截斷、不溢出。", "screenshot_zero_diff"),

    _i("controls", "ctl.keyboard_activation", "鍵盤啟動所有按鈕與控制項",
       "Enter、Space、Alt 助憶鍵與方向鍵都要能啟動對應控制項並呈現相同狀態。"),
    _i("controls", "ctl.button_six_states", "按鈕六態與預設鈕一致",
       "正常、懸停、按下、禁用、焦點、勾選六態以及預設鈕、危險鈕、分裂鈕外觀一致。", "screenshot_zero_diff"),
    _i("controls", "ctl.double_right_middle", "雙擊、右鍵與中鍵行為一致",
       "雙擊、右鍵、中鍵、Ctrl+點擊與 Shift+點擊的結果和原版一致且不誤觸。"),
    _i("controls", "ctl.combo_dropdown", "下拉展開、搜尋與鍵盤選擇一致",
       "下拉展開、輸入搜尋、上下鍵選取、Home/End、Esc 關閉與溢位捲動一致。"),
    _i("controls", "ctl.numeric_spinner", "數字框增減、範圍與格式一致",
       "上下箭頭、滾輪、上下鍵、負值、小數、上下限、空值與非法輸入行為一致。"),
    _i("controls", "ctl.radio_checkbox", "單選、核取與三態切換一致",
       "單選群組互斥、核取與三態、Space 切換、初始選取與禁用狀態一致。"),
    _i("controls", "ctl.list_table_tree", "清單、表格與樹狀操作一致",
       "排序、欄寬、展開收合、多選、鍵盤巡覽、Home/End、PageUp/Down 與捲動一致。"),
    _i("controls", "ctl.tabs_pages", "頁籤切換與狀態保持一致",
       "點擊、Ctrl+Tab、方向鍵切換、關閉頁籤、隱藏頁與各頁內容狀態保持和原版一致。"),
    _i("controls", "ctl.text_editing", "文字欄位編輯與剪貼簿一致",
       "全選、選取、剪下、複製、貼上、復原、重做、最大長度、唯讀與焦點行為一致。"),
    _i("controls", "ctl.ime_composition", "繁體中文輸入法組字與提交一致",
       "注音／倉頡等輸入法組字、候選、提交、取消、換行與游標位置不亂碼、不遺失。"),
    _i("controls", "ctl.scrollbars", "捲軸操作與自動隱藏顯示一致",
       "拖曳、頁步、箭頭、鍵盤、滾輪、自動隱藏與內容捲動位置和原版一致。", "screenshot_zero_diff"),
    _i("controls", "ctl.menu_keyboard", "選單列鍵盤導覽完整一致",
       "Alt、方向鍵、Enter、Esc、助憶鍵與子選單開合順序和原版一致。"),
    _i("controls", "ctl.accelerator_conflicts", "加速鍵與系統快捷鍵不衝突",
       "所有加速鍵清單無重複、不被系統或其他控制項攔截、作用時機和原版一致。"),

    _i("style", "sty.button_variants", "各類按鈕變體外觀一致",
       "預設鈕、危險鈕、工具列鈕、圖示鈕、文字鈕、分裂鈕與開關鈕外觀逐像素一致。", "screenshot_zero_diff"),
    _i("style", "sty.input_variants", "各類輸入控制項外觀一致",
       "輸入框、下拉、微調、搜尋框、唯讀、錯誤與焦點外框的邊框、填色、內距一致。", "screenshot_zero_diff"),
    _i("style", "sty.list_tree_style", "清單與樹狀控制項樣式一致",
       "列高、交替底色、選取、展開箭頭、虛線、欄分隔線與捲軸外觀一致。", "screenshot_zero_diff"),
    _i("style", "sty.tabs_menu_style", "頁籤與選單樣式一致",
       "頁籤、選單、右鍵選單、分隔線、助憶鍵底線、勾選記號與圖示欄位一致。", "screenshot_zero_diff"),
    _i("style", "sty.tooltip_popup_style", "工具提示與彈窗樣式一致",
       "工具提示與彈窗背景、邊框、圓角、陰影、透明度與內距逐像素一致。", "screenshot_zero_diff"),
    _i("style", "sty.icon_alignment", "圖示對齊、縮放與狀態色調一致",
       "圖示像素對齊、縮放插值、禁用灰階、選取色調與清晰度和原版一致。", "screenshot_zero_diff"),
    _i("style", "sty.text_metrics", "文字度量與換行省略一致",
       "字距、行距、基線、垂直置中、省略號、換行與不同長度文字不偏移。", "screenshot_zero_diff"),
    _i("style", "sty.focus_ring", "焦點框粗細與顏色一致",
       "焦點框粗細、顏色、內外距、虛線樣式與對比和原版一致。", "screenshot_zero_diff"),
    _i("style", "sty.disabled_opacity", "禁用與唯讀外觀一致",
       "禁用文字、圖示、控制項、唯讀欄位與不可用選單項的外觀和原版一致。", "screenshot_zero_diff"),
    _i("style", "sty.high_dpi_raster", "高 DPI 與非整數縮放渲染一致",
       "100% 到 225% 縮放時文字清晰、圖示不模糊、邊框不鋸齒、位置不漂移。", "screenshot_zero_diff"),

    _i("offset", "off.text_baseline", "文字基線與行高零偏移",
       "所有文字的第一行基線、行高、垂直置中與多行間距和原版完全相同。"),
    _i("offset", "off.icon_text_gap", "圖文間距與內距零偏移",
       "圖示與文字間距、按鈕內距、控制項間距、群組框內距與原版完全相同。"),
    _i("offset", "off.local_shift", "局部元素位移為零",
       "分區塊、分控制項偵測位移，任一元素 dx/dy 非零或殘留差異都必須抓到並列出。"),
    _i("offset", "off.dialog_anchor", "彈窗與提示相對錨點零偏移",
       "下拉、右鍵選單、工具提示相對錨點與螢幕邊界翻轉後的座標和原版一致。"),
    _i("offset", "off.scroll_offset", "捲動位置與列高零漂移",
       "捲動後首列位置、列高、選取列、捲軸位置與內容裁切和原版一致。"),
    _i("offset", "off.fractional_dpi", "非整數 DPI 縮放零偏移",
       "125%、150%、175%、225% 縮放的比例、控制項位置、字型與圖示零累積漂移。"),
    _i("offset", "off.multi_monitor", "多螢幕與負座標擺放一致",
       "主副螢幕不同縮放、負座標、跨螢幕與還原位置和原版一致。"),
    _i("offset", "off.hover_focus_shift", "互動狀態不造成佈局位移",
       "懸停、焦點、按下、勾選與拖曳時控制項位置與尺寸不移動、不抖動。"),
    _i("offset", "off.resize_clamp", "縮放與最大最小尺寸零錯位",
       "拖曳邊框、最小/最大尺寸、最大化還原與分割器拖曳不造成錯位或溢位。"),
    _i("offset", "off.subpixel_render", "次像素與抗鋸齒渲染一致",
       "次像素位移、抗鋸齒、ClearType 與縮放插值造成的差異必須為零或如原版完全相同。"),

    _i("a11y_i18n", "acc.uia_patterns", "UIA Pattern 與原版完整一致",
       "每個節點支援的 Invoke、Value、Toggle、Selection、ExpandCollapse、RangeValue 等 Pattern 一致。", "uia_structural"),
    _i("a11y_i18n", "acc.uia_states", "UIA 狀態即時同步",
       "Enabled、Focusable、Focus、Offscreen、Expanded、Selected 與核取狀態變更後即時反映。", "uia_structural"),
    _i("a11y_i18n", "acc.access_keys", "助憶鍵與 AccessKey 完整且不衝突",
       "每個控制項的 AccessKey、助憶鍵標示與快捷鍵文字和原版一致且無重複衝突。"),
    _i("a11y_i18n", "acc.screen_reader_flow", "讀屏順序與公告完整",
       "讀屏焦點順序、名稱、描述、說明文字、狀態變更與錯誤公告都完整可理解。"),
    _i("a11y_i18n", "acc.focus_trap_return", "焦點不逃脫且關閉後歸還",
       "模態焦點不逃到背景，Esc 關閉後回到觸發控制項，非模態不誤限制。"),
    _i("a11y_i18n", "acc.high_contrast_os", "系統高對比與減少動畫一致",
       "Windows 高對比與減少動畫設定下外觀、可用性與行為和原版一致。", "screenshot_zero_diff", True),
    _i("a11y_i18n", "i18n.truncation", "繁體中文長字串不截斷不重疊",
       "所有介面與對話框在最小尺寸與所有 DPI 下，繁中長字串不截斷、不重疊、不溢出。"),
    _i("a11y_i18n", "i18n.number_date", "數字、座標與日期在地化一致",
       "數字格式、小數分隔符、角度單位、座標精度與日期時間和原版繁中一致。"),
    _i("a11y_i18n", "i18n.mnemonics", "翻譯後助憶鍵不衝突不漏譯",
       "繁中翻譯的助憶鍵、底線位置、AccessKey 與提示快捷鍵不衝突且無漏譯。"),
    _i("a11y_i18n", "i18n.unicode_encoding", "Unicode 與編碼不亂碼",
       "路徑、剪貼簿、檔名、輸入文字與檔案內容在繁中與 Unicode 下不亂碼、不遺失。"),

    _i("functions", "fn.startup_args", "啟動參數與首次啟動一致",
       "命令列參數、直接開檔、唯讀、多實例、首次啟動設定與錯誤參數行為和原版一致。"),
    _i("functions", "fn.file_assoc_drop", "檔案關聯與拖放開啟一致",
       "檔案關聯雙擊、拖放到視窗、多檔拖放與拖放非法檔案提示和原版一致。"),
    _i("functions", "fn.multi_document", "多文件切換與狀態隔離一致",
       "多文件切換、各自復原歷史、關閉提示、焦點與設定作用範圍和原版一致。"),
    _i("functions", "fn.command_cancel_reentrant", "指令取消與重入保護一致",
       "指令中 Esc 取消、快速重複執行、巢狀提示與取消後文件狀態和原版一致。"),
    _i("functions", "fn.undo_grouping", "復原重做分組與狀態一致",
       "單步、群組復原、取消後復原、重做與復原堆疊上限和原版一致。"),
    _i("functions", "fn.clipboard_formats", "剪貼簿格式往返一致",
       "文字、影像、檔案清單與自訂格式的複製貼上往返內容和原版一致。"),
    _i("functions", "fn.workspace_persist", "工具模式與面板配置重啟保留",
       "面板停靠、浮動、收合、工具模式、工作空間與最近檔案重啟後和原版一致。"),
    _i("functions", "fn.zoom_pan_precision", "縮放平移與座標精度一致",
       "縮放、平移、視埠重繪、十字游標與座標顯示精度和原版一致。"),
    _i("functions", "fn.print_export_output", "列印與匯出預覽結果一致",
       "列印預覽、輸出內容、頁面範圍、比例與匯出檔案內容和原版一致。"),
    _i("functions", "fn.status_feedback", "進度、狀態與錯誤回報一致",
       "長時間操作進度、狀態列訊息、完成通知與錯誤回報時機和內容和原版一致。"),
    _i("functions", "fn.no_side_effect", "失敗與取消操作無副作用",
       "驗證失敗、取消、唯讀操作不修改文件、設定、最近檔案或 UI 狀態。"),
    _i("functions", "fn.doc_matrix", "代表性文件矩陣行為一致",
       "空文件、小檔、大檔、複雜檔案、異常檔案與多文件矩陣的開啟、操作與儲存一致。"),

    _i("dialogs", "dlg.initial_focus", "初始焦點、預設鈕與選取一致",
       "每個對話框開啟時的初始焦點、預設鈕、預設選取與捲動位置和原版一致。"),
    _i("dialogs", "dlg.tab_order", "Tab 與 Shift+Tab 順序一致",
       "每個對話框的 Tab 與 Shift+Tab 順序、群組跳躍、不可聚焦控制項跳過和原版一致。"),
    _i("dialogs", "dlg.owner_center", "相對擁有者置中與螢幕擺放一致",
       "對話框開啟位置、擁有者置中、多螢幕擺放與記憶位置和原版一致。", "screenshot_zero_diff"),
    _i("dialogs", "dlg.close_paths", "所有關閉方式行為一致",
       "Esc、X、Alt+F4、雙擊標題列、系統選單關閉與取消鈕結果一致且不誤存。"),
    _i("dialogs", "dlg.enter_default", "Enter 預設鈕行為一致",
       "焦點在輸入框、按鈕、清單或核取方塊時按 Enter 的行為和原版一致。"),
    _i("dialogs", "dlg.control_states", "對話框控制項狀態即時正確",
       "控制項啟用、禁用、唯讀、勾選與可見狀態隨輸入即時更新且和原版一致。"),
    _i("dialogs", "dlg.message_boxes", "錯誤、警告與確認對話框一致",
       "圖示、標題、文字、按鈕順序、預設鈕、Esc 與關閉結果和原版一致。", "screenshot_zero_diff"),
    _i("dialogs", "dlg.progress_cancel", "進度與取消對話框一致",
       "進度條、百分比、取消鈕、關閉行為、完成與失敗顯示和原版一致。", "screenshot_zero_diff"),
    _i("dialogs", "dlg.nested_modal", "巢狀對話框模態與順序一致",
       "巢狀對話框模態阻擋、焦點限制與關閉順序和原版一致，不互相覆蓋或卡住。"),
    _i("dialogs", "dlg.native_dialogs", "系統檔案、色彩與字型對話框一致",
       "系統對話框的篩選、初始目錄、覆寫確認、色彩與字型選擇結果和原版一致。", "screenshot_zero_diff"),
    _i("dialogs", "dlg.reopen_no_leak", "重複開關不洩漏不殘留",
       "對話框反覆開啟關閉不洩漏資源、不殘留控制項、焦點與設定值保持一致。"),

    _i("files", "io.save_as_roundtrip", "另存新檔、覆寫與備份一致",
       "另存新檔路徑、覆寫確認、備份檔、副檔名自動補全與再開內容和原版一致。"),
    _i("files", "io.atomic_write", "寫入失敗不破壞原檔",
       "寫入中斷、磁碟滿、權限不足時原檔完整、暫存檔清理與錯誤訊息和原版一致。"),
    _i("files", "io.encoding_bom", "編碼、BOM 與換行一致",
       "文字、CSV、DXF 等文字的編碼、BOM、換行與 Unicode 檔名處理和原版一致。"),
    _i("files", "io.large_file", "大型檔案載入儲存與進度一致",
       "大型檔案開啟、儲存、進度、取消、逾時、記憶體與不凍結 UI 和原版一致。"),
    _i("files", "io.readonly_locked", "唯讀、鎖定與網路共享檔案一致",
       "唯讀、被其他程序鎖定、網路共享與離線檔案提示和處理和原版一致。"),
    _i("files", "io.format_export_matrix", "所有格式匯出再匯入一致",
       "所有支援格式的匯出選項、預設值與再匯入結果和原版一致。"),
    _i("files", "io.path_edges", "路徑邊界案例一致",
       "空白、超長、Unicode、相對路徑、網路路徑與非法字元都正確處理且訊息一致。"),
    _i("files", "io.clipboard_files", "剪貼簿檔案清單與路徑一致",
       "複製檔案路徑、檔案清單、貼上到輸入框或視窗的行為和原版一致。"),

    _i("errors", "err.invalid_numeric", "數值格式與範圍錯誤一致",
       "上下限、小數、負值、溢出、空白與非數字輸入的錯誤訊息、焦點與修正流程一致。"),
    _i("errors", "err.invalid_combo", "下拉非法輸入與空值處理一致",
       "下拉非法值、空值、貼上非法文字與預設回復行為和原版一致。"),
    _i("errors", "err.timeout_hang", "長操作可取消不凍結",
       "長操作有進度、可取消、UI 不凍結、取消後狀態一致且不留下半套變更。"),
    _i("errors", "err.disk_quota", "磁碟滿與配額錯誤一致",
       "磁碟滿、配額不足、路徑不可寫時顯示正確錯誤且不覆寫或破壞資料。"),
    _i("errors", "err.permission", "權限不足與提升權限提示一致",
       "權限不足、受保護目錄與需要管理員權限時提示和行為和原版一致。"),
    _i("errors", "err.corrupt_config", "損壞設定檔安全回退",
       "損壞或舊版設定檔自動修復、回退預設值、提示與保留備份和原版一致。"),
    _i("errors", "err.resource_pressure", "資源壓力下不崩潰",
       "大量控制項、檔案、記憶體與執行緒壓力下不崩潰、不洩漏並維持可用。"),
    _i("errors", "err.concurrent_instance", "多實例與檔案鎖定衝突一致",
       "同時開啟多實例、同一檔案鎖定與衝突提示和處理和原版一致。"),
    _i("errors", "err.rapid_hotkeys", "快速連按與熱鍵重入安全",
       "快速連按快捷鍵、連點、雙擊與重複切換不重入、不重複套用、不崩潰。"),
    _i("errors", "err.recovery_state", "失敗後狀態可完整復原",
       "取消、錯誤、關閉後文件、設定、UI 與焦點都回到一致且可繼續操作狀態。"),
    _i("errors", "err.error_copy_log", "錯誤可複製且日誌完整",
       "錯誤訊息可選取複製，日誌含版本、操作與診斷資訊且不洩漏密碼或敏感資料。"),

    _i("quality", "qa.clean_vm", "乾淨環境可獨立啟動",
       "在沒有開發工具與原始碼目錄的乾淨環境可啟動全部主要功能。", "test_pass"),
    _i("quality", "qa.installer_lifecycle", "安裝、升級、修復與移除一致",
       "全新安裝、升級、修復、解除安裝與殘留清理和專案要求一致，版本號正確。", "test_pass"),
    _i("quality", "qa.version_metadata", "版本與中繼資料一致",
       "檔名、版本資源、圖示、簽章、關於視窗與更新資訊一致且和專案要求相符。", "test_pass"),
    _i("quality", "qa.offline_reproducible", "離線可重現建置",
       "鎖檔完整、離線建置成功、產物雜湊可追溯且無隱藏網路依賴。", "test_pass"),
    _i("quality", "qa.tests_no_skip", "測試 0 failed、0 ignored/skipped",
       "所有測試真的執行且有通過計數，禁止 ignored、skipped、濾除或刪弱測試。", "test_pass"),
    _i("quality", "qa.static_analysis", "靜態檢查與分層全部通過",
       "專案要求的 lint、format、型別、分層、資產歸屬與目標平台建置全部通過。", "test_pass"),
    _i("quality", "qa.no_stub_fake", "無 placeholder 與假成功",
       "非測試程式碼無 todo/unimplemented/空殼，無假成功，unsafe 僅在允許模組且有 SAFETY 註解。", "test_pass"),
    _i("quality", "qa.protected_files", "受保護檔案未遭更動",
       "受保護流程與使用者既有修改未被更動，變更檔案清單符合本次需求。", "test_pass"),
    _i("quality", "qa.clean_delivery", "交付前無殘留",
       "關閉測試程序、移除暫存腳本與截圖、不遺留偵錯埠或背景程序。", "test_pass"),
    _i("quality", "qa.crash_logs", "當機傾印與日誌正確",
       "當機傾印路徑、日誌輪替、敏感資訊遮罩與清理行為符合專案要求。", "test_pass"),
    _i("quality", "qa.release_compat", "相容性與系統需求一致",
       "支援的 OS 版本、DPI、語系、硬體需求與已知限制和專案文件一致。", "test_pass"),

    _i("evidence", "ev.item_bound", "證據明確綁定項目 ID",
       "每筆證據都必須有 item_id 且與該必測項 ID 相同，不得共用或錯掛。"),
    _i("evidence", "ev.unique_per_item", "每項證據不得跨項重複使用",
       "同一截圖組、報告、測試 log 或檔案不得同時作為多個必測項的唯一證據。"),
    _i("evidence", "ev.source_hash_chain", "證據與來源快照雜湊互相綁定",
       "差異報告內的來源路徑與 SHA-256 可重新計算且一致，原始快照存在未被替換。"),
    _i("evidence", "ev.uia_sources", "UIA 報告附雙方原始快照與雜湊",
       "UIA 結構報告必須能追溯雙方原始節點 JSON、節點數、比較配對數與完整欄位清單。"),
    _i("evidence", "ev.screenshot_metadata", "截圖附中繼資料",
       "截圖附尺寸、DPI、縮放、主题、版本、擷取方式與時間，且與截圖實際尺寸相符。"),
    _i("evidence", "ev.no_checklist_tamper", "清單規則與分母未被刪改",
       "必測項目不可刪除、降級、改規則或非法標記不適用，缺項仍留在獨立分母。"),
    _i("evidence", "ev.double_capture", "重複擷取穩定零差異",
       "參考與待測各自重複擷取兩次零差異，證明基準穩定且差異不是擷取雜訊。"),
    _i("evidence", "ev.item_fields_complete", "每項必要欄位完整",
       "每個必測項含狀態、備註、證據與不適用時的理由；失敗項有具體原因與觀察。"),
    _i("evidence", "ev.manifest_strict_numbers", "manifest 數值範圍與關係正確",
       "百分比不得超出 0 到 100、不得 NaN、通過數不得大於總數、跳過數不得被隱藏。"),
    _i("evidence", "ev.independent_recompute", "審核器可獨立重算",
       "分數、通過數、分母與證據結論都能由清單與原始檔重新計算，不依賴自報分數。"),
]

# 細節擴充後新增證據規則：screenshot_diff 嚴格核對尺寸、來源雜湊與 metrics 綁定；
# uia_diff 嚴格核對來源快照與完整欄位；test_log 解析通過／失敗／跳過數。


CATALOG_BY_ID = {x["id"]: x for x in CATALOG}
CATEGORY_IDS = [c[0] for c in CATEGORIES]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def build_template(app: str = "", reference: str = "", candidate: str = "", environment: str = "") -> dict:
    return {
        "schema": SCHEMA,
        "app": app,
        "reference": reference,
        "candidate": candidate,
        "environment": environment,
        "environment_metadata": {
            "os": "", "os_version": "", "dpi": 0, "scale": 0,
            "theme": "", "locale": "", "fonts": [], "screen": "",
            "reference_version": "", "candidate_version": "", "capture_method": "",
        },
        "inventory": {k: [] for k in INVENTORY_KEYS},
        "created_utc": now_utc(),
        "instructions": (
            "Keep every canonical id and fill environment_metadata + inventory. Do not delete hard items. "
            "A pass needs valid evidence matching its evidence_rule with item_id bound to the item; "
            "screenshot_zero_diff pixels are re-checked; uia reports must bind source snapshots; "
            "test logs must show passes with zero failures/skips; evidence must be unique per item; "
            "compilation/command execution never counts as parity."
        ),
        "items": [dict(x) for x in CATALOG],
    }


def _check_file_entry(ev: dict, label: str) -> list[str]:
    errs = []
    p = ev.get("path")
    if not isinstance(p, str) or not p.strip():
        return [f"{label}: missing path"]
    path = Path(p)
    if not path.is_file():
        return [f"{label}: file missing: {p}"]
    if path.stat().st_size <= 0:
        errs.append(f"{label}: file empty: {p}")
    sha = ev.get("sha256")
    if not isinstance(sha, str) or len(sha) != 64:
        errs.append(f"{label}: missing/invalid sha256 for {p}")
    elif sha.lower() != sha256_file(path):
        errs.append(f"{label}: sha256 mismatch for {p}")
    return errs


def parse_test_log_text(text: str) -> dict:
    """Parse common test runner summaries (cargo/rustc, pytest, TAP, jest).

    Sums every summary block so multi-binary logs are handled. Detects explicit
    failure and no-test markers. Returns counts plus whether any summary matched.
    """
    def total(pattern: str) -> int:
        return sum(int(m.group(1)) for m in re.finditer(pattern, text, re.IGNORECASE))

    counts = {
        "passed": total(r"(\d+)\s+passed\b") + total(r"#\s*pass\s+(\d+)\b") + total(r"\bpass\s*:\s*(\d+)\b"),
        "failed": total(r"(\d+)\s+failed\b") + total(r"#\s*fail\s+(\d+)\b") + total(r"\bfail\s*:\s*(\d+)\b"),
        "ignored": total(r"(\d+)\s+ignored\b") + total(r"#\s*ignored\s+(\d+)\b"),
        "skipped": total(r"(\d+)\s+skipped\b") + total(r"#\s*skip\s+(\d+)\b"),
    }
    found = counts["passed"] > 0 or counts["failed"] > 0 or counts["ignored"] > 0 or counts["skipped"] > 0
    markers = []
    for pat, label in (
        (r"test result:\s*failed", "test result FAILED"),
        (r"\[\s*failed\s*\]", "FAILED test entry"),
        (r"\bpanicked at\b", "panic in test output"),
        (r"\bno tests ran\b", "no tests ran"),
        (r"\b0\s+tests?\b", "zero tests"),
    ):
        if re.search(pat, text, re.IGNORECASE):
            markers.append(label)
    return {"counts": counts, "summary_found": found, "failure_markers": markers}


def _verify_metrics_for_screenshot(m: dict, ev: dict, idx: int, ref_size: tuple[int, int]) -> list[str]:
    errs: list[str] = []
    w, h = ref_size
    if m.get("changed") != 0:
        errs.append(f"evidence[{idx}]: metrics changed={m.get('changed')} (must be 0)")
    if m.get("status") != "MATCH":
        errs.append(f"evidence[{idx}]: metrics status={m.get('status')!r} (must be 'MATCH')")
    pixels = m.get("pixels")
    if not isinstance(pixels, (int, float)) or pixels <= 0:
        errs.append(f"evidence[{idx}]: metrics missing positive pixels")
    elif int(pixels) != w * h:
        errs.append(f"evidence[{idx}]: metrics pixels={pixels} != image pixels={w * h}")
    percent = m.get("percent")
    if percent is not None and (not isinstance(percent, (int, float)) or abs(float(percent)) > 1e-9):
        errs.append(f"evidence[{idx}]: metrics percent={percent} (must be 0)")
    if m.get("reference") != ev.get("reference_sha256"):
        errs.append(f"evidence[{idx}]: metrics reference hash does not match reference_png sha256")
    if m.get("candidate") != ev.get("candidate_sha256"):
        errs.append(f"evidence[{idx}]: metrics candidate hash does not match candidate_png sha256")
    area = m.get("area")
    if area is not None and area != [0, 0, w, h]:
        errs.append(f"evidence[{idx}]: metrics area={area} is not the full image [0,0,{w},{h}]")
    if m.get("bounds_xywh") is not None:
        errs.append(f"evidence[{idx}]: metrics bounds_xywh is not null despite zero diff")
    peak = m.get("peak_rgba")
    if isinstance(peak, list) and any(isinstance(v, (int, float)) and v != 0 for v in peak):
        errs.append(f"evidence[{idx}]: metrics peak_rgba is nonzero despite zero diff")
    return errs


def _verify_uia_report(r: dict, ev: dict, idx: int) -> list[str]:
    errs: list[str] = []
    if r.get("passed") is not True:
        errs.append(f"evidence[{idx}]: uia report passed != true")
    for k in ("missing", "extra", "mismatches"):
        v = r.get(k)
        if not isinstance(v, list):
            errs.append(f"evidence[{idx}]: uia report {k} must be a list")
        elif v:
            errs.append(f"evidence[{idx}]: uia report {k} not empty")
    for k in ("missing_count", "extra_count", "mismatches_count"):
        if k in r and r.get(k) != 0:
            errs.append(f"evidence[{idx}]: uia report {k}={r.get(k)} (must be 0)")
    ref_n, dut_n, pairs = r.get("ref_nodes"), r.get("dut_nodes"), r.get("compared_pairs")
    if not ref_n or not dut_n:
        errs.append(f"evidence[{idx}]: uia report lacks node counts")
    elif ref_n != dut_n:
        errs.append(f"evidence[{idx}]: uia node counts differ")
    if pairs != ref_n or pairs != dut_n:
        errs.append(f"evidence[{idx}]: uia compared_pairs={pairs} must equal ref_nodes and dut_nodes")
    if "ref_declared_count" in r and r.get("ref_declared_count") != ref_n:
        errs.append(f"evidence[{idx}]: uia ref_declared_count != ref_nodes")
    if "dut_declared_count" in r and r.get("dut_declared_count") != dut_n:
        errs.append(f"evidence[{idx}]: uia dut_declared_count != dut_nodes")
    if r.get("details_truncated") is not False:
        errs.append(f"evidence[{idx}]: uia report details_truncated must be false")
    if r.get("rect_tolerance") != 0:
        errs.append(f"evidence[{idx}]: uia report rect_tolerance={r.get('rect_tolerance')} must be 0 for strict parity")
    if r.get("ignore_focus") is not False:
        errs.append(f"evidence[{idx}]: uia report ignore_focus must be false")
    fields = r.get("fields_compared")
    if not isinstance(fields, list):
        errs.append(f"evidence[{idx}]: uia report lacks fields_compared")
    else:
        missing_fields = [f for f in UIA_REQUIRED_FIELDS if f not in fields]
        if missing_fields:
            errs.append(f"evidence[{idx}]: uia report fields_compared missing {missing_fields}")
    # Bind report to both original snapshots and re-check their hashes and node counts.
    for side in ("ref", "dut"):
        src, sha = r.get(f"{side}_source"), r.get(f"{side}_sha256")
        if not isinstance(src, str) or not src.strip():
            errs.append(f"evidence[{idx}]: uia report lacks {side}_source")
            continue
        if not isinstance(sha, str) or len(sha) != 64:
            errs.append(f"evidence[{idx}]: uia report lacks valid {side}_sha256")
            continue
        sp = Path(src)
        if not sp.is_file():
            errs.append(f"evidence[{idx}]: uia {side}_source missing: {src}")
            continue
        if sha256_file(sp).lower() != sha.lower():
            errs.append(f"evidence[{idx}]: uia {side}_source sha256 mismatch for {src}")
        try:
            snap = json.loads(sp.read_text(encoding="utf-8"))
            nodes = snap.get("nodes") if isinstance(snap, dict) else None
            if not isinstance(nodes, list) or not nodes:
                errs.append(f"evidence[{idx}]: uia {side}_source has no nodes array")
            else:
                expected = ref_n if side == "ref" else dut_n
                if len(nodes) != expected:
                    errs.append(f"evidence[{idx}]: uia {side}_source has {len(nodes)} nodes but report says {expected}")
                required = set(UIA_REQUIRED_FIELDS)
                for ni, node in enumerate(nodes):
                    if not isinstance(node, dict):
                        errs.append(f"evidence[{idx}]: uia {side}_source node[{ni}] is not an object")
                        break
                    miss = sorted(required - set(node.keys()))
                    if miss:
                        errs.append(f"evidence[{idx}]: uia {side}_source node[{ni}] missing fields {miss}")
                        break
        except Exception as e:
            errs.append(f"evidence[{idx}]: uia {side}_source unreadable: {e}")
    return errs


def verify_evidence_entry(ev: object, idx: int, item_id: str | None = None) -> tuple[str, list[str]]:
    """Return (kind, errors). Unknown kinds are invalid; all file hashes are checked."""
    if not isinstance(ev, dict):
        return ("?", [f"evidence[{idx}]: not an object"])
    kind = ev.get("kind")
    errs: list[str] = []
    if item_id is not None and ev.get("item_id") != item_id:
        errs.append(f"evidence[{idx}]: item_id={ev.get('item_id')!r} must equal item {item_id!r}")
    if kind in FILE_KINDS:
        errs.extend(_check_file_entry(ev, f"evidence[{idx}]({kind})"))
        if kind == "test_log":
            if ev.get("exit_code") != 0:
                errs.append(f"evidence[{idx}]: test_log requires exit_code 0")
            if not errs:
                try:
                    text = Path(ev["path"]).read_text(encoding="utf-8", errors="replace")
                    parsed = parse_test_log_text(text)
                    summary = ev.get("summary")
                    counts = parsed["counts"]
                    if parsed["failure_markers"]:
                        errs.append(f"evidence[{idx}]: test_log has failure markers: {parsed['failure_markers']}")
                    if summary is not None:
                        if not isinstance(summary, dict):
                            errs.append(f"evidence[{idx}]: test_log summary must be an object")
                        else:
                            for key in ("passed", "failed", "skipped", "ignored"):
                                v = summary.get(key, 0)
                                if not isinstance(v, int) or v < 0:
                                    errs.append(f"evidence[{idx}]: test_log summary.{key} invalid")
                            sp, sf = summary.get("passed", 0), summary.get("failed", 0)
                            ss, si = summary.get("skipped", 0), summary.get("ignored", 0)
                            if sp <= 0:
                                errs.append(f"evidence[{idx}]: test_log summary passed={sp} (must be > 0)")
                            if sf != 0:
                                errs.append(f"evidence[{idx}]: test_log summary failed={sf} (must be 0)")
                            if ss != 0 or si != 0:
                                errs.append(f"evidence[{idx}]: test_log summary skipped={ss} ignored={si} (must be 0)")
                            if parsed["summary_found"]:
                                cmp = {"passed": sp, "failed": sf, "ignored": si, "skipped": ss}
                                for key, val in cmp.items():
                                    if counts[key] != val:
                                        errs.append(f"evidence[{idx}]: test_log {key} count {counts[key]} != summary {val}")
                    if not parsed["summary_found"] and summary is None:
                        errs.append(f"evidence[{idx}]: test_log has no parseable pass/fail counts and no summary")
                    if parsed["summary_found"]:
                        if counts["passed"] <= 0:
                            errs.append(f"evidence[{idx}]: test_log shows {counts['passed']} passed (must be > 0)")
                        if counts["failed"] != 0:
                            errs.append(f"evidence[{idx}]: test_log shows {counts['failed']} failed")
                        if counts["ignored"] != 0 or counts["skipped"] != 0:
                            errs.append(f"evidence[{idx}]: test_log shows ignored={counts['ignored']} skipped={counts['skipped']} (must be 0)")
                except Exception as e:
                    errs.append(f"evidence[{idx}]: test_log unreadable: {e}")
    elif kind == "screenshot_diff":
        for key, sha_key in (("reference_png", "reference_sha256"), ("candidate_png", "candidate_sha256"), ("metrics", "metrics_sha256")):
            sub = {"path": ev.get(key), "sha256": ev.get(sha_key)}
            errs.extend(_check_file_entry(sub, f"evidence[{idx}].{key}"))
        if not errs:
            try:
                ref = Image.open(ev["reference_png"])
                cand = Image.open(ev["candidate_png"])
                if ref.format != "PNG" or cand.format != "PNG":
                    errs.append(f"evidence[{idx}]: screenshots must be PNG")
                if ref.width <= 0 or ref.height <= 0:
                    errs.append(f"evidence[{idx}]: screenshot has invalid size")
                ref_rgba, cand_rgba = ref.convert("RGBA"), cand.convert("RGBA")
                if ref_rgba.size != cand_rgba.size:
                    errs.append(f"evidence[{idx}]: screenshot size mismatch {ref_rgba.size} vs {cand_rgba.size}")
                elif any(band.getbbox() is not None for band in ImageChops.difference(ref_rgba, cand_rgba).split()):
                    errs.append(f"evidence[{idx}]: screenshots are not pixel-identical")
                else:
                    m = json.loads(Path(ev["metrics"]).read_text(encoding="utf-8"))
                    if not isinstance(m, dict):
                        errs.append(f"evidence[{idx}]: metrics root is not an object")
                    else:
                        errs.extend(_verify_metrics_for_screenshot(m, ev, idx, ref_rgba.size))
            except Exception as e:
                errs.append(f"evidence[{idx}]: screenshot verify failed: {e}")
    elif kind == "uia_diff":
        errs.extend(_check_file_entry({"path": ev.get("report"), "sha256": ev.get("report_sha256")}, f"evidence[{idx}].report"))
        if not errs:
            try:
                r = json.loads(Path(ev["report"]).read_text(encoding="utf-8"))
                if not isinstance(r, dict):
                    errs.append(f"evidence[{idx}]: uia report root is not an object")
                else:
                    errs.extend(_verify_uia_report(r, ev, idx))
            except Exception as e:
                errs.append(f"evidence[{idx}]: uia report unreadable: {e}")
    else:
        errs.append(f"evidence[{idx}]: unsupported kind {kind!r}")
    return (str(kind), errs)


def evidence_binding_key(ev: object) -> tuple | None:
    """Stable identity of an evidence record for cross-item reuse detection."""
    if not isinstance(ev, dict):
        return None
    kind = ev.get("kind")
    if kind == "screenshot_diff":
        return ("screenshot_diff", ev.get("reference_sha256"), ev.get("candidate_sha256"))
    if kind == "uia_diff":
        return ("uia_diff", ev.get("report_sha256"))
    if kind in FILE_KINDS:
        return (kind, ev.get("sha256"))
    return None


def validate_environment(meta: object) -> list[str]:
    errs: list[str] = []
    if not isinstance(meta, dict):
        return ["environment_metadata must be an object with OS/DPI/locale/font/version fields"]
    for key in ENV_REQUIRED_STRINGS:
        v = meta.get(key)
        if not isinstance(v, str) or not v.strip():
            errs.append(f"environment_metadata.{key} is missing/empty")
    fonts = meta.get("fonts")
    if not isinstance(fonts, list) or not fonts or not all(isinstance(f, str) and f.strip() for f in fonts):
        errs.append("environment_metadata.fonts must be a non-empty list of font names")
    dpi, scale = meta.get("dpi"), meta.get("scale")
    if not isinstance(dpi, (int, float)) or isinstance(dpi, bool) or not (48 <= float(dpi) <= 768):
        errs.append(f"environment_metadata.dpi={dpi!r} must be a number in 48..768")
    if not isinstance(scale, (int, float)) or isinstance(scale, bool) or not (0 < float(scale) <= 8):
        errs.append(f"environment_metadata.scale={scale!r} must be a number in (0, 8]")
    if isinstance(dpi, (int, float)) and isinstance(scale, (int, float)) and not isinstance(dpi, bool) and not isinstance(scale, bool) and dpi and scale:
        expected = 96.0 * float(scale)
        if abs(float(dpi) - expected) > max(1.0, expected * 0.02):
            errs.append(f"environment_metadata dpi={dpi} and scale={scale} are inconsistent (expected dpi~{expected:.1f})")
    return errs


def validate_inventory(inv: object) -> tuple[list[str], dict]:
    errs: list[str] = []
    stats: dict = {"counts": {}, "equal": {}}
    if not isinstance(inv, dict):
        return (["inventory must be an object listing reference/candidate surfaces, controls, dialogs, shortcuts, assets and commands"], stats)
    for label, ref_key, cand_key in INVENTORY_PAIRS:
        vals = {}
        for key in (ref_key, cand_key):
            arr = inv.get(key)
            if not isinstance(arr, list):
                errs.append(f"inventory.{key} must be a list")
                vals[key] = None
                continue
            if not arr:
                errs.append(f"inventory.{key} is empty (must list every item, no sampling)")
            clean = []
            for idx, e in enumerate(arr):
                if not isinstance(e, str) or not e.strip():
                    errs.append(f"inventory.{key}[{idx}] must be a non-empty string")
                else:
                    clean.append(e.strip())
            dups = sorted({x for x in clean if clean.count(x) > 1})
            if dups:
                errs.append(f"inventory.{key} has duplicates: {dups[:8]}")
            vals[key] = set(clean)
            stats["counts"][key] = len(arr)
        if vals.get(ref_key) is not None and vals.get(cand_key) is not None:
            only_ref = sorted(vals[ref_key] - vals[cand_key])
            only_cand = sorted(vals[cand_key] - vals[ref_key])
            stats["equal"][label] = not only_ref and not only_cand
            if only_ref:
                errs.append(f"inventory {label} missing in candidate ({len(only_ref)}): {only_ref[:8]}")
            if only_cand:
                errs.append(f"inventory {label} extra in candidate ({len(only_cand)}): {only_cand[:8]}")
    return (errs, stats)


def _manifest_findings(manifest_path: Path) -> tuple[list[dict], list[str]]:
    findings: list[dict] = []
    errors: list[str] = []

    def add(code, severity, detail):
        findings.append({"code": code, "severity": severity, "detail": detail})

    if not manifest_path.is_file():
        return ([], [f"manifest not found: {manifest_path}"])
    def reject_constant(token):
        raise ValueError(f"non-finite JSON number: {token}")

    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"), parse_constant=reject_constant)
    except Exception as e:
        return ([], [f"manifest unreadable: {e}"])
    if not isinstance(raw, dict):
        return ([], ["manifest root is not an object"])
    sc = raw.get("parity_scorecard", {}) or {}
    gate = sc.get("zero_deviation_evidence_gate", raw.get("zero_deviation_evidence_gate", {})) or {}
    lb = raw.get("live_baseline", {}) or {}
    micro = ((sc.get("granular_audit", {}) or {}).get("ui_micro_interaction_states_audit", {})) or {}

    cert = gate.get("strict_100pct_parity_certified")
    if cert is False:
        add("strict_certified_false", "info", "manifest itself reports strict_100pct_parity_certified=false")
    if cert is True:
        false_subs = [k for k, v in gate.items() if k.endswith("_passed") and v is False]
        if false_subs:
            add("certified_with_failed_subgate", "high", f"certified=true while subgates false: {false_subs}")

    cmd_t = sc.get("commands_tested")
    cmd_p = sc.get("commands_passed")
    cmd_u = sc.get("commands_unimplemented")
    ui_zero = sc.get("ui_pixel_zero_diff_surfaces_pct")
    strict_ui = sc.get("strict_ui_parity_pct")
    dlg_total = sc.get("ui_dialogs")
    dlg_tested = sc.get("ui_dialogs_tested")
    dlg_ok = sc.get("ui_dialogs_converged")
    if isinstance(cmd_t, (int, float)) and cmd_t > 0 and cmd_p == cmd_t and cmd_u == 0:
        if not cert or (isinstance(ui_zero, (int, float)) and ui_zero < 100):
            add("execution_counts_as_ui", "high",
                f"commands_passed==commands_tested=={cmd_t} but strict parity not certified / UI zero-diff={ui_zero}%")
    if isinstance(dlg_tested, (int, float)) and isinstance(dlg_total, (int, float)) and dlg_tested > dlg_total:
        add("dialog_tested_exceeds_total", "high", f"dialogs tested {dlg_tested} > total {dlg_total}")
    if isinstance(dlg_ok, (int, float)) and isinstance(dlg_tested, (int, float)) and dlg_ok > dlg_tested:
        add("dialog_converged_exceeds_tested", "high", f"converged {dlg_ok} > tested {dlg_tested}")
    if isinstance(strict_ui, (int, float)) and isinstance(ui_zero, (int, float)) and strict_ui > ui_zero + 0.01:
        add("composite_score_inflates_ui", "high",
            f"strict_ui_parity_pct={strict_ui} exceeds actual zero-diff surfaces pct={ui_zero}; compile/icon/micro weights inflate parity")
    if raw.get("parity_status") == "FULL_LIFT_VERIFIED" and cert is not True:
        add("parity_status_overclaim", "high",
            f"parity_status=FULL_LIFT_VERIFIED while strict certification={cert}")
    if gate.get("all_commands_vs_ui_passed") is True:
        overall_micro = micro.get("overall_micro_parity_pct")
        if (isinstance(overall_micro, (int, float)) and overall_micro < 99.9) or (cert is not True):
            add("commands_vs_ui_overclaim", "high",
                f"all_commands_vs_ui_passed=true but overall_micro_parity_pct={overall_micro}, certified={cert}")
    if isinstance(cmd_p, (int, float)) and isinstance(cmd_t, (int, float)) and cmd_p > cmd_t:
        add("commands_passed_exceeds_tested", "high", f"commands_passed={cmd_p} > commands_tested={cmd_t}")
    if isinstance(cmd_p, (int, float)) and isinstance(cmd_t, (int, float)) and isinstance(cmd_u, (int, float)) and cmd_u > 0 and cmd_p == cmd_t:
        add("unimplemented_but_all_passed", "high", f"commands_unimplemented={cmd_u} while commands_passed==commands_tested=={cmd_t}")
    if cert is True:
        if isinstance(ui_zero, (int, float)) and ui_zero < 100:
            add("certified_but_ui_not_zero_diff", "high", f"strict_100pct_parity_certified=true while ui zero-diff surfaces={ui_zero}%")
        if isinstance(lb, dict) and not lb.get("skipped") and lb.get("changed_pixels") not in (None, 0):
            add("certified_but_live_baseline_diff", "high", f"certified=true while live_baseline changed_pixels={lb.get('changed_pixels')}")
    if ui_zero == 100 and isinstance(lb, dict) and not lb.get("skipped") and lb.get("changed_pixels") not in (None, 0):
        add("zero_diff_pct_contradicts_live_baseline", "high",
            f"ui zero-diff surfaces=100% while live_baseline changed_pixels={lb.get('changed_pixels')}")
    if gate.get("ui_zero_pixel_mae_passed") is True and isinstance(ui_zero, (int, float)) and ui_zero < 100:
        add("zero_pixel_gate_overclaim", "high", f"ui_zero_pixel_mae_passed=true while zero-diff surfaces={ui_zero}%")
    for k, v in list(sc.items()) + list(gate.items()):
        if isinstance(v, (int, float)) and not isinstance(v, bool) and (k.endswith("_pct") or k.endswith("percent")):
            if not (0 <= float(v) <= 100):
                add("percentage_out_of_range", "high", f"{k}={v} is outside 0..100")
        if isinstance(v, (int, float)) and not isinstance(v, bool) and k.endswith(("_tested", "_total", "_passed", "_converged", "_count", "_unimplemented")) and v < 0:
            add("negative_count", "high", f"{k}={v} is negative")
    if isinstance(ui_zero, (int, float)) and ui_zero < 100:
        add("ui_surfaces_not_zero_diff", "medium", f"ui_pixel_zero_diff_surfaces_pct={ui_zero}%")
    if isinstance(sc.get("ui_surfaces_tested_pct"), (int, float)) and sc["ui_surfaces_tested_pct"] < 100:
        add("ui_surfaces_not_fully_tested", "medium", f"ui_surfaces_tested_pct={sc['ui_surfaces_tested_pct']}%")
    if isinstance(dlg_total, (int, float)) and dlg_total > 0 and dlg_ok != dlg_total:
        add("dialogs_not_converged", "medium", f"dialogs converged {dlg_ok}/{dlg_total}")
    if isinstance(lb, dict) and not lb.get("skipped"):
        if lb.get("changed_pixels") not in (None, 0) or lb.get("loss") not in (None, 0.0):
            add("main_window_not_zero_diff", "medium",
                f"live_baseline changed_pixels={lb.get('changed_pixels')}, loss={lb.get('loss')}, mae={lb.get('mae')}")
    else:
        add("no_live_main_baseline", "medium", "live_baseline skipped or missing")
    micro_bad = {k: v for k, v in micro.items() if isinstance(v, (int, float)) and v < 100 and k != "overall_micro_parity_pct"}
    if micro_bad:
        add("micro_interactions_incomplete", "medium", f"micro states below 100%: {micro_bad}")
    if not findings:
        add("no_contradiction_detected", "info", "no high-severity contradiction detected")
    return (findings, errors)


def audit_checklist(data: object, manifest_path: Path | None = None) -> dict:
    issues: list[dict] = []
    gates: dict[str, bool] = {}

    def issue(code, severity, detail, item_id=None):
        issues.append({"code": code, "severity": severity, "detail": detail, "item_id": item_id})

    if not isinstance(data, dict):
        return {
            "schema": SCHEMA, "strict_certified": False,
            "gates": {"valid_schema": False},
            "issues": [{"code": "invalid_schema", "severity": "high", "detail": "checklist root is not an object", "item_id": None}],
            "summary": {}, "categories": {}, "manifest_audit": None,
        }
    schema_ok = data.get("schema") == SCHEMA
    if not schema_ok:
        issue("invalid_schema", "high", f"schema must be {SCHEMA!r}, got {data.get('schema')!r}")
    env_errors = validate_environment(data.get("environment_metadata"))
    for e in env_errors:
        issue("environment_invalid", "high", e)
    inventory_errors, inventory_stats = validate_inventory(data.get("inventory"))
    for e in inventory_errors:
        issue("inventory_invalid", "high", e)
    items = data.get("items")
    if not isinstance(items, list):
        issue("items_missing", "high", "items must be a list")
        items = []

    present_ids: dict[str, int] = {}
    dup_ids: list[str] = []
    normalized_items: list[dict] = []
    seen_ids: set[str] = set()
    extras: list[dict] = []
    for idx, raw in enumerate(items):
        if not isinstance(raw, dict):
            issue("item_invalid", "high", f"item[{idx}] is not an object")
            continue
        iid = raw.get("id")
        if not isinstance(iid, str) or not iid.strip():
            issue("item_missing_id", "high", f"item[{idx}] has no id")
            continue
        present_ids[iid] = present_ids.get(iid, 0) + 1
        if iid in seen_ids:
            dup_ids.append(iid)
            continue
        seen_ids.add(iid)
        canon = CATALOG_BY_ID.get(iid)
        item = dict(raw)
        if canon is None:
            extras.append(item)
        else:
            # canonical rule/category cannot be downgraded by editing the checklist
            for field in ("category", "title", "requirement", "evidence_rule", "allow_na"):
                expected = canon[field]
                if field in item and item[field] != expected:
                    issue("canonical_item_tampered", "high",
                          f"{iid}.{field} changed from canonical {expected!r} to {item[field]!r}", iid)
                item[field] = expected
        normalized_items.append(item)

    missing_ids = [cid for cid in CATALOG_BY_ID if cid not in seen_ids]
    for cid in missing_ids:
        issue("canonical_item_missing", "high",
              f"mandatory item {cid} missing; it stays in the independent denominator as not_tested", cid)
    for did in dup_ids:
        issue("duplicate_item_id", "high", f"duplicate item id {did}", did)

    # Include missing canonical items as not_tested in denominator
    for cid in missing_ids:
        synthetic = dict(CATALOG_BY_ID[cid])
        synthetic["status"] = "not_tested"
        synthetic["evidence"] = []
        synthetic["_synthetic_missing"] = True
        normalized_items.append(synthetic)

    valid_status = True
    counts = {s: 0 for s in VALID_STATUS}
    cat_stats = {c: {"total": 0, "pass": 0, "fail": 0, "not_tested": 0, "blocked": 0, "not_applicable": 0, "coverage_pct": 0.0, "pass_pct": 0.0} for c in CATEGORY_IDS}
    evidence_ok_all_pass = True
    evidence_bound_ok = True
    evidence_unique_ok = True
    evidence_owners: dict[tuple, str] = {}
    evidence_stats = {"entries_verified": 0, "entries_invalid": 0, "unique_keys": 0,
                      "reused_keys": [], "unbound_items": [], "duplicate_entries": []}
    failed_ids: list[str] = []
    untested_ids: list[str] = []
    blocked_ids: list[str] = []
    na_ids: list[str] = []
    passed_ids: list[str] = []

    for item in normalized_items:
        iid = item.get("id", "?")
        cat = item.get("category")
        if cat not in cat_stats:
            issue("unknown_category", "high", f"{iid}: unknown category {cat!r}", iid)
            cat_stats.setdefault(str(cat), {"total": 0, "pass": 0, "fail": 0, "not_tested": 0, "blocked": 0, "not_applicable": 0, "coverage_pct": 0.0, "pass_pct": 0.0})
        status = item.get("status")
        if status not in VALID_STATUS:
            valid_status = False
            issue("invalid_status", "high", f"{iid}: status {status!r} invalid", iid)
            status = "not_tested"
            item["status"] = status
        rule = item.get("evidence_rule")
        if rule not in RULES:
            issue("invalid_evidence_rule", "high", f"{iid}: evidence_rule {rule!r} invalid", iid)
        allow_na = bool(item.get("allow_na")) and (iid not in CATALOG_BY_ID or CATALOG_BY_ID[iid].get("allow_na", False))
        if status == "not_applicable":
            reason = str(item.get("not_applicable_reason") or "").strip()
            if not allow_na:
                issue("illegal_not_applicable", "high", f"{iid}: not_applicable is not allowed for this mandatory item", iid)
                status = "not_tested"
                item["status"] = status
            elif not reason:
                issue("na_without_reason", "high", f"{iid}: not_applicable requires not_applicable_reason", iid)
                status = "not_tested"
                item["status"] = status
        counts[status] += 1
        st = cat_stats[cat]
        st["total"] += 1
        st[status] += 1

        evidence = item.get("evidence", [])
        if not isinstance(evidence, list):
            issue("evidence_not_list", "high", f"{iid}: evidence must be a list", iid)
            evidence = []
        valid_kinds: list[str] = []
        entry_errors: list[str] = []
        item_keys: set[tuple] = set()
        for ei, ev in enumerate(evidence):
            bound = isinstance(ev, dict) and ev.get("item_id") == iid
            if not bound:
                evidence_bound_ok = False
                evidence_stats["unbound_items"].append(f"{iid}[{ei}]")
                actual = ev.get("item_id") if isinstance(ev, dict) else None
                issue("evidence_item_binding_invalid", "high",
                      f"{iid}: evidence[{ei}] item_id={actual!r} must equal {iid!r}", iid)
            kind, errs = verify_evidence_entry(ev, ei)
            if errs:
                evidence_stats["entries_invalid"] += 1
                entry_errors.extend(errs)
                continue
            if not bound:
                continue
            evidence_stats["entries_verified"] += 1
            key = evidence_binding_key(ev)
            if key is not None:
                if key in item_keys:
                    evidence_unique_ok = False
                    evidence_stats["duplicate_entries"].append(iid)
                    issue("duplicate_evidence_entry", "high", f"{iid}: duplicate evidence record in same item", iid)
                    continue
                item_keys.add(key)
                owner = evidence_owners.get(key)
                if owner is not None and owner != iid:
                    evidence_unique_ok = False
                    evidence_stats["reused_keys"].append({"key": [str(x) for x in key], "items": [owner, iid]})
                    issue("evidence_reused_across_items", "high",
                          f"same evidence reused by {owner} and {iid} (kind={key[0]})", iid)
                else:
                    evidence_owners[key] = iid
                    evidence_stats["unique_keys"] += 1
            valid_kinds.append(kind)
        if entry_errors:
            issue("evidence_invalid", "high", f"{iid}: " + "; ".join(entry_errors[:4]), iid)
            if status == "pass":
                evidence_ok_all_pass = False

        if status == "pass":
            satisfied = False
            if rule == "artifact":
                satisfied = any(k in FILE_KINDS for k in valid_kinds)
            elif rule == "screenshot_zero_diff":
                satisfied = "screenshot_diff" in valid_kinds
            elif rule == "uia_structural":
                satisfied = "uia_diff" in valid_kinds
            elif rule == "test_pass":
                satisfied = "test_log" in valid_kinds and any(
                    isinstance(ev, dict) and ev.get("kind") == "test_log" and ev.get("exit_code") == 0 and not verify_evidence_entry(ev, i)[1]
                    for i, ev in enumerate(evidence)
                )
            if not satisfied:
                evidence_ok_all_pass = False
                issue("pass_without_required_evidence", "high",
                      f"{iid}: status=pass lacks valid evidence for rule {rule!r}", iid)
            else:
                passed_ids.append(iid)
        elif status == "fail":
            failed_ids.append(iid)
            if not str(item.get("notes") or "").strip() and not entry_errors:
                pass
        elif status == "blocked":
            blocked_ids.append(iid)
            untested_ids.append(iid)
        elif status == "not_tested":
            untested_ids.append(iid)
        else:
            na_ids.append(iid)

    applicable_total = sum(v for k, v in counts.items() if k != "not_applicable")
    strict_pass_pct = round(100.0 * counts["pass"] / applicable_total, 2) if applicable_total else 0.0
    coverage_pct = round(100.0 * (counts["pass"] + counts["fail"]) / applicable_total, 2) if applicable_total else 0.0
    pass_rate_of_tested = round(100.0 * counts["pass"] / max(1, counts["pass"] + counts["fail"]), 2)
    for c, st in cat_stats.items():
        app = st["total"] - st["not_applicable"]
        st["coverage_pct"] = round(100.0 * (st["pass"] + st["fail"]) / app, 2) if app else 0.0
        st["pass_pct"] = round(100.0 * st["pass"] / app, 2) if app else 0.0

    cats_present = all(cat_stats.get(c, {}).get("total", 0) > 0 for c in CATEGORY_IDS)
    if not cats_present:
        issue("mandatory_categories_missing", "high",
              f"missing categories: {[c for c in CATEGORY_IDS if cat_stats.get(c, {}).get('total', 0) == 0]}")

    manifest_audit = None
    manifest_consistent = True
    if manifest_path is not None:
        mf, merr = _manifest_findings(Path(manifest_path))
        high = [f for f in mf if f.get("severity") == "high"]
        for e in merr:
            issue("manifest_error", "high", e)
        for f in high:
            issue(f["code"], "high", f["detail"])
        manifest_audit = {
            "path": str(Path(manifest_path).resolve()),
            "sha256": sha256_file(Path(manifest_path)) if Path(manifest_path).is_file() else None,
            "findings": mf,
            "high_severity_count": len(high),
            "consistent": (not high and not merr),
        }
        manifest_consistent = manifest_audit["consistent"]

    gates = {
        "valid_schema": schema_ok,
        "environment_valid": not env_errors,
        "inventory_valid": not inventory_errors,
        "has_items": len(items) > 0,
        "canonical_denominator_complete": len(missing_ids) == 0,
        "mandatory_categories_present": cats_present,
        "no_duplicate_ids": len(dup_ids) == 0,
        "statuses_valid": valid_status,
        "all_pass_evidence_valid": evidence_ok_all_pass,
        "all_evidence_item_bound": evidence_bound_ok,
        "evidence_unique_per_item": evidence_unique_ok,
        "all_applicable_items_passed": counts["pass"] == applicable_total and applicable_total > 0,
        "no_failed_items": counts["fail"] == 0,
        "no_untested_or_blocked": counts["not_tested"] == 0 and counts["blocked"] == 0,
        "manifest_consistent": manifest_consistent,
    }
    high_issue_count = sum(1 for x in issues if x.get("severity") == "high")
    if high_issue_count:
        gates["no_high_severity_issues"] = False
    else:
        gates["no_high_severity_issues"] = True
    certified = all(gates.values())

    report = {
        "schema": SCHEMA,
        "generated_utc": now_utc(),
        "app": data.get("app", ""),
        "reference": data.get("reference", ""),
        "candidate": data.get("candidate", ""),
        "environment": data.get("environment", ""),
        "strict_certified": certified,
        "gates": gates,
        "independent_denominator": {
            "canonical_total": len(CATALOG),
            "canonical_present": len(CATALOG) - len(missing_ids),
            "canonical_missing": len(missing_ids),
            "missing_ids": missing_ids,
            "extra_items": len(extras),
            "applicable_total": applicable_total,
        },
        "summary": {
            "items_in_file": len(items),
            "required_total": len(normalized_items),
            "applicable_total": applicable_total,
            "pass": counts["pass"],
            "fail": counts["fail"],
            "not_tested": counts["not_tested"],
            "blocked": counts["blocked"],
            "not_applicable": counts["not_applicable"],
            "coverage_pct": coverage_pct,
            "pass_rate_of_tested_pct": pass_rate_of_tested,
            "strict_pass_pct": strict_pass_pct,
            "failed_ids": failed_ids,
            "untested_ids": untested_ids,
            "blocked_ids": blocked_ids,
            "not_applicable_ids": na_ids,
            "passed_ids": passed_ids,
        },
        "categories": cat_stats,
        "environment_audit": {"valid": not env_errors, "errors": env_errors,
                             "metadata": data.get("environment_metadata")},
        "inventory_audit": {"valid": not inventory_errors, "errors": inventory_errors, **inventory_stats},
        "evidence_audit": evidence_stats,
        "manifest_audit": manifest_audit,
        "issues": issues,
        "high_severity_issue_count": high_issue_count,
        "scoring_policy": (
            "strict_pass_pct = passed applicable items / applicable mandatory+extra items. "
            "No weighted average, no compile bonus, no execution-as-UI credit. "
            "Certification requires every gate true."
        ),
    }
    return report


def cmd_checklist(args) -> None:
    out = Path(args.out)
    if out.exists() and not args.force:
        raise SystemExit(f"Refusing to overwrite existing checklist: {out} (use --force)")
    data = build_template(args.app, args.reference, args.candidate, args.environment)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({
        "status": "WRITTEN",
        "path": str(out),
        "schema": SCHEMA,
        "canonical_items": len(CATALOG),
        "categories": len(CATEGORIES),
    }, ensure_ascii=False))


def cmd_audit(args) -> None:
    cpath = Path(args.checklist)
    if not cpath.is_file():
        raise SystemExit(f"Checklist not found: {cpath}")
    try:
        data = json.loads(cpath.read_text(encoding="utf-8"))
    except Exception as e:
        raise SystemExit(f"Checklist unreadable: {e}")
    report = audit_checklist(data, Path(args.manifest) if args.manifest else None)
    report["checklist_path"] = str(cpath.resolve())
    report["checklist_sha256"] = sha256_file(cpath)
    if args.out:
        outp = Path(args.out)
        outp.parent.mkdir(parents=True, exist_ok=True)
        outp.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({
        "strict_certified": report["strict_certified"],
        "summary": report["summary"],
        "gates": report["gates"],
        "manifest_audit": report.get("manifest_audit"),
        "report_path": str(Path(args.out).resolve()) if args.out else None,
    }, ensure_ascii=False))
    if not report["strict_certified"] and not args.report_only:
        sys.exit(1)


def _write_artifact(path: Path, content: str) -> tuple[str, str]:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return str(path.resolve()), sha256_file(path)


def _self_test_evidence(tmp: Path, iid: str, rule: str) -> list[dict]:
    """Build unique, valid, item-bound evidence for one canonical item."""
    safe = iid.replace(".", "_")
    if rule == "screenshot_zero_diff":
        d = tmp / "shots" / safe
        d.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256(iid.encode("utf-8")).digest()
        color = (digest[0], digest[1], digest[2], 255)
        ref_p, cand_p = d / "ref.png", d / "cand.png"
        Image.new("RGBA", (16, 16), color).save(ref_p)
        Image.new("RGBA", (16, 16), color).save(cand_p)
        ref_s, cand_s = sha256_file(ref_p), sha256_file(cand_p)
        metrics = {
            "reference": ref_s, "candidate": cand_s, "area": [0, 0, 16, 16], "pixels": 256,
            "changed": 0, "percent": 0.0, "bounds_xywh": None, "peak_rgba": [0, 0, 0, 0], "status": "MATCH",
        }
        met_p, met_s = _write_artifact(d / "metrics.json", json.dumps(metrics))
        return [{"kind": "screenshot_diff", "item_id": iid,
                 "reference_png": str(ref_p), "reference_sha256": ref_s,
                 "candidate_png": str(cand_p), "candidate_sha256": cand_s,
                 "metrics": met_p, "metrics_sha256": met_s}]
    if rule == "uia_structural":
        d = tmp / "uia" / safe
        d.mkdir(parents=True, exist_ok=True)
        node = {
            "path": "0", "parent": "$", "control": "Window", "name": "Main Window",
            "automationId": "root", "className": "AppWindow", "rect": [0, 0, 800, 600],
            "focus": False, "focusable": True, "enabled": True, "offscreen": False,
            "accessKey": "", "accelerator": "", "patterns": ["Window"],
        }
        ref_src, dut_src = d / "ref_uia.json", d / "dut_uia.json"
        snap_a = {"exe": "ref", "pid": 1, "nodeCount": 1, "nodes": [dict(node, name=f"Main Window {safe}")]}
        snap_b = {"exe": "dut", "pid": 2, "nodeCount": 1, "nodes": [dict(node, name=f"Main Window {safe}")]}
        ref_src.write_text(json.dumps(snap_a, ensure_ascii=False), encoding="utf-8")
        dut_src.write_text(json.dumps(snap_b, ensure_ascii=False), encoding="utf-8")
        report = {
            "passed": True, "ref_nodes": 1, "dut_nodes": 1, "compared_pairs": 1,
            "ref_declared_count": 1, "dut_declared_count": 1,
            "missing_count": 0, "extra_count": 0, "mismatches_count": 0,
            "missing": [], "extra": [], "mismatches": [], "details_truncated": False,
            "rect_tolerance": 0, "ignore_focus": False, "fields_compared": list(UIA_REQUIRED_FIELDS),
            "ref_source": str(ref_src), "ref_sha256": sha256_file(ref_src),
            "dut_source": str(dut_src), "dut_sha256": sha256_file(dut_src),
            "scope_marker": safe,
        }
        rep_p, rep_s = _write_artifact(d / "uia_diff.json", json.dumps(report, ensure_ascii=False))
        return [{"kind": "uia_diff", "item_id": iid, "report": rep_p, "report_sha256": rep_s}]
    if rule == "test_pass":
        d = tmp / "logs"
        d.mkdir(parents=True, exist_ok=True)
        log_p, log_s = _write_artifact(
            d / f"{safe}.log",
            f"running 3 tests for {safe}\ntest result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n",
        )
        return [{"kind": "test_log", "item_id": iid, "path": log_p, "sha256": log_s, "exit_code": 0}]
    d = tmp / "artifacts"
    d.mkdir(parents=True, exist_ok=True)
    art_p, art_s = _write_artifact(d / f"{safe}.txt", f"verified artifact for {iid}\n")
    return [{"kind": "file", "item_id": iid, "path": art_p, "sha256": art_s}]


def _self_test_env() -> dict:
    return {
        "os": "Windows 11", "os_version": "26100", "dpi": 96, "scale": 1.0,
        "theme": "light", "locale": "zh-Hant-TW", "fonts": ["Microsoft YaHei UI"],
        "screen": "1920x1080", "reference_version": "1.0.0", "candidate_version": "1.0.0",
        "capture_method": "PrintWindow",
    }


def _self_test_inventory() -> dict:
    inv = {}
    for _, ref_key, cand_key in INVENTORY_PAIRS:
        vals = [f"main.{ref_key.split('_')[1]}.1"]
        inv[ref_key] = list(vals)
        inv[cand_key] = list(vals)
    return inv


def cmd_self_test(_args) -> None:
    import copy
    results = []
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)

        def check(name, data, expect, manifest_path=None, expect_code=None, expect_gate=None):
            rep = audit_checklist(data, Path(manifest_path) if manifest_path else None)
            ok = rep["strict_certified"] is expect
            code_ok = True
            if expect_code is not None:
                code_ok = any(i.get("code") == expect_code for i in rep["issues"])
            gate_ok = True
            if expect_gate is not None:
                gate_ok = rep["gates"].get(expect_gate) is False
            ok = ok and code_ok and gate_ok
            results.append({"test": name, "expected": expect, "actual": rep["strict_certified"],
                            "expect_code": expect_code, "ok": ok})
            if not ok:
                raise AssertionError(
                    f"self-test {name} failed: gates={rep['gates']} issues={rep['issues'][:4]} codes={[i['code'] for i in rep['issues'][:8]]}"
                )

        base = build_template("SelfTest", "ref.exe", "dut.exe", "lab")
        base["environment_metadata"] = _self_test_env()
        base["inventory"] = _self_test_inventory()
        for it in base["items"]:
            it["status"] = "pass"
            it["evidence"] = _self_test_evidence(tmp, it["id"], it["evidence_rule"])
            it["notes"] = ""
        full_pass = copy.deepcopy(base)

        # 1 empty checklist must fail
        check("empty_fails", {"schema": SCHEMA, "items": []}, False, expect_code="canonical_item_missing")
        # 2 replacing all items with 1 passing item must fail (canonical denominator)
        one = build_template()
        one["items"] = [dict(CATALOG[0], status="pass", evidence=_self_test_evidence(tmp, CATALOG[0]["id"], CATALOG[0]["evidence_rule"]))]
        check("one_of_many_cherrypick_fails", one, False, expect_code="canonical_item_missing")
        # 3 full template all not_tested fails
        check("all_not_tested_fails", build_template(), False)
        # 4 full template all pass without evidence fails
        no_ev = build_template()
        no_ev["environment_metadata"] = _self_test_env()
        no_ev["inventory"] = _self_test_inventory()
        for it in no_ev["items"]:
            it["status"] = "pass"
        check("pass_without_evidence_fails", no_ev, False, expect_code="pass_without_required_evidence")
        # 5 missing one canonical item fails even if all rest pass
        miss = copy.deepcopy(base)
        miss["items"] = [it for it in miss["items"] if it["id"] != "off.global_zero"]
        check("missing_mandatory_item_fails", miss, False, expect_code="canonical_item_missing")
        # 6 duplicate id fails
        dup = copy.deepcopy(base)
        dup["items"].append(dict(dup["items"][0]))
        check("duplicate_id_fails", dup, False, expect_code="duplicate_item_id")
        # 7 bad hash fails
        badh = copy.deepcopy(base)
        badh["items"][0]["evidence"][0]["sha256"] = "0" * 64
        check("bad_hash_fails", badh, False, expect_code="evidence_invalid")
        # 8 canonical tamper fails
        tamper = copy.deepcopy(base)
        target = next(x for x in tamper["items"] if x["id"] == "surf.main_window")
        target["evidence_rule"] = "artifact"
        check("canonical_rule_tamper_fails", tamper, False, expect_code="canonical_item_tampered")
        # 9 illegal N/A fails
        na = copy.deepcopy(base)
        na["items"][0]["status"] = "not_applicable"
        na["items"][0]["not_applicable_reason"] = "skipped"
        check("illegal_na_fails", na, False, expect_code="illegal_not_applicable")
        # 10 contradictory manifest fails
        manifest = {
            "parity_scorecard": {
                "commands_tested": 2378, "commands_passed": 2378, "commands_unimplemented": 0,
                "strict_ui_parity_pct": 50.0, "ui_pixel_zero_diff_surfaces_pct": 0.0,
                "ui_dialogs": 1117, "ui_dialogs_tested": 1029, "ui_dialogs_converged": 0,
                "ui_surfaces_tested_pct": 65.11, "strict_logic_parity_pct": 34.3,
                "zero_deviation_evidence_gate": {
                    "strict_100pct_parity_certified": False,
                    "ui_zero_pixel_mae_passed": False,
                    "all_commands_vs_ui_passed": True,
                },
                "granular_audit": {"ui_micro_interaction_states_audit": {"overall_micro_parity_pct": 0.0}},
            },
            "live_baseline": {"skipped": False, "changed_pixels": 10, "loss": 12.0, "mae": 3.0},
            "parity_status": "FULL_LIFT_VERIFIED",
        }
        man_p, _ = _write_artifact(tmp / "manifest_bad.json", json.dumps(manifest))
        check("contradictory_manifest_fails_even_with_full_checklist", full_pass, False, man_p,
              expect_code="execution_counts_as_ui")
        # 11 honest incomplete manifest + full passed checklist certifies
        honest = {
            "parity_scorecard": {
                "commands_tested": 1000, "commands_passed": 800, "commands_unimplemented": 10,
                "strict_ui_parity_pct": 0.0, "ui_pixel_zero_diff_surfaces_pct": 0.0,
                "ui_dialogs": 10, "ui_dialogs_tested": 5, "ui_dialogs_converged": 0,
                "ui_surfaces_tested_pct": 50.0, "strict_logic_parity_pct": 20.0,
                "zero_deviation_evidence_gate": {
                    "strict_100pct_parity_certified": False,
                    "ui_zero_pixel_mae_passed": False,
                    "all_commands_vs_ui_passed": False,
                },
                "granular_audit": {"ui_micro_interaction_states_audit": {"overall_micro_parity_pct": 0.0}},
            },
            "live_baseline": {"skipped": False, "changed_pixels": 10, "loss": 12.0, "mae": 3.0},
            "parity_status": "PARTIAL_RECONSTRUCTION",
        }
        honest_p, _ = _write_artifact(tmp / "manifest_honest.json", json.dumps(honest))
        check("full_valid_evidence_certifies", full_pass, True, honest_p)
        check("full_valid_without_manifest_certifies", full_pass, True)

        # --- top-level metadata / inventory ---
        x = copy.deepcopy(base); del x["environment_metadata"]
        check("missing_environment_metadata_fails", x, False, expect_code="environment_invalid", expect_gate="environment_valid")
        x = copy.deepcopy(base); x["environment_metadata"]["dpi"] = 120
        check("inconsistent_dpi_scale_fails", x, False, expect_code="environment_invalid")
        x = copy.deepcopy(base); x["environment_metadata"]["fonts"] = []
        check("empty_fonts_fails", x, False, expect_code="environment_invalid")
        x = copy.deepcopy(base); del x["inventory"]
        check("missing_inventory_fails", x, False, expect_code="inventory_invalid", expect_gate="inventory_valid")
        x = copy.deepcopy(base); x["inventory"]["reference_controls"] = []
        check("empty_inventory_list_fails", x, False, expect_code="inventory_invalid")
        x = copy.deepcopy(base); x["inventory"]["candidate_dialogs"] = ["other.dialog"]
        check("inventory_ref_cand_mismatch_fails", x, False, expect_code="inventory_invalid")
        x = copy.deepcopy(base); x["inventory"]["reference_surfaces"].append(x["inventory"]["reference_surfaces"][0]); x["inventory"]["candidate_surfaces"].append(x["inventory"]["candidate_surfaces"][0])
        check("inventory_duplicate_fails", x, False, expect_code="inventory_invalid")

        # --- evidence binding and uniqueness ---
        x = copy.deepcopy(base); x["items"][0]["evidence"][0].pop("item_id")
        check("missing_item_id_fails", x, False, expect_code="evidence_item_binding_invalid", expect_gate="all_evidence_item_bound")
        x = copy.deepcopy(base); x["items"][0]["evidence"][0]["item_id"] = "wrong.id"
        check("wrong_item_id_fails", x, False, expect_code="evidence_item_binding_invalid")
        x = copy.deepcopy(base)
        shots = [it for it in x["items"] if it["evidence_rule"] == "screenshot_zero_diff"]
        reused = copy.deepcopy(shots[0]["evidence"][0]); reused["item_id"] = shots[1]["id"]
        shots[1]["evidence"] = [reused]
        check("reused_screenshot_across_items_fails", x, False, expect_code="evidence_reused_across_items", expect_gate="evidence_unique_per_item")
        x = copy.deepcopy(base)
        shots = [it for it in x["items"] if it["evidence_rule"] == "screenshot_zero_diff"]
        shots[0]["evidence"].append(copy.deepcopy(shots[0]["evidence"][0]))
        check("duplicate_evidence_in_same_item_fails", x, False, expect_code="duplicate_evidence_entry")
        x = copy.deepcopy(base)
        uia_items = [it for it in x["items"] if it["evidence_rule"] == "uia_structural"]
        reused = copy.deepcopy(uia_items[0]["evidence"][0]); reused["item_id"] = uia_items[1]["id"]
        uia_items[1]["evidence"] = [reused]
        check("reused_uia_report_across_items_fails", x, False, expect_code="evidence_reused_across_items")

        # --- test log content verification ---
        def mutate_test_log(transform, summary=None, exit_code=0, tag=""):
            x = copy.deepcopy(base)
            item = next(it for it in x["items"] if it["id"] == "qa.tests_pass")
            ev = item["evidence"][0]
            text = Path(ev["path"]).read_text(encoding="utf-8")
            text = transform(text)
            new_p = tmp / "logs" / f"mut_{tag}.log"
            new_p.write_text(text, encoding="utf-8")
            ev["path"], ev["sha256"], ev["exit_code"] = str(new_p), sha256_file(new_p), exit_code
            if summary is not None:
                ev["summary"] = summary
            return x

        check("test_log_zero_passed_fails", mutate_test_log(lambda t: "test result: ok. 0 passed; 0 failed; 0 ignored; 0 filtered out\n", tag="zero"), False, expect_code="evidence_invalid")
        check("test_log_skipped_fails", mutate_test_log(lambda t: "test result: ok. 3 passed; 0 failed; 0 ignored; 1 skipped; 0 filtered out\n", tag="skip"), False, expect_code="evidence_invalid")
        check("test_log_ignored_fails", mutate_test_log(lambda t: "test result: ok. 3 passed; 0 failed; 1 ignored; 0 filtered out\n", tag="ign"), False, expect_code="evidence_invalid")
        check("test_log_failed_count_fails", mutate_test_log(lambda t: "test result: FAILED. 2 passed; 1 failed; 0 ignored; 0 filtered out\n", tag="fail"), False, expect_code="evidence_invalid")
        check("test_log_failure_marker_fails", mutate_test_log(lambda t: "running 3 tests\n[  FAILED  ] some_test\ntest result: ok. 3 passed; 0 failed; 0 ignored\n", tag="marker"), False, expect_code="evidence_invalid")
        check("test_log_unparseable_fails", mutate_test_log(lambda t: "all good, trust me\n", tag="unparse"), False, expect_code="evidence_invalid")
        check("test_log_summary_mismatch_fails", mutate_test_log(lambda t: t, summary={"passed": 9, "failed": 0, "skipped": 0, "ignored": 0}, tag="sum"), False, expect_code="evidence_invalid")
        check("test_log_nonzero_exit_fails", mutate_test_log(lambda t: t, exit_code=1, tag="exit"), False, expect_code="evidence_invalid")
        x = copy.deepcopy(base)
        item = next(it for it in x["items"] if it["id"] == "qa.tests_no_skip")
        ev = item["evidence"][0]
        new_p = tmp / "logs" / "mut_summary_ok.log"
        new_p.write_text("framework output without counts\n", encoding="utf-8")
        ev.update(path=str(new_p), sha256=sha256_file(new_p), exit_code=0,
                  summary={"passed": 12, "failed": 0, "skipped": 0, "ignored": 0})
        check("test_log_structured_summary_fallback_certifies", x, True, honest_p)

        # --- UIA evidence verification ---
        def mutate_uia(transform_report=None, transform_ref=None, transform_ev=None, tag="", update_source_hash=True):
            x = copy.deepcopy(base)
            item = next(it for it in x["items"] if it["id"] == "acc.uia_tree")
            ev = item["evidence"][0]
            rep_p = Path(ev["report"])
            rep = json.loads(rep_p.read_text(encoding="utf-8"))
            if transform_report:
                transform_report(rep)
            ref_p = Path(rep["ref_source"])
            if transform_ref:
                snap = json.loads(ref_p.read_text(encoding="utf-8"))
                transform_ref(snap)
                new_ref_p = tmp / "uia" / "acc_uia_tree" / f"mut_{tag}_ref.json"
                new_ref_p.write_text(json.dumps(snap, ensure_ascii=False), encoding="utf-8")
                rep["ref_source"] = str(new_ref_p)
                if update_source_hash:
                    rep["ref_sha256"] = sha256_file(new_ref_p)
            new_p = tmp / "uia" / "acc_uia_tree" / f"mut_{tag}.json"
            new_p.write_text(json.dumps(rep, ensure_ascii=False), encoding="utf-8")
            ev["report"], ev["report_sha256"] = str(new_p), sha256_file(new_p)
            if transform_ev:
                transform_ev(ev)
            return x

        check("uia_missing_source_hash_fails", mutate_uia(lambda r: r.pop("ref_sha256"), tag="nosrc"), False, expect_code="evidence_invalid")
        check("uia_nonzero_rect_tolerance_fails", mutate_uia(lambda r: r.__setitem__("rect_tolerance", 1.0), tag="tol"), False, expect_code="evidence_invalid")
        check("uia_ignore_focus_true_fails", mutate_uia(lambda r: r.__setitem__("ignore_focus", True), tag="focus"), False, expect_code="evidence_invalid")
        check("uia_truncated_details_fails", mutate_uia(lambda r: r.__setitem__("details_truncated", True), tag="trunc"), False, expect_code="evidence_invalid")
        check("uia_fields_missing_fails", mutate_uia(lambda r: r["fields_compared"].remove("patterns"), tag="fields"), False, expect_code="evidence_invalid")
        check("uia_pairs_mismatch_fails", mutate_uia(lambda r: r.__setitem__("compared_pairs", 0), tag="pairs"), False, expect_code="evidence_invalid")
        check("uia_ref_source_hash_mismatch_fails", mutate_uia(transform_ref=lambda s: s["nodes"][0].__setitem__("name", "Other"), tag="tamper", update_source_hash=False), False, expect_code="evidence_invalid")
        check("uia_source_missing_field_fails", mutate_uia(transform_ref=lambda s: s["nodes"][0].pop("enabled"), tag="field"), False, expect_code="evidence_invalid")
        check("uia_source_node_count_mismatch_fails", mutate_uia(transform_ref=lambda s: s["nodes"].append(dict(s["nodes"][0], path="0.0")), tag="count"), False, expect_code="evidence_invalid")

        # --- screenshot metrics verification ---
        def mutate_shot(transform_metrics=None, transform_ev=None, tag=""):
            x = copy.deepcopy(base)
            item = next(it for it in x["items"] if it["id"] == "surf.main_window")
            ev = item["evidence"][0]
            if transform_metrics:
                m = json.loads(Path(ev["metrics"]).read_text(encoding="utf-8"))
                transform_metrics(m)
                new_p = tmp / "shots" / f"met_{tag}.json"
                new_p.write_text(json.dumps(m), encoding="utf-8")
                ev["metrics"], ev["metrics_sha256"] = str(new_p), sha256_file(new_p)
            if transform_ev:
                transform_ev(ev)
            return x

        check("shot_metrics_changed_nonzero_fails", mutate_shot(lambda m: m.__setitem__("changed", 1), tag="chg"), False, expect_code="evidence_invalid")
        check("shot_metrics_pixels_mismatch_fails", mutate_shot(lambda m: m.__setitem__("pixels", 255), tag="px"), False, expect_code="evidence_invalid")
        check("shot_metrics_wrong_ref_hash_fails", mutate_shot(lambda m: m.__setitem__("reference", "0" * 64), tag="ref"), False, expect_code="evidence_invalid")
        check("shot_metrics_cropped_area_fails", mutate_shot(lambda m: m.__setitem__("area", [0, 0, 15, 16]), tag="area"), False, expect_code="evidence_invalid")
        check("shot_metrics_status_fail_fails", mutate_shot(lambda m: m.__setitem__("status", "FAIL"), tag="status"), False, expect_code="evidence_invalid")

        # actual 1px image difference must fail even if metrics claims zero
        x = copy.deepcopy(base)
        item = next(it for it in x["items"] if it["id"] == "surf.main_window")
        ev = item["evidence"][0]
        cand = Image.open(ev["candidate_png"]).convert("RGBA")
        cand.putpixel((0, 0), (1, 2, 3, 255))
        mut_cand = tmp / "shots" / "mut_1px_cand.png"
        cand.save(mut_cand)
        ev["candidate_png"] = str(mut_cand)
        ev["candidate_sha256"] = sha256_file(mut_cand)
        m = json.loads(Path(ev["metrics"]).read_text(encoding="utf-8")); m["candidate"] = ev["candidate_sha256"]
        mut_met = tmp / "shots" / "mut_1px_metrics.json"
        mut_met.write_text(json.dumps(m), encoding="utf-8")
        ev["metrics"] = str(mut_met)
        ev["metrics_sha256"] = sha256_file(mut_met)
        check("shot_1px_difference_fails", x, False, expect_code="evidence_invalid")

        # --- manifest numeric contradictions ---
        def check_manifest(mut, name, code):
            m = copy.deepcopy(honest)
            mut(m)
            p = tmp / f"manifest_{name}.json"
            p.write_text(json.dumps(m), encoding="utf-8")
            check(name, copy.deepcopy(base), False, p, expect_code=code)

        check_manifest(lambda m: m["parity_scorecard"]["zero_deviation_evidence_gate"].__setitem__("strict_100pct_parity_certified", True), "manifest_certified_ui_not_zero_fails", "certified_but_ui_not_zero_diff")
        check_manifest(lambda m: m["parity_scorecard"].__setitem__("ui_surfaces_tested_pct", 120.0), "manifest_pct_over_100_fails", "percentage_out_of_range")
        check_manifest(lambda m: m["parity_scorecard"].__setitem__("commands_passed", 1001), "manifest_passed_gt_tested_fails", "commands_passed_exceeds_tested")
        check_manifest(lambda m: m["parity_scorecard"].__setitem__("ui_pixel_zero_diff_surfaces_pct", 100.0), "manifest_zero_pct_contradicts_baseline_fails", "zero_diff_pct_contradicts_live_baseline")
        nan_p = tmp / "manifest_nan.json"
        nan_p.write_text('{"parity_scorecard": {"ui_pixel_zero_diff_surfaces_pct": NaN}}', encoding="utf-8")
        check("manifest_nan_fails", copy.deepcopy(base), False, nan_p, expect_code="manifest_error")

        # --- schema / allowed N/A ---
        x = copy.deepcopy(base); x["schema"] = "strict-parity-checklist-v1"
        check("old_schema_fails", x, False, expect_code="invalid_schema")
        x = copy.deepcopy(base)
        allowed = next(it for it in x["items"] if it["id"] == "sty.themes_high_contrast")
        allowed["status"] = "not_applicable"; allowed["not_applicable_reason"] = "reference app has no dark/high-contrast theme"
        check("allowed_na_with_reason_certifies", x, True)
        allowed["not_applicable_reason"] = ""
        check("allowed_na_without_reason_fails", x, False, expect_code="na_without_reason")
        x = copy.deepcopy(base)
        next(it for it in x["items"] if it["id"] == "surf.main_window")["status"] = "fail"
        check("single_failed_item_fails", x, False, expect_gate="no_failed_items")
        x = copy.deepcopy(base)
        next(it for it in x["items"] if it["id"] == "fn.every_command_behavior")["status"] = "blocked"
        check("single_blocked_item_fails", x, False, expect_gate="no_untested_or_blocked")

    failed = [r for r in results if not r["ok"]]
    print(json.dumps({
        "self_test": "PASSED" if not failed else "FAILED",
        "tests_count": len(results),
        "tests": results,
        "canonical_items": len(CATALOG),
        "categories": len(CATEGORIES),
    }, ensure_ascii=False))
    if failed:
        sys.exit(1)


def main():
    p = argparse.ArgumentParser(description="Strict denominator-locked desktop parity audit")
    sub = p.add_subparsers(dest="cmd", required=True)

    pc = sub.add_parser("checklist", help="Write a complete canonical checklist template")
    pc.add_argument("--out", required=True)
    pc.add_argument("--force", action="store_true")
    pc.add_argument("--app", default="")
    pc.add_argument("--reference", default="")
    pc.add_argument("--candidate", default="")
    pc.add_argument("--environment", default="")

    pa = sub.add_parser("audit", help="Audit a completed checklist (and optional manifest)")
    pa.add_argument("--checklist", required=True)
    pa.add_argument("--manifest", default=None)
    pa.add_argument("--out", default=None)
    pa.add_argument("--report-only", action="store_true", help="Always exit 0 after printing report")

    sub.add_parser("self-test", help="Run negative/positive certification self-tests")

    args = p.parse_args()
    if args.cmd == "checklist":
        cmd_checklist(args)
    elif args.cmd == "audit":
        cmd_audit(args)
    elif args.cmd == "self-test":
        cmd_self_test(args)


if __name__ == "__main__":
    main()

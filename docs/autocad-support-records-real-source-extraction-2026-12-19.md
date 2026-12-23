# AutoCAD 支援記錄真實來源抽取

日期：2026-12-19

## 範圍與方法

使用 `D:\AutoCAD2027\AutoCAD 2027` 實際安裝目錄及 `D:\AutoCAD2027_unpacked` 解包目錄。通用工具新增 `.mln`、`.fmp`、`.unt`、`.cus` 內容簽章辨識與支援記錄抽取路由；抽取器逐位元組保留來源副本，並輸出帶行號、原始值及來源 SHA-256 的 JSON 索引。輸出檔回讀後與原始輸入雜湊核對。

這是對真實應用檔案的抽取與回讀核對，不使用合成輸入或測試資料。

## 實際抽取結果

| 來源 | 候選檔案 | 成功解析 | 原始副本與索引 | 結果 |
|---|---:|---:|---:|---|
| AutoCAD 2027 安裝目錄 | 4 | 4 | 8 | 0 錯誤 |
| AutoCAD 2027 解包目錄 | 7 | 7 | 14 | 0 錯誤 |

安裝目錄辨識出的實際內容：

- `acad.mln`：13 組 group-code/value 記錄；來源 SHA-256 `5951c12f94db43e7f3967fba7fcf0e0046e0c2cd2a3f4b5dea76cbac57aee8e1`
- `acad.fmp`：16 組字型名稱映射；來源 SHA-256 `1b5ff44fe797773f0216f17fecc78e70bc01d284ef553525a1b7b275f1ac95cb`
- `acad.unt`：170 組單位別名／運算式定義；來源 SHA-256 `204acbaba01b11d4c304c0fcefcf1cbcd9c822ba9e5598b083dc74730bdbd893`
- `Sample.cus`：14 個詞條；來源 SHA-256 `97e7519a44c0e862eb2c3e894e025fed41d6ca486e019568a0a2adae66e9364b`

安裝目錄的通用工具輸出清單 SHA-256：`85597383d07a85f3ce2ff324a9bd0a895bcf5c3683e0050ce0dd1ba93baddc8d`。安裝後技能包執行的抽取結果中，四份 JSON 索引 SHA-256 與 repo 版本執行結果逐檔相同；安裝後路由報告 SHA-256：`b0c245db676496b63bdae56e047d45434ea83625d6ea92dbfbb6ca9e542b7582`。

## 路由清單結果

以原始安裝目錄為固定範圍，檔案總數 2,614、113 種副檔名；新增四種支援格式路由後，未有目錄路由的檔案為 75，路由覆蓋記錄不一致數為 0。`.mln`、`.fmp`、`.unt`、`.cus` 四個格式均有實際檔案，且全部被新路由辨識。

先前 v18 安裝來源盤點的未路由數為 79；本輪四種格式各一個來源檔進入新路由，故降至 75。路由盤點本身不會執行所有其他格式的抽取器。

## 已知範圍限制

- 報告狀態仍為 `NOT_PROVEN`：目前不能據此宣稱 AutoCAD 解包內容完整或應用功能已復刻。
- `.mln` 僅解析 group-code/value 邊界，不推定 MLINE 語義或渲染結果。
- `.fmp` 僅保存字型名稱對照，沒有實作字型載入、替代順序或字形等價性。
- `.unt` 保留別名與原始運算式，不計算單位換算；數值欄位數異常者保留原樣、不臆測欄位用途。
- `.cus` 保存詞表，不實作拼字查找或輸入行為。
- 本輪只演進通用工具的辨識與抽取，尚未將資料轉譯為 Rust，也未接入 AIWCAD 功能或完成 UI 對照。

## 輸出位置

實際抽取內容與來源索引保存在 `D:\aiwcad_support_records_installed_v2_20261219`；完整逐檔 manifest 在 `D:\aiwcad_support_records_installed_v2_20261219_manifest.json`。解包樹抽取內容在 `D:\aiwcad_support_records_v1_20261219`，完整清單在 `D:\aiwcad_support_records_v1_20261219_manifest.json`。這些是本機核驗產物，未複製進 Git。

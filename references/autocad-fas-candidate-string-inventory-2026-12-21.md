# AutoCAD 2027 FAS 候選字串盤點

通用 CAD 批次解析路線擴充 `.fas` 支援，輸出實際 FAS 標頭與可列印 ASCII token 候選數／樣本。盤點沒有證明 token 是 LISP 符號；AutoLISP 控制流程、函式或執行期均未反編譯。所有 6 筆 run status 因此維持 `partial`。

## AutoCAD 2027 真實來源

- `Express/acetDelayLoad.fas`
- `Express/acettest.fas`
- `Express/acetutil.fas`
- `Express/acetutil2.fas`
- `Express/acetutil3.fas`
- `Express/acetutil4.fas`

6/6 實際來源完成 parser inventory，讀取／工具／輸出雜湊獨立稽核 6/6 verified，integrity issues 0。共記錄 2,114 個去重 printable token candidates；其樣本包含簽章與 Base64 片段，故不能用作符號／功能證據。

- 輸出：`D:\AutoCAD2027_unpacked\source_fas_parser_outputs_v52_20261221`
- Run manifest：`D:\AutoCAD2027_unpacked\source_fas_route_run_v52_20261221.json`
- Route evidence audit：`D:\AutoCAD2027_unpacked\source_fas_route_evidence_audit_v52_20261221.md`

## 增量總帳

與 v44 基線 467 個缺少 verified route-run evidence 的來源相比，六份增量 manifest 共 205 筆 verified record、127 個不同來源。逐路徑 join 確認這 127 個均位於基線缺口，尚餘 340 個。這只證明各 route-run 所列 bytes 的來源／工具／輸出雜湊；FAS 語意及 AutoCAD 整體解包完整性仍未證明，整體仍為 `NOT_PROVEN`。

# AutoCAD 2027 XBEL 主題資源抽取紀錄

日期：2026-12-19  
來源：`D:\AutoCAD2027\AutoCAD 2027\Themes`  
工具：`extract_xml_resource_trees.py` / `toolkit.py xml-resource-audit`

## 實際來源結果

- `DarkTheme.xbel`、`HIGLightTheme.xbel`、`LightTheme.xbel` 三個真實來源均由 XML 結構解析器處理，0 個錯誤。
- 三檔共有 2,177 個 XML element；索引保留完整 element/comment/processing-instruction 節點、屬性、text/tail 及父子關係。輸出為 3 份來源 byte-exact 副本及 3 份結構索引。
- 原始檔含 `<!DOCTYPE xbel>`。解析器只接受 XML prolog 中的裸根名稱宣告，並核對宣告根名與 XML 文件根元素；原始 bytes 原樣交給 XML parser 並保存。外部 ID、內部子集與 ENTITY 宣告拒絕。
- 另用獨立讀取流程重新解析三份原始 bytes，逐節點核對來源 SHA-256、輸出原始 bytes、element/comment/PI 次序、父節點、名稱、屬性、text/tail：3/3 相符，0 差異。
- 更新路由盤點後，2,614 個來源檔中有 112 個未命中目前明列路由（前次 115）；全域完整性仍為 `NOT_PROVEN`。

## 工具包更新與範圍

XML 路由目錄新增實際 `.xbel` 標記辨識；XML 樹工具可安全處理無外部識別字、無內部子集的單一裸 DOCTYPE 根名。外部 DTD、內部子集、ENTITY 宣告仍會拒絕。這是資料保存與結構索引，不會重建主題消費端、AutoCAD 配色套用或 UI 執行期行為。

## 產物

`outputs/unpack-audit-2026-12-19/xbel-themes/` 收錄來源清單、更新後路由盤點、三份 byte-exact XML 與三份樹索引。來源原件仍在 `D:\AutoCAD2027_unpacked\source_theme_xbel_indexes_20261219`。

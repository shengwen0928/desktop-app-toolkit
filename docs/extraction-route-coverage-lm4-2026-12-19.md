# LM4 Morphology 路由與標頭保存（2026-12-19）

新增通用唯讀路由 `lm4-morphology-preserve`，辨識 `.dct` 內的 `Morphology:` 標籤及 offset 84 的 `LM4` 標記。它只索引已核對的 84-byte header，保留八個 little-endian u16 原值、不替它們命名，並逐檔輸出原檔、header、marker 至 EOF payload。payload 不解碼，抽取器拒絕不符已觀察 header shape 的檔案。

對真實 AutoCAD 2027 `Support` 目錄 33 個 DCT 執行，3 個 LM4 morphology 檔被辨識，30 個其它檔案未被本路由解讀。獨立直接讀來源核對 3 個來源檔和 12 個輸出，重建不符 0、雜湊不符 0，涵蓋來源 bytes 2,521,100。manifest 位於 `D:\AutoCAD2027_unpacked\morphology_lm4_headers_20261219_manifest.json`，SHA-256 `c5ccc7148e3714bfec40fdfe70e85a455c95494ff97eb1fcfa49893ef8d940dc`。

AutoCAD 真實來源 route inventory：2,614 files、113 extensions，no-route 94，stale/inconsistent coverage 0，完整解包 `NOT_PROVEN`。DCT 分布：14 text、15 SSCE compressed lexicon、3 LM4 header-preserver 有路由；1 個空 placeholder 沒有路由。route JSON 留存於 `D:\aiwcad-private\work\route-coverage-lm4-v16.json`，SHA-256 `0c717cee02240f8f66b634170a6efeee468dcfc9bdf5cf819b41c2616fee699e`。

`accore.dll` 中可見 SSCE API 名稱、`spell_open_mdr`/`spell_open_udr`、`ct`/`cz`/`ru` 及 `1252`/`1250` 字串；它們不構成對 LM4 檔案實際載入呼叫鏈的證明。LM4 payload、八個 u16 語義、載入使用情形與 morphology runtime 都仍未解。未執行測試套件、合成輸入或假應用。

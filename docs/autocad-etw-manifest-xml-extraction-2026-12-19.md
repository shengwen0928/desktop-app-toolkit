# AutoCAD ETW manifest XML extraction

Date: 2026-12-19

## Route and parser evolution

Added a `.man` route that recognizes a UTF-16LE/BE BOM followed by an XML declaration, then dispatches to the toolkit's existing XML tree extractor. The XML extractor now records the XML declaration encoding for UTF-16 BOM sources and inspects UTF-16 prologs when enforcing its existing fail-closed DOCTYPE policy. It continues to preserve source bytes unchanged. The route inventory does not claim ETW schema validity; it identifies XML and delegates well-formedness parsing to the XML parser.

Microsoft describes instrumentation manifests as XML schemas that define provider, event, event payload/template, filtering metadata and localized strings. See [Microsoft Event Manifest Schema](https://learn.microsoft.com/en-us/windows/win32/wes/eventmanifestschema-schema) and [Instrumenting Your Code with ETW](https://learn.microsoft.com/en-us/windows-hardware/test/weg/instrumenting-your-code-with-etw).

## Real AutoCAD source

Source: `acad-etw.man`, 111,544 bytes, UTF-16LE BOM, declared encoding `UTF-16`, SHA-256 `35a22cf5b64ea322b6f0b9f53a95c72bb19e4ccc2fc8b0f3c698e414faf51ff5`.

The repository and installed toolkit each parsed the actual source: 1 candidate, 1 parsed, 2 outputs, 340 XML element nodes, 0 parser errors. The root is `{http://schemas.microsoft.com/win/2004/08/events}instrumentationManifest`. The tree contains 1 provider, 103 event definitions, 30 templates, 49 data fields, 45 tasks, 37 opcodes, 9 keywords, 4 levels, 14 maps, 30 localized strings, and 2 comments. The generic parser retains all element attributes, text, tail, hierarchy and node indices; it does not resolve event-to-template/task/keyword references or implement ETW emission/consumption behavior.

Independent source and output SHA-256 values match for both repo and installed raw-byte copies. Their full tree-index SHA-256 values match each other: `38a6dcb632055a39942e6ec7a5ceb008781e475a166307d28d9857b429e90ea6`.

- Repo manifest SHA-256: `a8fe9fc97e8442f8321dca6a5c4a51b0b21c9df456cbd627ad6003b8146de875`
- Installed-toolkit manifest SHA-256: `b26da1be63d4eff1f1179d3df8e27718a21278ecae70a62df062d5c98fa4cd44`
- Route inventory v23 SHA-256: `1819299f2e2af92002fce85410af65311ec079749185665c7370b5d2560e8300`; 2,614 files, 113 extensions, 50 with no route, stale records 0, completeness `NOT_PROVEN`.

This is one source manifest structurally indexed, not a complete AutoCAD event-logging reconstruction. No test suite or synthetic XML was used.

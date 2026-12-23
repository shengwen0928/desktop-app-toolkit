#!/usr/bin/env python3
"""Inventory extraction routes for a real application source tree.

This is a read-only route and provenance audit, not an extractor or a completeness
certifier. It distinguishes exact source-byte copies from available format routes
and keeps parser scope/limitations visible. It never reports an application as
fully extracted merely because a route exists or a file has a same-name output.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import math
import os
import re
import struct
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROUTES: dict[str, dict[str, Any]] = {
    "asset-bytes-rust": {
        "coverage_class": "preservation_only",
        "description": "Exact-byte preservation of explicitly selected source assets with Rust include_bytes bindings and source path/size/SHA-256 provenance.",
        "scope": "Selected real source files whose formats are unknown or not yet decoded; exact copied bytes are emitted as static Rust assets.",
        "limitations": "Does not identify or decode file formats, reconstruct internal records, establish runtime loading, or implement application behavior.",
    },
    "exact-source-bytes-preserver": {
        "coverage_class": "preservation_only",
        "description": "Exact source-byte extraction into a separate tree with per-file path, size, and SHA-256 provenance; does not emit Rust.",
        "scope": "Real source files already identified by the configured polyglot source-extension catalog and selected for phase-one preservation.",
        "limitations": "Copies bytes only; does not parse, decompile, translate, compile, or establish semantic or runtime completeness.",
    },
    "com-type-library-metadata-extractor": {
        "coverage_class": "format_handler",
        "description": "Windows ITypeLib/ITypeInfo metadata extraction for standalone MSFT COM type libraries, with exact source-byte copies.",
        "scope": "Library identity/version, type descriptors, interfaces/coclasses, implemented types, member names/IDs, invocation kinds, parameter directions and nested VARTYPE descriptors exposed by the Windows Automation API.",
        "limitations": "Does not activate COM servers or implement COM ABI/marshaling/application behavior; constant VARIANT payloads and runtime behavior are not decoded; only the recognized MSFT .tlb candidate route is inventoried.",
    },
    "zero-byte-resource-preserver": {
        "coverage_class": "preservation_only",
        "description": "Records zero-byte source files as present empty resources with exact-path/hash provenance.",
        "scope": "Zero-length source file identity and placement only.",
        "limitations": "Contains no payload to decode; presence does not establish intended runtime semantics.",
    },
    "safe-nrbf-record-extractor": {
        "coverage_class": "format_handler",
        "description": "System.Formats.Nrbf record-tree decoder that does not construct application objects.",
        "scope": "NRBF record graph, member values, arrays, source hash, and payload boundaries.",
        "limitations": "Does not infer migrated application semantics or prove BinaryFormatter behavior; references remain record-graph links.",
    },
    "pe-static-inventory": {
        "coverage_class": "format_handler",
        "description": "PE header, import/export tables, and bounded .rsrc payload inventory/export.",
        "scope": "container metadata and resource payload bytes",
        "limitations": "Does not decompile or reconstruct native code behavior, managed runtime behavior, or application semantics.",
    },
    "ghidra-native-static-decompiler": {
        "description": "Ghidra headless analysis of native PE, ELF, and Mach-O binaries with function pseudocode, function inventory, and string references.",
        "scope": "Native code accepted by the configured Ghidra loader; toolkit native-decompile exports decompilation records and bounded function/string indexes.",
        "limitations": "Decompiled pseudocode is an analysis representation, not recovered source. It does not establish complete control/data-flow, external dependencies, managed IL behavior, runtime behavior, or application equivalence; unsupported or unavailable functions remain explicit.",
    },
    "ghidra-native-function-recovery": {
        "description": "Targeted Ghidra function recovery for unavailable or bad-instruction functions using retained projects with extended timeout, normalize retry, full instruction disassembly, raw P-code, and raw machine-code bytes.",
        "scope": "Every function marked unavailable or bad_instruction in prior native runs receives retried C pseudocode and/or complete disassembly + raw P-code + raw binary dump so zero functions remain blank.",
        "limitations": "Supplemental recovery for functions where default C decompilation timed out or encountered non-decompilable SIMD/bad-instruction patterns; does not guarantee high-level C recovery for every assembly routine.",
    },
    "native-normalized-pcode": {
        "description": "Ghidra normalized high-p-code export for an explicitly selected native function entry.",
        "scope": "One selected function entry per invocation; records normalized p-code operations for supplemental native data-flow analysis.",
        "limitations": "Does not produce C or Rust source, recover unselected functions, establish complete semantics, or prove runtime/application equivalence.",
    },
    "native-raw-pcode": {
        "description": "Ghidra instruction-level raw p-code export for an explicitly selected native function entry.",
        "scope": "One selected function entry per invocation; records instruction bytes, disassembly text, and raw p-code operations without invoking the function decompiler.",
        "limitations": "Does not select or recover all functions automatically, produce C or Rust source, establish complete semantics, or prove runtime/application equivalence; instructions with no p-code and instruction errors remain explicit.",
    },
    "cad-format-parser": {
        "description": "Format-specific parsers for Qt QM, Chromium PAK, ACB, SHX, FAS, DWG, and DWT.",
        "scope": "varies by format; PAK/QM are indexed deeply, DWG/DWT only expose version headers, other formats have narrower fields",
        "limitations": "A parser route does not imply every file was parsed; SHX/FAS/DWG routes are partial inventories, not full behavior extraction.",
    },
    "dgn-container-and-record-extractors": {
        "description": "DGN V7/ISFF sequential record extraction and V8 CFBF stream/page extraction, with bounded V7 TCB/type-10 field decoding.",
        "scope": "Recognized V7 element boundaries and exact trailers; V8 CFBF streams and recognized standard pages/element records; selected V7 TCB, font, color, display-header and raw symbology fields.",
        "limitations": "Does not decode all DGN geometry, application elements, attribute grammars, complex grouping, V8 element semantics, or AutoCAD DGN import/export/runtime behavior.",
    },
    "microstation-rsc-static-indexer": {
        "description": "Static index of recognized MicroStation RSC signatures, exact leading bytes, source hash, and printable ASCII runs with byte offsets.",
        "scope": "Signature identification plus a byte-preserving observation of the first 128 bytes and printable ASCII runs of length four or greater.",
        "limitations": "Does not decode RSC resource directories or payloads, identify font/line-style record boundaries, decode glyphs or geometry, or establish MicroStation/AutoCAD runtime behavior.",
    },
    "autocad-shp-source-indexer": {
        "description": "Strict ASCII indexing of AutoCAD SHP definition boundaries, headers, comments, and literal specification values.",
        "scope": "SHP source files with a recognized shape/font definition header; raw definition lines and source locations remain available.",
        "limitations": "Does not interpret every shape opcode, render geometry/glyphs, compile SHX, or establish AutoCAD runtime behavior; declared byte-count discrepancies remain explicit.",
    },
    "autocad-sysvar-catalog-parser": {
        "description": "Strict record index and Rust static-data emitter for AutoCAD Express sysvdlg.dat.",
        "scope": "Four-field source headers and paired descriptions from the recognized UTF-8 sysvdlg.dat catalog.",
        "limitations": "Preserves catalog data only; does not implement system-variable behavior, localization, or UI semantics.",
    },
    "atlast-forth-source-indexer": {
        "description": "Lossless preservation and declaration indexing for recognized ATLAST/Forth source files.",
        "scope": "Original ASCII source bytes, line counts, and colon-definition boundaries.",
        "limitations": "Does not parse all Forth syntax, infer stack effects, implement the ATLAST runtime, translate to Rust, or establish application behavior.",
    },
    "iso-bmff-box-indexer": {
        "description": "ISO BMFF box boundary, span, and SHA-256 index with exact source-byte preservation.",
        "scope": "Recognized box headers, sizes, nested container boundaries, and box hashes.",
        "limitations": "Does not decode codec bitstreams, media semantics, or application playback behavior.",
    },
    "autocad-psf-font-map-indexer": {
        "description": "Active AutoCAD PSF PostScript font-map and section-boundary index with exact-source preservation.",
        "scope": "Active font mapping rows, file section names/byte spans, and complete ASCII source bytes.",
        "limitations": "Embedded PostScript prolog and fill programs remain opaque source; they are not executed or translated.",
    },
    "visual-lisp-fsl-opaque-preserver": {
        "description": "Signature-gated exact-byte preservation and observed Visual LISP FSL envelope/header index.",
        "scope": "Recognized #1Y# header bytes, header/body offsets and lengths, and source/body SHA-256 values.",
        "limitations": "Does not decrypt, disassemble, interpret, execute, or translate the encrypted/opaque Visual LISP body; remaining header-field semantics are unassigned.",
    },
    "v8-context-snapshot-segment-extractor": {
        "description": "Version-gated V8 14.0.365.10 context snapshot header/segment index with exact raw-byte extraction.",
        "scope": "Recognized header fields, offset-bounded startup/read-only/shared-heap/context segments, and exact source/segment hashes.",
        "limitations": "Does not emit Rust, recompute snapshot checksums, deserialize object graphs, decode JavaScript semantics, or implement V8/application runtime behavior; other V8 versions fail closed.",
    },
    "microsoft-jet-table-exporter": {
        "description": "Read-only Jet 4.0 table and row export through the 32-bit Microsoft.Jet.OLEDB.4.0 provider.",
        "scope": "Local TABLE object names, ADO field metadata, row values serialized as invariant strings/Base64, and an exact MDB source copy.",
        "limitations": "Requires Windows 32-bit PowerShell, ADODB and the Jet 4.0 provider. Does not export saved queries, macros, forms, reports, all relationships or engine semantics; static data export is not an MDB runtime or Rust implementation.",
    },
    "flat-ui-geometry-label-indexer": {
        "description": "Strict flat UI-record index for control type, integer rectangle, label, source order, and byte provenance.",
        "scope": "UTF-8 BOM text rows with a tab-separated control type and [x,y widthxheight] rectangle.",
        "limitations": "Does not infer parent-child hierarchy, DPI scaling, visibility, event behavior, live UI state, or visual equivalence.",
    },
    "autocad-express-pgc-static-indexer": {
        "description": "Strict line-oriented inventory for AutoCAD Express PGC symbol-list files.",
        "scope": "ASCII comments, include directives, quoted symbols and bare symbols, preserving exact line text and byte offsets.",
        "limitations": "Does not interpret listed commands, implement Express Tools, or establish runtime behavior.",
    },
    "autocad-system-variable-svf-indexer": {
        "description": "Strict static record preservation for AutoCAD system-variable SVF files.",
        "scope": "ASCII variable token, separator, raw value, source line/byte offset, line ending, and exact source text.",
        "limitations": "Preserves setting data only; does not validate values or apply AutoCAD system-variable behavior.",
    },
    "polyglot-to-rust": {
        "description": "Constrained source translators and lossless/static-data emitters for the extension set read from polyglot_to_rust.py.",
        "scope": "per-file supported syntax subset or static data representation",
        "limitations": "Not a general language-equivalence compiler; each route's unsupported syntax and runtime semantics remain unresolved.",
    },
    "managed-cil-to-csharp-decompiler": {
        "description": "ILSpy ilspycmd project decompilation route for PE files with a CLR data directory.",
        "scope": "Reconstructed C# from file-backed managed metadata and CIL, with per-file output hashes recorded by managed-decompile.",
        "limitations": "Not original source recovery. C++/CLI native implementations, ABI, initialization and runtime behavior may remain partial; route availability does not prove the decompiler ran or all methods were represented.",
    },
    "cuix-ui-parser": {
        "description": "CUIX archive, ribbon definition, and selected icon inventory routes.",
        "scope": "recognized CUIX XML/ribbon/icon structures",
        "limitations": "Does not establish every macro, command, UI state, or runtime action represented by the archive.",
    },
    "baml-parser": {
        "description": "BAML/.NET WPF resource extraction and decompilation routes.",
        "scope": "BAML records and recognized WPF resource structures",
        "limitations": "Does not establish complete WPF runtime behavior, bindings, event handlers, or rendering equivalence.",
    },
    "asar-unpacker": {
        "description": "Electron ASAR archive extraction route.",
        "scope": "archive members supported by the installed ASAR unpacker",
        "limitations": "Does not establish runtime-loaded resources outside the archive or application behavior equivalence.",
    },
    "apk-inspector": {
        "description": "Android APK archive inspection and extraction route.",
        "scope": "APK members and recognized Android metadata",
        "limitations": "Does not establish complete app behavior, native runtime equivalence, or Windows desktop UI parity.",
    },
    "archive-identification-only": {
        "description": "Magic-byte and member-name identification for ZIP-based containers.",
        "scope": "format identification and a bounded member-name preview",
        "limitations": "The smart_unpack identification route alone does not extract or reconcile all members.",
    },
    "zip-member-extractor": {
        "description": "ZIP-compatible member extraction with path checks, CRC reads, SHA-256 provenance, and exact-output reuse.",
        "scope": "regular, unencrypted members of supported ZIP-based containers",
        "limitations": "Does not certify non-ZIP containers, archive semantics, external references, runtime loading, or application behavior.",
    },
    "icu-common-data-package-extractor": {
        "description": "ICU Common Data CmnD package ToC indexing and byte-preserving member extraction.",
        "scope": "Version-1 CmnD package headers, sorted name/data offsets, bounded member byte ranges, and source/member hashes.",
        "limitations": "Does not interpret member-specific ICU payloads or implement ICU locale, collation, converter, normalization, or text runtime behavior.",
    },
    "icu-data-object-header-auditor": {
        "description": "Standalone ICU DataHeader indexing and exact-byte preservation for converter objects.",
        "scope": ".cnv candidates with validated DA 27 DataHeader, endian-aware header sizes, and ASCII four-byte format tag.",
        "limitations": "Does not parse converter mapping tables, implement ICU conversion behavior, or prove runtime loading.",
    },
    "chm-archive-member-extractor": {
        "description": "Microsoft Compiled HTML Help archive member inventory and byte-preserving extraction through 7-Zip.",
        "scope": "ITSF-signature .chm containers accepted by the CHM extractor.",
        "limitations": "Does not interpret HTML/JavaScript, navigation semantics, or HTML Help runtime behavior.",
    },
    "autocad-slide-library-extractor": {
        "description": "AutoCAD SLB directory indexing and exact byte-range extraction of complete SLD members.",
        "scope": "Slide libraries with the AutoCAD Slide Library 1.0 header and bounded 36-byte directory entries.",
        "limitations": "Does not decode or render SLD graphics or establish AutoCAD slide-library runtime behavior.",
    },
    "dwf-zip-member-extractor": {
        "description": "DWF V06 ZIP-based container member extraction through the ZIP member route.",
        "scope": "ZIP members of files with a DWF version signature followed by a ZIP local-file header",
        "limitations": "Does not parse DWF drawing/page semantics, resolve external references, or establish Design Review/AutoCAD rendering or behavior.",
    },
    "cfbf-stream-extractor": {
        "description": "Generic Compound File Binary Format stream extraction with FAT/DIFAT/directory/MiniFAT bounds and per-stream hashes.",
        "scope": "Any source file with the CFBF signature that satisfies the parser's supported sector layouts",
        "limitations": "Extracts storage streams only; it does not decode OLE application schemas, VBA behavior, spreadsheet semantics, or DGN-specific content.",
    },
    "vba-project-source-extractor": {
        "description": "Decoded VBA module source and pcodedmp static P-code disassembly extraction from CFBF .dvb/.xls projects.",
        "scope": "VBA source modules returned by oletools and P-code disassembly when pcodedmp is installed, with per-project status and hashes",
        "limitations": "Does not execute macros, recover source absent from the project, preserve original compressed module encoding as source text, prove P-code disassembly completeness or semantic equivalence, or translate VBA runtime behavior.",
    },
    "onnx-model-protobuf-extractor": {
        "description": "Recursive ONNX ModelProto field index and byte-preserving TensorProto.raw_data extraction.",
        "scope": ".onnx model protobuf graphs, attributes, tensors, opset metadata, functions and training fields accepted by the ONNX library",
        "limitations": "Does not execute or translate models, follow external tensor data, or prove application/runtime semantics.",
    },
    "font-metadata-parser": {
        "description": "OpenType/WOFF font metadata, table tags, variation axes, and cmap Unicode coverage via fontTools.",
        "scope": "WOFF2, WOFF, TrueType, and OpenType fonts with supported tables",
        "limitations": "Does not prove all glyph outlines, shaping, hinting, fallback, rasterization, or application rendering equivalence.",
    },
    "image-metadata-parser": {
        "description": "Raster format decoding, frame/dimension/color metadata, ICC profile, EXIF fields, and source hash.",
        "scope": "PNG, JPEG, GIF, BMP, and TIFF via Pillow; Radiance HDR via bounded RGBE decoder; DDS standard header only",
        "limitations": "Does not establish image references, intended UI placement, vector/SVG structure, or application rendering equivalence.",
    },
    "cad-driver-asset-parser": {
        "description": "DRC structured JSON parsing and PC3/CTB/STB/PMP/PSS PIA v2 zlib / PC3 v3 JSON payload extraction with declared length and hash provenance.",
        "scope": "AutoCAD DRC JSON and PIA v2/v3 driver/plot-stamp assets supported by audit_cad_driver_assets.py",
        "limitations": "Compressed PIA text payloads are preserved but their internal grammars are not fully parsed; does not establish driver runtime behavior.",
    },
    "dct-text-dictionary-parser": {
        "description": "Strict #LID text-dictionary header, line/flag records and Windows-1252 content indexing.",
        "scope": "DCT files whose actual signature begins with #LID and use CRLF records",
        "limitations": "Does not decode binary morphology DCT variants, resolve count-field semantics, or implement spell-check/morphology behavior.",
    },
    "ssce-compressed-lexicon-parser": {
        "description": "SSCE compressed lexicon section framing, token tables, segment index, and word-record decoding.",
        "scope": "DCT files beginning with the W\0\x05\x01 signature and accepted by extract_ssce_compressed_lexicons.py",
        "limitations": "Does not decode other binary DCT families, implement spell-check/morphology runtime, or establish AutoCAD feature behavior.",
    },
    "lm4-morphology-header-preserver": {
        "description": "Preserve/index AutoCAD Morphology DCT bytes, check the 256-byte libspel reader header, and retain the following 128-byte metadata block as opaque indexed values.",
        "scope": "DCT files with a Morphology label, validated copyright header, locale bytes, LM4 marker, libspel reader header/metadata, bounded reader stream/table regions, native pointer views, and observed packed-u32 bit fields",
        "limitations": "Other header fields and morphology payload semantics remain opaque; static caller paths do not prove successful runtime loading/use or implement morphology behavior, and the acspl26_dll resolver mapping remains unresolved.",
    },
    "libspel-static-codepage-map": {
        "description": "Version-locked static replay of libspel.dll spell_init locale/codepage character-map writes.",
        "scope": "The exact analyzed libspel.dll SHA-256 and its 1250/1251/1252 mapping profiles.",
        "limitations": "Does not execute the DLL, decode LM4 word graphs or morphology semantics, or prove runtime loading and AutoCAD behavior.",
    },
    "directx-shader-disassembler": {
        "coverage_class": "format_handler",
        "description": "DirectX compiled shader/effect container unpacker and HLSL disassembler (DXBC / FX10 / FX11 / FX9 / SM1-SM3 via D3DDisassemble).",
        "scope": "Embedded DXBC chunks, FX10/FX11/FX9 bytecode blobs, and disassembled HLSL shader assembly listings.",
        "limitations": "Disassembled HLSL shader assembly is not original authored HLSL source with comments or high-level variable names.",
    },
    "vlisp-package-extractor": {
        "coverage_class": "format_handler",
        "description": "Visual LISP compiled package (.vlx VRTLIB-1), FAS4 rolling-pair XOR decryptor (.fas), and FASL (.fsl) extractor.",
        "scope": "VRTLIB-1 member directory and payloads (including embedded FAS4/DCL/LOAD/PKCS#7), decrypted FAS4 resource/bytecode streams, and FSL envelope/header+body records.",
        "limitations": "Decrypted FAS4/FSL bytecode streams are VM bytecode rather than original Lisp source comments/formatting.",
    },
    "chromium-pak-full-extractor": {
        "coverage_class": "format_handler",
        "description": "Chromium/QtWebEngine GRIT PAK v4/v5 full payload extractor with gzip/Chromium-brotli decompression and locale string JSON decoding.",
        "scope": "All numeric resource IDs, decompressed web/UI assets with magic-byte extensions, and decoded UTF-8/UTF-16 locale string tables.",
        "limitations": "Numeric GRIT resource IDs require symbol headers/source to map back to C++ macro names.",
    },
    "ole2-excel-biff8-extractor": {
        "coverage_class": "format_handler",
        "description": "Pure-Python OLE2 Excel BIFF8 (.xls) Workbook stream, SST shared string table, and worksheet cell extractor (JSON + CSV).",
        "scope": "Workbook sheets, shared string table, numeric/RK/string/boolean/formula-cached cells exported as JSON and CSV.",
        "limitations": "Does not evaluate Excel formulas, chart layouts, or VBA macros (handled separately by vba-project-source-extractor).",
    },
    "xor-obfuscated-text-decoder": {
        "coverage_class": "format_handler",
        "description": "Generic repeating-key XOR cryptanalytic key recovery and structured text/CSV mapfile decoder.",
        "scope": "Key length and key bytes recovered via CRLF spacing GCD + printable-ASCII scoring, producing decoded UTF-8 text and structured CSV/JSON.",
        "limitations": "Applies only to repeating-key XOR obfuscated plaintext records; does not break modern symmetric ciphers.",
    },
    "structured-source-asset-indexer": {
        "coverage_class": "format_handler",
        "description": "Exact source-byte preservation and structural AST/metadata indexer for scripts, dialogs, configs, and web assets.",
        "scope": "Decoded text, AutoLISP defun/load/setvar index, DCL dialog/tile index, JSON/RESJSON keys, HTML/JS/CSS/XML/RTF/VB6 structural records.",
        "limitations": "Static indexing does not execute scripts or prove runtime DOM/AutoLISP evaluation equivalence.",
    },
    "adobe-cmap-resource-parser": {
        "description": "Adobe PostScript Resource-CMap metadata, usecmap dependencies, codespace, character/CID mappings, and notdef mapping index.",
        "scope": "Counted mapping declarations preserved with their original compact ranges and exact source bytes.",
        "limitations": "Does not execute PostScript, resolve inherited usecmap resources, or implement PDF/AutoCAD font shaping and rendering.",
    },
    "autodesk-dst-sheetset-parser": {
        "description": "AutoCAD Sheet Set DST byte-substitution decoding and XML structure indexing.",
        "scope": "decoded AcSmDatabase XML tree and preserved decoded XML bytes",
        "limitations": "Does not resolve DWG/DWT references or implement Sheet Set Manager object, refresh, publish, or UI behavior.",
    },
    "adobe-unicode-mapping-parser": {
        "description": "Adobe Unicode/encoding mapping tables with source-code and destination-sequence records.",
        "scope": "recognized Adobe version-header text mapping files and their ordered mapping declarations",
        "limitations": "Does not apply mappings to text/fonts, resolve duplicate-code precedence, or reproduce application encoding runtime behavior.",
    },
    "xml-resource-tree-parser": {
        "description": "Strict XML resource preservation and complete parsed tree indexing.",
        "scope": "source bytes, element/comment/processing-instruction tree, attributes, text, tail, and hierarchy",
        "limitations": "Does not implement resource-specific application behavior, bindings, event handlers, rendering, or UI actions.",
    },
    "visual-lisp-project-parser": {
        "description": "Visual LISP project S-expression tree with comments, symbols, quoted forms, and strings.",
        "scope": "Versioned VLISP-PROJECT-LIST source tree and exact original source text",
        "limitations": "Does not build FAS/VLX outputs, resolve referenced LISP sources, or implement Visual LISP/AutoCAD behavior.",
    },
    "autocad-layer-record-parser": {
        "description": "Legacy AutoCAD layer-name and typed group-code record preservation.",
        "scope": "Quoted record names, group-code integer/string values, original bytes, and source line positions",
        "limitations": "Does not infer undocumented field semantics or implement Layer Manager restore/import behavior.",
    },
    "autocad-pattern-definition-parser": {
        "description": "AutoCAD LIN linetype and PAT hatch-pattern definition headers and numeric line records.",
        "scope": "Exact source bytes, line classification, raw names/descriptions, comma-delimited numeric definitions, and source line positions",
        "limitations": "Does not guess source encoding, render definitions, or implement AutoCAD linetype/hatch behavior.",
    },
    "autocad-pgp-record-parser": {
        "description": "BOM-detected UTF-8/UTF-16LE AutoCAD PGP aliases, external commands, and comment-only templates.",
        "scope": "Exact source bytes, strict text decoding, line provenance, two-field alias/synonym records, and five-field external command records",
        "limitations": "Does not infer command precedence, execute external commands, implement synonyms/autocorrect, or prove runtime loading.",
    },
    "application-config-parser": {
        "description": "Content-detected XML .NET application configs and strict UTF-8 JSON application configs.",
        "scope": "Exact source bytes plus XML node trees or ordered JSON objects preserving duplicate keys and numeric source text",
        "limitations": "Does not interpret framework/SDK settings or prove that the application consumes them.",
    },
    "autocad-ini-record-parser": {
        "description": "AutoCAD INI section/key-value records and comment-only bigfont template, preserving source bytes without encoding guesses.",
        "scope": "Physical line boundaries, section context, raw key/value/comma fields, comments and exact source copies",
        "limitations": "Does not infer legacy text encoding, decode localized comments, or implement font mapping/runtime behavior.",
    },
    "autocad-support-record-parser": {
        "description": "Content-detected AutoCAD MLN group-code, FMP font-map, UNT unit-definition, and CUS custom-word support files.",
        "scope": "Exact source bytes plus typed record boundaries, aliases, raw expressions, mappings, and line provenance",
        "limitations": "Does not render MLINE, load fonts, evaluate units, or run custom spelling lookup behavior.",
    },
    "type1-font-asset-parser": {
        "description": "Content-detected PFB segment, PFM metric-table, and AFM text-metric indexing.",
        "scope": "Exact source bytes, bounded PFB segments, documented PFM header/offset structures, and AFM line/character-metric records",
        "limitations": "Does not decrypt/render Type 1 outlines, shape text, implement font fallback, or prove application font behavior.",
    },
    "adobe-font-catalog-parser": {
        "description": "Adobe FontList and Type 1 INF record indexing, plus static-reader-path MMM candidate record extraction.",
        "scope": "Ordered font-catalog fields and offsets, installer-info records, exact source copies, and bounded MMM signature/conditional-record inventory",
        "limitations": "Does not dereference font paths, install fonts, semantically interpret MMM metrics/axes, or implement Adobe font runtime behavior.",
    },
    "binary64-stream-parser": {
        "description": "Aligned finite IEEE-754 binary64 stream decoding with exact word-bit preservation.",
        "scope": "Ordered binary64 words, byte offsets, original bytes, and exact 64-bit representations",
        "limitations": "Does not infer record boundaries, axis meanings, header fields, or application semantics.",
    },
}

CAD_FORMAT_EXTENSIONS = {".qm", ".pak", ".acb", ".shx", ".fas", ".dwg", ".dwt"}
PE_FORMAT_EXTENSIONS = {".exe", ".dll", ".sys", ".arx", ".dbx", ".crx"}
FONT_FORMAT_EXTENSIONS = {".woff2", ".woff", ".ttf", ".otf"}
IMAGE_FORMAT_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tif", ".tiff", ".dds", ".hdr"}
CAD_DRIVER_FORMAT_EXTENSIONS = {".drc", ".pc3", ".ctb", ".stb", ".pmp", ".pss"}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def polyglot_extensions(toolkit_scripts: Path) -> set[str]:
    """Read the translator's declared batch extension set without importing/running it."""
    path = toolkit_scripts / "polyglot_to_rust.py"
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        if not any(isinstance(target, ast.Name) and target.id == "BATCH_SOURCE_EXTENSIONS" for target in node.targets):
            continue
        value = node.value
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id == "frozenset" and len(value.args) == 1:
            items = ast.literal_eval(value.args[0])
            if isinstance(items, (set, tuple, list)) and all(isinstance(item, str) for item in items):
                return {item.lower() for item in items}
        raise ValueError("BATCH_SOURCE_EXTENSIONS is not a statically readable literal")
    raise ValueError(f"BATCH_SOURCE_EXTENSIONS not found in {path}")


def classify_pe(path: Path) -> tuple[str, str]:
    """Classify PE CLR metadata and whether any section is executable."""
    try:
        size = path.stat().st_size
        with path.open("rb") as stream:
            stream.seek(0x3C)
            raw = stream.read(4)
            if len(raw) != 4:
                return "PE_MZ_UNCLASSIFIED", "MZ file has a truncated e_lfanew field"
            pe_offset = struct.unpack("<I", raw)[0]
            if pe_offset > size - 24:
                return "PE_MZ_UNCLASSIFIED", "MZ file has an out-of-range PE header offset"
            stream.seek(pe_offset)
            if stream.read(4) != b"PE\0\0":
                return "PE_MZ_UNCLASSIFIED", "MZ file does not contain a PE signature at e_lfanew"
            coff = stream.read(20)
            if len(coff) != 20:
                return "PE_MZ_UNCLASSIFIED", "MZ file has a truncated COFF header"
            optional_size = struct.unpack_from("<H", coff, 16)[0]
            optional = stream.read(optional_size)
            if len(optional) != optional_size or optional_size < 2:
                return "PE_MZ_UNCLASSIFIED", "MZ file has a truncated optional header"
            optional_magic = struct.unpack_from("<H", optional)[0]
            if optional_magic == 0x10B:
                count_offset, directory_offset = 92, 96
            elif optional_magic == 0x20B:
                count_offset, directory_offset = 108, 112
            else:
                return "PE_MZ_UNCLASSIFIED", f"Unsupported PE optional-header magic 0x{optional_magic:04x}"
            if optional_size < count_offset + 4:
                return "PE_MZ_UNCLASSIFIED", "PE optional header is too short for the data-directory count"
            directory_count = struct.unpack_from("<I", optional, count_offset)[0]
            if directory_count <= 14:
                return "PE_MZ_NATIVE", "Valid PE header; no CLR data-directory entry is declared"
            clr_offset = directory_offset + 14 * 8
            if optional_size < clr_offset + 8:
                return "PE_MZ_UNCLASSIFIED", "PE declares a CLR directory entry outside its optional-header bounds"
            clr_rva, clr_size = struct.unpack_from("<II", optional, clr_offset)
            if clr_rva or clr_size:
                return "PE_MZ_CLI", f"Valid PE header with CLR data directory RVA=0x{clr_rva:x}, size=0x{clr_size:x}"
            section_count = struct.unpack_from("<H", coff, 2)[0]
            section_table_offset = pe_offset + 24 + optional_size
            if section_table_offset > size or section_count > (size - section_table_offset) // 40:
                return "PE_MZ_UNCLASSIFIED", "PE section table is truncated or outside the file bounds"
            stream.seek(section_table_offset)
            executable_sections = 0
            for _ in range(section_count):
                section_header = stream.read(40)
                if len(section_header) != 40:
                    return "PE_MZ_UNCLASSIFIED", "PE section table ended before all declared section headers"
                characteristics = struct.unpack_from("<I", section_header, 36)[0]
                if characteristics & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
                    executable_sections += 1
            if executable_sections == 0:
                return "PE_MZ_NATIVE_NO_EXECUTABLE_SECTION", f"Valid native PE header; {section_count} section headers; no section has IMAGE_SCN_MEM_EXECUTE"
            return "PE_MZ_NATIVE", f"Valid native PE header; {section_count} section headers; {executable_sections} executable sections; CLR data-directory entry is zero"
    except (OSError, struct.error) as exc:
        return "PE_MZ_UNCLASSIFIED", f"PE header classification failed: {exc}"


def detect_magic(path: Path) -> tuple[str, str]:
    """Read a bounded prefix and report a recognized container/file signature."""
    try:
        with path.open("rb") as stream:
            head = stream.read(4096 if path.suffix.lower() in {".shp", ".txt"} else 2048 if path.suffix.lower() == ".ini" else 256 if path.suffix.lower() in {".mmm", ".man"} else 128 if path.suffix.lower() in {".dct", ".mln", ".unt", ".fmp", ".cus", ".pfm", ".bin"} else 64)
    except OSError as exc:
        return "READ_ERROR", str(exc)
    if path.stat().st_size == 0:
        return "EMPTY_FILE", "Zero-byte file; no payload bytes are available to decode"
    if len(head) >= 88 and 1 <= struct.unpack_from("<I", head, 0)[0] <= 4096:
        context_count = struct.unpack_from("<I", head, 0)[0]
        version_field = head[16:80]
        if version_field.split(b"\0", 1)[0] == b"14.0.365.10" and 88 + context_count * 4 <= path.stat().st_size:
            return "V8_CONTEXT_SNAPSHOT_14_0_365_10", "Bounded V8 context-offset table and observed version 14.0.365.10"
    if len(head) >= 17 and head[0] == 0 and head[5:9] == b"\xff\xff\xff\xff" and head[9:13] == b"\x01\x00\x00\x00" and head[13:17] == b"\x00\x00\x00\x00":
        return "NRBF_SERIALIZED_RECORDS", "NRBF SerializedStreamHeader; record payload is decoded without application object construction"
    if path.suffix.lower() == ".dat" and len(head) >= 16 and head[2:4] == b"\xda\x27" and head[12:16] == b"CmnD":
        return "ICU_COMMON_DATA_PACKAGE", "ICU DataHeader magic and CmnD package format identifier"
    if path.suffix.lower() == ".dat" and head.startswith(b"#_PKSER|String|Not saved|"):
        return "AUTOCAD_SYSVDLG_TEXT", "AutoCAD sysvdlg.dat record-header signature; full structure is validated by its dedicated parser"
    if path.suffix.lower() == ".tlb" and head.startswith(b"MSFT"):
        return "COM_TYPE_LIBRARY_MSFT", "Microsoft COM type-library signature; type descriptions are read through Windows ITypeLib/ITypeInfo APIs"
    if path.suffix.lower() == ".mdb" and len(head) >= 19 and head[4:19] == b"Standard Jet DB":
        return "MICROSOFT_JET_DATABASE", "Microsoft Jet database marker at byte offset 4; table extraction requires the 32-bit Jet OLE DB provider"
    if path.suffix.lower() == ".fsl" and re.match(rb"^(?:\r\n|\n)?#1Y#[^\r\n]*(?:\r\n|\n|$)", head):
        return "VISUAL_LISP_FSL_ENCRYPTED_BYTECODE", "Observed AutoCAD Visual LISP FSL marker; bytecode body remains encrypted/opaque"
    if path.suffix.lower() == ".pgc" and (head.startswith(b"//Last updated:") or head.startswith(b'"')):
        return "AUTOCAD_EXPRESS_PGC_TEXT", "AutoCAD Express PGC text-list signature; full lines are validated by its dedicated parser"
    if path.suffix.lower() == ".svf" and head.startswith(b"_ACADLSPASDOC "):
        return "AUTOCAD_SYSTEM_VARIABLE_SVF", "AutoCAD system-variable SVF row signature; full rows are validated by its dedicated parser"
    if path.suffix.lower() == ".cnv" and len(head) >= 24 and head[2:4] == b"\xda\x27" and head[12:16] == b"cnvt":
        return "ICU_CONVERTER_DATA_OBJECT", "ICU DataHeader magic and cnvt converter format identifier; payload semantics are not checked"
    if path.suffix.lower() == ".chm" and head.startswith(b"ITSF"):
        return "MICROSOFT_COMPILED_HTML_HELP", "ITSF signature in a .chm candidate; archive validity is checked by the CHM extractor"
    if path.suffix.lower() == ".slb" and head.startswith(b"AutoCAD Slide Library 1.0\r\n\x1a"):
        return "AUTOCAD_SLIDE_LIBRARY", "AutoCAD Slide Library 1.0 header; directory bounds are checked by the SLB extractor"
    if head.startswith(b"MZ"):
        return classify_pe(path)
    if head.startswith(b"\x7fELF"):
        return "ELF", "ELF executable/shared-object signature"
    if head[:4] in {
        b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
        b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca",
    }:
        return "MACHO", "Mach-O or universal-binary signature"
    if path.suffix.lower() == ".txt" and head.startswith(b"\xef\xbb\xbf"):
        try:
            lines = head.decode("utf-8-sig", errors="strict").splitlines()
        except UnicodeDecodeError:
            lines = []
        row = re.compile(r"^[^\t\r\n]+\t\[-?\d+,-?\d+ \d+x\d+\](?:\t.*)?$")
        if len(lines) >= 3 and all(row.fullmatch(line) for line in lines[:3]):
            return "FLAT_UI_GEOMETRY_LABELS", "UTF-8 BOM and repeated control/rectangle records; full rows are validated by the geometry-list indexer"
    if len(head) >= 12 and head[4:8] == b"ftyp":
        return "ISO_BMFF_FTYP", "ISO Base Media File Format ftyp box signature; box bounds are checked by the dedicated indexer"
    if path.name.casefold() == "atlast.dxt" and head.startswith(b"\\"):
        return "ATLAST_FORTH_SOURCE", "ATLAST source candidate; complete rule signature is checked by its dedicated indexer"
    if path.name.casefold() == "acad.psf" and b"POSTSCRIPT FONT SUBSTITUTION MAP" in head.upper():
        return "AUTOCAD_POSTSCRIPT_FONT_MAP", "AutoCAD PSF header; full mapping rows and PostScript sections are checked by its dedicated indexer"
    if head.startswith(b"PIAFILEVERSION_2.0,plotstampcompress"):
        return "AUTOCAD_PSS_PIA", "AutoCAD PSS PIA v2 plot-stamp compression signature"
    if path.suffix.lower() == ".dwf" and re.match(rb"^\(DWF V\d{2}\.\d{2}\)PK\x03\x04", head):
        version = head[5:11].decode("ascii")
        return "DWF_ZIP", f"DWF {version} signature followed by ZIP local-file header"
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06") or head.startswith(b"PK\x07\x08"):
        return "ZIP", "ZIP signature; toolkit has a member extraction route"
    if head.startswith(b"\x7fELF"):
        return "ELF", "ELF signature; code analysis is not performed here"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG", "PNG signature"
    if head.startswith((b"II*\x00", b"MM\x00*", b"II+\x00", b"MM\x00+")):
        return "TIFF", "TIFF/BigTIFF signature"
    if head.startswith(b"DDS "):
        return "DDS", "DirectDraw Surface signature"
    if head.startswith((b"#?RADIANCE", b"#?RGBE")):
        return "RADIANCE_HDR", "Radiance HDR signature"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "GIF", "GIF signature"
    if head.startswith(b"BM"):
        return "BMP", "BMP signature"
    if head.startswith(b"\xff\xd8\xff"):
        return "JPEG", "JPEG signature"
    if head.startswith(b"wOF2"):
        return "WOFF2", "WOFF2 signature"
    if head.startswith(b"wOFF"):
        return "WOFF", "WOFF signature"
    if path.suffix.lower() in FONT_FORMAT_EXTENSIONS and head.startswith(b"OTTO"):
        return "OPENTYPE", "OpenType CFF sfnt signature"
    if path.suffix.lower() in FONT_FORMAT_EXTENSIONS and head.startswith((b"\x00\x01\x00\x00", b"true")):
        return "TRUETYPE", "TrueType sfnt signature"
    if head.startswith(b"AC10"):
        return "DWG", "AutoCAD drawing version signature"
    if head.startswith(bytes.fromhex("0809fe02")) or head.startswith(bytes.fromhex("c809fe02")):
        return "DGN_V7_ISFF", "Recognized DGN V7/ISFF 2D or 3D signature"
    if head.startswith(bytes.fromhex("d0cf11e0a1b11ae1")):
        return "CFBF", "Compound File Binary Format signature; generic bounded stream extractor is available"
    if head.startswith(b"MicroStation Resource File - Version 5.0"):
        return "MICROSTATION_RSC_V5", "MicroStation Resource File Version 5.0 prefix"
    if head.startswith(b"MicroStation Symbology Resources\x1a"):
        return "MICROSTATION_RSC_SYMBOLOGY", "MicroStation Symbology Resources prefix"
    if path.suffix.lower() == ".shp":
        for line in head.splitlines()[:256]:
            candidate = line.strip()
            if not candidate or candidate.startswith(b";"):
                continue
            if re.match(rb"^\*\s*(?:UNIFONT|[0-9]+)\s*,\s*[0-9]+\s*,", candidate):
                return "AUTOCAD_SHP_TEXT", "AutoCAD SHP definition header after leading blank/comment lines"
            break
    if head.startswith(b"W\x00\x05\x01") and path.suffix.lower() == ".dct":
        return "AUTOCAD_DCT_SSCE_COMPRESSED_LEXICON", "SSCE compressed lexicon signature; bounded dictionary parser route is available"
    if path.suffix.lower() == ".dct" and head.startswith(b"Morphology: ") and head[84:87] == b"LM4":
        return "AUTOCAD_DCT_MORPHOLOGY_LM4", "Observed morphology dictionary label with LM4 marker at byte offset 84"
    if head.startswith(b"#LID "):
        return "AUTOCAD_DCT_LID_TEXT", "AutoCAD text dictionary #LID header"
    if head.startswith(b"%!PS-Adobe-3.0 Resource-CMap"):
        return "ADOBE_POSTSCRIPT_CMAP", "Adobe PostScript Resource-CMap signature"
    if head.startswith(b"##Adobe File Version:") and path.suffix.lower() == ".txt":
        try:
            with path.open("r", encoding="utf-8", errors="strict", newline="") as stream:
                for line_number, line in enumerate(stream, 1):
                    body = line.split("#", 1)[0].strip()
                    if not body:
                        continue
                    fields = body.split()
                    hex_field = lambda value: all(part and all(ch in "0123456789abcdefABCDEF" for ch in part.removeprefix("0x").removeprefix("0X")) for part in value.split("+"))
                    if len(fields) in (1, 2) and all(hex_field(field) for field in fields):
                        return "ADOBE_UNICODE_MAPPING_TEXT", f"Adobe version-header text with hexadecimal mapping row at line {line_number}"
                    return "UNRECOGNIZED", "Adobe version header without a recognized mapping row"
        except (OSError, UnicodeDecodeError) as exc:
            return "READ_ERROR", f"Adobe mapping text strict read failed: {exc}"
    xml_prefix = head.lstrip(b"\xef\xbb\xbf \t\r\n")
    if path.suffix.lower() == ".man" and head.startswith((b"\xff\xfe", b"\xfe\xff")):
        codec = "utf-16-le" if head.startswith(b"\xff\xfe") else "utf-16-be"
        try:
            xml_text = head.decode(codec, errors="strict").lstrip("\ufeff \t\r\n")
        except UnicodeDecodeError as exc:
            return "READ_ERROR", f"UTF-16 XML manifest header decode failed: {exc}"
        if xml_text.startswith("<?xml"):
            return "XML_EVENT_MANIFEST", f"UTF-16 {codec} XML declaration in .man source; well-formedness is checked by the XML tree parser"
    if path.suffix.lower() == ".atc" and xml_prefix.startswith(b"<Catalog"):
        return "AUTODESK_CATALOG_XML", "Autodesk tool catalog XML root signature"
    if path.suffix.lower() == ".aws" and re.match(rb"<Profile(?:[\s/>])", xml_prefix):
        return "AUTOCAD_PROFILE_XML", "AutoCAD profile XML root signature without an XML declaration"
    if path.suffix.lower() == ".xbel" and xml_prefix.startswith((b"<?xml", b"<!DOCTYPE xbel")):
        return "XML_XBEL", "XML declaration or bare XBEL document type signature"
    if path.suffix.lower() == ".xbel" and xml_prefix.startswith(b"<xbel"):
        return "XML_XBEL", "XBEL root element signature"
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        codec = "utf-16-le" if head.startswith(b"\xff\xfe") else "utf-16-be"
        try:
            xml_text = head.decode(codec, errors="strict").lstrip("\ufeff \t\r\n")
        except UnicodeDecodeError:
            xml_text = ""
        if xml_text.startswith("<?xml"):
            return "XML_DOCUMENT", f"UTF-16 {codec} XML declaration; full well-formedness is checked by the XML tree parser"
    if xml_prefix.startswith(b"<?xml") and path.suffix.lower() != ".config":
        return "XML_DOCUMENT", "XML declaration independent of file extension; full well-formedness is checked by the XML tree parser"
    project_magic = b";;; VLisp project file [V2.0]"
    if path.suffix.lower() == ".prj" and head[:len(project_magic)].upper() == project_magic.upper():
        return "VISUAL_LISP_PROJECT_V2", "Visual LISP project V2.0 signature"
    if path.suffix.lower() == ".lay" and re.match(rb'^\s*"[^"\r\n]+"\s*\r?\n\s*\(\d+\s+\.\s+', head):
        return "AUTOCAD_LEGACY_LAYER_RECORDS", "Quoted layer record followed by typed group-code data"
    if path.suffix.lower() == ".pgp" and head.startswith(b"\xef\xbb\xbf"):
        return "AUTOCAD_PGP_UTF8_BOM", "UTF-8 BOM PGP text; record structure is checked by the PGP parser"
    if path.suffix.lower() == ".pgp" and head.startswith(b"\xff\xfe"):
        return "AUTOCAD_PGP_UTF16LE_BOM", "UTF-16LE BOM PGP text; record structure is checked by the PGP parser"
    if path.suffix.lower() == ".config":
        config_prefix = head.lstrip(b"\xef\xbb\xbf \t\r\n")
        if config_prefix.startswith((b"<configuration", b"<?xml")):
            return "APPLICATION_CONFIG_XML", "XML application configuration signature"
        if config_prefix.startswith(b"{"):
            return "APPLICATION_CONFIG_JSON", "JSON object application configuration signature"
    if path.suffix.lower() == ".ini":
        ini_prefix = head.lstrip(b" \t\r\n")
        if ini_prefix.startswith(b"[") or b"#<BIGFONTFILENAME.SHX>;<CODE PAGE INDEX>" in head.upper():
            return "AUTOCAD_INI_TEXT", "ASCII INI section header or AutoCAD bigfont template marker"
    if path.suffix.lower() == ".mln" and head.startswith(b"MLSTYLE\n"):
        return "AUTOCAD_MLN_GROUP_CODES", "AutoCAD MLSTYLE group-code record signature"
    if path.suffix.lower() == ".fmp" and re.match(rb"^[A-Za-z0-9]+;[A-Za-z0-9_.-]+\.TTF\s*(?:\r?\n|$)", head, re.IGNORECASE):
        return "AUTOCAD_FMP_FONT_MAP", "Semicolon-delimited AutoCAD font-name mapping signature"
    if path.suffix.lower() == ".unt" and b"AUTOCAD UNIT DEFINITION FILE" in head.upper() and b"ACAD.UNT" in head.upper():
        return "AUTOCAD_UNT_UNIT_DEFINITIONS", "AutoCAD unit-definition file header"
    if path.suffix.lower() == ".cus" and re.match(rb"^ACAD\r?\nACIS\r?\nAutoCAD(?:\r?\n|$)", head):
        return "AUTOCAD_CUS_WORD_LIST", "AutoCAD custom spelling word-list prefix"
    if path.suffix.lower() == ".pfb" and head.startswith(b"\x80\x01"):
        return "TYPE1_PFB_SEGMENTS", "Printer Font Binary begins with a PostScript ASCII segment"
    if path.suffix.lower() == ".pfm" and len(head) >= 8:
        version, declared_size = struct.unpack_from("<HH", head)
        if version == 0x0100 and declared_size == path.stat().st_size and path.stat().st_size >= 147:
            return "TYPE1_PFM_METRICS", "Version 1.0 PFM with matching declared byte length"
    if path.suffix.lower() == ".afm" and head.lstrip(b"\xef\xbb\xbf \t\r\n").startswith(b"StartFontMetrics "):
        return "TYPE1_AFM_METRICS", "Adobe Font Metrics text header"
    if path.suffix.lower() == ".lst" and head.startswith(b"%!Adobe-FontList "):
        return "ADOBE_FONT_LIST", "Adobe FontList version header"
    if path.suffix.lower() == ".inf" and re.match(rb"^FontName\s+\([^)]+\)", head):
        return "ADOBE_TYPE1_INF", "Adobe Type 1 font-info key/value header"
    if path.suffix.lower() == ".mmm" and bytes.fromhex("ff 00 75 00 00 00 00 00 00 00 11 00 76 00 00 00 e8 03 e8 03") in head:
        return "ADOBE_MMM_SIGNATURE", "Observed Adobe Multiple Master Metrics signature in bounded prefix"
    if path.suffix.lower() == ".map" and path.stat().st_size >= 64 and path.stat().st_size % 8 == 0:
        values = struct.unpack("<8d", head)
        if all(math.isfinite(value) and abs(value) <= 360.0 for value in values) and abs(values[0]) <= 180.0 and abs(values[1]) <= 180.0 and 0.0 <= values[2] <= 360.0:
            return "BINARY64_GEOGRAPHIC_RANGE", "Aligned finite binary64 values with geographic-range prefix"
    if head.startswith(b"SQLite format 3\x00"):
        return "SQLITE", "SQLite signature"
    if len(head) >= 4 and struct.unpack_from("<I", head)[0] == 0xFEEF04BD:
        return "PE_VERSION_RESOURCE", "Version-resource fixed-file-info signature"
    return "UNRECOGNIZED", "No signature in the bounded 64-byte prefix matched the current catalog"


def route_for(path: Path, magic: str, polyglot: set[str]) -> list[str]:
    ext = path.suffix.lower()
    routes: list[str] = []
    if magic == "EMPTY_FILE":
        routes.append("zero-byte-resource-preserver")
    if magic == "UNRECOGNIZED":
        routes.append("asset-bytes-rust")
    if magic == "NRBF_SERIALIZED_RECORDS":
        routes.append("safe-nrbf-record-extractor")
    if magic.startswith("PE_MZ_") or ext in PE_FORMAT_EXTENSIONS:
        routes.append("pe-static-inventory")
    if magic in {"PE_MZ_NATIVE", "ELF", "MACHO"}:
        routes.append("ghidra-native-static-decompiler")
        routes.append("ghidra-native-function-recovery")
        routes.append("native-normalized-pcode")
        routes.append("native-raw-pcode")
    if magic == "PE_MZ_CLI":
        routes.append("managed-cil-to-csharp-decompiler")
    if magic == "ICU_COMMON_DATA_PACKAGE":
        routes.append("icu-common-data-package-extractor")
    if magic == "AUTOCAD_SYSVDLG_TEXT":
        routes.append("autocad-sysvar-catalog-parser")
    if magic == "ATLAST_FORTH_SOURCE":
        routes.append("atlast-forth-source-indexer")
    if magic == "ISO_BMFF_FTYP":
        routes.append("iso-bmff-box-indexer")
    if magic == "AUTOCAD_POSTSCRIPT_FONT_MAP":
        routes.append("autocad-psf-font-map-indexer")
    if magic == "FLAT_UI_GEOMETRY_LABELS":
        routes.append("flat-ui-geometry-label-indexer")
    if magic == "AUTOCAD_EXPRESS_PGC_TEXT":
        routes.append("autocad-express-pgc-static-indexer")
    if magic == "AUTOCAD_SYSTEM_VARIABLE_SVF":
        routes.append("autocad-system-variable-svf-indexer")
    if magic == "ICU_CONVERTER_DATA_OBJECT":
        routes.append("icu-data-object-header-auditor")
    if magic == "COM_TYPE_LIBRARY_MSFT":
        routes.append("com-type-library-metadata-extractor")
    if magic == "VISUAL_LISP_FSL_ENCRYPTED_BYTECODE":
        routes.append("visual-lisp-fsl-opaque-preserver")
    if magic == "MICROSOFT_JET_DATABASE":
        routes.append("microsoft-jet-table-exporter")
    if magic == "V8_CONTEXT_SNAPSHOT_14_0_365_10":
        routes.append("v8-context-snapshot-segment-extractor")
    if magic == "MICROSOFT_COMPILED_HTML_HELP":
        routes.append("chm-archive-member-extractor")
    if magic in {"MICROSTATION_RSC_V5", "MICROSTATION_RSC_SYMBOLOGY"}:
        routes.append("microstation-rsc-static-indexer")
    if ext == ".shp" and magic == "AUTOCAD_SHP_TEXT":
        routes.append("autocad-shp-source-indexer")
    if magic == "AUTOCAD_SLIDE_LIBRARY":
        routes.append("autocad-slide-library-extractor")
    if magic == "AUTOCAD_DCT_LID_TEXT":
        routes.append("dct-text-dictionary-parser")
    if magic == "AUTOCAD_DCT_SSCE_COMPRESSED_LEXICON":
        routes.append("ssce-compressed-lexicon-parser")
    if magic == "AUTOCAD_DCT_MORPHOLOGY_LM4":
        routes.append("lm4-morphology-header-preserver")
    if path.name.casefold() == "libspel.dll" and sha256_file(path) == "bdda3e8ffdcbdf1f123299ee5a7c8d33cc3a396907950801d48afc93f4181d14":
        routes.append("libspel-static-codepage-map")
    if magic == "ADOBE_POSTSCRIPT_CMAP":
        routes.append("adobe-cmap-resource-parser")
    if magic == "ADOBE_UNICODE_MAPPING_TEXT":
        routes.append("adobe-unicode-mapping-parser")
    if magic in {"AUTODESK_CATALOG_XML", "AUTOCAD_PROFILE_XML", "XML_XBEL", "XML_EVENT_MANIFEST", "XML_DOCUMENT"}:
        routes.append("xml-resource-tree-parser")
    if magic == "VISUAL_LISP_PROJECT_V2":
        routes.append("visual-lisp-project-parser")
    if magic == "AUTOCAD_LEGACY_LAYER_RECORDS":
        routes.append("autocad-layer-record-parser")
    if ext in {".lin", ".pat"}:
        routes.append("autocad-pattern-definition-parser")
    if ext == ".pgp" and magic in {"AUTOCAD_PGP_UTF8_BOM", "AUTOCAD_PGP_UTF16LE_BOM"}:
        routes.append("autocad-pgp-record-parser")
    if ext == ".config" and magic in {"APPLICATION_CONFIG_XML", "APPLICATION_CONFIG_JSON"}:
        routes.append("application-config-parser")
    if ext == ".ini" and magic == "AUTOCAD_INI_TEXT":
        routes.append("autocad-ini-record-parser")
    if (ext, magic) in {(".mln", "AUTOCAD_MLN_GROUP_CODES"), (".fmp", "AUTOCAD_FMP_FONT_MAP"),
                        (".unt", "AUTOCAD_UNT_UNIT_DEFINITIONS"), (".cus", "AUTOCAD_CUS_WORD_LIST")}:
        routes.append("autocad-support-record-parser")
    if (ext, magic) in {(".pfb", "TYPE1_PFB_SEGMENTS"), (".pfm", "TYPE1_PFM_METRICS"),
                        (".afm", "TYPE1_AFM_METRICS")}:
        routes.append("type1-font-asset-parser")
    if (ext, magic) in {(".lst", "ADOBE_FONT_LIST"), (".inf", "ADOBE_TYPE1_INF"),
                        (".mmm", "ADOBE_MMM_SIGNATURE")}:
        routes.append("adobe-font-catalog-parser")
    if magic == "BINARY64_GEOGRAPHIC_RANGE":
        routes.append("binary64-stream-parser")
    if magic == "DWF_ZIP":
        routes.append("dwf-zip-member-extractor")
        routes.append("zip-member-extractor")
    if magic == "CFBF":
        routes.append("cfbf-stream-extractor")
        if ext in {".dvb", ".xls"}:
            routes.append("vba-project-source-extractor")
        if ext == ".xls":
            routes.append("ole2-excel-biff8-extractor")
    if ext == ".fxo":
        routes.append("directx-shader-disassembler")
    if ext in {".vlx", ".fsl", ".fas"}:
        routes.append("vlisp-package-extractor")
    if ext == ".pak":
        routes.append("chromium-pak-full-extractor")
    if ext == ".mlm":
        routes.append("xor-obfuscated-text-decoder")
    if ext in {
        ".lsp", ".mnl", ".dcl", ".scr", ".js", ".json", ".resjson",
        ".html", ".htm", ".htt", ".css", ".xml", ".txt", ".bat",
        ".cls", ".vbp", ".rtf", ".prp", ".prv", ".udl", ".encoding", ".log",
    }:
        routes.append("structured-source-asset-indexer")
    if ext == ".onnx":
        routes.append("onnx-model-protobuf-extractor")
    if ext == ".dgn" and magic in {"DGN_V7_ISFF", "CFBF"}:
        routes.append("dgn-container-and-record-extractors")
    if ext == ".dst":
        routes.append("autodesk-dst-sheetset-parser")
    if ext in CAD_FORMAT_EXTENSIONS:
        routes.append("cad-format-parser")
    if ext in polyglot:
        routes.append("polyglot-to-rust")
        routes.append("exact-source-bytes-preserver")
    if ext == ".cuix":
        routes.append("cuix-ui-parser")
    if ext == ".baml":
        routes.append("baml-parser")
    if ext == ".asar":
        routes.append("asar-unpacker")
    if ext == ".apk":
        routes.append("apk-inspector")
    if ext in FONT_FORMAT_EXTENSIONS:
        routes.append("font-metadata-parser")
    if ext in IMAGE_FORMAT_EXTENSIONS:
        routes.append("image-metadata-parser")
    if ext in CAD_DRIVER_FORMAT_EXTENSIONS or magic == "AUTOCAD_PSS_PIA":
        routes.append("cad-driver-asset-parser")
    if magic == "ZIP":
        routes.append("zip-member-extractor")
        routes.append("archive-identification-only")
    return routes


def read_coverage_report(path: Path, source: Path) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    reported_source = Path(data.get("source", "")).resolve()
    if reported_source != source.resolve():
        raise ValueError(f"coverage report source {reported_source} does not match --source {source.resolve()}")
    if data.get("schema") != "unpack-coverage-v3" or data.get("sha256_checked") is not True:
        raise ValueError("coverage report must be unpack-coverage-v3 with sha256_checked=true")
    scan_stability = data.get("scan_stability")
    if isinstance(scan_stability, dict) and scan_stability.get("stable") is not True:
        raise ValueError("coverage report scan_stability is not stable; rerun against a quiescent tree")
    records = data.get("files")
    if not isinstance(records, list):
        raise ValueError("coverage report has no per-file records")
    by_path = {}
    for record in records:
        rel = str(record.get("relative_path", "")).replace("\\", "/").casefold()
        if not rel or rel in by_path:
            raise ValueError(f"coverage report has an empty or duplicate relative path: {rel!r}")
        by_path[rel] = record
    summary = {
        "path": str(path.resolve()),
        "sha256": sha256_file(path),
        "schema": data["schema"],
        "reported_source_files": data.get("source_files"),
        "reported_output_files": data.get("output_files"),
        "reported_sha256_identical_anywhere_files": data.get("sha256_identical_anywhere_files"),
        "reported_scan_stability": scan_stability.get("stable") if isinstance(scan_stability, dict) else None,
    }
    return by_path, summary


def audit(source: Path, toolkit_scripts: Path, coverage_path: Path | None) -> dict[str, Any]:
    source = source.resolve(strict=True)
    if not source.is_dir():
        raise ValueError("--source must be a directory")
    polyglot = polyglot_extensions(toolkit_scripts)
    coverage, coverage_summary = read_coverage_report(coverage_path, source) if coverage_path else ({}, None)

    files: list[dict[str, Any]] = []
    ext_totals: Counter[str] = Counter()
    ext_exact: Counter[str] = Counter()
    ext_routes: dict[str, Counter[str]] = defaultdict(Counter)
    ext_routed_files: Counter[str] = Counter()
    ext_preservation_only_files: Counter[str] = Counter()
    ext_without_format_handler: Counter[str] = Counter()
    no_route = Counter()
    stale_coverage: list[str] = []

    for path in sorted((p for p in source.rglob("*") if p.is_file()), key=lambda p: p.relative_to(source).as_posix().casefold()):
        relative = path.relative_to(source).as_posix()
        ext = path.suffix.lower() or "[no extension]"
        magic, magic_detail = detect_magic(path)
        routes = route_for(path, magic, polyglot)
        content_routes = [route for route in routes if ROUTES.get(route, {}).get("coverage_class") != "preservation_only"]
        record = coverage.get(relative.casefold())
        exact_candidates = list(record.get("identical_hash_candidates") or []) if record else []
        size = path.stat().st_size
        hash_value = record.get("source_sha256") if record else None
        if record and int(record.get("source_size", -1)) != size:
            stale_coverage.append(relative)
            hash_value = None
            exact_candidates = []
        if hash_value is None and coverage_path is None:
            hash_value = sha256_file(path)
        ext_totals[ext] += 1
        if exact_candidates:
            ext_exact[ext] += 1
        if routes:
            ext_routed_files[ext] += 1
            for route in routes:
                ext_routes[ext][route] += 1
        else:
            no_route[ext] += 1
        if routes and not content_routes:
            ext_preservation_only_files[ext] += 1
        if not content_routes:
            ext_without_format_handler[ext] += 1
        files.append({
            "relative_path": relative,
            "extension": ext,
            "size_bytes": size,
            "source_sha256": hash_value,
            "magic": magic,
            "magic_detail": magic_detail,
            "available_routes": routes,
            "non_preservation_route_candidates": content_routes,
            "preservation_only_routes": [route for route in routes if ROUTES.get(route, {}).get("coverage_class") == "preservation_only"],
            "route_execution_status": "NOT_PROVEN_BY_THIS_AUDIT",
            "exact_byte_copy_candidates": exact_candidates,
            "exact_byte_copy_count": len(exact_candidates),
            "same_name_candidate_count": int(record.get("same_name_candidate_count", 0)) if record else None,
        })

    if coverage_path:
        actual_paths = {f["relative_path"].casefold() for f in files}
        reported_paths = set(coverage)
        missing = sorted(actual_paths - reported_paths)
        extra = sorted(reported_paths - actual_paths)
        if missing:
            stale_coverage.append(f"coverage_missing_source_paths={len(missing)}; first={missing[:20]}")
        if extra:
            stale_coverage.append(f"coverage_paths_not_in_source={len(extra)}; first={extra[:20]}")
        if len(coverage) != len(files):
            stale_coverage.append(f"coverage_file_count={len(coverage)} actual_file_count={len(files)}")
    route_summary = {
        ext: {
            "source_files": count,
            "exact_byte_copy_files": ext_exact[ext],
            "files_with_a_declared_route": ext_routed_files[ext],
            "files_with_only_preservation_routes": ext_preservation_only_files[ext],
            "files_without_non_preservation_route_candidate": ext_without_format_handler[ext],
            "route_counts": dict(sorted(ext_routes[ext].items())),
            "files_with_no_route_in_this_catalog": no_route[ext],
        }
        for ext, count in sorted(ext_totals.items())
    }
    no_route_files = sum(no_route.values())
    return {
        "schema": "extraction-route-coverage-v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source_root": str(source),
        "toolkit_scripts_root": str(toolkit_scripts.resolve()),
        "coverage_report": coverage_summary,
        "route_capabilities": ROUTES,
        "summary": {
            "source_files_examined": len(files),
            "source_extensions": len(ext_totals),
            "polyglot_extensions_declared": len(polyglot),
            "exact_source_byte_copies_observed": sum(ext_exact.values()),
            "files_with_no_route_in_this_catalog": no_route_files,
            "files_with_only_preservation_routes": sum(ext_preservation_only_files.values()),
            "files_without_non_preservation_route_candidate": sum(ext_without_format_handler.values()),
            "stale_or_inconsistent_coverage_records": stale_coverage,
            "extraction_completeness": "NOT_PROVEN",
            "why_not_complete": "This audit inventories route availability and exact-byte copies only. It does not execute extractors or reconcile all transformed outputs to source resource IDs.",
        },
        "by_extension": route_summary,
        "files": files,
    }


def write_markdown(report: dict[str, Any], path: Path) -> None:
    s = report["summary"]
    lines = [
        "# Application extraction route coverage",
        "",
        f"- Generated: {report['generated_at_utc']}",
        f"- Source root: `{report['source_root']}`",
        f"- Files examined: {s['source_files_examined']}",
        f"- Source extensions: {s['source_extensions']}",
        f"- Exact source-byte copies observed: {s['exact_source_byte_copies_observed']}",
        f"- Files with no route in this catalog: {s['files_with_no_route_in_this_catalog']}",
        f"- Files with only preservation routes: {s['files_with_only_preservation_routes']}",
        f"- Files without a non-preservation route candidate: {s['files_without_non_preservation_route_candidate']}",
        f"- Extraction completeness: **{s['extraction_completeness']}**",
        f"- Why: {s['why_not_complete']}",
        "",
        "| extension | source files | exact byte copies | declared routes | preservation only | no other route candidate | declared route names |",
        "|---|---:|---:|---:|---:|---:|---|",
    ]
    for ext, row in report["by_extension"].items():
        routes = ", ".join(row["route_counts"]) or "—"
        lines.append(f"| `{ext}` | {row['source_files']} | {row['exact_byte_copy_files']} | {row['files_with_a_declared_route']} | {row['files_with_only_preservation_routes']} | {row['files_without_non_preservation_route_candidate']} | {routes} |")
    lines += ["", "## Route limits", ""]
    for key, route in report["route_capabilities"].items():
        lines.append(f"- **{key}** — {route['description']} Scope: {route['scope']}. Limit: {route['limitations']}")
    if s["stale_or_inconsistent_coverage_records"]:
        lines += ["", "## Coverage report inconsistencies", ""]
        lines.extend(f"- `{item}`" for item in s["stale_or_inconsistent_coverage_records"])
    lines += [
        "",
        "## Interpretation",
        "",
        "A route listed here means the toolkit has a handler for some part of that format. It does not mean the handler ran on this file or extracted all internal content. An exact-byte copy confirms only that the original bytes occur somewhere in the unpack tree. A zero-copy count does not prove the content was lost; transformed/decompiled outputs require explicit per-file and, for containers, per-resource-ID provenance reconciliation.",
        "",
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="Real application installation/source directory")
    parser.add_argument("--toolkit-scripts", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--coverage-report", type=Path, help="Optional unpack-coverage-v3 JSON; reuses its per-file SHA-256 values")
    parser.add_argument("--json", required=True, type=Path, help="Output JSON path outside the source directory")
    parser.add_argument("--md", type=Path, help="Optional Markdown report path")
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    for output in (args.json, args.md):
        if output is not None and output.resolve().is_relative_to(source):
            parser.error("report outputs must be outside the source directory")
    report = audit(source, args.toolkit_scripts, args.coverage_report)
    args.json.parent.mkdir(parents=True, exist_ok=True)
    args.json.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if args.md:
        write_markdown(report, args.md)
    print(json.dumps(report["summary"], ensure_ascii=False, indent=2))
    return 0 if not report["summary"]["stale_or_inconsistent_coverage_records"] else 2


if __name__ == "__main__":
    raise SystemExit(main())

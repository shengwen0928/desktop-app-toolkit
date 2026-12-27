"""Unified CLI Hub for desktop-app-toolkit.
Routes a single command (`python toolkit.py <subcommand> ...`) across all evolved engines:
  probe       -> Local toolchain discovery (probe_toolchain.ps1)
  unpack      -> Magic-Byte identification & REA auto-dispatch (smart_unpack.py)
  zip-extract -> ZIP member extraction with CRC/hash provenance and optional legacy filename encoding (extract_zip_containers.py)
  tar-extract -> TAR/TAR.XZ member extraction with safe paths and per-member SHA-256 provenance (extract_tar_containers.py)
  pe-7z-sfx -> Bounded 7z archive extraction from a PE SFX overlay with CRC/hash provenance (extract_7z_pe_sfx.py)
  odis-fetch -> HTTPS ODIS manifest payload retrieval with declared size/SHA-256 verification; never executes payloads (fetch_odis_manifest_payloads.py)
  msi-cabinets -> Read-only MSI database inspection and embedded CAB stream extraction (extract_msi_cabinets.py)
  cab-extract -> CAB member path inventory and extraction with Windows expand.exe (extract_cab_containers.py)
  msi-payload-map -> Join MSI File rows to CAB or loose ODIS payload bytes and preserve symbolic install paths (audit_msi_payload_mapping.py)
  msi-installed-paths -> Compare mapped payload bytes with registered MSI component paths (audit_msi_installed_component_paths.py)
  msi-actions -> Read-only CustomAction and sequence-table inventory; never executes MSI actions (audit_msi_install_actions.py)
  onnx-audit  -> ONNX ModelProto indexing and embedded tensor payload extraction (extract_onnx_models.py)
  vba-projects -> VBA module source extraction from OLE projects (extract_vba_project_sources.py)
  font-audit  -> OpenType/WOFF metadata and cmap inventory (audit_font_metadata.py)
  image-audit -> Raster metadata and frame inventory (audit_raster_image_metadata.py)
  cad-driver-audit -> AutoCAD DRC/PC3/CTB/STB/PMP/PSS compressed payload and JSON extraction (audit_cad_driver_assets.py)
  dct-audit   -> AutoCAD #LID dictionary entry extraction (audit_dictionary_assets.py)
  chm-extract -> Compiled HTML Help member extraction with source provenance (extract_chm_archives.py)
  slb-extract -> AutoCAD slide-library and SLD record indexing, with exact slide/gap preservation (extract_autocad_slide_libraries.py)
  icu-dat-extract -> ICU Common Data package member extraction with source provenance (extract_icu_common_data.py)
  icu-object-audit -> Standalone ICU DataHeader object indexing and exact-byte preservation (audit_icu_data_objects.py)
  microstation-rsc-index -> Static signature/header/printable-string index for known MicroStation RSC files (not a resource decoder).
  atlast-index -> Lossless ATLAST/Forth source preservation and definition-boundary index (not a translator).
  iso-bmff-index -> ISO BMFF box structure and exact-source preservation index (not a codec decoder).
  iso-bmff-batch -> Run the ISO BMFF indexer for every real coverage candidate and record route evidence.
  autocad-psf-index -> AutoCAD PostScript font-map rows and embedded section-boundary index.
  autocad-slb-batch -> Extract real AutoCAD slide libraries and create per-source route evidence.
  visual-lisp-fsl-index -> Exact-source preservation and observed FSL header indexing; body remains opaque.
  visual-lisp-fsl-batch -> Index every real coverage FSL candidate and record source/output hashes.
  cfbf-batch -> Extract every real CFBF coverage candidate and create route evidence.
  v8-snapshot-extract -> Version-gated V8 context-snapshot segmentation and exact raw-byte preservation (phase one only).
  jet-mdb-extract -> Read-only Microsoft Jet 4.0 table/row export through 32-bit ADODB; not an application/runtime reconstruction.
  jet-mdb-route -> Run the Jet extractor for real coverage candidates and record route evidence.
  ui-geometry-index -> Strict flat control/rectangle/label record index with byte provenance.
  nrbf-records -> Safe NRBF record-tree extraction without BinaryFormatter object construction.
  nrbf-batch -> Run safe NRBF record extraction for every real coverage candidate with route evidence.
  native-decompile -> Ghidra headless function/string analysis for native PE, ELF, and Mach-O binaries; PE CLR gate is fail-closed.
  native-normalized-pcode -> Ghidra normalized high-p-code export for one native function; supplemental dataflow, not C source.
  native-raw-pcode -> Instruction-level Ghidra p-code export for one native function; bypasses function decompiler.
  native-raw-pcode-batch -> Sequential raw p-code export for explicit native function entries with per-entry checkpoints.
  native-decompile-batch -> Checkpointed sequential Ghidra batch over real native route candidates; preserves per-file outputs and status.
  native-decompile-parallel -> Size-balanced isolated Ghidra batches in parallel with per-worker CPU/heap limits, smallest-first ordering, and size tiering.
  native-decompile-large -> Single-JVM multi-threaded streaming Ghidra decompiler with tuned large-binary analyzers, DecompInterface recycling, 256-bucket NTFS layout, crash-safe resume, and inline disassembly fallback.
  native-decompile-recover -> Targeted Ghidra recovery and instruction-level disassembly + raw P-code + raw bytes exporter for every unavailable or bad-instruction function across partial native runs.
  native-decompile-queue -> Multi-root parallel Ghidra streaming decompiler for external/companion native PE queues (`external_native_queue.json`) with inline disassembly fallback and SHA-256 checkpoints.
  native-batch-export -> Verify and export toolkit-native-ghidra-batch-v1 checkpoints into standard toolkit-extraction-run-v1 manifests.
  deep-gap-audit -> Multi-route deep extraction gap auditor across all declared routes and PE 3-axis depth.
  dx-shader-extract -> DirectX compiled shader/effect container unpacker & HLSL disassembler (DXBC / FX10 / FX11 / FX9 / SM1-SM3).
  vlisp-extract -> Visual LISP compiled package & bytecode extractor/decryptor (.vlx VRTLIB-1 / .fas FAS4-FILE / .fsl #1Y).
  dwg-extract -> Pure-Python static DWG/DWT container & full section decompressor (R13-R2018+, RS + LZ77, Preview, SummaryInfo, AppInfo).
  pak-extract -> Chromium/QtWebEngine GRIT PAK v4/v5 full payload extractor (gzip/brotli decompression + locale string JSON).
  xls-extract -> Pure-Python OLE2 Excel BIFF8 (.xls) workbook/sheet/cell extractor (JSON + CSV).
  xor-mapfile-decode -> Repeating-key XOR obfuscated text/mapfile cryptanalytic key recovery and structured decoder.
  source-asset-index -> Exact preservation and structural indexing for scripts, dialogs, configs, and web assets (.lsp/.dcl/.js/.json/.html/.css/.xml/.rtf).
  csmap-csd-extract -> OSGeo CS-Map compiled coordinate-system dictionary (.CSD) binary struct decoder (Ellipsoids, Datums, Coordsys, Transforms, Categories).
  asar-extract -> Pure-Python Electron ASAR archive unpacker with SHA-256 provenance and path-traversal protection.
  lmdb-extract -> Pure-Python read-only LMDB (`data.mdb`) B+tree database dumper with SHA-256 provenance.
  deflate-dat-extract -> Generic BitRock InstallBuilder / raw-deflate `.dat` container decompressor with UTF-8/UTF-16 XML decoding.
  unpack-to-rust -> Generic Unpacked Desktop App -> Compilable Safe Rust Workspace compiler (`#![forbid(unsafe_code)]`, CAD assets, UI/dialogs, i18n, shaders, Managed C# IR, Native Ghidra IR).
  command-spec-extract -> Generic Command, SysVar & Stubbed-Option Parity Extractor & Rust Catalog Emitter.
  command-codegen -> Generic Command State-Machine & Honest Dispatcher Rust Code Generator.
  ui-spec-to-egui -> Generic PE DIALOGEX / DCL / CUIX Declarative UI IR & egui-Ready Rust Spec Generator.
  cuix-icon-map -> Generic CUIX Command Macro <-> Dark/Light Icon & Ribbon Tab Rust Registry Generator.
  cuix-ribbon-codegen -> Generic 1:1 CUIX Ribbon Tab -> Panel -> Button Tree Rust Code Generator.
  icon-atlas-packager -> Generic Theme-Aware Dark/Light PNG Icon Atlas Packager & Rust Lookup Generator.
  icon-parity-sync -> Generic Theme-Aware Dark/Light Icon Parity Auditor & Synchronizer.
  stub-closure-auditor -> Generic Unimplemented-Stub & Placeholder Closure Auditor (tracks stub reduction delta).
  dialog-binding-auditor -> Generic Unwired UI Control & Dead-Button Auditor (tracks live UI wiring closure).
  sysvar-parity-auditor -> Generic System-Variable / Config-Setting Parity Auditor (engine coverage + UI options wiring).
  sysvar-spec-extractor -> Generic System-Variable Value-Spec Extractor (conservative range/enum/bitcode hints from a catalog).
  real-corpus-verifier -> Generic Real-Corpus Compatibility & Round-Trip Verifier (runs target CLI on real original-app files).
  alias-parity-auditor -> Generic Command-Alias Parity Auditor (.pgp/.json vs live CLI command catalog).
  ui-layout-parity-auditor -> Generic UI Layout Geometry Parity Auditor (out-of-bounds / overlapping pixel-positioned controls).
  theme-parity-auditor -> Generic Theme Colour Parity & WCAG Contrast Auditor (dark/light token symmetry, text 4.5:1 / control 3.0:1).
  menu-shortcut-parity-auditor -> Generic Menu / Context-Menu Command Resolution & Keyboard Accelerator Parity Auditor.
  visual-parity-auditor -> Generic Visual Screenshot Parity Auditor (global + per-zone RGB/pixel/edge similarity, diff heatmap).
  os-window-probe -> Generic Win32 OS-Window Probe (enumerate any process's windows; record dialog [w, h] into --reference-sizes-json).
  reference-app-batch-harvester -> Generic Reference-App Batch Harvester (drive a live app through commands; harvest every dialog's [w, h] + PNG).
  parity-dashboard -> Generic Real-Target Parity Dashboard Aggregator (combines corpus/alias/sysvar/dialog/stub reports).
  i18n-parity-audit -> Generic i18n Parity Auditor (UI macro keys + optional command-label sources vs locale TSV).
  pe-rsrc-dialog-batch -> Generic Parallel PE Dialog/DIALOGEX Batch Re-Extractor (full font, style, ex_style, help_id, DLU).
  binary-asset-rust -> Generic Auxiliary Binary & Script Asset (.qm/.woff2/.ttf/.js/.onnx/.mnr/.xls/.xmx) Rust Registry Generator.
  egui-dialog-codegen -> Generic Interactive Dialog Renderer & State Code Generator (UI-backend-agnostic + optional egui adapter).
  asset-i18n-sync -> Generic Multi-Locale TSV Coverage Audit & Rust i18n Glossary Emitter.
  format-codec-bridge -> Generic Binary/Structured Format Specimen Auditor & Rust Magic-Byte Format Detector Emitter.
  shader-to-wgsl -> Generic DirectX/HLSL/FXO/GLSL -> WGSL Shader IR & wgpu Rust Registry Generator.
  dwg-entity-codegen -> Generic CAD Entity Schema & Lossless Round-Trip OpaqueEntityEnvelope Rust Generator.
  algo-behavior-lifter -> Generic Subsystem Behavior & Algorithm Slice Lifter over unpacked Native + Managed IR.
  rust-parity-injector -> Generic Safe Rust Parity Facade Generator & Target Workspace Integration Planner.
  parity-oracle-verifier -> Generic Closed-Loop Parity Scorecard Aggregator & Rust Scorecard Emitter.
  parity-pipeline -> Portable Zero-Hardcoded-Path One-Shot Parity Pipeline Orchestrator.
  portability-audit -> Generic Toolkit Portability Auditor & Hardcoded-Path Normalizer.
  external-unpack -> Multi-root SHA-256 deduplicated external desktop component unpacker (PE rsrc, pkg Node overlay, Managed .NET, DWG/DWT, CUIX, COM TLB, CHM, ZIP/ADSKLIB, SQLite, text).
  native-forwarder-markers -> Cross-audit Ghidra marker comments against declared PE forwarded exports; supplemental, not semantic recovery.
  ghidra-resource-refs -> Literal resource-ID candidate index over exported Ghidra function text.
  packed-vector-strokes -> Source/hash-verified packed-nibble stroke decode and Rust static-data emission.
  cad-format-batch -> Batch SHX indexing over a real coverage inventory with per-file route-run hash evidence.
  cad-shx-decompile -> Decompile real AutoCAD SHX sources to SHP with Autodesk DUMPSHX and per-file evidence.
  extraction-route-coverage -> Read-only per-file extraction route inventory against a real application tree.
  extraction-run-evidence -> Rehash real route-run source, tool, and output artifacts against the per-file route inventory.
  source-bytes-batch -> Preserve unresolved real source files byte-for-byte before any language translation.
  zero-byte-preserve -> Preserve real zero-byte resource candidates with route-run evidence.
  manifest-reconcile -> Join two JSON file inventories by full path and rehash real installed targets.
  appx-blockmap -> Index package members, compressed blocks, and optional whole-file SHA-256 values.
  com-typelib-index -> Extract COM type-library metadata and exact source copies using Windows ITypeLib APIs.
  com-typelib-batch -> Run the real Windows type-library extractor for every coverage candidate with route evidence.
  autocad-shp-index -> Strict source index for AutoCAD SHP shape/font definitions (not a shape renderer/compiler).
  autocad-sysvar-catalog -> Index real AutoCAD sysvdlg.dat records and emit Rust static data.
  autocad-pgc-catalog -> Preserve AutoCAD Express PGC symbol-list records as Rust static data.
  autocad-svf-catalog -> Preserve AutoCAD system-variable SVF rows as Rust static data.
  libspel-codepage-maps -> Static libspel spell_init locale/codepage map reconstruction
  cad-qm-tree -> Real-source Qt QM batch index with per-file route-run hash evidence.
  literal-references -> Read-only ASCII/UTF-16 byte-literal search with file hashes, byte offsets, and scan-error accounting.
  opaque-assets -> Hash-addressed opaque-binary triage; optional one-byte XOR printable-yield probe (heuristic only)
  cmap-audit  -> Adobe PostScript CMap resource extraction and mapping index (extract_adobe_cmap_resources.py)
  pe-rsrc     -> Pure Python PE .rsrc DIALOGEX/STRING/VERSION extractor (deep_pe_rsrc_extractor.py)
  exact-source-supplement -> Exact-byte source file audit/supplement (supplement_exact_source_files.py)
  resource-audit -> Source PE resource-ID and decoded dialog/menu manifest reconciliation (audit_resource_manifest.py)
  duel        -> Dual-window live capture + UIA + shift/color advisor (live_duel.py)
  live-windows -> Read-only inventory of visible real windows with process, HWND, bounds, focus, and executable hash.
  uia-action -> Perform one explicitly selected UIA Invoke/Select/Toggle/SetValue action on a real window.
  multi-ai-operator -> Start the local multi-actor colored-cursor overlay with a continuous serialized input stream.
  reconcile   -> Binary DLU spec vs Rust source reconciler (spec_to_code_reconciler.py)
  patch-plan  -> Actionable DLU/Brain fix plan generator (auto_patch_generator.py)
  gate        -> Pre-release quality, security & 1px mutation scorecard (evolve_gate.py)
  strict-audit-> Denominator-locked strict parity checklist/audit v2 (strict_parity_audit.py)
  recognize   -> Visual diff, global/local/subpixel offsets, palette, contrast, structure & template matching (visual_recognize.py)
  parity-gate -> Zero-tolerance pixel + structural UIA lock/verify (parity_gate.py)
  evolve      -> Autonomous multi-round self-improving loop (evolution_loop.py)
  brain       -> Recall or record engineering lessons (evolve_brain.py)
"""
import os
import subprocess
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent

ROUTES = {
    "unpack": ("python", "smart_unpack.py"),
    "cuix-extract": ("python", "extract_cuix_ui_definitions.py"),
    "dx-shader-extract": ("python", "extract_directx_shaders.py"),
    "vlisp-extract": ("python", "extract_vlisp_packages.py"),
    "dwg-extract": ("python", "extract_dwg_containers.py"),
    "pak-extract": ("python", "extract_chromium_pak.py"),
    "xls-extract": ("python", "extract_xls_biff8.py"),
    "xor-mapfile-decode": ("python", "decode_xor_mapfile.py"),
    "source-asset-index": ("python", "index_source_and_script_assets.py"),
    "csmap-csd-extract": ("python", "extract_csmap_csd.py"),
    "asar-extract": ("python", "extract_asar_archives.py"),
    "lmdb-extract": ("python", "extract_lmdb_database.py"),
    "deflate-dat-extract": ("python", "extract_deflate_dat.py"),
    "unpack-to-rust": ("python", "transpile_unpacked_to_rust.py"),
    "command-spec-extract": ("python_module", "rust_generators.command_spec_extractor"),
    "command-codegen": ("python_module", "rust_generators.command_codegen"),
    "ui-spec-to-egui": ("python_module", "rust_generators.ui_spec_to_egui"),
    "cuix-icon-map": ("python_module", "rust_generators.cuix_icon_mapper"),
    "cuix-ribbon-codegen": ("python_module", "rust_generators.cuix_ribbon_codegen"),
    "icon-atlas-packager": ("python_module", "rust_generators.icon_atlas_packager"),
    "icon-parity-sync": ("python_module", "rust_generators.icon_parity_sync"),
    "stub-closure-auditor": ("python_module", "rust_generators.stub_closure_auditor"),
    "dialog-binding-auditor": ("python_module", "rust_generators.dialog_binding_auditor"),
    "sysvar-parity-auditor": ("python_module", "rust_generators.sysvar_parity_auditor"),
    "sysvar-spec-extractor": ("python_module", "rust_generators.sysvar_spec_extractor"),
    "real-corpus-verifier": ("python_module", "rust_generators.real_corpus_verifier"),
    "alias-parity-auditor": ("python_module", "rust_generators.alias_parity_auditor"),
    "ui-layout-parity-auditor": ("python_module", "rust_generators.ui_layout_parity_auditor"),
    "theme-parity-auditor": ("python_module", "rust_generators.theme_parity_auditor"),
    "ribbon-parity-auditor": ("python_module", "rust_generators.ribbon_parity_auditor"),
    "menu-shortcut-parity-auditor": ("python_module", "rust_generators.menu_shortcut_parity_auditor"),
    "visual-parity-auditor": ("python_module", "rust_generators.visual_screenshot_parity_auditor"),
    "live-ui-capture": ("python_module", "rust_generators.live_ui_capture"),
    "os-window-probe": ("python_module", "rust_generators.os_window_probe"),
    "reference-app-batch-harvester": ("python_module", "rust_generators.reference_app_batch_harvester"),
    "a11y-tree-auditor": ("python_module", "rust_generators.a11y_tree_auditor"),
    "interactive-click-parity-auditor": ("python_module", "rust_generators.interactive_click_parity_auditor"),
    "typography-icon-parity-auditor": ("python_module", "rust_generators.typography_icon_parity_auditor"),
    "parity-dashboard": ("python_module", "rust_generators.parity_dashboard"),
    "i18n-parity-audit": ("python_module", "rust_generators.i18n_parity_auditor"),
    "pe-rsrc-dialog-batch": ("python_module", "rust_generators.pe_rsrc_dialog_batch"),
    "binary-asset-rust": ("python_module", "rust_generators.binary_asset_indexer"),
    "egui-dialog-codegen": ("python_module", "rust_generators.egui_dialog_codegen"),
    "asset-i18n-sync": ("python_module", "rust_generators.asset_i18n_sync"),
    "format-codec-bridge": ("python_module", "rust_generators.format_codec_bridge"),
    "shader-to-wgsl": ("python_module", "rust_generators.shader_to_wgsl"),
    "dwg-entity-codegen": ("python_module", "rust_generators.dwg_entity_codegen"),
    "algo-behavior-lifter": ("python_module", "rust_generators.algo_behavior_lifter"),
    "rust-parity-injector": ("python_module", "rust_generators.rust_parity_injector"),
    "parity-oracle-verifier": ("python_module", "rust_generators.parity_oracle_verifier"),
    "parity-pipeline": ("python", "parity_pipeline.py"),
    "portability-audit": ("python", "portability_audit.py"),
    "external-unpack": ("python", "unpack_external_components.py"),
    "mnr-extract": ("python", "extract_autocad_mnr_icons.py"),
    "pkg-node-extract": ("python", "extract_pkg_node_overlay.py"),
    "ies-extract": ("python", "extract_ies_photometric.py"),
    "zip-extract": ("python", "extract_zip_containers.py"),
    "tar-extract": ("python", "extract_tar_containers.py"),
    "pe-7z-sfx": ("python", "extract_7z_pe_sfx.py"),
    "odis-fetch": ("python", "fetch_odis_manifest_payloads.py"),
    "msi-cabinets": ("python", "extract_msi_cabinets.py"),
    "cab-extract": ("python", "extract_cab_containers.py"),
    "msi-payload-map": ("python", "audit_msi_payload_mapping.py"),
    "msi-installed-paths": ("python", "audit_msi_installed_component_paths.py"),
    "msi-actions": ("python", "audit_msi_install_actions.py"),
    "onnx-audit": ("python", "extract_onnx_models.py"),
    "vba-projects": ("python", "extract_vba_project_sources.py"),
    "font-audit": ("python", "audit_font_metadata.py"),
    "image-audit": ("python", "audit_raster_image_metadata.py"),
    "cad-driver-audit": ("python", "audit_cad_driver_assets.py"),
    "dct-audit": ("python", "audit_dictionary_assets.py"),
    "chm-extract": ("python", "extract_chm_archives.py"),
    "slb-extract": ("python", "extract_autocad_slide_libraries.py"),
    "icu-dat-extract": ("python", "extract_icu_common_data.py"),
    "icu-object-audit": ("python", "audit_icu_data_objects.py"),
    "ssce-dct-audit": ("python", "extract_ssce_compressed_lexicons.py"),
    "lm4-morphology-preserve": ("python", "extract_lm4_morphology_dictionaries.py"),
    "libspel-codepage-maps": ("python", "extract_libspel_codepage_maps.py"),
    "native-decompile": ("python", "analyze_native_binary_with_ghidra.py"),
    "native-normalized-pcode": ("python", "analyze_native_normalized_pcode_with_ghidra.py"),
    "native-raw-pcode": ("python", "analyze_native_raw_pcode_with_ghidra.py"),
    "native-raw-pcode-batch": ("python", "analyze_native_raw_pcode_batch.py"),
    "native-decompile-batch": ("python", "analyze_native_batch_with_ghidra.py"),
    "native-decompile-parallel": ("python", "analyze_native_batch_parallel.py"),
    "native-decompile-large": ("python", "analyze_native_large_binary.py"),
    "native-decompile-recover": ("python", "recover_native_decompilation.py"),
    "native-decompile-queue": ("python", "analyze_native_queue_with_ghidra.py"),
    "native-batch-export": ("python", "export_native_batch_route_run.py"),
    "deep-gap-audit": ("python", "audit_deep_extraction_gaps.py"),
    "native-forwarder-markers": ("python", "audit_native_forwarder_markers.py"),
    "ghidra-resource-refs": ("python", "audit_ghidra_resource_id_refs.py"),
    "packed-vector-strokes": ("python", "decode_packed_vector_strokes.py"),
    "opaque-assets": ("python", "audit_opaque_asset_families.py"),
    "literal-references": ("python", "audit_literal_references.py"),
    "cmap-audit": ("python", "extract_adobe_cmap_resources.py"),
    "dst-audit": ("python", "extract_autodesk_dst_sheetsets.py"),
    "unicode-map-audit": ("python", "extract_adobe_unicode_mappings.py"),
    "xml-resource-audit": ("python", "extract_xml_resource_trees.py"),
    "lisp-project-audit": ("python", "extract_autolisp_project_trees.py"),
    "layer-record-audit": ("python", "extract_autocad_legacy_layer_records.py"),
    "pattern-definition-audit": ("python", "extract_autocad_pattern_definitions.py"),
    "pgp-record-audit": ("python", "extract_autocad_pgp_records.py"),
    "config-record-audit": ("python", "extract_autocad_config_files.py"),
    "ini-record-audit": ("python", "extract_autocad_ini_records.py"),
    "support-record-audit": ("python", "extract_autocad_support_records.py"),
    "type1-font-audit": ("python", "extract_type1_font_assets.py"),
    "adobe-font-catalog-audit": ("python", "extract_adobe_font_asset_catalogs.py"),
    "binary64-stream-audit": ("python", "extract_binary64_streams.py"),
    "cfbf-extract": ("python", "extract_cfbf_streams.py"),
    "cfbf-batch": ("python", "batch_cfbf_route_evidence.py"),
    "dgn-v8-extract": ("python", "extract_dgn_v8_streams.py"),
    "dgn-v7-extract": ("python", "extract_dgn_v7_records.py"),
    "microstation-rsc-index": ("python", "index_microstation_rsc_static.py"),
    "atlast-index": ("python", "extract_atlast_forth_source.py"),
    "iso-bmff-index": ("python", "extract_iso_bmff_structure.py"),
    "iso-bmff-batch": ("python", "batch_iso_bmff_index.py"),
    "autocad-psf-index": ("python", "extract_autocad_psf.py"),
    "autocad-slb-batch": ("python", "batch_autocad_slb_route.py"),
    "visual-lisp-fsl-index": ("python", "extract_visual_lisp_fsl.py"),
    "visual-lisp-fsl-batch": ("python", "batch_visual_lisp_fsl.py"),
    "v8-snapshot-extract": ("python", "extract_v8_context_snapshot.py"),
    "appx-blockmap": ("python", "extract_appx_blockmap.py"),
    "jet-mdb-extract": ("powershell32", "extract_jet_mdb.ps1"),
    "jet-mdb-route": ("python", "run_jet_mdb_route.py"),
    "ui-geometry-index": ("python", "extract_ui_geometry_label_list.py"),
    "nrbf-records": ("python", "extract_nrbf_records.py"),
    "nrbf-batch": ("python", "batch_safe_nrbf_route.py"),
    "autocad-shp-index": ("python", "extract_autocad_shp_definitions.py"),
    "autocad-sysvar-catalog": ("python", "extract_autocad_sysvdlg.py"),
    "autocad-pgc-catalog": ("python", "extract_autocad_pgc_catalog.py"),
    "autocad-svf-catalog": ("python", "extract_autocad_sysvar_svf.py"),
    "pe-rsrc": ("python", "deep_pe_rsrc_extractor.py"),
    "pe-section-inventory": ("python", "inventory_pe_code_sections.py"),
    "pe-resource-batch": ("python", "batch_pe_resource_inventory.py"),
    "resource-audit": ("python", "audit_resource_manifest.py"),
    "pe-resource-coverage": ("python", "audit_pe_resource_coverage.py"),
    "pe-resource-decode-coverage": ("python", "audit_pe_resource_decode_coverage.py"),
    "pe-resource-images": ("python", "audit_pe_resource_images.py"),
    "pe-resource-cursors": ("python", "audit_pe_resource_cursors.py"),
    "pe-resource-dxbc": ("python", "audit_pe_resource_dxbc.py"),
    "pe-resource-dib": ("python", "audit_pe_resource_dib.py"),
    "pe-resource-font-metrics": ("python", "audit_pe_resource_font_metrics.py"),
    "pe-resource-wxe-encoding-info": ("python", "audit_pe_resource_wxe_encoding_info.py"),
    "pe-resource-xml": ("python", "audit_pe_resource_xml.py"),
    "pe-resource-html": ("python", "audit_pe_resource_html.py"),
    "pe-resource-postscript": ("python", "audit_pe_resource_postscript.py"),
    "pe-resource-fsl-envelope": ("python", "audit_pe_resource_fsl_envelopes.py"),
    "pe-resource-typelib": ("python", "audit_pe_resource_typelibs.py"),
    "pe-resource-hlsl": ("python", "audit_pe_resource_hlsl.py"),
    "asset-bytes-rust": ("python", "asset_bytes_to_rust.py"),
    "extraction-route-coverage": ("python", "audit_extraction_route_coverage.py"),
    "extraction-run-evidence": ("python", "audit_extraction_run_evidence.py"),
    "source-bytes-batch": ("python", "batch_preserve_source_bytes.py"),
    "zero-byte-preserve": ("python", "preserve_zero_byte_resources.py"),
    "com-typelib-index": ("powershell", "extract_com_typelib_metadata.ps1"),
    "com-typelib-batch": ("python", "batch_com_typelib_metadata.py"),
    "coverage": ("python", "audit_unpack_coverage.py"),
    "manifest-reconcile": ("python", "reconcile_file_manifests.py"),
    "exact-source-supplement": ("python", "supplement_exact_source_files.py"),
    "pe-dump": ("python", "pe_full_asset_dumper.py"),
    "bin2rust": ("python", "binary_to_rust_bridge.py"),
    "cfg-lift": ("python", "x86_64_cfg_rust_lifter.py"),
    "rea-dispatch": ("python", "rea_decompile_dispatcher.py"),
    "batch-lift": ("python", "batch_rea_lifter.py"),
    "cad-unpack": ("python", "deep_cad_formats.py"),
    "cad-format-batch": ("python", "batch_cad_format_parser.py"),
    "cad-shx-decompile": ("python", "batch_autocad_shx_decompile.py"),
    "cad-qm-tree": ("python", "extract_qm_source_tree.py"),
    "cad-header-batch": ("python", "batch_cad_header_inventory.py"),
    "acb-decode": ("python", "acb_color_decoder.py"),
    "format-infer": ("python", "format_cipher_correlator.py"),
    "pqc-audit": ("python", "pqc_crypto_auditor.py"),
    "sec-crew": ("python", "security_crew_playbook.py"),
    "regress": ("python", "headless_regression_runner.py"),
    "e2e-pipeline": ("python", "e2e_parity_pipeline.py"),
    "synergy": ("python", "synergy_fusion_bus.py"),
    "xray": ("python", "universal_xray_oracle.py"),
    "migrate-eval": ("python", "migration_telemetry_engine.py"),
    "lean-recon": ("python", "lean_recon_engine.py"),
    "fuzz-oracle": ("python", "differential_fuzz_oracle.py"),
    "rtti-recover": ("python", "cpp_rtti_reconstructor.py"),
    "transpile": ("python", "c_to_rust_transpiler.py"),
    "polyglot": ("python", "polyglot_to_rust.py"),
    "managed-decompile": ("python", "decompile_managed_assembly.py"),
    "managed-decompile-batch": ("python", "decompile_managed_batch.py"),
    "rebuild": ("python", "app_rebuilder.py"),
    "forge": ("python", "phoenix_forge.py"),
    "apex": ("python", "apex_evolver.py"),
    "blueprint": ("python", "batch_ui_blueprint.py"),
    "ui-reconstruct": ("python", "universal_ui_reconstructor.py"),
    "theme-sync": ("python", "sync_os_theme_to_egui.py"),
    "replay": ("python", "behavior_replay_gate.py"),
    "baml": ("python", "deep_dotnet_baml_extractor.py"),
    "baml-decompile": ("python", "deep_baml_decompiler.py"),
    "baml-batch": ("python", "batch_baml_to_xaml.py"),
    "acb-batch": ("python", "batch_acb_colorbooks.py"),
    "baml-egui": ("python", "baml_to_egui_state.py"),
    "visual-align": ("python", "auto_visual_align_loop.py"),
    "visual-align-loop": ("python", "visual_align_closed_loop.py"),
    "anim-parity": ("python", "shader_anim_parity_engine.py"),
    "asar": ("python", "deep_asar_unpacker.py"),
    "apk": ("python", "deep_apk_inspector.py"),
    "duel": ("python", "live_duel.py"),
    "crawl-ui": ("python", "ui_state_crawler.py"),
    "runtime-harvest": ("python", "runtime_asset_harvester.py"),
    "reconcile": ("python", "spec_to_code_reconciler.py"),
    "patch-plan": ("python", "auto_patch_generator.py"),
    "gate": ("python", "evolve_gate.py"),
    "evolve": ("python", "evolution_loop.py"),
    "brain": ("python", "evolve_brain.py"),
    "doctor": ("python", "parity_doctor.py"),
    "advisor": ("python", "smart_fix_advisor.py"),
    "capture": ("python", "capture_win.py"),
    "diff": ("python", "vision_diff.py"),
    "recognize": ("python", "visual_recognize.py"),
    "strict-audit": ("python", "strict_parity_audit.py"),
    "parity-gate": ("python", "parity_gate.py"),
    "omni-nexus": ("python", "omni_desktop_nexus.py"),
    "full-compile": ("python", "universal_full_compiler.py"),
    "probe": ("pwsh", "probe_toolchain.ps1"),
    "uia": ("pwsh", "uia_snapshot.ps1"),
    "live-windows": ("powershell", "live_window_inventory.ps1"),
    "uia-action": ("powershell", "uia_action.ps1"),
    "multi-ai-operator": ("powershell", "start_multi_ai_operator.ps1"),
}


def emit_google_style_index() -> dict:
    import ast, json
    entries = []
    for cmd, (runner, script_name) in sorted(ROUTES.items()):
        sp = SCRIPTS / script_name
        desc = ""
        if runner == "python" and sp.exists():
            try:
                mod = ast.parse(sp.read_text(encoding="utf-8", errors="ignore"))
                desc = (ast.get_docstring(mod) or "").strip().splitlines()[0]
            except Exception:
                pass
        entries.append({
            "name": cmd,
            "runner": runner,
            "script": script_name,
            "description": desc,
            "entrypoint": str(sp),
        })
    return {"generator": "desktop-app-toolkit/toolkit.py", "skills_count": len(entries), "skills": entries}


def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "--emit-index":
        import json
        print(json.dumps(emit_google_style_index(), indent=2, ensure_ascii=False))
        sys.exit(0)
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        print(__doc__)
        print("Available subcommands:", ", ".join(sorted(ROUTES.keys())))
        sys.exit(0)

    cmd = sys.argv[1]
    if cmd not in ROUTES:
        print(f"Unknown subcommand: {cmd}. Available: {', '.join(sorted(ROUTES.keys()))}", file=sys.stderr)
        sys.exit(2)

    runner, script_name = ROUTES[cmd]
    target = str(SCRIPTS / script_name)
    rest = sys.argv[2:]
    if runner == "python":
        proc = subprocess.run([sys.executable, target, *rest])
    elif runner == "python_module":
        env = dict(os.environ)
        prev = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{SCRIPTS}{os.pathsep}{prev}" if prev else str(SCRIPTS)
        proc = subprocess.run([sys.executable, "-m", script_name, *rest], env=env)
    elif runner == "powershell32":
        powershell32 = Path(os.environ.get("WINDIR", r"C:\Windows")) / "SysWOW64" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        if not powershell32.is_file():
            print(f"32-bit Windows PowerShell is required but missing: {powershell32}", file=sys.stderr)
            sys.exit(2)
        proc = subprocess.run([str(powershell32), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", target, *rest])
    else:
        proc = subprocess.run(["powershell", "-ExecutionPolicy", "Bypass", "-File", target, *rest])
    sys.exit(proc.returncode)


if __name__ == "__main__":
    main()

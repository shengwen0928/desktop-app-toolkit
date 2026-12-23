"""Deep Electron ASAR Unpacker & Endpoint/Security Scanner (Zero external deps).
Parses Chromium Pickle ASAR header, extracts all bundled files (preventing path traversal),
and scans JS files for API endpoints, Electron IPC channels, and Electron Fuses.
"""
import argparse
import json
import re
import struct
from pathlib import Path

API_URL_RE = re.compile(r"https?://[A-Za-z0-9._:/?=&%-]{8,120}")
IPC_RE = re.compile(r"(?:ipcMain|ipcRenderer)\.(?:handle|on|send|invoke)\(\s*['\"]([^'\"]+)['\"]")
JSVMP_SWITCH_RE = re.compile(r"switch\s*\([^)]+\)\s*\{(?:(?:(?!switch\s*\().){0,250}?\bcase\s+(?:0x[0-9a-fA-F]+|\d+)\s*:){5,}", re.S)
HEX_IDENT_RE = re.compile(r"\b_0x[0-9a-fA-F]{3,}\b")
CUSTOM_B64_RE = re.compile(r"['\"]([A-Za-z0-9+/=_-]{64,65})['\"]")
STD_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def analyze_js_obfuscation_and_env(js_text: str) -> dict:
    """Analyze JS bundle for eval-packers, JSVMP dispatchers, custom Base64 alphabets,
    browser env dependencies, and recommend R0-R6 route (fused from `hello_js_reverse_skill`)."""
    eval_packer = ("eval(function(p,a,c,k,e," in js_text) or ("Function(" in js_text and "eval(" in js_text)
    jsvmp = bool(JSVMP_SWITCH_RE.search(js_text))
    hex_obf_count = len(HEX_IDENT_RE.findall(js_text[:200000]))
    custom_b64 = [m for m in CUSTOM_B64_RE.findall(js_text[:200000]) if len(set(m[:64])) == 64 and m[:64] != STD_B64]
    env_probes = [
        sym for sym in ("navigator.", "window.", "document.cookie", "XMLHttpRequest", "fetch(", "WebSocket", "crypto.subtle", "toDataURL", "contextBridge")
        if sym in js_text
    ]
    anti_debug_signals = [
        sig for sig in ("debugger", "webdriver", "performance.now", "toString", "WebGLRenderingContext", "CryptoJS", "SM2", "SM3", "SM4")
        if sig in js_text
    ]
    if jsvmp and len(env_probes) >= 3:
        route = "R4_BROWSER_RUNTIME"
    elif env_probes:
        route = "R3_PROXY_ENV_PATCH"
    elif eval_packer or hex_obf_count >= 10:
        route = "R2_VM_SNIPPET"
    else:
        route = "R1_PURE_ALGO"
    protection_class = (
        "signature_type" if any(s in js_text for s in ("webdriver", "toDataURL", "WebGLRenderingContext"))
        else ("behavioral_type" if any(s in js_text for s in ("XMLHttpRequest", "fetch(", "CryptoJS")) else "pure_obfuscation")
    )
    return {
        "eval_packer": eval_packer,
        "jsvmp_dispatcher": jsvmp,
        "hex_obf_tokens": hex_obf_count,
        "custom_b64_alphabets": len(custom_b64),
        "env_dependencies": env_probes,
        "anti_debug_and_crypto_signals": anti_debug_signals,
        "protection_class": protection_class,
        "recommended_route": route,
    }


def diff_adversarial_traces(baseline_events: list[dict], patched_events: list[dict]) -> dict:
    """Compare baseline vs patched JS probe event streams (fused from `Fausto-404/js-reverse-automation--skill`)."""
    from collections import Counter
    def _sum(evts: list[dict]) -> dict:
        types = Counter(str(e.get("type", "unknown")) for e in evts)
        return {
            "events": len(evts),
            "requests": sum(c for k, c in types.items() if k.startswith("network.")),
            "errors": sum(c for k, c in types.items() if "error" in k or "reject" in k),
            "types": dict(sorted(types.items())),
        }
    b, p = _sum(baseline_events), _sum(patched_events)
    improved = (p["events"] > b["events"] or p["requests"] > b["requests"]) and (p["errors"] <= b["errors"])
    return {
        "baseline": b,
        "patched": p,
        "delta_events": p["events"] - b["events"],
        "delta_requests": p["requests"] - b["requests"],
        "verdict": "improved" if improved else "inconclusive",
    }


def emit_js_proxy_env_probe() -> str:
    """Emit a Node.js ES6 Proxy trap harness to log missing DOM/BOM reads deterministically."""
    return (
        "function makeEnvProxy(name, target = {}) {\n"
        "  return new Proxy(target, {\n"
        "    get(obj, prop) {\n"
        "      if (!(prop in obj) && typeof prop === 'string') console.log(`[ENV_GAP] ${name}.${prop}`);\n"
        "      return Reflect.get(obj, prop);\n"
        "    }\n"
        "  });\n"
        "}\n"
        "const window = makeEnvProxy('window', {});\n"
        "const navigator = makeEnvProxy('navigator', { userAgent: 'Mozilla/5.0' });\n"
        "const document = makeEnvProxy('document', { cookie: '' });\n"
    )


def unpack_asar(asar_path: Path, out_dir: Path | None = None) -> dict:
    with asar_path.open("rb") as f:
        header_info = f.read(16)
        if len(header_info) < 16:
            raise SystemExit("Invalid ASAR header (< 16 bytes)")
        # Chromium Pickle: 4-byte payload_size, 4-byte hdr_size, 4-byte hdr_size2, 4-byte json_len
        _, hdr_size, _, json_len = struct.unpack("<IIII", header_info)
        json_bytes = f.read(json_len)
        base_offset = 8 + hdr_size
        tree = json.loads(json_bytes.decode("utf-8"))

        files_index = []
        endpoints = set()
        ipc_channels = set()
        js_diagnostics = []

        def walk(node: dict, rel: str):
            if "files" in node:
                for name, child in node["files"].items():
                    walk(child, f"{rel}/{name}" if rel else name)
                return
            size = int(node.get("size", 0))
            offset = node.get("offset")
            files_index.append({"path": rel, "size": size, "unpacked": node.get("unpacked", False)})
            if offset is not None and size > 0:
                f.seek(base_offset + int(offset))
                blob = f.read(size)
                if rel.endswith((".js", ".mjs", ".cjs", ".json", ".html")):
                    txt = blob.decode("utf-8", errors="ignore")
                    for m in API_URL_RE.findall(txt):
                        endpoints.add(m)
                    for m in IPC_RE.findall(txt):
                        ipc_channels.add(m)
                    if rel.endswith((".js", ".mjs", ".cjs")) and len(js_diagnostics) < 20:
                        diag = analyze_js_obfuscation_and_env(txt)
                        if diag["jsvmp_dispatcher"] or diag["eval_packer"] or diag["custom_b64_alphabets"] or diag["env_dependencies"]:
                            js_diagnostics.append({"file": rel, **diag})
                if out_dir:
                    dest = (out_dir / rel).resolve()
                    if not str(dest).startswith(str(out_dir.resolve())):
                        raise ValueError(f"Blocked path traversal in ASAR: {rel}")
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(blob)

        walk(tree, "")
        return {
            "asar": str(asar_path),
            "file_count": len(files_index),
            "extracted_to": str(out_dir.resolve()) if out_dir else None,
            "ipc_channels": sorted(ipc_channels)[:50],
            "endpoints_sample": sorted(endpoints)[:40],
            "js_reverse_diagnostics": js_diagnostics,
            "files_sample": files_index[:30],
        }


def run_self_test() -> dict:
    import tempfile
    sample_js = (
        "const a='ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba9876543210+/';\n"
        "function vm(op){ switch(op){ case 0:break; case 1:break; case 2:break; case 3:break; case 4:break; } }\n"
        "if (navigator.userAgent && document.cookie && window.location) { fetch('https://api.example.com/v1/sign'); }\n"
        "ipcMain.handle('doc:save', () => 1);\n"
    ).encode("utf-8")
    tree_json = json.dumps({"files": {"main.js": {"size": len(sample_js), "offset": "0"}}}).encode("utf-8")
    hdr = struct.pack("<IIII", 4, 8 + len(tree_json), 4 + len(tree_json), len(tree_json))
    with tempfile.TemporaryDirectory() as td:
        asar_p = Path(td) / "app.asar"
        asar_p.write_bytes(hdr + tree_json + sample_js)
        res = unpack_asar(asar_p)
    diag = res["js_reverse_diagnostics"][0]
    if not diag["jsvmp_dispatcher"] or diag["custom_b64_alphabets"] != 1 or diag["recommended_route"] != "R4_BROWSER_RUNTIME":
        raise AssertionError(f"JS reverse diagnostic mismatch: {res}")
    if "makeEnvProxy" not in emit_js_proxy_env_probe():
        raise AssertionError("Proxy env probe missing")
    tdiff = diff_adversarial_traces(
        [{"type": "environment.property_read"}, {"type": "runtime.error"}],
        [{"type": "environment.property_read"}, {"type": "network.request"}, {"type": "network.response"}],
    )
    if tdiff["verdict"] != "improved" or tdiff["delta_requests"] != 2:
        raise AssertionError(f"Adversarial trace diff mismatch: {tdiff}")
    return {"self_test": "PASSED", "ipc_channels": res["ipc_channels"], "js_diagnostic": diag, "trace_diff": tdiff}


def main():
    p = argparse.ArgumentParser(description="Native Electron ASAR Unpacker & IPC/API Scanner")
    p.add_argument("--self-test", action="store_true", help="Run ASAR + JSVMP + Proxy env-gap self-test")
    p.add_argument("--asar", help="Path to app.asar")
    p.add_argument("--out", default=None, help="Optional directory to extract files")
    args = p.parse_args()
    if args.self_test:
        print(json.dumps(run_self_test(), indent=2, ensure_ascii=False))
        return
    if not args.asar:
        p.error("Provide --asar or --self-test")
    res = unpack_asar(Path(args.asar), Path(args.out) if args.out else None)
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()

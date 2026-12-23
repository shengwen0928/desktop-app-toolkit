"""Defensive Security Crew Playbook, OCSF Telemetry & Shadow Graph (`security_crew_playbook.py`).
Fuses defensive architectural patterns from PentestAgent (Crew + Playbook + Shadow
Knowledge Graph), Decepticon (Fail-Closed Scope/ROE Gate + OCSF Event Stream), and
HexStrike (Target Tech Profiler + Mitigation Scoring) into a strictly defensive,
authorized-target PE & workspace hardening auditor:
  Phase 0: Fail-Closed Scope Gate & Tech Stack Profiler
  Phase 1: PE Binary Hardening (ASLR, HighEntropyVA, DEP/NX, CFG, Authenticode)
  Phase 2: Attack Surface & Unsafe IAT API Inventory
  Phase 3: PQC Quantum Posture (`pqc_crypto_auditor`) & Secret Hygiene
Outputs `security_crew_graph.json`, `security_events.ocsf.jsonl`, and `security_crew_report.md`.
"""
from __future__ import annotations

import argparse
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path

import pefile

from pqc_crypto_auditor import audit_bytes

UNSAFE_CRT_APIS = {
    "strcpy", "strcat", "sprintf", "vsprintf", "gets", "scanf",
    "memcpy", "wcscpy", "wcscat", "swprintf",
}
DYNAMIC_LOAD_APIS = {"LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "WinExec", "ShellExecuteA", "ShellExecuteW"}

SECRET_REGEXES = [
    ("PRIVATE_KEY_HEADER", re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("AWS_ACCESS_KEY", re.compile(rb"\bAKIA[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", re.compile(rb"\bghp_[A-Za-z0-9]{36}\b")),
]


@dataclass
class AuditFinding:
    worker: str
    target: str
    severity: str  # CRITICAL | HIGH | MEDIUM | INFO
    category: str
    evidence: str
    remediation: str
    framework_tags: dict[str, str] = field(default_factory=dict)
    verified: bool = True


@dataclass
class KnowledgeGraph:
    nodes: list[dict] = field(default_factory=list)
    edges: list[dict] = field(default_factory=list)

    def add_node(self, node_id: str, kind: str, **attrs) -> None:
        self.nodes.append({"id": node_id, "kind": kind, **attrs})

    def add_edge(self, src: str, rel: str, dst: str) -> None:
        self.edges.append({"src": src, "rel": rel, "dst": dst})


def worker_pe_hardening(pe_path: Path) -> tuple[dict, list[AuditFinding]]:
    pe = pefile.PE(str(pe_path), fast_load=False)
    try:
        dc = pe.OPTIONAL_HEADER.DllCharacteristics
        aslr = bool(dc & 0x0040)
        high_entropy = bool(dc & 0x0020)
        dep = bool(dc & 0x0100)
        cfg = bool(dc & 0x4000)
        sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]  # IMAGE_DIRECTORY_ENTRY_SECURITY
        signed = sec_dir.VirtualAddress != 0 and sec_dir.Size > 0

        unsafe_hits = []
        dyn_hits = []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    if imp.name:
                        fn = imp.name.decode("ascii", errors="replace")
                        if fn in UNSAFE_CRT_APIS:
                            unsafe_hits.append(fn)
                        if fn in DYNAMIC_LOAD_APIS:
                            dyn_hits.append(fn)
    finally:
        pe.close()

    findings: list[AuditFinding] = []
    if not aslr or not dep:
        findings.append(AuditFinding(
            worker="BinaryHardeningWorker",
            target=pe_path.name,
            severity="HIGH",
            category="MISSING_MITIGATION",
            evidence=f"ASLR={aslr}, DEP={dep}, HighEntropyVA={high_entropy}, CFG={cfg}",
            remediation="Enable /DYNAMICBASE, /HIGHENTROPYVA, /NXCOMPAT, and /GUARD:CF at link time.",
        ))
    if not signed:
        findings.append(AuditFinding(
            worker="BinaryHardeningWorker",
            target=pe_path.name,
            severity="MEDIUM",
            category="UNSIGNED_BINARY",
            evidence="IMAGE_DIRECTORY_ENTRY_SECURITY is empty",
            remediation="Sign release binaries with Authenticode before distribution.",
        ))
    if unsafe_hits:
        findings.append(AuditFinding(
            worker="IatSurfaceWorker",
            target=pe_path.name,
            severity="MEDIUM",
            category="UNSAFE_CRT_IMPORTS",
            evidence=f"Imported unsafe C APIs: {', '.join(sorted(set(unsafe_hits)))}",
            remediation="Replace with bounds-checked equivalents or memory-safe Rust implementations.",
        ))

    raw_bytes_pe = pe_path.read_bytes()
    ipc_pipes = [fn for fn in ("CreateNamedPipeW", "CreateNamedPipeA", "ConnectNamedPipe") if fn.encode("ascii") in raw_bytes_pe]
    if ipc_pipes:
        findings.append(AuditFinding(
            worker="ThickClientSurfaceWorker",
            target=pe_path.name,
            severity="INFO",
            category="THICK_CLIENT_NAMED_PIPE_IPC",
            evidence=f"Named pipe IPC symbols detected: {', '.join(ipc_pipes)}",
            remediation="Enforce explicit DACL / client impersonation checks on named pipe servers.",
            framework_tags={"cwe": "CWE-284", "attack": "T1559", "d3fend": "D3-EAL", "nist": "AC-3"},
        ))
    if any(d in dyn_hits for d in ("LoadLibraryA", "LoadLibraryW")) and b"SetDefaultDllDirectories" not in raw_bytes_pe:
        findings.append(AuditFinding(
            worker="ThickClientSurfaceWorker",
            target=pe_path.name,
            severity="LOW",
            category="THICK_CLIENT_DLL_SEARCH_ORDER",
            evidence=f"Dynamic loader {', '.join(sorted(set(dyn_hits)))} without SetDefaultDllDirectories hardening",
            remediation="Call SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) or use LOAD_LIBRARY_SEARCH_* flags.",
            framework_tags={"cwe": "CWE-427", "attack": "T1574.001", "d3fend": "D3-SYSV", "nist": "SI-7"},
        ))

    from format_cipher_correlator import detect_pe_packers
    raw_bytes = pe_path.read_bytes()
    packers = detect_pe_packers(raw_bytes)
    anti_dbg_sigs = (
        b"IsDebuggerPresent", b"CheckRemoteDebuggerPresent", b"NtQueryInformationProcess",
        b"NtSetInformationThread", b"NtQuerySystemInformation", b"QueryPerformanceCounter",
        b"GetThreadContext", b"OutputDebugString", b"BlockInput",
    )
    anti_debug_apis = [s.decode("ascii") for s in anti_dbg_sigs if s in raw_bytes]
    if anti_debug_apis:
        findings.append(AuditFinding(
            worker="PeHardeningWorker",
            target=pe_path.name,
            severity="INFO",
            category="ANTI_DEBUG_MECHANISMS",
            evidence=f"Anti-debug APIs detected (yaklang matrix): {', '.join(anti_debug_apis)}",
            remediation="Use Frida/ScyllaHide PEB/NtQIP hooks during authorized dynamic analysis.",
            framework_tags={"cwe": "CWE-656", "attack": "T1622", "d3fend": "D3-DA", "nist": "SI-7"},
        ))
    if packers:
        findings.append(AuditFinding(
            worker="PeHardeningWorker",
            target=pe_path.name,
            severity="INFO",
            category="PACKED_OR_PROTECTED_BINARY",
            evidence=f"Detected packer/protector signatures: {', '.join(packers)}",
            remediation="Unpack or dump post-OEP memory image before static CFG lifting.",
            framework_tags={"cwe": "CWE-656", "attack": "T1027.002", "d3fend": "D3-DA", "nist": "SI-7"},
        ))

    meta = {
        "file": pe_path.name,
        "aslr": aslr,
        "high_entropy_va": high_entropy,
        "dep": dep,
        "cfg": cfg,
        "signed": signed,
        "packers": packers,
        "anti_debug_apis": anti_debug_apis,
        "unsafe_crt_count": len(unsafe_hits),
        "dynamic_load_apis": sorted(set(dyn_hits)),
        "thick_client_ipc_pipes": ipc_pipes,
    }
    return meta, findings


def worker_crypto_and_secrets(file_path: Path) -> list[AuditFinding]:
    raw = file_path.read_bytes()
    findings: list[AuditFinding] = []
    from lean_recon_engine import recover_algorithm_symbols
    algos = recover_algorithm_symbols(raw)
    if algos:
        findings.append(AuditFinding(
            worker="CryptoAlgoWorker",
            target=file_path.name,
            severity="INFO",
            category="EMBEDDED_CRYPTO_CONSTANTS",
            evidence=f"Detected stripped algorithm constants: {', '.join(algos)}",
            remediation="Verify key management, mode of operation, and PQC migration impact.",
            framework_tags={"cwe": "CWE-327", "attack": "T1027", "d3fend": "D3-DA", "nist": "SC-13"},
        ))
    pqc = audit_bytes(raw, file_path.name)
    if pqc["posture"] == "CRITICAL_SHOR_VULNERABLE":
        findings.append(AuditFinding(
            worker="PqcCryptoWorker",
            target=file_path.name,
            severity="MEDIUM",
            category="QUANTUM_VULNERABLE_CRYPTO",
            evidence=f"Shor-vulnerable markers: {pqc['shor_vulnerable_hits']}",
            remediation="Plan migration to FIPS 203 ML-KEM-768 / FIPS 204 ML-DSA-65.",
        ))
    for sname, pat in SECRET_REGEXES:
        if pat.search(raw):
            findings.append(AuditFinding(
                worker="SecretHygieneWorker",
                target=file_path.name,
                severity="CRITICAL",
                category="HARDCODED_SECRET",
                evidence=f"Matched pattern {sname}",
                remediation="Remove credential immediately, rotate key, and load from OS secret store.",
            ))
    return findings


FRAMEWORK_MAP: dict[str, dict[str, str]] = {
    "missing_aslr": {"cwe": "CWE-119", "attack": "T1203", "d3fend": "D3-SA", "nist": "PR.DS"},
    "missing_dep_nx": {"cwe": "CWE-119", "attack": "T1203", "d3fend": "D3-EX", "nist": "PR.DS"},
    "missing_cfg": {"cwe": "CWE-123", "attack": "T1055", "d3fend": "D3-CFG", "nist": "PR.IP"},
    "unsafe_api_import": {"cwe": "CWE-120", "attack": "T1055", "d3fend": "D3-DA", "nist": "DE.CM"},
    "shor_vulnerable_crypto": {"cwe": "CWE-327", "attack": "T1600", "d3fend": "D3-KM", "nist": "PR.DS-1"},
    "supply_chain_script_risk": {"cwe": "CWE-94", "attack": "T1059", "d3fend": "D3-SCPA", "nist": "PR.IP-12"},
}


def worker_supply_chain_scripts(target_path: Path, max_scripts: int = 25) -> list[AuditFinding]:
    """CLS-Certify / skill-audit-skills style defensive supply-chain & script poisoning check."""
    findings: list[AuditFinding] = []
    if target_path.is_file():
        return findings
    patterns = [
        ("Invoke-Expression", "HIGH", "Dynamic PowerShell execution sink (Invoke-Expression)"),
        ("CreateRemoteThread", "CRITICAL", "Remote process injection API reference"),
        ("VirtualAllocEx", "HIGH", "Cross-process executable memory allocation reference"),
        ("eval(", "MEDIUM", "Dynamic code evaluation sink (eval)"),
    ]
    scripts: list[Path] = []
    for ext in ("*.ps1", "*.py", "*.bat", "*.js"):
        scripts.extend(sorted(target_path.glob(ext)))
    for sp in scripts[:max_scripts]:
        try:
            txt = sp.read_text(encoding="utf-8", errors="ignore")
            for pat, sev, desc in patterns:
                if pat in txt:
                    findings.append(AuditFinding(
                        worker="supply_chain_auditor",
                        target=sp.name,
                        severity=sev,
                        category="supply_chain_script_risk",
                        evidence=f"{desc} matched pattern `{pat}`",
                        remediation="Replace dynamic evaluation with typed static dispatch or fail-closed allowlists.",
                        framework_tags=FRAMEWORK_MAP["supply_chain_script_risk"],
                        verified=True,
                    ))
        except Exception:
            pass
    return findings


def validate_authorized_scope(target_path: Path) -> Path:
    """Fail-closed scope gate: reject wildcards or non-existent targets before auditing."""
    raw = str(target_path)
    if any(ch in raw for ch in ("*", "?", "|", ";")):
        raise ValueError(f"Fail-closed ROE violation: wildcard/shell metacharacter in target '{raw}'")
    resolved = target_path.resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Fail-closed scope check: target does not exist: {resolved}")
    return resolved


def profile_target_stack(files: list[Path]) -> list[str]:
    """HexStrike-style target tech stack profiler."""
    stacks = {"Native-PE-x64"}
    for fp in files[:10]:
        try:
            head = fp.read_bytes()[:65536]
            if b"mscoree.dll" in head or b"BSJB" in head:
                stacks.add(".NET/WPF")
            if b"Qt5Core" in head or b"Qt6Core" in head:
                stacks.add("Qt")
            if b"electron" in head.lower() or b"V8" in head:
                stacks.add("Chromium/Electron")
            if b"rust_eh_personality" in head or b".rustc" in head:
                stacks.add("Rust")
        except Exception:
            pass
    return sorted(stacks)


def run_security_crew(target_path: Path, out_dir: Path, max_files: int = 20) -> dict:
    target_path = validate_authorized_scope(target_path)
    out_dir.mkdir(parents=True, exist_ok=True)
    if target_path.is_file():
        files = [target_path]
    else:
        files = []
        for ext in ("*.exe", "*.dll", "*.arx"):
            files.extend(sorted(target_path.glob(ext)))
        files = files[:max_files]

    detected_stacks = profile_target_stack(files)
    graph = KnowledgeGraph()
    all_findings: list[AuditFinding] = []
    hardening_rows: list[dict] = []
    ocsf_events: list[dict] = []
    sev_id_map = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}

    def _audit_one(fp: Path):
        meta, f1 = worker_pe_hardening(fp)
        f2 = worker_crypto_and_secrets(fp)
        return meta, f1 + f2

    with ThreadPoolExecutor(max_workers=4) as pool:
        for meta, f_list in pool.map(_audit_one, files):
            hardening_rows.append(meta)
            all_findings.extend(f_list)
            tid = f"binary:{meta['file']}"
            graph.add_node(tid, "binary", **{k: v for k, v in meta.items() if k != "file"})
            for idx, f in enumerate(f_list):
                fid = f"finding:{meta['file']}:{idx}"
                graph.add_node(fid, "finding", severity=f.severity, category=f.category, evidence=f.evidence)
                graph.add_edge(tid, "HAS_FINDING", fid)
                ocsf_events.append({
                    "class_uid": 2004,
                    "class_name": "Detection Finding",
                    "time": int(time.time()),
                    "severity_id": sev_id_map.get(f.severity, 1),
                    "severity": f.severity,
                    "finding_info": {"title": f.category, "desc": f.evidence},
                    "resources": [{"name": f.target, "type": "PE Binary"}],
                    "remediation": f.remediation,
                })

    script_findings = worker_supply_chain_scripts(target_path)
    all_findings.extend(script_findings)

    # Evidence consistency gate + MITRE/NIST/CWE enrichment + Pheromone priority ranking
    pheromone_scores: dict[str, int] = {}
    sev_weight = {"CRITICAL": 25, "HIGH": 12, "MEDIUM": 4, "LOW": 2, "INFO": 1}
    for f in all_findings:
        if not f.framework_tags:
            for k, tags in FRAMEWORK_MAP.items():
                if k in f.category.lower() or ("aslr" in f.category.lower() and k == "missing_aslr") or ("dep" in f.category.lower() and k == "missing_dep_nx") or ("cfg" in f.category.lower() and k == "missing_cfg"):
                    f.framework_tags = tags
                    break
            if not f.framework_tags:
                f.framework_tags = FRAMEWORK_MAP["unsafe_api_import"]
        pheromone_scores[f.target] = pheromone_scores.get(f.target, 0) + sev_weight.get(f.severity, 1)

    priority_lift_queue = [
        {"target": k, "pheromone_score": v}
        for k, v in sorted(pheromone_scores.items(), key=lambda kv: (-kv[1], kv[0]))[:30]
    ]

    sev_counts = {}
    for f in all_findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

    penalty = sev_counts.get("CRITICAL", 0) * 25 + sev_counts.get("HIGH", 0) * 10 + sev_counts.get("MEDIUM", 0) * 3
    posture_score = max(0, 100 - min(100, penalty))

    report = {
        "playbook": "DefensiveSecurityCrewPlaybook-v3",
        "detected_stacks": detected_stacks,
        "files_audited": len(hardening_rows),
        "findings_count": len(all_findings),
        "posture_score": posture_score,
        "severity_summary": sev_counts,
        "priority_lift_queue": priority_lift_queue,
        "hardening_matrix": hardening_rows,
        "findings": [asdict(f) for f in all_findings],
    }
    (out_dir / "security_crew_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    (out_dir / "security_crew_graph.json").write_text(json.dumps(asdict(graph), indent=2, ensure_ascii=False), encoding="utf-8")
    (out_dir / "security_events.ocsf.jsonl").write_text(
        "\n".join(json.dumps(ev, ensure_ascii=False) for ev in ocsf_events) + ("\n" if ocsf_events else ""),
        encoding="utf-8",
    )

    md_lines = [
        "# Defensive Security Crew Audit Report",
        f"- Files Audited: `{len(hardening_rows)}`",
        f"- Findings: `{len(all_findings)}` ({sev_counts})",
        "",
        "## Findings",
    ]
    for f in all_findings[:30]:
        md_lines.append(f"- **[{f.severity}]** `{f.target}` ({f.category}): {f.evidence} -> *{f.remediation}*")
    (out_dir / "security_crew_report.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    return {k: v for k, v in report.items() if k not in ("hardening_matrix", "findings")}


def run_self_test() -> dict:
    import subprocess
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        rs = td_p / "sec_sample.rs"
        dll = td_p / "sec_sample.dll"
        rs.write_text('#[no_mangle] pub extern "C" fn ping() -> i32 { 1 }\n', encoding="utf-8")
        subprocess.run(["rustc", "--crate-type", "cdylib", str(rs), "-o", str(dll)], check=True)
        res = run_security_crew(dll, td_p / "out")
        if res["files_audited"] != 1:
            raise AssertionError(f"Expected 1 audited binary, got {res}")
        if not (td_p / "out" / "security_crew_graph.json").is_file():
            raise AssertionError("Missing security_crew_graph.json")
    return {"self_test": "PASSED", **res}


def main():
    p = argparse.ArgumentParser(description="Defensive Security Crew Playbook & Shadow Knowledge Graph")
    p.add_argument("--target", help="PE binary or directory to audit")
    p.add_argument("--out", default="./sec_crew_out", help="Output directory")
    p.add_argument("--max", type=int, default=20)
    p.add_argument("--self-test", action="store_true", help="Compile test DLL -> run 3-phase crew audit")
    args = p.parse_args()

    if args.self_test:
        print(json.dumps(run_self_test(), indent=2, ensure_ascii=False))
        return
    if not args.target:
        p.error("--target is required unless --self-test is passed")
    print(json.dumps(run_security_crew(Path(args.target), Path(args.out), max_files=args.max), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()

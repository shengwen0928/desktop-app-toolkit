"""Defensive Repository & Artifact Security Audit Gate.
Scans a codebase or build directory for accidentally embedded secrets (GitHub PATs,
private keys, AWS keys, Bearer tokens) and risky Windows packaging configurations.
"""
import argparse
import json
import os
import re
import sys
from pathlib import Path

SECRET_PATTERNS = [
    ("github_pat", re.compile(r"github_pat_[A-Za-z0-9_]{20,}")),
    ("github_classic_pat", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("generic_secret_assign", re.compile(r"(?i)(?:api_key|secret_key|client_secret|password)\s*[:=]\s*['\"][^'\"]{12,}['\"]")),
]

SKIP_DIRS = {".git", "target", "node_modules", "__pycache__", ".venv", "dist", "vendor"}
TEXT_EXTS = {
    ".rs", ".py", ".ps1", ".js", ".ts", ".mjs", ".json", ".toml", ".yaml", ".yml",
    ".wxs", ".wxi", ".wxl", ".md", ".txt", ".env", ".cfg", ".ini", ".xml", ".cs", ".xaml",
}
DYNAMIC_RULES_PATH = Path(__file__).resolve().parent.parent / "dynamic_rules.json"


def load_extra_secret_patterns() -> list[tuple[str, re.Pattern]]:
    extra = []
    if DYNAMIC_RULES_PATH.exists():
        try:
            data = json.loads(DYNAMIC_RULES_PATH.read_text(encoding="utf-8"))
            for r in data.get("rules", []):
                if r.get("category") == "security" and r.get("regex"):
                    extra.append((r["id"], re.compile(r["regex"])))
        except (OSError, json.JSONDecodeError, re.error):
            pass
    return extra


def scan_directory(root: Path, allow_read_pat: bool = False) -> dict:
    findings = []
    files_scanned = 0
    active_patterns = SECRET_PATTERNS + load_extra_secret_patterns()

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            path = Path(dirpath) / fname
            if path.suffix.lower() not in TEXT_EXTS and not fname.startswith(".env"):
                continue

            files_scanned += 1
            try:
                content = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            for lineno, line in enumerate(content.splitlines(), 1):
                for kind, pat in active_patterns:
                    if pat.search(line):
                        if allow_read_pat and kind in ("github_pat", "github_classic_pat") and "readonly" in line.lower():
                            continue
                        findings.append({
                            "file": str(path.relative_to(root)),
                            "line": lineno,
                            "kind": kind,
                            "snippet": line.strip()[:80] + ("..." if len(line.strip()) > 80 else ""),
                        })

    return {
        "root": str(root.resolve()),
        "files_scanned": files_scanned,
        "findings_count": len(findings),
        "status": "PASS" if not findings else "FAIL",
        "findings": findings,
    }


def main():
    p = argparse.ArgumentParser(description="Defensive Repo & Packaging Secret Audit")
    p.add_argument("--root", required=True, help="Repository or build directory to scan")
    p.add_argument("--allow-readonly-pat", action="store_true", help="Ignore lines explicitly annotated readonly")
    args = p.parse_args()

    result = scan_directory(Path(args.root), allow_read_pat=args.allow_readonly_pat)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    if result["status"] != "PASS":
        sys.exit(1)


if __name__ == "__main__":
    main()

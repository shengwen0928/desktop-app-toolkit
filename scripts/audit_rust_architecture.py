"""Rust Desktop Architecture & Zero-Skeleton Gate (inspired by craft-anything xtask & ADR 0003).
Checks Rust source files for:
  - `todo!()` / `unimplemented!()` placeholders (Zero-Skeleton Law)
  - `unsafe` blocks missing a preceding `// SAFETY:` comment
  - `std::sync::Mutex` usage when a project wrapper is preferred (advisory)
"""
import argparse
import json
import os
import re
import sys
from pathlib import Path

SKIP_DIRS = {".git", "target", "vendor", "node_modules"}
TODO_RE = re.compile(r"\b(?:todo|unimplemented)!\s*\(")
UNSAFE_RE = re.compile(r"\bunsafe\s*(?:\{|fn\b|impl\b)")
DYNAMIC_RULES_PATH = Path(__file__).resolve().parent.parent / "dynamic_rules.json"


def load_extra_arch_patterns() -> list[tuple[str, re.Pattern]]:
    extra = []
    if DYNAMIC_RULES_PATH.exists():
        try:
            data = json.loads(DYNAMIC_RULES_PATH.read_text(encoding="utf-8"))
            for r in data.get("rules", []):
                if r.get("category") == "architecture" and r.get("regex"):
                    extra.append((r["id"], re.compile(r["regex"])))
        except (OSError, json.JSONDecodeError, re.error):
            pass
    return extra


def audit_rust_tree(root: Path, strict_mutex: bool = False) -> dict:
    violations = []
    advisories = []
    files_checked = 0
    extra_patterns = load_extra_arch_patterns()

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            if not fname.endswith(".rs"):
                continue
            path = Path(dirpath) / fname
            rel = str(path.relative_to(root))
            is_test = "tests" in path.parts or fname.endswith("_test.rs") or fname == "tests.rs"
            files_checked += 1

            try:
                lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue

            for idx, line in enumerate(lines):
                lineno = idx + 1
                stripped = line.strip()
                if stripped.startswith("//"):
                    continue

                if not is_test and TODO_RE.search(line):
                    violations.append({"file": rel, "line": lineno, "rule": "zero-skeleton", "detail": stripped[:90]})

                if UNSAFE_RE.search(line) and "allow(unsafe_code)" not in line:
                    prev_lines = "\n".join(lines[max(0, idx - 3):idx])
                    if "SAFETY:" not in prev_lines and "SAFETY:" not in line:
                        violations.append({"file": rel, "line": lineno, "rule": "unsafe-missing-safety-comment", "detail": stripped[:90]})

                if "std::sync::Mutex" in line:
                    entry = {"file": rel, "line": lineno, "rule": "std-sync-mutex", "detail": stripped[:90]}
                    if strict_mutex:
                        violations.append(entry)
                    else:
                        advisories.append(entry)

                for rule_id, pat in extra_patterns:
                    if not is_test and pat.search(line):
                        violations.append({"file": rel, "line": lineno, "rule": rule_id, "detail": stripped[:90]})

    return {
        "root": str(root.resolve()),
        "files_checked": files_checked,
        "violations_count": len(violations),
        "advisories_count": len(advisories),
        "status": "PASS" if not violations else "FAIL",
        "violations": violations[:50],
        "advisories": advisories[:20],
    }


def main():
    p = argparse.ArgumentParser(description="Rust Desktop Architecture & Zero-Skeleton Gate")
    p.add_argument("--root", required=True, help="Rust workspace root directory")
    p.add_argument("--strict-mutex", action="store_true", help="Treat std::sync::Mutex as violation")
    args = p.parse_args()

    res = audit_rust_tree(Path(args.root), strict_mutex=args.strict_mutex)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    if res["status"] != "PASS":
        sys.exit(1)


if __name__ == "__main__":
    main()

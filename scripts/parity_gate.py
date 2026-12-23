"""Unified Desktop Parity & Evidence Gate (zero-tolerance pixels + structural UIA).

Subcommands:
  freeze       Require two reference captures with 0 pixel diff and lock SHA-256 baseline
               (+ full normalized UIA node tree when --uia is supplied).
  verify       Verify candidate PNG at 0 pixel tolerance and compare the full UIA tree
               node-by-node: control, name, automationId, className, bounds, state, patterns.
               Node-count-only comparison is rejected unless --allow-legacy-uia-count.
  uia-compare  Standalone structural UIA comparison producing a report usable as evidence.
  mutate-test  Prove the pixel gate catches 1px and the UIA comparator catches
               name, bounds and missing-node mutations (Must-Not-Break self-test).
"""
import argparse
import hashlib
import json
import sys
import tempfile
from pathlib import Path
from PIL import Image

from vision_diff import cmd_compare, load_png, sha256_file


UIA_FIELDS = (
    "control", "name", "automationId", "className", "rect",
    "focus", "focusable", "enabled", "offscreen", "accessKey", "accelerator", "patterns",
)


def sha256_dict(obj: dict) -> str:
    payload = json.dumps(obj, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def normalize_uia_nodes(uia_obj: object) -> list[dict]:
    """Normalize UIA RawView JSON into comparable node records. Fails loudly if nodes absent."""
    if not isinstance(uia_obj, dict):
        raise ValueError("UIA JSON root must be an object")
    raw_nodes = uia_obj.get("nodes")
    if not isinstance(raw_nodes, list) or not raw_nodes:
        raise ValueError("UIA JSON lacks a non-empty 'nodes' array; cannot structurally compare")
    rows = []
    missing_field_any = False
    missing_examples = []
    for idx, raw in enumerate(raw_nodes):
        if not isinstance(raw, dict):
            raise ValueError(f"UIA node[{idx}] is not an object")
        missing = [f for f in UIA_FIELDS if f not in raw]
        if missing:
            missing_field_any = True
            if len(missing_examples) < 5:
                missing_examples.append({"node": idx, "path": raw.get("path"), "missing": missing})
            continue
        rect = raw.get("rect")
        if isinstance(rect, (list, tuple)) and len(rect) == 4:
            try:
                rect = [round(float(v), 4) for v in rect]
            except Exception:
                raise ValueError(f"UIA node[{idx}] rect must contain 4 numbers: {rect!r}")
            if any(v != v or v in (float('inf'), float('-inf')) for v in rect):
                raise ValueError(f"UIA node[{idx}] rect has non-finite values: {rect!r}")
        elif rect is None:
            rect = None
        else:
            raise ValueError(f"UIA node[{idx}] rect must be [x,y,w,h] or null, got {rect!r}")
        for key in ("focus", "focusable", "enabled", "offscreen"):
            if not isinstance(raw.get(key), bool):
                raise ValueError(f"UIA node[{idx}].{key} must be a boolean, got {raw.get(key)!r}")
        pats = raw.get("patterns")
        if not isinstance(pats, list) or not all(isinstance(p, str) for p in pats):
            raise ValueError(f"UIA node[{idx}].patterns must be a list of strings")
        for key in ("path", "parent", "control", "name", "automationId", "className", "accessKey", "accelerator"):
            if not isinstance(raw.get(key), str):
                raise ValueError(f"UIA node[{idx}].{key} must be a string, got {raw.get(key)!r}")
        rows.append({
            "path": raw["path"],
            "parent": raw["parent"],
            "control": raw["control"],
            "name": raw["name"],
            "automationId": raw["automationId"],
            "className": raw["className"],
            "rect": rect,
            "focus": raw["focus"],
            "focusable": raw["focusable"],
            "enabled": raw["enabled"],
            "offscreen": raw["offscreen"],
            "accessKey": raw["accessKey"],
            "accelerator": raw["accelerator"],
            "patterns": sorted(str(p) for p in pats),
        })
    if missing_field_any:
        raise ValueError(
            f"{len(missing_examples)} UIA node(s) lack mandatory fields; cannot compare structurally: {missing_examples}"
        )
    if not rows:
        raise ValueError("UIA snapshot has no complete nodes")
    return rows


def _keyed(nodes: list[dict]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    counts: dict[str, int] = {}
    for idx, n in enumerate(nodes):
        base = n.get("path") or f"index:{idx}"
        c = counts.get(base, 0)
        counts[base] = c + 1
        key = base if c == 0 else f"{base}#{c}"
        out[key] = n
    return out


def _rect_equal(a, b, tolerance: float) -> bool:
    if a is None or b is None:
        return a is b
    if len(a) != 4 or len(b) != 4:
        return False
    return all(abs(float(x) - float(y)) <= tolerance for x, y in zip(a, b))


def compare_uia(ref_nodes: list[dict], dut_nodes: list[dict], rect_tolerance: float = 0.0,
                ignore_focus: bool = False, max_details: int = 200) -> dict:
    """Node-by-node structural UIA comparison (not node-count-only)."""
    if not ref_nodes or not dut_nodes:
        return {
            "passed": False, "ref_nodes": len(ref_nodes), "dut_nodes": len(dut_nodes),
            "missing": [{"path": "<all>", "reason": "empty UIA snapshot"}],
            "extra": [], "mismatches": [],
            "rect_tolerance": rect_tolerance,
            "fields_compared": list(UIA_FIELDS),
            "compared_pairs": 0,
        }
    ref_map, dut_map = _keyed(ref_nodes), _keyed(dut_nodes)
    ref_keys, dut_keys = list(ref_map.keys()), list(dut_map.keys())
    missing = []
    for k in ref_keys:
        if k not in dut_map:
            n = ref_map[k]
            missing.append({"path": k, "control": n.get("control"), "name": n.get("name"),
                            "automationId": n.get("automationId"), "rect": n.get("rect")})
    extra = []
    for k in dut_keys:
        if k not in ref_map:
            n = dut_map[k]
            extra.append({"path": k, "control": n.get("control"), "name": n.get("name"),
                          "automationId": n.get("automationId"), "rect": n.get("rect")})
    mismatches = []
    compared_pairs = 0
    for k in ref_keys:
        if k not in dut_map:
            continue
        compared_pairs += 1
        a, b = ref_map[k], dut_map[k]
        for field in UIA_FIELDS:
            if field == "focus" and ignore_focus:
                continue
            if field == "rect":
                if not _rect_equal(a.get(field), b.get(field), rect_tolerance):
                    mismatches.append({"path": k, "field": field, "ref": a.get(field), "dut": b.get(field),
                                       "control": a.get("control"), "name": a.get("name")})
            elif a.get(field) != b.get(field):
                mismatches.append({"path": k, "field": field, "ref": a.get(field), "dut": b.get(field),
                                   "control": a.get("control"), "name": a.get("name")})
    passed = (len(ref_keys) == len(dut_keys) and not missing and not extra and not mismatches)
    return {
        "passed": passed,
        "ref_nodes": len(ref_keys),
        "dut_nodes": len(dut_keys),
        "ref_declared_count": len(ref_nodes),
        "dut_declared_count": len(dut_nodes),
        "missing_count": len(missing),
        "extra_count": len(extra),
        "mismatches_count": len(mismatches),
        "missing": missing[:max_details],
        "extra": extra[:max_details],
        "mismatches": mismatches[:max_details],
        "details_truncated": (len(missing) > max_details or len(extra) > max_details or len(mismatches) > max_details),
        "rect_tolerance": rect_tolerance,
        "ignore_focus": ignore_focus,
        "fields_compared": list(UIA_FIELDS),
        "compared_pairs": compared_pairs,
    }


def cmd_freeze(ref_png: Path, out_lock: Path, ref_png_2: Path | None = None,
               uia_json: Path | None = None, allow_unverified_reference: bool = False):
    if ref_png_2 is not None:
        with tempfile.TemporaryDirectory() as tmp:
            cmd_compare(ref_png, ref_png_2, Path(tmp))
            metrics = json.loads((Path(tmp) / "metrics.json").read_text(encoding="utf-8"))
            if metrics["changed"] != 0:
                raise SystemExit(
                    f"Reference self-consistency FAILED: {metrics['changed']} pixels changed between two captures! "
                    "Stabilize cursor/clock/animations before freezing."
                )
    elif not allow_unverified_reference:
        raise SystemExit(
            "Reference self-consistency required: pass --ref2 (second capture of the original) with 0 pixel diff. "
            "Use --allow-unverified-reference only for non-certified drafts."
        )

    im = load_png(ref_png)
    lock_data = {
        "schema": "desktop-parity-lock-v2",
        "reference_png": str(ref_png.resolve()),
        "reference_sha256": sha256_file(ref_png),
        "pixels": [im.width, im.height],
        "self_consistent_verified": ref_png_2 is not None,
    }
    if uia_json is not None:
        uia_obj = json.loads(uia_json.read_text(encoding="utf-8"))
        nodes = normalize_uia_nodes(uia_obj)
        lock_data["uia_schema"] = "desktop-parity-uia-v2"
        lock_data["uia_source_json"] = str(uia_json.resolve())
        lock_data["uia_source_sha256"] = sha256_file(uia_json)
        lock_data["uia_node_count"] = len(nodes)
        lock_data["uia_nodes_sha256"] = sha256_dict({"nodes": nodes})
        lock_data["uia_nodes"] = nodes

    lock_data["lock_sha256"] = sha256_dict(lock_data)
    out_lock.parent.mkdir(parents=True, exist_ok=True)
    out_lock.write_text(json.dumps(lock_data, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({
        "status": "FROZEN",
        "lock_file": str(out_lock),
        "lock_sha256": lock_data["lock_sha256"],
        "self_consistent_verified": lock_data["self_consistent_verified"],
        "uia_nodes": lock_data.get("uia_node_count"),
        "uia_nodes_sha256": lock_data.get("uia_nodes_sha256"),
    }, ensure_ascii=False))


def cmd_verify(lock_path: Path, actual_png: Path, out_dir: Path, expected_lock_sha: str | None = None,
               uia_json: Path | None = None, allow_unverified_reference: bool = False,
               allow_missing_uia: bool = False, allow_legacy_uia_count: bool = False,
               rect_tolerance: float = 0.0, ignore_focus: bool = False):
    lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
    recorded_sha = lock_data.pop("lock_sha256", None)
    computed_sha = sha256_dict(lock_data)
    if recorded_sha != computed_sha:
        raise SystemExit(f"Lock integrity FAILED: recorded={recorded_sha} != computed={computed_sha}")
    if expected_lock_sha and expected_lock_sha != recorded_sha:
        raise SystemExit(f"Lock hash mismatch: expected={expected_lock_sha} != actual={recorded_sha}")

    ref_png = Path(lock_data["reference_png"])
    if sha256_file(ref_png) != lock_data["reference_sha256"]:
        raise SystemExit("Reference PNG tampered after freeze!")
    with Image.open(ref_png) as _ref_im:
        actual_pixels = [_ref_im.width, _ref_im.height]
    if "pixels" in lock_data and lock_data["pixels"] != actual_pixels:
        raise SystemExit(f"Lock pixel size mismatch: lock={lock_data['pixels']} actual={actual_pixels}")
    # Also verify the embedded UIA node tree was not altered
    if "uia_nodes" in lock_data:
        if sha256_dict({"nodes": lock_data["uia_nodes"]}) != lock_data.get("uia_nodes_sha256"):
            raise SystemExit("Embedded UIA baseline tampered after freeze!")

    out_dir.mkdir(parents=True, exist_ok=True)
    cmd_compare(ref_png, actual_png, out_dir)
    metrics = json.loads((out_dir / "metrics.json").read_text(encoding="utf-8"))

    failures: list[str] = []
    warnings: list[str] = []
    if lock_data.get("self_consistent_verified") is not True:
        if allow_unverified_reference:
            warnings.append("Reference stability was not verified (allowed by flag)")
        else:
            failures.append("Reference stability was not verified: freeze requires --ref2 with 0 diff")

    uia_report = None
    uia_checked = False
    ref_nodes = lock_data.get("uia_nodes")
    has_uia_baseline = ref_nodes is not None or "uia_node_count" in lock_data
    if has_uia_baseline:
        if uia_json is None:
            if allow_missing_uia:
                warnings.append("UIA JSON not supplied (allowed by flag); structural UIA unverified")
                uia_report = {"status": "SKIPPED_BY_FLAG", "ref_nodes": lock_data.get("uia_node_count")}
            else:
                failures.append("UIA JSON not supplied: structural UIA parity is required for this locked baseline")
                uia_report = {"status": "MISSING_DUT_UIA", "ref_nodes": lock_data.get("uia_node_count")}
        else:
            dut_obj = json.loads(uia_json.read_text(encoding="utf-8"))
            if ref_nodes is not None:
                dut_nodes = normalize_uia_nodes(dut_obj)
                uia_report = compare_uia(ref_nodes, dut_nodes, rect_tolerance, ignore_focus)
                uia_report["status"] = "STRUCTURAL_COMPARED"
                uia_report["dut_source_json"] = str(uia_json.resolve())
                uia_report["dut_source_sha256"] = sha256_file(uia_json)
                uia_checked = True
                if not uia_report["passed"]:
                    failures.append(
                        f"UIA structural mismatch: missing={uia_report['missing_count']} "
                        f"extra={uia_report['extra_count']} mismatches={uia_report['mismatches_count']}"
                    )
            elif allow_legacy_uia_count:
                dut_nodes = normalize_uia_nodes(dut_obj)
                ref_count = int(lock_data.get("uia_node_count", 0))
                uia_report = {"status": "LEGACY_COUNT_ONLY", "ref_nodes": ref_count,
                              "dut_nodes": len(dut_nodes), "diff": len(dut_nodes) - ref_count}
                warnings.append("Legacy node-count-only UIA compare used (NOT structural parity)")
                if len(dut_nodes) != ref_count:
                    failures.append(f"UIA node count mismatch: ref={ref_count} dut={len(dut_nodes)}")
            else:
                failures.append("UIA baseline lock has no node tree (legacy lock); re-freeze with full UIA JSON")
                uia_report = {"status": "LEGACY_BASELINE_REJECTED", "ref_nodes": lock_data.get("uia_node_count")}
    elif uia_json is not None:
        if allow_missing_uia:
            warnings.append("Lock has no UIA baseline; DUT UIA ignored by flag")
            uia_report = {"status": "NO_BASELINE_SKIPPED_BY_FLAG"}
        else:
            failures.append("Lock has no UIA baseline: freeze with --uia to verify UIA structurally")
            uia_report = {"status": "NO_BASELINE"}
    else:
        warnings.append("No UIA baseline or DUT snapshot: verdict covers pixels only, not full parity")

    if metrics["changed"] != 0:
        failures.append(f"Pixel diff: {metrics['changed']} pixels changed")
    verdict = "FAIL" if failures else ("MATCH_RECORDED_SCOPE" if uia_checked else "MATCH_PIXEL_ONLY")
    if verdict == "MATCH_RECORDED_SCOPE" and warnings:
        verdict = "MATCH_RECORDED_SCOPE_WITH_FLAGS"
    report = {
        "verdict": verdict,
        "failures": failures,
        "warnings": warnings,
        "lock_sha256": recorded_sha,
        "pixel_diff": metrics,
        "uia_structural": uia_report,
        "uia_checked": uia_checked,
        "evidence_ledger": {
            "observations": [
                f"Compared {metrics['pixels']} total pixels at {lock_data['pixels'][0]}x{lock_data['pixels'][1]}",
                f"Changed pixels: {metrics['changed']} ({metrics['percent']:.6f}%)",
                f"UIA structural checked: {uia_checked}",
            ],
            "unknowns": (
                ["Interactive states, dialogs and behaviors not captured in this PNG remain unverified"]
                if verdict.startswith("MATCH") else []
            ),
        },
    }
    (out_dir / "gate_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False))
    if verdict == "FAIL":
        sys.exit(1)


def cmd_uia_compare(ref_json: Path, dut_json: Path, out: Path | None, rect_tolerance: float,
                    ignore_focus: bool) -> None:
    ref_nodes = normalize_uia_nodes(json.loads(ref_json.read_text(encoding="utf-8")))
    dut_nodes = normalize_uia_nodes(json.loads(dut_json.read_text(encoding="utf-8")))
    report = compare_uia(ref_nodes, dut_nodes, rect_tolerance, ignore_focus)
    report["ref_source"] = str(ref_json.resolve())
    report["ref_sha256"] = sha256_file(ref_json)
    report["dut_source"] = str(dut_json.resolve())
    report["dut_sha256"] = sha256_file(dut_json)
    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False))
    if not report["passed"]:
        sys.exit(1)


def cmd_mutate_test(sample_png: Path | None = None):
    """Must-Not-Break: prove 1px pixel mutation and UIA structural mutations are caught."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        ref = tmp_dir / "ref.png"
        mut = tmp_dir / "mut.png"
        if sample_png and sample_png.exists():
            im = load_png(sample_png)
            im.save(ref)
        else:
            im = Image.new("RGBA", (64, 64), (30, 40, 50, 255))
            im.save(ref)

        mut_im = im.copy()
        r, g, b, a = mut_im.getpixel((0, 0))
        mut_im.putpixel((0, 0), ((r + 1) % 256, g, b, a))
        mut_im.save(mut)

        diff_dir = tmp_dir / "diff"
        cmd_compare(ref, mut, diff_dir)
        metrics = json.loads((diff_dir / "metrics.json").read_text(encoding="utf-8"))
        if metrics["status"] != "FAIL" or metrics["changed"] != 1:
            raise SystemExit(f"Mutation test FAILED to catch 1px defect: {metrics}")

        base = [
            {"path": "0", "parent": "$", "control": "Window", "name": "Main Window",
             "automationId": "root", "className": "AppWindow", "rect": [0, 0, 800, 600],
             "focus": False, "focusable": True, "enabled": True, "offscreen": False,
             "accessKey": "", "accelerator": "", "patterns": ["Window"]},
            {"path": "0.0", "parent": "0", "control": "Button", "name": "Save",
             "automationId": "btnSave", "className": "Button", "rect": [10, 10, 75, 23],
             "focus": False, "focusable": True, "enabled": True, "offscreen": False,
             "accessKey": "S", "accelerator": "", "patterns": ["Invoke"]},
        ]
        same = compare_uia(normalize_uia_nodes({"nodes": base}), normalize_uia_nodes({"nodes": base}))
        if not same["passed"]:
            raise SystemExit(f"UIA comparator failed on identical nodes: {same}")
        captured = {}
        for name, mutate in (
            ("name_mutation", lambda n: n[1].__setitem__("name", "Save As")),
            ("rect_shift_mutation", lambda n: n[1].__setitem__("rect", [10, 11, 75, 23])),
            ("state_mutation", lambda n: n[1].__setitem__("enabled", False)),
            ("focus_mutation", lambda n: n[1].__setitem__("focus", True)),
            ("offscreen_mutation", lambda n: n[1].__setitem__("offscreen", True)),
            ("accesskey_mutation", lambda n: n[1].__setitem__("accessKey", "A")),
            ("patterns_mutation", lambda n: n[1].__setitem__("patterns", ["Toggle"])),
            ("missing_node", lambda n: n.pop()),
        ):
            nodes = json.loads(json.dumps(base))
            mutate(nodes)
            res = compare_uia(normalize_uia_nodes({"nodes": base}), normalize_uia_nodes({"nodes": nodes}))
            if res["passed"]:
                raise SystemExit(f"UIA mutation test FAILED to catch {name}: {res}")
            captured[name] = True
        # Malformed snapshots must be rejected, not silently defaulted.
        for name, mutate in (
            ("missing_field", lambda n: n[1].pop("name")),
            ("non_bool_enabled", lambda n: n[1].__setitem__("enabled", "false")),
            ("bad_rect", lambda n: n[1].__setitem__("rect", [1, 2, 3])),
            ("bad_patterns", lambda n: n[1].__setitem__("patterns", "Invoke")),
        ):
            nodes = json.loads(json.dumps(base))
            mutate(nodes)
            try:
                normalize_uia_nodes({"nodes": nodes})
                raise SystemExit(f"UIA validator FAILED to reject malformed snapshot: {name}")
            except ValueError:
                captured["reject_" + name] = True
        print(json.dumps({
            "mutation_test": "PASSED",
            "caught_changed_pixels": metrics["changed"],
            "total_pixels": metrics["pixels"],
            "caught_uia_mutations": captured,
        }, ensure_ascii=False))


def main():
    p = argparse.ArgumentParser(description="Unified Desktop Parity & Evidence Gate (pixels + structural UIA)")
    sub = p.add_subparsers(dest="cmd", required=True)

    pf = sub.add_parser("freeze", help="Freeze reference PNG (requires 0-diff second capture) + full UIA lock")
    pf.add_argument("--ref", required=True)
    pf.add_argument("--ref2", default=None, help="Second capture of reference to prove 0-noise stability (required)")
    pf.add_argument("--uia", default=None, help="Reference UIA JSON (full RawView nodes)")
    pf.add_argument("--out", required=True, help="Output lock JSON path")
    pf.add_argument("--allow-unverified-reference", action="store_true")

    pv = sub.add_parser("verify", help="Verify actual PNG + structural UIA against frozen lock")
    pv.add_argument("--lock", required=True)
    pv.add_argument("--actual", required=True)
    pv.add_argument("--out", required=True)
    pv.add_argument("--expect-sha", default=None)
    pv.add_argument("--uia", default=None, help="DUT UIA JSON")
    pv.add_argument("--rect-tolerance", type=float, default=0.0)
    pv.add_argument("--ignore-focus", action="store_true")
    pv.add_argument("--allow-unverified-reference", action="store_true")
    pv.add_argument("--allow-missing-uia", action="store_true")
    pv.add_argument("--allow-legacy-uia-count", action="store_true",
                    help="Allow old node-count-only lock comparison (explicitly non-structural)")

    pu = sub.add_parser("uia-compare", help="Compare two UIA RawView JSON snapshots node-by-node")
    pu.add_argument("--ref", required=True)
    pu.add_argument("--actual", required=True)
    pu.add_argument("--out", default=None)
    pu.add_argument("--rect-tolerance", type=float, default=0.0)
    pu.add_argument("--ignore-focus", action="store_true")

    pm = sub.add_parser("mutate-test", help="Prove 1px pixel and UIA structural mutations trigger FAIL")
    pm.add_argument("--sample", default=None)

    args = p.parse_args()
    if args.cmd == "freeze":
        cmd_freeze(Path(args.ref), Path(args.out), Path(args.ref2) if args.ref2 else None,
                   Path(args.uia) if args.uia else None, args.allow_unverified_reference)
    elif args.cmd == "verify":
        cmd_verify(Path(args.lock), Path(args.actual), Path(args.out), args.expect_sha,
                   Path(args.uia) if args.uia else None, args.allow_unverified_reference,
                   args.allow_missing_uia, args.allow_legacy_uia_count, args.rect_tolerance, args.ignore_focus)
    elif args.cmd == "uia-compare":
        cmd_uia_compare(Path(args.ref), Path(args.actual), Path(args.out) if args.out else None,
                        args.rect_tolerance, args.ignore_focus)
    elif args.cmd == "mutate-test":
        cmd_mutate_test(Path(args.sample) if args.sample else None)


if __name__ == "__main__":
    main()

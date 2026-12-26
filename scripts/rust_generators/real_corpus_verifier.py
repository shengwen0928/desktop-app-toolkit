#!/usr/bin/env python3
"""Generic Real-Corpus Compatibility & Round-Trip Verifier.

100% portable (zero hardcoded paths). Runs any target application CLI against a
directory of REAL files from the original desktop application (e.g., real DWG,
DWT, DXF, PSD, DOCX, or project files) to uncover genuine parse failures,
panics, timeouts, and round-trip data loss directly on real-world inputs.

Features:
- Discovers real files under ``--corpus-dir`` filtered by ``--extensions``.
- Executes a configurable ``--inspect-cmd`` template (with ``{file}``) per file.
- Optional ``--roundtrip-cmd`` template (with ``{file}`` and ``{out}``) followed
  by re-inspecting ``{out}`` to detect save/reopen failures or count drops.
- Classifies failures (timeout, panic/crash, unsupported_version, parse_error,
  nonzero_exit) and emits a structured JSON report.
"""

from __future__ import annotations

import argparse
import errno
import json
import math
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional


def classify_failure(returncode: int, stdout: str, stderr: str, timed_out: bool) -> str:
    if timed_out:
        return "timeout"
    combined = f"{stdout}\n{stderr}".lower()
    if (
        returncode < 0
        or returncode >= 0xC0000000
        or (returncode == 101 and "panicked at" in combined)
        or "panicked at" in combined
    ):
        return "panic_or_crash"
    if "unsupported" in combined and "version" in combined:
        return "unsupported_version"
    if "not supported" in combined or "not available" in combined:
        return "unsupported_feature"
    if "error" in combined or "failed" in combined or "invalid" in combined:
        return "parse_or_io_error"
    return "nonzero_exit"


def _substitute_placeholders(token: str, mapping: Dict[str, str]) -> str:
    """Replace only known placeholders ({file}, {out}) so literal braces (e.g. JSON args) stay intact."""
    out = token
    for key, val in mapping.items():
        out = out.replace("{" + key + "}", val)
    return out


def _unquote_token(token: str) -> str:
    """Strip surrounding quotes or `--flag="val"` style quotes left by shlex.split(..., posix=False)."""
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ('"', "'"):
        return token[1:-1]
    if "=" in token:
        head, tail = token.split("=", 1)
        if len(tail) >= 2 and tail[0] == tail[-1] and tail[0] in ('"', "'"):
            return f"{head}={tail[1:-1]}"
    return token


def _absolutize_executable(tokens: List[str]) -> List[str]:
    """Resolve a relative first executable token (e.g. ``target/debug/tool.exe``) to an absolute
    path when it names an existing file relative to the caller's cwd, so a changed child cwd
    (temp/preserved tree) never yields spawn_error. Bare command names (PATH lookups) are untouched."""
    if not tokens:
        return tokens
    exe = _unquote_token(tokens[0])
    if not exe or "{" in exe or Path(exe).is_absolute() or ("/" not in exe and "\\" not in exe):
        return tokens
    candidates = [exe]
    if os.name == "nt" and not Path(exe).suffix:
        candidates.append(exe + ".exe")
    for cand in candidates:
        p = Path(cand)
        if p.is_file():
            return [str(p.resolve())] + tokens[1:]
    return tokens


def run_template(template: str, mapping: Dict[str, str], timeout_s: float) -> Dict[str, Any]:
    tokens = _absolutize_executable(shlex.split(template, posix=False))
    cmd = [_substitute_placeholders(_unquote_token(tok), mapping) for tok in tokens]
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            check=False,
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "timed_out": False,
            "elapsed_ms": elapsed_ms,
            "stdout": proc.stdout.strip(),
            "stderr": proc.stderr.strip(),
            "failure_kind": None if proc.returncode == 0 else classify_failure(proc.returncode, proc.stdout, proc.stderr, False),
        }
    except subprocess.TimeoutExpired as exc:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return {
            "ok": False,
            "returncode": -1,
            "timed_out": True,
            "elapsed_ms": elapsed_ms,
            "stdout": out.strip(),
            "stderr": err.strip(),
            "failure_kind": "timeout",
        }
    except OSError as exc:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "ok": False,
            "returncode": -1,
            "timed_out": False,
            "elapsed_ms": elapsed_ms,
            "stdout": "",
            "stderr": str(exc),
            "failure_kind": "spawn_error",
        }


def parse_json_if_possible(text: str) -> Optional[Dict[str, Any]]:
    if not text:
        return None
    try:
        val = json.loads(text)
        return val if isinstance(val, dict) else None
    except json.JSONDecodeError:
        return None


def discover_files(corpus_dir: Path, extensions: List[str], max_files: int) -> List[Path]:
    exts = {e.lower() if e.startswith(".") else f".{e.lower()}" for e in extensions}
    found: List[Path] = []
    if corpus_dir.is_file():
        return [corpus_dir]
    for p in sorted(corpus_dir.rglob("*")):
        if not p.is_file():
            continue
        if exts and p.suffix.lower() not in exts:
            continue
        found.append(p)
        if max_files > 0 and len(found) >= max_files:
            break
    return found


DEFAULT_IGNORE_JSON_KEYS = {"path", "file", "filename", "size", "bytes", "source", "format"}


def _values_equal(a: Any, b: Any, float_rtol: float) -> bool:
    """Compare JSON values recursively with optional relative tolerance for floats (and NaN equality)."""
    if type(a) is bool or type(b) is bool:
        return a == b and type(a) is type(b)
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        if isinstance(a, float) or isinstance(b, float):
            try:
                fa, fb = float(a), float(b)
            except OverflowError:
                return a == b
            if math.isnan(fa) and math.isnan(fb):
                return True
            if math.isnan(fa) or math.isnan(fb):
                return False
            if float_rtol > 0.0:
                return math.isclose(fa, fb, rel_tol=float_rtol, abs_tol=0.0)
            return fa == fb
        return a == b
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_values_equal(x, y, float_rtol) for x, y in zip(a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return set(a) == set(b) and all(_values_equal(a[k], b[k], float_rtol) for k in a)
    return a == b


def _order_drift_diagnostics(before: List[Any], after: List[Any], sample: int = 5) -> Dict[str, Any]:
    """Generic order-drift diagnostics: first differing index plus a sample of items whose index shifted."""
    def _key(x: Any) -> str:
        try:
            return json.dumps(x, sort_keys=True, default=str)
        except (TypeError, ValueError):
            return repr(x)

    first = next((i for i in range(min(len(before), len(after))) if before[i] != after[i]), None)
    if first is None:
        first = min(len(before), len(after)) if len(before) != len(after) else None
    b_idx: Dict[str, int] = {}
    a_idx: Dict[str, int] = {}
    for i, x in enumerate(before):
        b_idx.setdefault(_key(x), i)
    for i, x in enumerate(after):
        a_idx.setdefault(_key(x), i)
    moved: List[Dict[str, Any]] = []
    for i, x in enumerate(before):
        k = _key(x)
        if b_idx[k] != i or k not in a_idx or a_idx[k] == b_idx[k]:
            continue
        moved.append({"item": _compact_value(x, 60), "before_index": b_idx[k], "after_index": a_idx[k]})
        if len(moved) >= sample:
            break
    return {
        "first_diff_index": first,
        "before_at_diff": _compact_value(before[first], 60) if first is not None and first < len(before) else None,
        "after_at_diff": _compact_value(after[first], 60) if first is not None and first < len(after) else None,
        "moved_items_sample": moved,
    }


def _summarize_list_drift(before: List[Any], after: List[Any], float_rtol: float = 1e-15) -> Dict[str, Any]:
    """Produce a concise structural diff for list-valued JSON fields (preserving duplicates via Counter)."""

    def _with_order_diag(result: Dict[str, Any]) -> Dict[str, Any]:
        if result.get("order_only_change"):
            result.update(_order_drift_diagnostics(before, after))
        return result

    if all(isinstance(x, dict) and "name" in x for x in before) and all(isinstance(x, dict) and "name" in x for x in after):
        b_counts = Counter(str(x["name"]) for x in before)
        a_counts = Counter(str(x["name"]) for x in after)
        removed_all = sorted((b_counts - a_counts).elements())
        added_all = sorted((a_counts - b_counts).elements())
        b_by_name: Dict[str, List[Dict[str, Any]]] = {}
        a_by_name: Dict[str, List[Dict[str, Any]]] = {}
        for x in before:
            b_by_name.setdefault(str(x["name"]), []).append(x)
        for x in after:
            a_by_name.setdefault(str(x["name"]), []).append(x)
        changed: List[Dict[str, Any]] = []
        for k in sorted(set(b_by_name) & set(a_by_name)):
            blist, alist = b_by_name[k], a_by_name[k]
            if len(blist) == 1 and len(alist) == 1:
                if not _values_equal(blist[0], alist[0], float_rtol):
                    fdiffs = {
                        fk: {"before": blist[0].get(fk), "after": alist[0].get(fk)}
                        for fk in sorted(set(blist[0]) | set(alist[0]))
                        if not _values_equal(blist[0].get(fk), alist[0].get(fk), float_rtol)
                    }
                    changed.append({"name": k, "fields": fdiffs})
            elif not _values_equal(blist, alist, float_rtol):
                changed.append({"name": k, "before_occurrences": len(blist), "after_occurrences": len(alist)})
        order_only = (
            len(removed_all) == 0
            and len(added_all) == 0
            and len(changed) == 0
            and not _values_equal(before, after, float_rtol)
        )
        return _with_order_diag({
            "before_count": len(before),
            "after_count": len(after),
            "removed_count": len(removed_all),
            "added_count": len(added_all),
            "order_only_change": order_only,
            "removed": removed_all[:10],
            "added": added_all[:10],
            "changed_count": len(changed),
            "sample_changes": changed[:5],
        })
    if all(isinstance(x, str) for x in before) and all(isinstance(x, str) for x in after):
        b_counts = Counter(before)
        a_counts = Counter(after)
        removed_all = sorted((b_counts - a_counts).elements())
        added_all = sorted((a_counts - b_counts).elements())
        return _with_order_diag({
            "before_count": len(before),
            "after_count": len(after),
            "removed_count": len(removed_all),
            "added_count": len(added_all),
            "order_only_change": (b_counts == a_counts and before != after),
            "removed": removed_all[:10],
            "added": added_all[:10],
        })
    return {"before_count": len(before), "after_count": len(after), "before_sample": before[:3], "after_sample": after[:3]}


def compute_json_drift(
    before: Dict[str, Any],
    after: Dict[str, Any],
    ignore_keys: set[str],
    float_rtol: float = 1e-15,
) -> Dict[str, Any]:
    """Compare inspect_json (before) vs reopen_json (after) and return changed keys."""
    drift: Dict[str, Any] = {}
    for k in sorted((set(before) | set(after)) - ignore_keys):
        bv = before.get(k)
        av = after.get(k)
        if not _values_equal(bv, av, float_rtol):
            if isinstance(bv, dict) and isinstance(av, dict):
                sub_drift = {}
                for sk in sorted(set(bv) | set(av)):
                    if not _values_equal(bv.get(sk), av.get(sk), float_rtol):
                        sub_drift[sk] = {"before": bv.get(sk), "after": av.get(sk)}
                if sub_drift:
                    drift[k] = sub_drift
            elif isinstance(bv, list) and isinstance(av, list):
                drift[k] = _summarize_list_drift(bv, av, float_rtol=float_rtol)
            else:
                drift[k] = {"before": bv, "after": av}
    return drift


XREF_SYMBOL_KEYS = ("blocks", "dimStyles", "textStyles", "linetypes", "layers")
XREF_ALLOWED_DRIFT_KEYS = frozenset(XREF_SYMBOL_KEYS) | {"extents"}
XREF_SEPARATOR = "|"


def _symbol_name(item: Any) -> str:
    if isinstance(item, dict):
        return str(item.get("name", ""))
    return str(item)


def _is_xref_only_drift(before_info: Any, after_info: Any, drifted_keys: Any) -> bool:
    """True when drift is solely xref-dependent symbols (``xref|name``) plus companion extents change.

    DXF omits xref-dependent symbols from the host file, so they vanish on save without the
    external file. Any local symbol (no ``|``) lost/added/changed means a true data drift.
    """
    keys = set(drifted_keys or ())
    if not keys or not keys <= XREF_ALLOWED_DRIFT_KEYS or not (keys & set(XREF_SYMBOL_KEYS)):
        return False
    if not isinstance(before_info, dict) or not isinstance(after_info, dict):
        return False
    for key in keys & set(XREF_SYMBOL_KEYS):
        bv, av = before_info.get(key), after_info.get(key)
        if not isinstance(bv, list) or not isinstance(av, list):
            return False
        b_counts = Counter(_symbol_name(x) for x in bv)
        a_counts = Counter(_symbol_name(x) for x in av)
        diff = list((b_counts - a_counts).elements()) + list((a_counts - b_counts).elements())
        if any(XREF_SEPARATOR not in n for n in diff):
            return False
        # Local (non-xref) symbols must be fully identical, including their content and order.
        b_local = [x for x in bv if XREF_SEPARATOR not in _symbol_name(x)]
        a_local = [x for x in av if XREF_SEPARATOR not in _symbol_name(x)]
        if b_local != a_local:
            return False
        if not diff:
            # Symbol key drifted but not through xref-only symbols (e.g. xref entry changed in place).
            if bv == av:
                return False
    return True


def _is_read_notes_only_drift(drift: Any) -> bool:
    """True when the only drifted key is ``readNotes`` going from >0 notes to 0 (read diagnostics vanish on re-read)."""
    if not isinstance(drift, dict) or set(drift) != {"readNotes"}:
        return False
    val = drift["readNotes"]
    if not isinstance(val, dict):
        return False
    before, after = val.get("before"), val.get("after")
    if isinstance(before, bool) or isinstance(after, bool):
        return False
    return isinstance(before, (int, float)) and isinstance(after, (int, float)) and before > 0 and after == 0


DRIFT_EXAMPLE_MAX_CHARS = 200
DRIFT_EXAMPLES_PER_KEY = 3


def _compact_value(value: Any, max_chars: int = DRIFT_EXAMPLE_MAX_CHARS) -> Any:
    """Return value as-is when its JSON form is short, otherwise a truncated JSON string."""
    try:
        text = json.dumps(value, ensure_ascii=False, default=str, sort_keys=True)
    except (TypeError, ValueError):
        text = str(value)
    if len(text) <= max_chars:
        return value
    return text[:max_chars] + f"...(+{len(text) - max_chars} chars)"


def _drift_example(key: str, drift_val: Any, entry: Dict[str, Any]) -> Dict[str, Any]:
    """Build a concise before/after example for one drifted key of one file."""
    before_all = entry.get("inspect_json") or {}
    after_all = entry.get("reopen_json") or {}
    if isinstance(drift_val, dict) and ("removed" in drift_val or "added" in drift_val):
        # List drift: show the set difference instead of the whole list.
        def _short_list(items: List[Any], keep: int = 5) -> List[Any]:
            shown = [_compact_value(x, 60) for x in items[:keep]]
            return shown + [f"...(+{len(items) - keep} more)"] if len(items) > keep else shown

        before: Any = {"count": drift_val.get("before_count"), "only_in_before": _short_list(drift_val.get("removed", []))}
        after: Any = {"count": drift_val.get("after_count"), "only_in_after": _short_list(drift_val.get("added", []))}
        if drift_val.get("order_only_change"):
            before["order_only_change"] = after["order_only_change"] = True
            for dk in ("first_diff_index", "moved_items_sample"):
                if dk in drift_val:
                    before[dk] = after[dk] = drift_val[dk]
            before["value_at_diff"] = drift_val.get("before_at_diff")
            after["value_at_diff"] = drift_val.get("after_at_diff")
        if drift_val.get("sample_changes"):
            before["changed_count"] = after["changed_count"] = drift_val.get("changed_count")
            before["sample_changes"] = after["sample_changes"] = drift_val["sample_changes"][:2]
    else:
        before, after = before_all.get(key), after_all.get(key)
        if isinstance(before, dict) and isinstance(after, dict) and isinstance(drift_val, dict):
            # Dict drift: only the differing sub-keys.
            before = {sk: d.get("before") for sk, d in drift_val.items() if isinstance(d, dict)}
            after = {sk: d.get("after") for sk, d in drift_val.items() if isinstance(d, dict)}
    return {"file": entry["file"], "before": _compact_value(before), "after": _compact_value(after)}


def collect_drift_examples(results: List[Dict[str, Any]], limit: int = DRIFT_EXAMPLES_PER_KEY) -> Dict[str, List[Dict[str, Any]]]:
    """For each drifted key, keep the first ``limit`` files' compact before/after examples."""
    examples: Dict[str, List[Dict[str, Any]]] = {}
    for r in results:
        drift = r.get("roundtrip_drift")
        if not drift:
            continue
        for k in sorted(drift):
            bucket = examples.setdefault(k, [])
            if len(bucket) < limit:
                bucket.append(_drift_example(k, drift[k], r))
    return dict(sorted(examples.items()))


def _is_link_unsupported_error(exc: OSError) -> bool:
    if exc.errno in (errno.EXDEV, errno.EPERM, errno.EACCES, errno.ENOTSUP, errno.EOPNOTSUPP):
        return True
    winerr = getattr(exc, "winerror", None)
    return winerr in (1, 5, 17, 50)


def _stage_mirrored_tree(corpus_dir: Path, mirror_root: Path) -> int:
    """Mirror corpus_dir into mirror_root using hardlinks (falling back to copy only on link-unsupported errors).
    Returns the number of files that fell back to copy2.
    """
    copy_fallbacks = 0
    for src in corpus_dir.rglob("*"):
        if not src.is_file():
            continue
        rel = src.relative_to(corpus_dir)
        dst = mirror_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.link(src, dst)
        except OSError as exc:
            if _is_link_unsupported_error(exc):
                shutil.copy2(src, dst)
                copy_fallbacks += 1
            else:
                raise
    return copy_fallbacks


def verify_corpus(
    corpus_dir: Path,
    extensions: List[str],
    inspect_cmd: str,
    roundtrip_cmd: str = "",
    roundtrip_ext: str = "",
    max_files: int = 0,
    timeout_s: float = 30.0,
    ignore_json_keys: Optional[List[str]] = None,
    preserve_tree: bool = False,
    float_rtol: float = 1e-15,
    workers: int = 1,
) -> Dict[str, Any]:
    workers = max(1, int(workers))
    files =discover_files(corpus_dir, extensions, max_files)
    results: List[Dict[str, Any]] = []
    failure_counts: Counter[str] = Counter()
    drift_key_counts: Counter[str] = Counter()
    ignore_keys = set(DEFAULT_IGNORE_JSON_KEYS)
    if ignore_json_keys:
        ignore_keys.update(ignore_json_keys)
    inspect_passed = 0
    roundtrip_passed = 0
    roundtrip_attempted = 0
    roundtrip_lossless = 0
    roundtrip_drifted_files = 0
    roundtrip_order_only_drifted = 0
    roundtrip_substantive_drifted = 0
    roundtrip_unverified = 0
    xref_only_drifted_files = 0
    order_only_drifted_files = 0
    read_notes_only_drifted_files = 0

    mirror_copy_fallbacks = 0
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_root = Path(tmp_dir)
        mirror_root: Optional[Path] = None
        if preserve_tree and roundtrip_cmd and corpus_dir.is_dir():
            mirror_root = tmp_root / "mirror"
            mirror_copy_fallbacks = _stage_mirrored_tree(corpus_dir, mirror_root)
        def process(idx: int, fpath: Path) -> Any:
            # Per-file worker: touches only its own local counters (merged later in file order)
            # and writes to temp paths keyed by the unique file index, so workers never collide.
            st: Counter[str] = Counter()
            failure_counts: Counter[str] = Counter()
            drift_key_counts: Counter[str] = Counter()
            rel = fpath.name if corpus_dir.is_file() else fpath.relative_to(corpus_dir).as_posix()
            insp = run_template(inspect_cmd, {"file": str(fpath)}, timeout_s)
            entry: Dict[str, Any] = {
                "file": rel,
                "size_bytes": fpath.stat().st_size,
                "inspect_ok": insp["ok"],
                "inspect_ms": insp["elapsed_ms"],
                "inspect_returncode": insp["returncode"],
                "inspect_failure_kind": insp["failure_kind"],
            }
            if insp["ok"]:
                st["inspect_passed"] += 1
                parsed = parse_json_if_possible(insp["stdout"])
                if parsed is not None:
                    entry["inspect_json"] = parsed
                else:
                    entry["inspect_stdout_tail"] = insp["stdout"][-300:]
            else:
                failure_counts[insp["failure_kind"] or "unknown"] += 1
                entry["inspect_stderr_tail"] = (insp["stderr"] or insp["stdout"])[-400:]

            if roundtrip_cmd and insp["ok"]:
                st["roundtrip_attempted"] += 1
                out_ext = roundtrip_ext if roundtrip_ext else fpath.suffix
                if out_ext and not out_ext.startswith("."):
                    out_ext = f".{out_ext}"
                if mirror_root is not None:
                    rel_parent = fpath.relative_to(corpus_dir).parent
                    out_file = mirror_root / rel_parent / f"__rt_{idx}_{fpath.stem}{out_ext}"
                    out_file.parent.mkdir(parents=True, exist_ok=True)
                else:
                    out_dir = tmp_root / f"rt_{idx}"
                    out_dir.mkdir(parents=True, exist_ok=True)
                    out_file = out_dir / f"{fpath.stem}{out_ext}"
                rt = run_template(roundtrip_cmd, {"file": str(fpath), "out": str(out_file)}, timeout_s)
                entry["roundtrip_ok"] = rt["ok"] and out_file.is_file() and out_file.stat().st_size > 0
                entry["roundtrip_ms"] = rt["elapsed_ms"]
                if not entry["roundtrip_ok"]:
                    fk = rt["failure_kind"] or "empty_output"
                    entry["roundtrip_failure_kind"] = fk
                    entry["roundtrip_stderr_tail"] = (rt["stderr"] or rt["stdout"])[-400:]
                    failure_counts[f"roundtrip:{fk}"] += 1
                else:
                    reinsp = run_template(inspect_cmd, {"file": str(out_file)}, timeout_s)
                    entry["reopen_ok"] = reinsp["ok"]
                    entry["reopen_ms"] = reinsp["elapsed_ms"]
                    if reinsp["ok"]:
                        st["roundtrip_passed"] += 1
                        re_json = parse_json_if_possible(reinsp["stdout"])
                        if re_json is not None and isinstance(entry.get("inspect_json"), dict):
                            entry["reopen_json"] = re_json
                            eff_ignore = set(ignore_keys)
                            if (
                                mirror_root is not None
                                and entry["inspect_json"].get("title") == fpath.name
                                and re_json.get("title") == out_file.name
                            ):
                                eff_ignore.add("title")
                            drift = compute_json_drift(entry["inspect_json"], re_json, eff_ignore, float_rtol=float_rtol)
                            if drift:
                                st["roundtrip_drifted_files"] += 1
                                is_order_only = all(
                                    isinstance(v, dict) and v.get("order_only_change") is True
                                    for v in drift.values()
                                )
                                if is_order_only:
                                    st["roundtrip_order_only_drifted"] += 1
                                else:
                                    st["roundtrip_substantive_drifted"] += 1
                                entry["roundtrip_drift"] = drift
                                entry["roundtrip_order_only"] = is_order_only
                                xref_only = _is_xref_only_drift(entry["inspect_json"], re_json, drift.keys())
                                entry["xref_only_drift"] = xref_only
                                # Harmless categories are mutually exclusive (xref > order > read-notes);
                                # strict lossless/drift counters above are untouched.
                                order_only_cat = is_order_only and not xref_only
                                read_notes_only = (
                                    not xref_only and not is_order_only and _is_read_notes_only_drift(drift)
                                )
                                entry["order_only_drift"] = order_only_cat
                                entry["read_notes_only_drift"] = read_notes_only
                                if xref_only:
                                    st["xref_only_drifted_files"] += 1
                                elif order_only_cat:
                                    st["order_only_drifted_files"] += 1
                                elif read_notes_only:
                                    st["read_notes_only_drifted_files"] += 1
                                for dk in drift:
                                    drift_key_counts[dk] += 1
                            else:
                                st["roundtrip_lossless"] += 1
                        else:
                            st["roundtrip_unverified"] += 1
                            entry["roundtrip_unverified"] = True
                    else:
                        fk = reinsp["failure_kind"] or "reopen_failed"
                        entry["reopen_failure_kind"] = fk
                        entry["reopen_stderr_tail"] = (reinsp["stderr"] or reinsp["stdout"])[-400:]
                        failure_counts[f"reopen:{fk}"] += 1

            return entry, st, failure_counts, drift_key_counts

        workers = max(1, int(workers))
        if workers == 1 or len(files) <= 1:
            outcomes = [process(i, f) for i, f in enumerate(files)]
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                # pool.map preserves submission (sorted discovery) order => deterministic report.
                outcomes = list(pool.map(lambda p: process(*p), enumerate(files)))
        for entry, st, fc, dk in outcomes:
            results.append(entry)
            failure_counts.update(fc)
            drift_key_counts.update(dk)
            inspect_passed += st["inspect_passed"]
            roundtrip_passed += st["roundtrip_passed"]
            roundtrip_attempted += st["roundtrip_attempted"]
            roundtrip_lossless += st["roundtrip_lossless"]
            roundtrip_drifted_files += st["roundtrip_drifted_files"]
            roundtrip_order_only_drifted += st["roundtrip_order_only_drifted"]
            roundtrip_substantive_drifted += st["roundtrip_substantive_drifted"]
            roundtrip_unverified += st["roundtrip_unverified"]
            xref_only_drifted_files += st["xref_only_drifted_files"]
            order_only_drifted_files += st["order_only_drifted_files"]
            read_notes_only_drifted_files += st["read_notes_only_drifted_files"]

    semantic_lossless_files = (
        roundtrip_lossless + xref_only_drifted_files + order_only_drifted_files + read_notes_only_drifted_files
    )
    total = len(files)
    drifted_samples = [
        {"file": r["file"], "roundtrip_drift": r["roundtrip_drift"]}
        for r in results
        if r.get("roundtrip_drift")
    ]
    return {
        "corpus_dir": str(corpus_dir),
        "workers": workers,
        "total_files": total,
        "inspect_passed": inspect_passed,
        "inspect_failed": total - inspect_passed,
        "inspect_pass_pct": round((inspect_passed / total) * 100.0, 2) if total else 0.0,
        "roundtrip_attempted": roundtrip_attempted,
        "roundtrip_passed": roundtrip_passed,
        "roundtrip_lossless": roundtrip_lossless,
        "roundtrip_drifted_files": roundtrip_drifted_files,
        "roundtrip_order_only_drifted": roundtrip_order_only_drifted,
        "roundtrip_substantive_drifted": roundtrip_substantive_drifted,
        "roundtrip_unverified": roundtrip_unverified,
        "xref_only_drifted_files": xref_only_drifted_files,
        "true_data_drifted_files": roundtrip_drifted_files - xref_only_drifted_files - order_only_drifted_files - read_notes_only_drifted_files,
        "true_data_lossless": roundtrip_lossless + xref_only_drifted_files,
        "true_data_lossless_pct": round(((roundtrip_lossless + xref_only_drifted_files) / roundtrip_attempted) * 100.0, 2) if roundtrip_attempted else 0.0,
        "order_only_drifted_files": order_only_drifted_files,
        "read_notes_only_drifted_files": read_notes_only_drifted_files,
        "semantic_lossless_files": semantic_lossless_files,
        "semantic_lossless_pct": round((semantic_lossless_files / roundtrip_attempted) * 100.0, 2) if roundtrip_attempted else 0.0,
        "mirror_copy_fallbacks": mirror_copy_fallbacks,
        "drift_key_breakdown": dict(sorted(drift_key_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
        "drift_examples_by_key": collect_drift_examples(results),
        "failure_breakdown": dict(sorted(failure_counts.items())),
        "failures": [r for r in results if not r["inspect_ok"] or (roundtrip_cmd and r.get("inspect_ok") and not (r.get("roundtrip_ok") and r.get("reopen_ok")))],
        "drifted_samples": drifted_samples[:10],
        "results": results,
    }


def _require_int(data: Dict[str, Any], key: str, label: str) -> int:
    if key not in data:
        raise ValueError(f"{label} missing required integer field '{key}'")
    val = data[key]
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"{label} field '{key}' must be an integer, got {type(val).__name__}")
    return val


def _entry_is_lossless(r: Dict[str, Any]) -> bool:
    return bool(r.get("reopen_ok")) and not r.get("roundtrip_drift") and not r.get("roundtrip_unverified")


def _entry_is_drifted(r: Dict[str, Any]) -> bool:
    return bool(r.get("roundtrip_drift"))


def load_baseline_report(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        raise ValueError(f"baseline report file not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"malformed JSON in baseline report ({path}): {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"baseline report must be a JSON object: {path}")
    insp_passed = _require_int(data, "inspect_passed", "baseline report")
    rt_lossless = _require_int(data, "roundtrip_lossless", "baseline report")
    rt_drifted = _require_int(data, "roundtrip_drifted_files", "baseline report")
    if "drift_key_breakdown" not in data or not isinstance(data["drift_key_breakdown"], dict):
        raise ValueError(f"baseline report missing required object field 'drift_key_breakdown': {path}")
    for k, v in data["drift_key_breakdown"].items():
        if isinstance(v, bool) or not isinstance(v, int):
            raise ValueError(f"baseline drift_key_breakdown['{k}'] must be an integer: {path}")
    if "results" not in data or not isinstance(data["results"], list):
        raise ValueError(f"baseline report missing required list field 'results': {path}")
    seen_files: set[str] = set()
    calc_insp = 0
    calc_lossless = 0
    calc_drifted = 0
    for idx, entry in enumerate(data["results"]):
        if not isinstance(entry, dict) or not isinstance(entry.get("file"), str) or not entry["file"]:
            raise ValueError(f"baseline report results[{idx}] must be an object with non-empty string 'file': {path}")
        fname = entry["file"]
        if fname in seen_files:
            raise ValueError(f"baseline report contains duplicate file '{fname}': {path}")
        seen_files.add(fname)
        if entry.get("inspect_ok"):
            calc_insp += 1
        if _entry_is_drifted(entry):
            if not isinstance(entry.get("roundtrip_drift"), dict):
                raise ValueError(f"baseline report results[{idx}]['roundtrip_drift'] must be an object: {path}")
            calc_drifted += 1
        elif _entry_is_lossless(entry):
            calc_lossless += 1
    if calc_insp != insp_passed or calc_lossless != rt_lossless or calc_drifted != rt_drifted:
        raise ValueError(
            f"baseline report summary does not match results (summary: inspect={insp_passed}, lossless={rt_lossless}, "
            f"drifted={rt_drifted}; results: inspect={calc_insp}, lossless={calc_lossless}, drifted={calc_drifted}): {path}"
        )
    return data


def compute_baseline_delta(current: Dict[str, Any], baseline: Dict[str, Any]) -> Dict[str, Any]:
    base_by_file = {r["file"]: r for r in baseline["results"]}
    curr_by_file = {r["file"]: r for r in current["results"]}
    common = sorted(set(base_by_file) & set(curr_by_file))
    if base_by_file and curr_by_file and not common:
        raise ValueError("baseline and current corpus have zero overlapping file paths (check --corpus-dir or file mode)")

    missing_files = sorted(set(base_by_file) - set(curr_by_file))
    newly_lossless: List[str] = []
    newly_drifted: List[str] = []
    newly_failed: List[str] = []
    newly_worse: List[str] = []
    for fname in common:
        b = base_by_file[fname]
        c = curr_by_file[fname]
        b_lossless = _entry_is_lossless(b)
        b_drifted = _entry_is_drifted(b)
        c_lossless = _entry_is_lossless(c)
        c_drifted = _entry_is_drifted(c)
        if b_drifted and c_lossless:
            newly_lossless.append(fname)
        elif b_lossless and c_drifted:
            newly_drifted.append(fname)
        elif (b.get("inspect_ok") and not c.get("inspect_ok")) or (b_lossless and not c_lossless and not c_drifted) or (b_drifted and not c_drifted and not c_lossless):
            newly_failed.append(fname)
        elif b_drifted and c_drifted:
            added_keys = sorted(set(c["roundtrip_drift"]) - set(b["roundtrip_drift"]))
            if added_keys:
                newly_worse.append(fname)

    base_dk = baseline["drift_key_breakdown"]
    curr_dk = current["drift_key_breakdown"]
    drift_key_deltas: Dict[str, int] = {}
    for k in sorted(set(base_dk) | set(curr_dk)):
        bv = base_dk.get(k, 0)
        cv = curr_dk.get(k, 0)
        if isinstance(bv, bool) or not isinstance(bv, int):
            raise ValueError(f"baseline drift_key_breakdown['{k}'] must be an integer")
        if isinstance(cv, bool) or not isinstance(cv, int):
            raise ValueError(f"current drift_key_breakdown['{k}'] must be an integer")
        delta = cv - bv
        if delta != 0:
            drift_key_deltas[k] = delta

    return {
        "delta_inspect_passed": current["inspect_passed"] - baseline["inspect_passed"],
        "delta_roundtrip_lossless": current["roundtrip_lossless"] - baseline["roundtrip_lossless"],
        "delta_roundtrip_drifted_files": current["roundtrip_drifted_files"] - baseline["roundtrip_drifted_files"],
        "newly_lossless_count": len(newly_lossless),
        "newly_drifted_count": len(newly_drifted),
        "newly_failed_count": len(newly_failed),
        "newly_worse_count": len(newly_worse),
        "missing_count": len(missing_files),
        "newly_lossless_files": newly_lossless,
        "newly_drifted_files": newly_drifted,
        "newly_failed_files": newly_failed,
        "newly_worse_files": newly_worse,
        "missing_files": missing_files,
        "drift_key_deltas": drift_key_deltas,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Generic Real-Corpus Compatibility & Round-Trip Verifier.")
    parser.add_argument("--corpus-dir", required=True, help="Directory (or single file) of real original-app files.")
    parser.add_argument("--extensions", nargs="*", default=[".dwg", ".dwt", ".dxf"], help="File extensions to include.")
    parser.add_argument("--inspect-cmd", required=True, help='CLI command template with {file}, e.g. "app-cli info {file}".')
    parser.add_argument("--roundtrip-cmd", default="", help='Optional round-trip save command template with {file} and {out}.')
    parser.add_argument("--roundtrip-ext", default="", help="Optional output extension override for round-trip (e.g. .dxf or .dwg).")
    parser.add_argument("--max-files", type=int, default=0, help="Maximum number of files to process (0 = all).")
    parser.add_argument("--timeout", type=float, default=30.0, help="Per-command timeout in seconds.")
    parser.add_argument("--ignore-json-keys", nargs="*", default=[], help="Extra top-level JSON keys to ignore during round-trip drift comparison.")
    parser.add_argument("--preserve-tree", action="store_true", help="Mirror corpus directory tree so relative XREF/linked sibling files resolve during round-trip reopen.")
    parser.add_argument("--float-rtol", type=float, default=1e-15, help="Relative float tolerance for drift comparison (0 for exact match).")
    parser.add_argument("--workers", type=int, default=1, help="Parallel worker threads for per-file verification (default 1, clamped to >= 1).")
    parser.add_argument("--baseline", default="", help="Optional previous real-corpus-verifier JSON report to compute progress/regression deltas.")
    parser.add_argument("--fail-on-regression", action="store_true", help="Exit 1 if any baseline regression occurs (requires --baseline).")
    parser.add_argument("--fail-on-failures", action="store_true", help="Exit 1 if any inspect or round-trip command fails.")
    parser.add_argument("--max-drift", type=int, default=-1, help="Optional maximum allowed drifted files before exiting 1 (-1 disables).")
    parser.add_argument("--output-report", default="", help="Optional JSON report output path.")
    args = parser.parse_args(argv)

    if args.fail_on_regression and not args.baseline:
        print("error: --fail-on-regression requires --baseline", file=sys.stderr)
        return 2

    baseline_data: Optional[Dict[str, Any]] = None
    if args.baseline:
        try:
            baseline_data = load_baseline_report(Path(args.baseline))
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    corpus_dir = Path(args.corpus_dir)
    if not corpus_dir.exists():
        print(f"error: corpus path not found: {corpus_dir}", file=sys.stderr)
        return 2

    report = verify_corpus(
        corpus_dir=corpus_dir,
        extensions=args.extensions,
        inspect_cmd=args.inspect_cmd,
        roundtrip_cmd=args.roundtrip_cmd,
        roundtrip_ext=args.roundtrip_ext,
        max_files=args.max_files,
        timeout_s=args.timeout,
        ignore_json_keys=args.ignore_json_keys,
        preserve_tree=args.preserve_tree,
        float_rtol=args.float_rtol,
        workers=max(1, args.workers),
    )
    if baseline_data is not None:
        try:
            report["baseline_delta"] = compute_baseline_delta(report, baseline_data)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.output_report:
        out = Path(args.output_report)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
    summary = {k: v for k, v in report.items() if k != "results"}
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    if args.fail_on_failures and report["failures"]:
        return 1
    if args.max_drift >= 0 and report["roundtrip_drifted_files"] > args.max_drift:
        return 1
    if args.fail_on_regression and "baseline_delta" in report:
        bd = report["baseline_delta"]
        if (
            bd["newly_drifted_count"] > 0
            or bd["newly_failed_count"] > 0
            or bd["newly_worse_count"] > 0
            or bd["missing_count"] > 0
            or any(v > 0 for v in bd["drift_key_deltas"].values())
            or bd["delta_roundtrip_lossless"] < 0
            or bd["delta_inspect_passed"] < 0
        ):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Generic Theme-Aware Dark/Light Icon Parity Auditor & Synchronizer.

100% portable (zero hardcoded paths). Audits a target application's icon asset
directories (``<target-icons-dir>/{dark,light}``) against:
  1. Icon filenames referenced in source code (e.g. ``RCDATA_16_*.tif/.png/.ico``),
  2. Theme symmetry (icons present in ``dark`` but missing in ``light`` or vice versa),
  3. An unpacked original icon directory (``<unpacked-icons-dir>/{dark,light}``).

With ``--sync-missing``, copies exact unpacked original icons (any supported
image format) for any missing referenced icon or asymmetric theme counterpart
without overwriting existing files unless ``--overwrite`` is specified.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Dict, List, Set, Tuple

ICON_EXTS = {".png", ".tif", ".tiff", ".ico", ".bmp", ".svg"}
HASH_SUFFIX_RE = re.compile(r"_[0-9a-fA-F]{16}$")
REF_ICON_RE = re.compile(
    r'["\']([A-Za-z0-9_.\-]+\.(?:tif|tiff|png|ico|bmp|svg))["\']',
    re.IGNORECASE,
)


CFG_TEST_RE = re.compile(r"#\[cfg\(\s*test\s*\)\]")
TEST_FILE_RE = re.compile(r"(^|_)tests?\.rs$", re.IGNORECASE)
# Calls whose string argument is a suffix/pattern/export name rather than an icon lookup.
NON_LOOKUP_CALL_RE = re.compile(
    r"(?:ends_with|starts_with|strip_suffix|strip_prefix|replace|replacen|with_extension|"
    r"set_file_name|set_title|default_name|file_name|suggested_name|add_filter|save_as|"
    r"Pick::Save|Pick::Open)\s*\(\s*(?:&\s*)?$",
)
NON_LOOKUP_KEY_RE = re.compile(
    r"(?:default_name|file_name|suggested_name|save_as|filter|export_name)\s*[:=]\s*(?:&\s*)?$"
)


def strip_cfg_test_blocks(text: str) -> str:
    """Blank out Rust items gated by #[cfg(test)] (brace-matched, string/comment unaware but conservative)."""
    out = []
    pos = 0
    for m in CFG_TEST_RE.finditer(text):
        if m.start() < pos:
            continue
        brace = text.find("{", m.end())
        semi = text.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        depth = 0
        i = brace
        while i < len(text):
            c = text[i]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        out.append(text[pos:m.start()])
        pos = i + 1
    out.append(text[pos:])
    return "".join(out)


def is_non_icon_reference(text: str, match: "re.Match[str]") -> bool:
    name = match.group(1)
    if name.startswith(("_", ".")):
        return True  # suffix fragment such as "_SEL.tif", not a full asset name
    prefix = text[max(0, match.start() - 80):match.start()]
    return bool(NON_LOOKUP_CALL_RE.search(prefix) or NON_LOOKUP_KEY_RE.search(prefix))


def normalize_stem(filename: str) -> str:
    stem = Path(filename).stem
    stem = HASH_SUFFIX_RE.sub("", stem)
    return stem.upper()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


try:  # Optional: pixel dimensions need Pillow; SHA-256 parity works without it.
    from PIL import Image as _PILImage  # type: ignore
except Exception:  # pragma: no cover - depends on environment
    _PILImage = None


def image_size(path: Path):
    """Return (width, height) or None when Pillow is missing or the file is unreadable."""
    if _PILImage is None:
        return None
    try:
        with _PILImage.open(path) as im:
            return [int(im.size[0]), int(im.size[1])]
    except Exception:
        return None


def compare_pixel_parity(
    themes: Dict[str, Tuple],
    workers: int = 1,
) -> Dict[str, object]:
    """Compare target icons against unpacked ones per theme.

    ``themes`` maps theme -> (t_exact, u_exact[, u_by_stem]). Files match by exact
    lowercase name first; otherwise by ``normalize_stem`` through ``u_by_stem``
    (cross-format, e.g. ``.tif`` vs ``.png``). Cross-format pairs compare decoded
    RGBA pixels when Pillow is available.
    """
    exact_matches = 0
    byte_mismatches = 0
    pixel_exact = 0
    pixel_mismatches = 0
    stem_matched = 0
    all_dim_mismatches: List[Dict[str, object]] = []
    pairs: List[Tuple[str, Path, Path, bool]] = []
    for theme, entry in themes.items():
        t_exact, u_exact = entry[0], entry[1]
        u_by_stem = entry[2] if len(entry) > 2 else {}
        for name in sorted(t_exact):
            if name in u_exact:
                pairs.append((theme, t_exact[name], u_exact[name], False))
                continue
            cand = u_by_stem.get(normalize_stem(name))
            if cand is not None:
                pairs.append((theme, t_exact[name], cand, True))
    compared = len(pairs)

    def rgba_pixels(path: Path):
        try:
            with _PILImage.open(path) as im:
                rgba = im.convert("RGBA")
                return rgba.size, rgba.tobytes()
        except Exception:
            return None

    def inspect_pair(item):
        theme, t_path, u_path, by_stem_hit = item
        same_ext = t_path.suffix.lower() == u_path.suffix.lower()
        same_bytes = False
        pixel_same = False
        dim = None
        if same_ext:
            same_bytes = sha256_file(t_path) == sha256_file(u_path)
            pixel_same = same_bytes
            ts, us = image_size(t_path), image_size(u_path)
            if ts is not None and us is not None and ts != us:
                dim = {"theme": theme, "name": t_path.name, "target_size": ts, "unpacked_size": us}
        elif _PILImage is not None:
            tp, up = rgba_pixels(t_path), rgba_pixels(u_path)
            if tp is not None and up is not None:
                ts, us = [int(v) for v in tp[0]], [int(v) for v in up[0]]
                if ts != us:
                    dim = {
                        "theme": theme,
                        "name": t_path.name,
                        "target_size": ts,
                        "unpacked_size": us,
                    }
                else:
                    pixel_same = tp[1] == up[1]
        return same_ext, same_bytes, pixel_same, by_stem_hit, dim

    worker_count = max(1, int(workers))
    if worker_count == 1:
        results = [inspect_pair(p) for p in pairs]
    else:
        with ThreadPoolExecutor(max_workers=worker_count) as pool:
            results = list(pool.map(inspect_pair, pairs))
    for same_ext, same_bytes, pixel_same, by_stem_hit, dim in results:
        if by_stem_hit:
            stem_matched += 1
        if same_ext:
            if same_bytes:
                exact_matches += 1
            else:
                byte_mismatches += 1
        if pixel_same:
            pixel_exact += 1
        elif same_ext or _PILImage is not None:
            pixel_mismatches += 1
        if dim is not None:
            all_dim_mismatches.append(dim)
    all_dim_mismatches.sort(key=lambda d: (str(d["theme"]), str(d["name"])))
    dim_total = len(all_dim_mismatches)
    dim_mismatches = all_dim_mismatches[:30]
    return {
        "pixel_parity_compared": compared,
        "exact_byte_matches": exact_matches,
        "byte_mismatches_count": byte_mismatches,
        "stem_matched_count": stem_matched,
        "exact_pixel_matches": pixel_exact,
        "pixel_mismatches_count": pixel_mismatches,
        "dimension_mismatches_count": dim_total,
        "dimension_mismatches": dim_mismatches,
        "dimension_check_available": _PILImage is not None,
    }


def index_icon_dir(folder: Path) -> Tuple[Dict[str, Path], Dict[str, Path]]:
    """Return (exact_name_lower -> Path, normalized_stem_upper -> Path)."""
    exact: Dict[str, Path] = {}
    by_stem: Dict[str, Path] = {}
    if not folder.is_dir():
        return exact, by_stem
    for entry in sorted(folder.iterdir()):
        if not entry.is_file():
            continue
        if entry.suffix.lower() not in ICON_EXTS:
            continue
        exact[entry.name.lower()] = entry
        stem = normalize_stem(entry.name)
        by_stem.setdefault(stem, entry)
    return exact, by_stem


def scan_source_references(source_dirs: List[Path]) -> Set[str]:
    refs: Set[str] = set()
    for root in source_dirs:
        if not root.exists():
            continue
        files = [root] if root.is_file() else sorted(root.rglob("*"))
        for f in files:
            if not f.is_file():
                continue
            if f.suffix.lower() not in {".rs", ".py", ".json", ".xml", ".cui", ".ts", ".tsx", ".cpp", ".h"}:
                continue
            if f.suffix.lower() == ".rs" and (TEST_FILE_RE.search(f.name) or "tests" in f.parent.parts):
                continue
            try:
                text = f.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if f.suffix.lower() == ".rs":
                text = strip_cfg_test_blocks(text)
            for m in REF_ICON_RE.finditer(text):
                if is_non_icon_reference(text, m):
                    continue
                name = m.group(1)
                if "/" in name or "\\" in name:
                    continue
                refs.add(name)
    return refs


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit and optionally synchronize dark/light icon parity against unpacked original icons."
    )
    parser.add_argument("--target-icons-dir", required=True, help="Target app icons directory containing dark/ and light/.")
    parser.add_argument("--unpacked-icons-dir", required=True, help="Unpacked original icons directory containing dark/ and light/.")
    parser.add_argument("--source-dirs", nargs="*", default=[], help="Source directories or files to scan for icon references.")
    parser.add_argument("--sync-missing", action="store_true", help="Copy missing referenced or asymmetric icons from unpacked dir.")
    parser.add_argument(
        "--fallback-opposite-theme",
        action="store_true",
        help="When syncing an asymmetric icon absent in unpacked dir, copy from the opposite target theme to eliminate broken theme icons.",
    )
    parser.add_argument("--overwrite", action="store_true", help="Allow overwriting existing files when syncing.")
    parser.add_argument("--report", default="", help="Optional JSON report output path.")
    parser.add_argument("--workers", type=int, default=1, help="Thread count for hashing and dimension inspection (default 1, clamped to >= 1).")
    args = parser.parse_args(argv)
    args.workers = max(1, args.workers)

    target_root = Path(args.target_icons_dir)
    unpacked_root = Path(args.unpacked_icons_dir)
    source_dirs = [Path(p) for p in args.source_dirs]

    t_dark_exact, t_dark_stem = index_icon_dir(target_root / "dark")
    t_light_exact, t_light_stem = index_icon_dir(target_root / "light")
    u_dark_exact, u_dark_stem = index_icon_dir(unpacked_root / "dark")
    u_light_exact, u_light_stem = index_icon_dir(unpacked_root / "light")

    refs = sorted(scan_source_references(source_dirs))
    missing_dark_refs: List[str] = []
    missing_light_refs: List[str] = []
    synced_files: List[Dict[str, str]] = []

    def try_sync(theme: str, ref_name: str, u_stem_map: Dict[str, Path], t_dir: Path) -> Path | None:
        stem = normalize_stem(ref_name)
        src = u_stem_map.get(stem)
        if src is None:
            return None
        clean_stem = HASH_SUFFIX_RE.sub("", src.stem)
        dst = t_dir / f"{clean_stem}{src.suffix.lower()}"
        if dst.exists() and not args.overwrite:
            return dst
        t_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        synced_files.append(
            {
                "theme": theme,
                "ref": ref_name,
                "source_kind": "unpacked",
                "src": src.name,
                "dst": dst.name,
                "sha256": sha256_file(dst),
            }
        )
        return dst

    for ref in refs:
        low = ref.lower()
        stem = normalize_stem(ref)
        in_dark = low in t_dark_exact or stem in t_dark_stem
        in_light = low in t_light_exact or stem in t_light_stem
        if not in_dark:
            synced_dst = try_sync("dark", ref, u_dark_stem, target_root / "dark") if args.sync_missing else None
            if synced_dst is not None:
                t_dark_stem[stem] = synced_dst
                t_dark_exact[synced_dst.name.lower()] = synced_dst
            else:
                missing_dark_refs.append(ref)
        if not in_light:
            synced_dst = try_sync("light", ref, u_light_stem, target_root / "light") if args.sync_missing else None
            if synced_dst is not None:
                t_light_stem[stem] = synced_dst
                t_light_exact[synced_dst.name.lower()] = synced_dst
            else:
                missing_light_refs.append(ref)

    dark_only_stems = sorted(set(t_dark_stem.keys()) - set(t_light_stem.keys()))
    light_only_stems = sorted(set(t_light_stem.keys()) - set(t_dark_stem.keys()))

    if args.sync_missing:
        for stem in list(dark_only_stems):
            synced_dst = try_sync("light", stem, u_light_stem, target_root / "light")
            if synced_dst is not None:
                t_light_stem[stem] = synced_dst
                dark_only_stems.remove(stem)
            elif args.fallback_opposite_theme and stem in t_dark_stem:
                src = t_dark_stem[stem]
                dst = target_root / "light" / src.name
                if not dst.exists() or args.overwrite:
                    (target_root / "light").mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src, dst)
                    synced_files.append(
                        {
                            "theme": "light",
                            "ref": stem,
                            "source_kind": "fallback_opposite_theme",
                            "src": f"dark/{src.name}",
                            "dst": dst.name,
                            "sha256": sha256_file(dst),
                        }
                    )
                t_light_stem[stem] = dst
                dark_only_stems.remove(stem)
        for stem in list(light_only_stems):
            synced_dst = try_sync("dark", stem, u_dark_stem, target_root / "dark")
            if synced_dst is not None:
                t_dark_stem[stem] = synced_dst
                light_only_stems.remove(stem)
            elif args.fallback_opposite_theme and stem in t_light_stem:
                src = t_light_stem[stem]
                dst = target_root / "dark" / src.name
                if not dst.exists() or args.overwrite:
                    (target_root / "dark").mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src, dst)
                    synced_files.append(
                        {
                            "theme": "dark",
                            "ref": stem,
                            "source_kind": "fallback_opposite_theme",
                            "src": f"light/{src.name}",
                            "dst": dst.name,
                            "sha256": sha256_file(dst),
                        }
                    )
                t_dark_stem[stem] = dst
                light_only_stems.remove(stem)

    new_unpacked_dark = sorted(set(u_dark_stem.keys()) - set(t_dark_stem.keys()))
    new_unpacked_light = sorted(set(u_light_stem.keys()) - set(t_light_stem.keys()))

    report = {
        "target_dark_count": len(t_dark_exact),
        "target_light_count": len(t_light_exact),
        "unpacked_dark_count": len(u_dark_exact),
        "unpacked_light_count": len(u_light_exact),
        "referenced_total": len(refs),
        "referenced_missing_dark": len(missing_dark_refs),
        "referenced_missing_light": len(missing_light_refs),
        "missing_dark_sample": missing_dark_refs[:50],
        "missing_light_sample": missing_light_refs[:50],
        "dark_only_asymmetric_count": len(dark_only_stems),
        "light_only_asymmetric_count": len(light_only_stems),
        "dark_only_sample": dark_only_stems[:30],
        "light_only_sample": light_only_stems[:30],
        "unpacked_dark_new_available": len(new_unpacked_dark),
        "unpacked_light_new_available": len(new_unpacked_light),
        "synced_count": len(synced_files),
        "synced_files": synced_files[:100],
        "workers": args.workers,
    }
    report.update(
        compare_pixel_parity(
            {
                "dark": (t_dark_exact, u_dark_exact, u_dark_stem),
                "light": (t_light_exact, u_light_exact, u_light_stem),
            },
            workers=args.workers,
        )
    )

    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.report:
        out = Path(args.report)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())

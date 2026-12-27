#!/usr/bin/env python3
"""Typography (font size) & icon pixel-dimension parity auditor for Rust/egui ports.

Statically scans a UI source directory for literal font sizes and icon
dimensions, builds histograms, and flags values outside a reference design
token scale (e.g. Win32 Segoe UI 9pt = 12px dialogs, 16/32px icons).

Skips comments, ``#[cfg(test)]`` items, ``tests.rs`` and ``tests/`` dirs.
Pure standard library; no hardcoded paths.
"""
import argparse
import json
import os
import re
import sys
from collections import Counter

NUM = r"(\d+(?:\.\d+)?)(?:_?f32|_?f64)?"
RE_FONTID = re.compile(r"FontId\s*::\s*(?:proportional|monospace)\s*\(\s*" + NUM + r"\s*\)")
RE_FONTID_ANY = re.compile(r"FontId\s*::\s*(?:proportional|monospace)\s*\(")
RE_SIZE = re.compile(r"\.size\s*\(\s*" + NUM + r"\s*\)")
RE_FONT_SIZE = re.compile(r"\bfont_size\w*\s*[:=]\s*" + NUM + r"(?![\w.])")
RE_ICON_CALL = re.compile(r"\bicon\w*\s*\(([^;{}]*?),\s*" + NUM + r"\s*\)")
RE_ICONSIZE = re.compile(r"\bIcon_?Size\w*\s*(?:::\s*\w+)?\s*[:=(]\s*" + NUM, re.I)
RE_ICON_CONST = re.compile(r"\b\w*ICON\w*(?:SIZE|DIM|PX)\w*\s*:\s*\w+\s*=\s*" + NUM)
RE_VEC2 = re.compile(r"\b(?:egui\s*::\s*)?(?:vec2|Vec2\s*::\s*new)\s*\(\s*" + NUM + r"\s*,\s*" + NUM + r"\s*\)")
RE_SPLAT = re.compile(r"\bVec2\s*::\s*splat\s*\(\s*" + NUM + r"\s*\)")
ICON_FILE_HINT = re.compile(r"(icons?|ribbon|toolbar|qat|palette)", re.I)
DIALOG_HINT = re.compile(r"(dialog|options|manager|dimstyle|palettes?|dlg|settings|properties)", re.I)


RE_RAW_OPEN = re.compile(r'[bc]?r(#*)"')


def literal_end(src, i):
    """Exclusive end of the Rust string/char literal starting at ``i``, or None.

    Handles ``"..."`` / ``b"..."`` / ``c"..."`` (backslash escapes), raw strings
    ``r"..."`` / ``r#"..."#`` / ``r##"..."##`` (and ``br``/``cr``), and char/byte
    literals (``'x'``, ``'\\n'``, ``'{'``, ``b'}'``).  A lifetime such as ``'a`` is not a literal.
    """
    n = len(src)
    c = src[i]
    if c in "brc" and i > 0 and (src[i - 1].isalnum() or src[i - 1] == "_"):
        return None  # tail of an identifier, not a literal prefix
    m = RE_RAW_OPEN.match(src, i)
    if m:
        close = '"' + m.group(1)
        j = src.find(close, m.end())
        return n if j < 0 else j + len(close)
    q = i
    if c in "bc" and i + 1 < n and src[i + 1] in "\"'":
        q = i + 1
        if src[q] == "'" and c == "c":
            return None
    if src[q] == '"':
        j = q + 1
        while j < n and src[j] != '"':
            j += 2 if src[j] == "\\" else 1
        return min(j + 1, n)
    if src[q] == "'":
        if q + 1 < n and src[q + 1] == "\\":
            j = q + 3  # skip the escaped char; `\u{..}` is closed by the next quote
            while j < n and src[j] != "'" and src[j] != "\n":
                j += 1
            return min(j + 1, n) if j < n and src[j] == "'" else None
        if q + 2 < n and src[q + 2] == "'" and src[q + 1] != "'":
            return q + 3
    return None


def comment_end(src, i):
    """Exclusive end of the line/block comment starting at ``i`` (nested-aware), or None."""
    n = len(src)
    if src.startswith("//", i):
        j = src.find("\n", i)
        return n if j < 0 else j
    if src.startswith("/*", i):
        depth, j = 1, i + 2
        while j < n and depth:
            if src.startswith("/*", j):
                depth += 1
                j += 2
            elif src.startswith("*/", j):
                depth -= 1
                j += 2
            else:
                j += 1
        return j
    return None


def strip_comments(src):
    """Remove // and /* */ comments (nested-aware), keeping string/char literals and newlines.

    Raw (``r#"..."#``), byte and normal strings are copied verbatim, so ``//`` or ``/*``
    inside any literal is never treated as a comment.
    """
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        end = literal_end(src, i) if c in "\"'brc" else None
        if end is not None:
            out.append(src[i:end])
            i = end
        elif src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif src.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth += 1
                    j += 2
                elif src.startswith("*/", j):
                    depth -= 1
                    j += 2
                else:
                    if src[j] == "\n":
                        out.append("\n")
                    j += 1
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def blank_cfg_test(src):
    """Blank out items annotated with #[cfg(test)], preserving newlines (line numbers)."""
    res = list(src)
    for m in re.finditer(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]", src):
        i = m.end()
        n = len(src)
        nest = 0  # () / [] depth, so `;` in `[u8; 4]` does not end the item header
        while i < n:
            end_lit = literal_end(src, i) if src[i] in "\"'brc" else None
            end_cm = comment_end(src, i) if src[i] == "/" else None
            if end_lit is not None:
                i = end_lit
                continue
            if end_cm is not None:
                i = end_cm
                continue
            ch = src[i]
            if ch in "([":
                nest += 1
            elif ch in ")]":
                nest = max(0, nest - 1)
            elif nest == 0 and ch in "{;":
                break
            i += 1
        if i >= n:
            continue
        end = i
        if src[i] == "{":
            depth = 0
            j = i
            while j < n:
                ch = src[j]
                end_lit = literal_end(src, j) if ch in "\"'brc" else None
                end_cm = comment_end(src, j) if ch == "/" else None
                if end_lit is not None:
                    j = end_lit
                    continue
                if end_cm is not None:
                    j = end_cm
                    continue
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            end = j
        for k in range(m.start(), min(end + 1, n)):
            if res[k] != "\n":
                res[k] = " "
    return "".join(res)


def line_of(src, pos):
    return src.count("\n", 0, pos) + 1


def iter_files(root):
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d not in ("target", ".git", "tests")]
        for f in fn:
            if f.endswith(".rs") and f not in ("tests.rs", "test.rs"):
                yield os.path.join(dp, f)


def key(v):
    return "%.1f" % v if abs(v * 10 - round(v * 10)) < 1e-9 else ("%g" % v)


def parse_csv(s):
    return [float(x) for x in s.split(",") if x.strip()]


def in_set(v, allowed, tol=1e-6):
    return any(abs(v - a) < tol for a in allowed)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source-dir", required=True)
    ap.add_argument("--allowed-font-sizes", default="9.0,10.0,10.5,11.0,11.5,12.0,13.0,14.0,16.0,18.0,20.0,24.0")
    ap.add_argument("--expected-dialog-font-px", type=float, default=12.0)
    ap.add_argument("--icon-sizes", default="12,14,16,20,24,32,48")
    ap.add_argument("--output-json", required=True)
    ap.add_argument("--output-md")
    ap.add_argument("--fail-on-outliers", action="store_true")
    a = ap.parse_args()

    if not os.path.isdir(a.source_dir):
        print("error: --source-dir is not a directory: %s" % a.source_dir, file=sys.stderr)
        return 2
    allowed_fonts = parse_csv(a.allowed_font_sizes)
    allowed_icons = parse_csv(a.icon_sizes)

    font_hist, icon_hist = Counter(), Counter()
    font_out, icon_out = [], []
    dynamic_fonts = 0
    per_file_dialog = {}
    files = 0
    dlg_total = dlg_ok = 0

    for path in sorted(iter_files(a.source_dir)):
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                raw = fh.read()
        except OSError:
            continue
        files += 1
        src = blank_cfg_test(strip_comments(raw))
        rel = os.path.relpath(path, a.source_dir).replace("\\", "/")

        sizes = []  # (pos, value)
        literal_fontid = 0
        for rx in (RE_FONTID, RE_SIZE, RE_FONT_SIZE):
            for m in rx.finditer(src):
                sizes.append((m.start(), float(m.group(1))))
                if rx is RE_FONTID:
                    literal_fontid += 1
        dynamic_fonts += len(RE_FONTID_ANY.findall(src)) - literal_fontid
        for pos, v in sizes:
            font_hist[key(v)] += 1
            if not in_set(v, allowed_fonts):
                font_out.append({"file": rel, "line": line_of(src, pos), "size_px": v})
        if sizes and (DIALOG_HINT.search(rel) or "Window::new" in src):
            ok = sum(1 for _, v in sizes if abs(v - a.expected_dialog_font_px) < 1e-6)
            per_file_dialog[rel] = {"literals": len(sizes), "conforming": ok,
                                    "conformity_pct": round(100.0 * ok / len(sizes), 2)}
            dlg_total += len(sizes)
            dlg_ok += ok

        icons = []
        for m in RE_ICON_CALL.finditer(src):
            icons.append((m.start(), float(m.group(2))))
        for rx in (RE_ICONSIZE, RE_ICON_CONST):
            for m in rx.finditer(src):
                icons.append((m.start(), float(m.group(1))))
        if ICON_FILE_HINT.search(os.path.basename(rel)) or "toolbar" in rel.lower():
            for m in RE_VEC2.finditer(src):
                w, h = float(m.group(1)), float(m.group(2))
                if w == h:
                    icons.append((m.start(), w))
            for m in RE_SPLAT.finditer(src):
                icons.append((m.start(), float(m.group(1))))
        for pos, v in icons:
            icon_hist[key(v)] += 1
            if not in_set(v, allowed_icons):
                icon_out.append({"file": rel, "line": line_of(src, pos), "size_px": v})

    def sort_hist(h):
        return dict(sorted(h.items(), key=lambda kv: float(kv[0])))

    conf = round(100.0 * dlg_ok / dlg_total, 2) if dlg_total else None
    report = {
        "files_scanned": files,
        "font_size_histogram": sort_hist(font_hist),
        "font_size_outliers_count": len(font_out),
        "font_size_outliers": font_out,
        "icon_size_histogram": sort_hist(icon_hist),
        "icon_size_outliers_count": len(icon_out),
        "icon_size_outliers": icon_out,
        "dialog_font_conformity_pct": conf,
        "dialog_font_conformity_per_file": per_file_dialog,
        "dynamic_font_size_expressions": dynamic_fonts,
        "config": {
            "allowed_font_sizes": allowed_fonts,
            "expected_dialog_font_px": a.expected_dialog_font_px,
            "icon_sizes": allowed_icons,
        },
    }
    with open(a.output_json, "w", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2)

    if a.output_md:
        L = ["# Typography & Icon Parity Audit", "",
             "- Files scanned: %d" % files,
             "- Font outliers: %d (dynamic expressions not counted: %d)" % (len(font_out), dynamic_fonts),
             "- Icon outliers: %d" % len(icon_out),
             "- Dialog font conformity (== %gpx): %s" % (a.expected_dialog_font_px,
                                                          "n/a" if conf is None else "%s%%" % conf),
             "", "## Font size histogram (px: count)", ""]
        for k, v in report["font_size_histogram"].items():
            flag = "" if in_set(float(k), allowed_fonts) else "  <- outlier"
            L.append("- %s: %d%s" % (k, v, flag))
        L += ["", "## Icon size histogram (px: count)", ""]
        for k, v in report["icon_size_histogram"].items():
            flag = "" if in_set(float(k), allowed_icons) else "  <- outlier"
            L.append("- %s: %d%s" % (k, v, flag))
        by_file = Counter(o["file"] for o in font_out + icon_out)
        if by_file:
            L += ["", "## Top outlier files", ""]
            L += ["- %s: %d" % (f, c) for f, c in by_file.most_common(10)]
        with open(a.output_md, "w", encoding="utf-8") as fh:
            fh.write("\n".join(L) + "\n")

    print(json.dumps({k: report[k] for k in (
        "files_scanned", "font_size_histogram", "font_size_outliers_count",
        "icon_size_histogram", "icon_size_outliers_count", "dialog_font_conformity_pct")},
        ensure_ascii=False))
    if a.fail_on_outliers and (font_out or icon_out):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

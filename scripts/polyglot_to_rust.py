"""Polyglot-to-Rust Transpiler (`polyglot_to_rust.py`).
Supports converting multiple real-world desktop/CAD application languages into
compilable Rust modules:
  - C / C++ (.c, .cpp, .h, .hpp): classes, structs, enums, namespaces, functions
  - C# / .NET (.cs): classes, scalar fields, properties, enums, List<T>/Dictionary<K,V>, methods
  - AutoLISP (.lsp, .mnl): complete arithmetic-only defun subset; AutoCAD commands/APIs are rejected
  - DCL (.dcl): preserve dialog tile specifications as Rust data; no DCL runtime
  - WPF XAML (.xaml): preserve source and XML tree/attributes as Rust data; does not implement WPF runtime
  - WPF BAML (.baml): preserve exact bytes, parsed record spans, and resource tables as Rust data; does not implement WPF runtime
  - .NET RESX (.resx): preserve source/XML resource tree as Rust data; does not implement ResourceManager
  - Qt QM (.qm): preserve complete compiled translation records as Rust data; does not implement QTranslator
  - TypeScript / JS (.ts, .js): complete-file, narrow interface and typed-function subset; unsupported source is rejected
"""
import argparse
import hashlib
import json
import math
import os
import re
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

from c_to_rust_transpiler import map_c_type, transpile_c_source
from deep_baml_decompiler import parse_msbaml_records

CS_TYPE_MAP = {
    "void": "()",
    "bool": "bool",
    "int": "i32",
    "long": "i64",
    "uint": "u32",
    "ulong": "u64",
    "float": "f32",
    "double": "f64",
    "string": "String",
    "byte": "u8",
}

TS_TYPE_MAP = {
    "void": "()",
    "boolean": "bool",
    "number": "f64",
    "string": "String",
    "any": "String",
}

CS_LAYOUT_FIELD_TYPES = {
    "byte": ("u8", 1, 1),
    "sbyte": ("i8", 1, 1),
    "short": ("i16", 2, 2),
    "ushort": ("u16", 2, 2),
    "char": ("u16", 2, 2),
    "int": ("i32", 4, 4),
    "uint": ("u32", 4, 4),
    "float": ("f32", 4, 4),
    "long": ("i64", 8, 8),
    "ulong": ("u64", 8, 8),
    "double": ("f64", 8, 8),
}

BATCH_SOURCE_EXTENSIONS = frozenset({
    ".fxo", ".vlx", ".dvb", ".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".cs",
    ".lsp", ".mnl", ".dcl", ".xaml", ".baml", ".py", ".ts", ".js", ".mjs", ".zig",
    ".scr", ".bat", ".cls", ".vbp", ".json", ".resjson", ".resx", ".qm", ".xml", ".xsl", ".html", ".htm", ".htt", ".css",
    ".txt", ".log", ".prp", ".prv", ".encoding", ".udl", ".rtf",
})


def map_cs_type(t: str) -> str:
    t = t.strip()
    if t in CS_TYPE_MAP:
        return CS_TYPE_MAP[t]
    m_list = re.match(r"List<(.+)>", t)
    if m_list:
        return f"Vec<{map_cs_type(m_list.group(1))}>"
    m_dict = re.match(r"Dictionary<(.+),\s*(.+)>", t)
    if m_dict:
        return f"std::collections::HashMap<{map_cs_type(m_dict.group(1))}, {map_cs_type(m_dict.group(2))}>"
    return t


def transpile_cpp(src: str) -> str:
    # Pre-process simple C++ classes into C-style structs + impl blocks, then reuse C transpiler
    out = [
        "// Auto-transpiled from C++ by polyglot_to_rust",
    ]
    class_re = re.compile(r"\bclass\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{([^}]*)\}\s*;", re.S)
    stripped = src
    for m in class_re.finditer(src):
        cname, body = m.group(1), m.group(2)
        out.append("#[derive(Debug, Clone, Default)]")
        out.append(f"pub struct {cname} {{")
        methods = []
        for ln in body.splitlines():
            s = ln.split("//")[0].strip()
            if not s or s in ("public:", "private:", "protected:"):
                continue
            fm = re.match(r"^([A-Za-z_][A-Za-z0-9_*\s<>]+?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*;$", s)
            if fm:
                out.append(f"    pub {fm.group(2)}: {map_c_type(fm.group(1))},")
            mm = re.match(r"^([A-Za-z_][A-Za-z0-9_*\s]+?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*(?:const)?\s*\{\s*return\s+([^;]+);\s*\}", s)
            if mm:
                ret_t = map_c_type(mm.group(1))
                methods.append(f"    pub fn {mm.group(2)}(&self) -> {ret_t} {{ {mm.group(4).replace('this->', 'self.')} }}")
        out.append("}")
        if methods:
            out.append(f"impl {cname} {{")
            out.extend(methods)
            out.append("}")
        out.append("")
        stripped = stripped.replace(m.group(0), "")

    base_rs = transpile_c_source(stripped)
    base_lines = [ln for ln in base_rs.splitlines() if not ln.lstrip().startswith(("#![", "//!"))]
    return "\n".join(out + base_lines)


def _mask_csharp_non_code(src: str) -> tuple[str, dict[int, int]]:
    """Mask comments/literals and pair braces in one lexical pass, preserving source offsets."""
    masked = list(src)
    brace_stack: list[int] = []
    brace_pairs: dict[int, int] = {}

    def blank(start: int, end: int) -> None:
        for index in range(start, end):
            if masked[index] not in "\r\n":
                masked[index] = " "

    index = 0
    length = len(src)
    while index < length:
        if src.startswith("//", index):
            end = index + 2
            while end < length and src[end] not in "\r\n":
                end += 1
            blank(index, end)
            index = end
            continue
        if src.startswith("/*", index):
            close = src.find("*/", index + 2)
            if close < 0:
                raise ValueError(f"Unclosed C# block comment near line {src.count(chr(10), 0, index) + 1}")
            end = close + 2
            blank(index, end)
            index = end
            continue
        if src[index] in ('"', "'"):
            quote = src[index]
            if quote == '"':
                quote_count = 1
                while index + quote_count < length and src[index + quote_count] == '"':
                    quote_count += 1
                if quote_count >= 3:
                    delimiter = '"' * quote_count
                    close = src.find(delimiter, index + quote_count)
                    if close < 0:
                        raise ValueError(f"Unclosed C# raw string near line {src.count(chr(10), 0, index) + 1}")
                    end = close + quote_count
                    blank(index, end)
                    index = end
                    continue
                quote_count = 1
                verbatim = index > 0 and src[index - 1] == "@"
            else:
                quote_count = 1
                verbatim = False

            end = index + quote_count
            closed = False
            while end < length:
                if verbatim and quote == '"' and src.startswith('""', end):
                    end += 2
                    continue
                if not verbatim and src[end] == "\\":
                    end += 2
                    continue
                if src[end] == quote:
                    end += 1
                    closed = True
                    break
                if quote == "'" and src[end] in "\r\n":
                    break
                end += 1
            if not closed:
                raise ValueError(f"Unclosed C# string or character literal near line {src.count(chr(10), 0, index) + 1}")
            blank(index, end)
            index = end
            continue

        if src[index] == "{":
            brace_stack.append(index)
        elif src[index] == "}" and brace_stack:
            brace_pairs[brace_stack.pop()] = index
        index += 1
    return "".join(masked), brace_pairs


def transpile_csharp(src: str) -> str:
    code_mask, brace_pairs = _mask_csharp_non_code(src)
    out = ["// Auto-transpiled from C# (.NET) by polyglot_to_rust", ""]
    recognized_spans: list[tuple[int, int]] = []
    declaration_count = 0
    enum_re = re.compile(
        r"(?:(public|internal)\s+)?enum\s+([A-Za-z_][A-Za-z0-9_]*)"
        r"(?:\s*:\s*([A-Za-z_][A-Za-z0-9_.]*))?\s*\{",
    )
    struct_container_re = re.compile(
        r"((?:(?:public|internal|private|protected|static|readonly|ref)\s+)*)struct\s+"
        r"([A-Za-z_][A-Za-z0-9_]*)\s*\{"
    )
    struct_containers: list[tuple[str, int, int, str]] = []
    for struct_match in struct_container_re.finditer(code_mask):
        struct_open = struct_match.end() - 1
        struct_close = brace_pairs.get(struct_open)
        if struct_close is not None:
            struct_containers.append((struct_match.group(2), struct_match.start(), struct_close, struct_match.group(1)))
    nested_enum_spans: list[tuple[int, int, int, int]] = []
    nested_enum_map_index = 0
    emitted_enum_types: set[str] = set()
    enum_repr = {
        "sbyte": ("i8", -(1 << 7), (1 << 7) - 1),
        "byte": ("u8", 0, (1 << 8) - 1),
        "short": ("i16", -(1 << 15), (1 << 15) - 1),
        "ushort": ("u16", 0, (1 << 16) - 1),
        "int": ("i32", -(1 << 31), (1 << 31) - 1),
        "uint": ("u32", 0, (1 << 32) - 1),
        "long": ("i64", -(1 << 63), (1 << 63) - 1),
        "ulong": ("u64", 0, (1 << 64) - 1),
        "System.SByte": ("i8", -(1 << 7), (1 << 7) - 1),
        "System.Byte": ("u8", 0, (1 << 8) - 1),
        "System.Int16": ("i16", -(1 << 15), (1 << 15) - 1),
        "System.UInt16": ("u16", 0, (1 << 16) - 1),
        "System.Int32": ("i32", -(1 << 31), (1 << 31) - 1),
        "System.UInt32": ("u32", 0, (1 << 32) - 1),
        "System.Int64": ("i64", -(1 << 63), (1 << 63) - 1),
        "System.UInt64": ("u64", 0, (1 << 64) - 1),
    }
    preserved_enum_attributes = {
        "PublicApi", "PrivateUseOnly", "Flags", "System.Flags",
        "NativeCppClass", "CLSCompliant", "Wrapper", "InternalUseOnly",
        "CompilerGenerated", "XmlType", "TypeConverter",
    }
    enum_attribute_index = 0
    enum_member_attribute_index = 0
    for m in enum_re.finditer(code_mask):
        enum_open = m.end() - 1
        enum_close = brace_pairs.get(enum_open)
        if enum_close is None:
            raise ValueError(f"C# enum body is unclosed near line {src.count(chr(10), 0, m.start()) + 1}")
        declaration_start = m.start()
        attributes = []
        cursor = m.start()
        while True:
            close_bracket = cursor
            while close_bracket > 0 and code_mask[close_bracket - 1].isspace():
                close_bracket -= 1
            if close_bracket == 0 or code_mask[close_bracket - 1] != "]":
                break
            open_bracket = code_mask.rfind("[", 0, close_bracket)
            if open_bracket < 0:
                break
            masked_attribute = code_mask[open_bracket + 1:close_bracket - 1].strip()
            attribute_match = re.match(r"([A-Za-z_][A-Za-z0-9_.]*)\b", masked_attribute)
            attribute_name = attribute_match.group(1) if attribute_match else "<complex>"
            raw_attribute = src[open_bracket:close_bracket]
            attributes.insert(0, (attribute_name, raw_attribute))
            declaration_start = open_bracket
            cursor = open_bracket
        recognized_spans.append((declaration_start, enum_close + 1))
        declaration_count += 1
        access, enum_name, raw_underlying = m.groups()
        containing_structs = [item for item in struct_containers if item[1] < m.start() and enum_close < item[2]]
        parent = min(containing_structs, key=lambda item: item[2] - item[1]) if containing_structs else None
        rust_enum_name = f"{parent[0]}__{enum_name}" if parent else enum_name
        if rust_enum_name in emitted_enum_types:
            raise ValueError(f"C# enum name collision after nested-type flattening: {rust_enum_name}")
        emitted_enum_types.add(rust_enum_name)
        if parent:
            nested_enum_spans.append((declaration_start, enum_close + 1, parent[1], parent[2]))
            source_type_name = f"{parent[0]}.{enum_name}"
            out.append(f"// C# nested enum '{source_type_name}' is flattened to '{rust_enum_name}'.")
            out.append("#[allow(non_upper_case_globals)]")
            out.append(
                f"pub(crate) const CSHARP_NESTED_ENUM_MAP_{nested_enum_map_index}: (&str, &str, &str) = "
                f"(\"{escape_rust_str(parent[0])}\", \"{escape_rust_str(enum_name)}\", "
                f"\"{escape_rust_str(rust_enum_name)}\");"
            )
            nested_enum_map_index += 1
        raw_body = src[enum_open + 1:enum_close]
        unsupported_attributes = [name for name, _ in attributes if name not in preserved_enum_attributes]
        if unsupported_attributes:
            raise ValueError(f"Unsupported C# enum attribute on '{enum_name}': {unsupported_attributes[0]}")
        underlying = raw_underlying or "int"
        if underlying not in enum_repr:
            raise ValueError(f"Unsupported C# enum underlying type '{underlying}' on '{enum_name}'")
        rust_repr, min_value, max_value = enum_repr[underlying]
        enum_body = code_mask[enum_open + 1:enum_close]
        member_segments: list[tuple[int, int]] = []
        segment_start = 0
        square_depth = 0
        paren_depth = 0
        for body_index, char in enumerate(enum_body):
            if char == "[":
                square_depth += 1
            elif char == "]":
                square_depth = max(0, square_depth - 1)
            elif char == "(":
                paren_depth += 1
            elif char == ")":
                paren_depth = max(0, paren_depth - 1)
            elif char == "," and square_depth == 0 and paren_depth == 0:
                member_segments.append((segment_start, body_index))
                segment_start = body_index + 1
        if enum_body[segment_start:].strip():
            member_segments.append((segment_start, len(enum_body)))
        variants: list[tuple[str, str | None, list[tuple[str, str]]]] = []
        for segment_start, segment_end in member_segments:
            member_code = enum_body[segment_start:segment_end]
            cursor = 0
            member_attributes: list[tuple[str, str]] = []
            while cursor < len(member_code):
                while cursor < len(member_code) and member_code[cursor].isspace():
                    cursor += 1
                if cursor >= len(member_code) or member_code[cursor] != "[":
                    break
                bracket_start = cursor
                bracket_depth = 0
                while cursor < len(member_code):
                    if member_code[cursor] == "[":
                        bracket_depth += 1
                    elif member_code[cursor] == "]":
                        bracket_depth -= 1
                        if bracket_depth == 0:
                            cursor += 1
                            break
                    cursor += 1
                if bracket_depth != 0:
                    raise ValueError(f"Unclosed C# enum member attribute near line {src.count(chr(10), 0, enum_open + 1 + segment_start + bracket_start) + 1}")
                masked_attribute = member_code[bracket_start + 1:cursor - 1].strip()
                attribute_match = re.match(r"([A-Za-z_][A-Za-z0-9_.]*)\b", masked_attribute)
                attribute_name = attribute_match.group(1) if attribute_match else "<complex>"
                if attribute_name not in {"Description", "XmlEnum", "InternalUseOnly", "Obsolete"}:
                    raise ValueError(f"Unsupported C# enum member attribute '{attribute_name}' near line {src.count(chr(10), 0, enum_open + 1 + segment_start + bracket_start) + 1}")
                absolute_start = enum_open + 1 + segment_start + bracket_start
                absolute_end = enum_open + 1 + segment_start + cursor
                member_attributes.append((attribute_name, src[absolute_start:absolute_end]))
            member_value = member_code[cursor:].strip()
            if not member_value:
                continue
            vm = re.fullmatch(
                r"([A-Za-z_][A-Za-z0-9_]*)(?:\s*=\s*((?:0[xX][0-9A-Fa-f]+|\d+)(?:[uU](?:[lL])?|[lL](?:[uU])?)?|[+-]?\d+|(?:sbyte|byte|short|ushort|int|uint|long|ulong)\.(?:MinValue|MaxValue)))?",
                member_value,
            )
            if not vm:
                line = src.count("\n", 0, enum_open + 1 + segment_start) + 1
                raise ValueError(f"Unsupported C# enum member near line {line}: {member_value[:100]}")
            variants.append((vm.group(1), vm.group(2), member_attributes))
        for attribute, _ in attributes:
            if attribute in ("Flags", "System.Flags"):
                out.append(f"// C# [{attribute}] formatting is not represented; enum bitwise operators are emitted below.")
            else:
                out.append(f"// Preserved C# enum attribute source; its CLR behavior is not implemented: [{attribute}]")
        if attributes:
            raw_values = ", ".join(f'"{escape_rust_str(raw)}"' for _, raw in attributes)
            out.append("#[allow(non_upper_case_globals)]")
            out.append(
                f"pub(crate) const CSHARP_ENUM_ATTRIBUTES_{enum_attribute_index}: "
                f"(&str, &[&str]) = (\"{escape_rust_str(parent[0] + '.' + enum_name if parent else enum_name)}\", &[{raw_values}]);"
            )
            enum_attribute_index += 1
        members_with_attributes = [(name, member_attributes) for name, _, member_attributes in variants if member_attributes]
        if members_with_attributes:
            raw_member_values = ", ".join(
                f"(\"{escape_rust_str(name)}\", &[{', '.join(f'\"{escape_rust_str(raw)}\"' for _, raw in member_attributes)}])"
                for name, member_attributes in members_with_attributes
            )
            out.append("#[allow(non_upper_case_globals)]")
            out.append(
                f"pub(crate) const CSHARP_ENUM_MEMBER_ATTRIBUTES_{enum_member_attribute_index}: "
                f"(&str, &[(&str, &[&str])]) = (\"{escape_rust_str(parent[0] + '.' + enum_name if parent else enum_name)}\", &[{raw_member_values}]);"
            )
            enum_member_attribute_index += 1
        out.append("#[repr(transparent)]")
        out.append("#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]")
        visibility = "pub " if access == "public" and (parent is None or re.search(r"\bpublic\b", parent[3])) else "pub(crate) "
        out.append(f"{visibility}struct {rust_enum_name}(pub {rust_repr});")
        out.append(f"#[allow(non_upper_case_globals)]")
        out.append(f"impl {rust_enum_name} {{")
        out.append(f"    pub const fn from_value(value: {rust_repr}) -> Self {{ Self(value) }}")
        out.append(f"    pub const fn value(self) -> {rust_repr} {{ self.0 }}")
        next_value = 0
        for variant_name, raw_value, _ in variants:
            if raw_value is None:
                value = next_value
            else:
                named_value = re.fullmatch(r"(?:(System)\.)?(sbyte|byte|short|ushort|int|uint|long|ulong)\.(MinValue|MaxValue)", raw_value)
                if named_value:
                    type_name = f"System.{named_value.group(2)}" if named_value.group(1) else named_value.group(2)
                    _, type_min, type_max = enum_repr[type_name]
                    value = type_min if named_value.group(2) == "MinValue" else type_max
                else:
                    literal = re.sub(r"[uUlL]+$", "", raw_value)
                    value = int(literal, 0) if literal.lower().startswith("0x") else int(literal, 10)
            if not min_value <= value <= max_value:
                raise ValueError(f"C# enum value outside {underlying} range in '{enum_name}': {raw_value or value}")
            out.append(f"    pub const {variant_name}: Self = Self({value});")
            next_value = value + 1
        out.append("}")
        out.append(f"impl From<{rust_repr}> for {rust_enum_name} {{ fn from(value: {rust_repr}) -> Self {{ Self(value) }} }}")
        out.append(f"impl From<{rust_enum_name}> for {rust_repr} {{ fn from(value: {rust_enum_name}) -> Self {{ value.0 }} }}")
        for trait, method, operator in (
            ("BitOr", "bitor", "|"),
            ("BitAnd", "bitand", "&"),
            ("BitXor", "bitxor", "^"),
        ):
            out.append(
                f"impl std::ops::{trait} for {rust_enum_name} {{ type Output = Self; "
                f"fn {method}(self, rhs: Self) -> Self {{ Self(self.0 {operator} rhs.0) }} }}"
            )
        for trait, method, operator in (
            ("BitOrAssign", "bitor_assign", "|="),
            ("BitAndAssign", "bitand_assign", "&="),
            ("BitXorAssign", "bitxor_assign", "^="),
        ):
            out.append(
                f"impl std::ops::{trait} for {rust_enum_name} {{ "
                f"fn {method}(&mut self, rhs: Self) {{ self.0 {operator} rhs.0; }} }}"
            )
        out.append(f"impl std::ops::Not for {rust_enum_name} {{ type Output = Self; fn not(self) -> Self {{ Self(!self.0) }} }}")
        out.append("")

    cls_re = re.compile(
        r"((?:(?:public|internal|private|protected|static|abstract|sealed|partial)\s+)*)"
        r"class\s+([A-Za-z_][A-Za-z0-9_]*)"
        r"(?:\s*:\s*(EventArgs|System\.EventArgs))?\s*\{",
        re.S,
    )
    class_declarations = []
    for m in cls_re.finditer(code_mask):
        start = m.end() - 1
        pos = brace_pairs.get(start)
        if pos is None:
            raise ValueError(f"C# class body is unclosed near line {src.count(chr(10), 0, m.start()) + 1}")
        class_declarations.append((m, start, pos))

    active_class_ends: list[int] = []
    for m, start, pos in class_declarations:
        while active_class_ends and start > active_class_ends[-1]:
            active_class_ends.pop()
        if active_class_ends:
            raise ValueError(f"Nested C# class declarations are unsupported near line {src.count(chr(10), 0, m.start()) + 1}")
        active_class_ends.append(pos)

    has_event_args_class = any(m.group(3) for m, _, _ in class_declarations)
    if has_event_args_class:
        out.append("pub trait CSharpEventArgs {}")
        out.append("")

    # Preserve only fixed-size, sequential primitive C# structs whose layout can
    # be expressed exactly by Rust's C representation and explicit tail padding.
    struct_re = struct_container_re
    field_re = re.compile(
        r"(?:(public|internal|private|protected)\s+)?"
        r"([A-Za-z_][A-Za-z0-9_.]*)\s+([A-Za-z_][A-Za-z0-9_]*)"
    )
    layout_re = re.compile(
        r"StructLayout\s*\(\s*LayoutKind\.Sequential\s*,\s*Size\s*=\s*(\d+)"
        r"(?:\s*,\s*Pack\s*=\s*(\d+))?\s*\)"
    )
    allowed_layout_attributes = {"StructLayout", "NativeCppClass", "UnsafeValueType"}
    allowed_packs = {0, 1, 2, 4, 8, 16, 32, 64, 128}
    for m in struct_re.finditer(code_mask):
        body_open = m.end() - 1
        body_close = brace_pairs.get(body_open)
        if body_close is None:
            raise ValueError(f"C# struct body is unclosed near line {src.count(chr(10), 0, m.start()) + 1}")
        if any(class_start < m.start() < class_end for _, class_start, class_end in class_declarations):
            continue

        attr_cursor = m.start()
        declaration_start = m.start()
        attributes = []
        while True:
            while attr_cursor > 0 and code_mask[attr_cursor - 1].isspace():
                attr_cursor -= 1
            if attr_cursor == 0 or code_mask[attr_cursor - 1] != "]":
                break
            attr_close = attr_cursor
            attr_open = code_mask.rfind("[", 0, attr_close)
            if attr_open < 0:
                break
            raw_attribute = code_mask[attr_open + 1:attr_close - 1].strip()
            attr_name_match = re.match(r"([A-Za-z_][A-Za-z0-9_.]*)\b", raw_attribute)
            if not attr_name_match:
                break
            attributes.insert(0, (attr_name_match.group(1).split(".")[-1], raw_attribute))
            declaration_start = attr_open
            attr_cursor = attr_open

        layout_attributes = [raw for name, raw in attributes if name == "StructLayout"]
        if not layout_attributes:
            continue
        line = src.count("\n", 0, m.start()) + 1
        if len(layout_attributes) != 1:
            raise ValueError(f"Multiple C# StructLayout attributes are unsupported near line {line}")
        layout_match = layout_re.fullmatch(layout_attributes[0])
        if not layout_match:
            raise ValueError(f"Unsupported C# StructLayout form near line {line}: {layout_attributes[0]}")
        if any(name not in allowed_layout_attributes for name, _ in attributes):
            unsupported = next(name for name, _ in attributes if name not in allowed_layout_attributes)
            raise ValueError(f"Unsupported C# struct attribute '{unsupported}' near line {line}")

        declared_size = int(layout_match.group(1))
        pack = int(layout_match.group(2) or 0)
        if declared_size < 1 or pack not in allowed_packs:
            raise ValueError(f"Unsupported C# struct size/pack near line {line}: size={declared_size}, pack={pack}")

        fields = []
        body = code_mask[body_open + 1:body_close]
        if nested_enum_spans:
            body_chars = list(body)
            for enum_start, enum_end, parent_start, parent_end in nested_enum_spans:
                if parent_start != m.start() or parent_end != body_close:
                    continue
                local_start = enum_start - body_open - 1
                local_end = enum_end - body_open - 1
                for index in range(local_start, local_end):
                    if body_chars[index] not in "\r\n":
                        body_chars[index] = " "
            body = "".join(body_chars)
        for statement in body.split(";"):
            member = statement.strip()
            if not member:
                continue
            field = field_re.fullmatch(member)
            if not field or field.group(2) not in CS_LAYOUT_FIELD_TYPES:
                raise ValueError(f"Unsupported C# struct member near line {line}: {member[:120]}")
            field_access, field_type, field_name = field.groups()
            rust_type, field_size, natural_align = CS_LAYOUT_FIELD_TYPES[field_type]
            field_align = min(natural_align, pack) if pack else natural_align
            fields.append((field_access, rust_type, field_size, field_align, field_name))

        offset = 0
        struct_align = 1
        for _, _, field_size, field_align, _ in fields:
            struct_align = max(struct_align, field_align)
            offset = ((offset + field_align - 1) // field_align) * field_align + field_size
        computed_size = ((offset + struct_align - 1) // struct_align) * struct_align
        if declared_size < computed_size or declared_size % struct_align:
            raise ValueError(
                f"C# StructLayout size cannot be represented exactly near line {line}: "
                f"declared={declared_size}, computed={computed_size}, align={struct_align}"
            )

        access_match = re.search(r"\b(public|internal|private|protected)\b", m.group(1))
        struct_visibility = "pub " if access_match and access_match.group(1) == "public" else "pub(crate) "
        if pack in (1, 2, 4):
            out.append(f"#[repr(C, packed({pack}))]")
        else:
            out.append("#[repr(C)]")
        # Rust only implements array Default for a limited set of lengths;
        # omitting it keeps fixed-size native storage valid for every size.
        out.append("#[derive(Debug, Clone, Copy, PartialEq)]")
        out.append(f"{struct_visibility}struct {m.group(2)} {{")
        for field_access, rust_type, _, _, field_name in fields:
            field_visibility = "pub " if field_access == "public" else ("pub(crate) " if field_access == "internal" else "")
            out.append(f"    {field_visibility}{field_name}: {rust_type},")
        tail_padding = declared_size - computed_size
        if not fields:
            out.append(f"    __codex_storage: [u8; {declared_size}],")
        elif tail_padding:
            out.append(f"    __codex_tail_padding: [u8; {tail_padding}],")
        out.append("}")
        out.append("")
        recognized_spans.append((declaration_start, body_close + 1))
        declaration_count += 1

    for m, start, pos in class_declarations:
        cname = m.group(2)
        event_args_base = m.group(3)
        access_match = re.search(r"\b(public|internal|private|protected)\b", m.group(1))
        class_visibility = "pub " if access_match and access_match.group(1) == "public" else "pub(crate) "
        recognized_spans.append((m.start(), pos + 1))
        declaration_count += 1
        body = src[start + 1:pos]
        body = re.sub(r"/\*.*?\*/", "", body, flags=re.S)
        fields = []
        field_types = {}
        methods = []
        constants = []
        for offset, ln in enumerate(body.splitlines()):
            s = ln.strip()
            if not s or s.startswith(("//", "#region", "#endregion")) or s in ("public:", "private:", "protected:", "internal:"):
                continue
            pm = re.match(r"(?:public|private|internal)\s+([A-Za-z0-9_<>,\s]+?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{\s*get;\s*(?:set;)?\s*\}", s)
            if pm:
                if event_args_base and pm.group(1).strip() not in CS_TYPE_MAP:
                    raise ValueError(f"Unsupported C# EventArgs property type near line {src.count(chr(10), 0, m.start()) + offset + 2}: {pm.group(1).strip()}")
                fields.append(f"    pub {pm.group(2)}: {map_cs_type(pm.group(1))},")
                field_types[pm.group(2)] = map_cs_type(pm.group(1))
                continue
            fm = re.fullmatch(
                r"(public|private|internal|protected)\s+(bool|byte|int|uint|long|ulong|float|double|string)\s+([A-Za-z_][A-Za-z0-9_]*)\s*;",
                s,
            )
            if fm:
                if event_args_base and fm.group(2) not in CS_TYPE_MAP:
                    raise ValueError(f"Unsupported C# EventArgs field type near line {src.count(chr(10), 0, m.start()) + offset + 2}: {fm.group(2)}")
                visibility = "pub " if fm.group(1) == "public" else ("pub(crate) " if fm.group(1) in ("internal", "protected") else "")
                fields.append(f"    {visibility}{fm.group(3)}: {map_cs_type(fm.group(2))},")
                field_types[fm.group(3)] = map_cs_type(fm.group(2))
                continue
            sm = re.fullmatch(r'(public|internal|private|protected)\s+static\s+string\s+([A-Za-z_][A-Za-z0-9_]*)\s*=>\s*("[^"\\]*")\s*;', s)
            if sm:
                const_visibility = "pub " if sm.group(1) == "public" else ("pub(crate) " if sm.group(1) in ("internal", "protected") else "")
                constants.append("    #[allow(non_upper_case_globals)]")
                constants.append(f"    {const_visibility}const {sm.group(2)}: &'static str = {sm.group(3)};")
                continue
            gm = re.fullmatch(
                r"(public|internal|private|protected)\s+(bool|byte|int|uint|long|ulong|float|double|string)\s+"
                r"([A-Za-z_][A-Za-z0-9_]*)\s*=>\s*([A-Za-z_][A-Za-z0-9_]*)\s*;",
                s,
            )
            if gm:
                property_type = map_cs_type(gm.group(2))
                backing_type = field_types.get(gm.group(4))
                if backing_type != property_type:
                    raise ValueError(f"Unsupported C# expression-bodied property backing field near line {src.count(chr(10), 0, m.start()) + offset + 2}: {s[:120]}")
                receiver = f"self.{gm.group(4)}.clone()" if gm.group(2) == "string" else f"self.{gm.group(4)}"
                method_visibility = "pub " if gm.group(1) == "public" else ("pub(crate) " if gm.group(1) in ("internal", "protected") else "")
                methods.append(f"    {method_visibility}fn get_{gm.group(3)}(&self) -> {property_type} {{ {receiver} }}")
                continue
            cm = re.fullmatch(r"(public|private|internal|protected)\s+const\s+(string)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\"[^\"\\\\]*\")\s*;", s)
            if cm:
                const_visibility = "pub " if cm.group(1) == "public" else ("pub(crate) " if cm.group(1) == "internal" else "")
                constants.append(f"    {const_visibility}const {cm.group(3)}: &'static str = {cm.group(4)};")
                continue
            mm = re.match(r"(?:public|private)\s+(?:static\s+)?([A-Za-z0-9_<>,\s]+?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*=>\s*([^;]+);", s)
            if mm:
                if "=" in mm.group(3) or any(part.strip().split() and part.strip().split()[0] in ("ref", "out", "in", "params", "this") for part in mm.group(3).split(",")):
                    raise ValueError(f"Unsupported C# method parameter syntax near line {src.count(chr(10), 0, m.start()) + offset + 2}")
                if "this." in mm.group(4) or "base." in mm.group(4):
                    raise ValueError(f"Unsupported C# receiver reference near line {src.count(chr(10), 0, m.start()) + offset + 2}")
                ret_t = map_cs_type(mm.group(1))
                params = []
                if mm.group(3).strip():
                    for p in mm.group(3).split(","):
                        pp = p.strip().split()
                        if len(pp) >= 2:
                            params.append(f"{pp[-1]}: {map_cs_type(' '.join(pp[:-1]))}")
                methods.append(f"    pub fn {mm.group(2)}({', '.join(params)}) -> {ret_t} {{ {mm.group(4)} }}")
                continue
            raise ValueError(f"Unsupported C# class member near line {src.count(chr(10), 0, m.start()) + offset + 2}: {s[:120]}")

        out.append("#[derive(Debug, Clone, Default)]")
        out.append(f"{class_visibility}struct {cname} {{")
        out.extend(fields)
        out.append("}")
        if methods or constants:
            out.append(f"impl {cname} {{")
            out.extend(constants)
            out.extend(methods)
            out.append("}")
        out.append("")
        if event_args_base:
            out.append(f"impl CSharpEventArgs for {cname} {{}}")
            out.append("")
    residual = list(src)
    for begin, end in recognized_spans:
        for index in range(begin, end):
            if residual[index] not in "\r\n":
                residual[index] = " "
    remainder = "".join(residual)
    remainder = re.sub(r"//[^\n]*|/\*.*?\*/", "", remainder, flags=re.S)
    remainder = re.sub(r"(?m)^\s*using\s+[A-Za-z_][A-Za-z0-9_.]*(?:\s*=\s*[A-Za-z_][A-Za-z0-9_.]*)?\s*;", "", remainder)
    remainder = re.sub(r"(?m)^\s*namespace\s+[A-Za-z_][A-Za-z0-9_.]*\s*;", "", remainder)
    if declaration_count == 0 or remainder.strip():
        line = remainder[:remainder.find(remainder.strip())].count("\n") + 1 if remainder.strip() else 1
        raise ValueError(f"C# input contains no supported declarations or has unsupported top-level syntax near line {line}")
    return "\n".join(out)


def transpile_lisp(src: str) -> str:
    """Translate complete files containing only arithmetic-only AutoLISP functions.

    This rejects AutoCAD commands, local variables, multiple body forms, strings,
    and unrecognized expressions. Emitting command-name metadata or a partial set
    of functions is not a source-to-Rust translation.
    """
    tokens: list[tuple[str, str, int]] = []
    index = 0
    while index < len(src):
        char = src[index]
        if char.isspace():
            index += 1
            continue
        if char == ";":
            newline = src.find("\n", index)
            index = len(src) if newline < 0 else newline + 1
            continue
        if char in "()'":
            tokens.append(("quote" if char == "'" else char, char, index))
            index += 1
            continue
        if char == '"':
            start = index
            index += 1
            value: list[str] = []
            while index < len(src):
                if src[index] == "\\" and index + 1 < len(src):
                    value.extend((src[index], src[index + 1]))
                    index += 2
                elif src[index] == '"':
                    index += 1
                    tokens.append(("string", "".join(value), start))
                    break
                else:
                    value.append(src[index])
                    index += 1
            else:
                raise ValueError(f"AutoLISP string is not terminated at character {start}")
            continue
        start = index
        while index < len(src) and not src[index].isspace() and src[index] not in "();'\"":
            index += 1
        if start == index:
            raise ValueError(f"unsupported AutoLISP token at character {index}")
        tokens.append(("atom", src[start:index], start))

    token_index = 0

    def parse_form(depth: int = 0):
        nonlocal token_index
        if depth > 256:
            raise ValueError("AutoLISP expression nesting exceeds the supported depth of 256")
        if token_index >= len(tokens):
            raise ValueError("AutoLISP source ends inside an expression")
        kind, value, offset = tokens[token_index]
        token_index += 1
        if kind == "(":
            form = []
            while token_index < len(tokens) and tokens[token_index][0] != ")":
                form.append(parse_form(depth + 1))
            if token_index >= len(tokens):
                raise ValueError(f"AutoLISP list is not closed at character {offset}")
            token_index += 1
            return form
        if kind == ")":
            raise ValueError(f"unexpected closing parenthesis at character {offset}")
        if kind == "quote":
            return ["quote", parse_form(depth + 1)]
        if kind == "string":
            return ("string", value)
        return value

    forms = []
    try:
        while token_index < len(tokens):
            forms.append(parse_form())
    except RecursionError as exc:
        raise ValueError("AutoLISP expression nesting exceeds the parser limit") from exc
    if not forms:
        raise ValueError("AutoLISP source contains no translatable function definitions")

    numeric = re.compile(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)\Z")
    identifier = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
    seen_functions: set[str] = set()
    translated: list[str] = []

    def emit_expression(node, bindings: dict[str, str]) -> str:
        if isinstance(node, tuple) and node[0] == "string":
            raise ValueError("string expressions are outside the arithmetic-only AutoLISP subset")
        if isinstance(node, str):
            if numeric.fullmatch(node):
                return node if "." in node else f"{node}.0"
            binding = bindings.get(node.casefold())
            if binding is None:
                raise ValueError(f"unbound AutoLISP symbol {node!r} in arithmetic expression")
            return binding
        if not isinstance(node, list) or not node or not isinstance(node[0], str):
            raise ValueError("unsupported AutoLISP expression; only numeric arithmetic is translated")
        operator = node[0]
        if operator not in {"+", "-", "*", "/"}:
            raise ValueError(f"unsupported AutoLISP operator {operator!r}; only +, -, *, / are translated")
        operands = node[1:]
        if operator == "-" and len(operands) == 1:
            return f"-({emit_expression(operands[0], bindings)})"
        if len(operands) < 2:
            raise ValueError(f"AutoLISP operator {operator!r} requires at least two operands")
        emitted = [emit_expression(operand, bindings) for operand in operands]
        return "(" + f" {operator} ".join(emitted) + ")"

    for ordinal, form in enumerate(forms, start=1):
        if not isinstance(form, list) or len(form) != 4 or form[0] != "defun":
            raise ValueError(f"top-level form {ordinal} is not one supported single-body defun")
        _, function_name, raw_parameters, body = form
        if not isinstance(function_name, str):
            raise ValueError(f"unsupported AutoLISP function name in top-level form {ordinal}")
        if function_name.casefold().startswith("c:"):
            raise ValueError(f"AutoCAD command {function_name!r} requires AutoCAD host APIs and is not translated")
        if not identifier.fullmatch(function_name):
            raise ValueError(f"unsupported AutoLISP function name in top-level form {ordinal}")
        if not isinstance(raw_parameters, list) or any(not isinstance(param, str) or not identifier.fullmatch(param) for param in raw_parameters):
            raise ValueError(f"function {function_name!r} has unsupported parameters or local-variable declarations")
        normalized_name = function_name.casefold()
        if normalized_name in seen_functions:
            raise ValueError(f"duplicate AutoLISP function name {function_name!r}")
        seen_functions.add(normalized_name)
        if len({param.casefold() for param in raw_parameters}) != len(raw_parameters):
            raise ValueError(f"function {function_name!r} has parameters that collide under AutoLISP case rules")
        bindings = {param.casefold(): f"arg_{index}" for index, param in enumerate(raw_parameters)}
        signature = ", ".join(f"{bindings[param.casefold()]}: f64" for param in raw_parameters)
        expression = emit_expression(body, bindings)
        translated.append(f"pub fn lisp_{normalized_name}({signature}) -> f64 {{ {expression} }}")

    return "\n".join([
        "// Auto-transpiled from a complete arithmetic-only AutoLISP source file",
        "// Numeric behavior beyond this syntax subset is not established.",
        "",
        *translated,
    ])


def transpile_xaml(src: str, source_kind: str = "XAML") -> str:
    """Preserve XAML/RESX source and XML tree as Rust data; do not claim runtime behavior."""
    parse_src = src
    nul_marker = "CODEX_RESX_NUL_REFERENCE"
    if source_kind == "RESX":
        if nul_marker in src:
            raise ValueError("RESX source contains reserved escape marker; refusing ambiguous conversion")
        parse_src = re.sub(r"&#(?:x0+|0+);", nul_marker, src, flags=re.I)
    try:
        parser = ET.XMLParser(target=ET.TreeBuilder(insert_comments=True, insert_pis=True))
        root = ET.fromstring(parse_src, parser=parser)
    except ET.ParseError as exc:
        raise ValueError(f"{source_kind} XML is malformed; refusing partial conversion: {exc}") from exc

    def rust_literal(value: str) -> str:
        if source_kind == "RESX":
            value = value.replace(nul_marker, "\0")
        escaped = []
        for char in value:
            code = ord(char)
            if char == "\\":
                escaped.append("\\\\")
            elif char == '"':
                escaped.append('\\"')
            elif char == "\n":
                escaped.append("\\n")
            elif char == "\r":
                escaped.append("\\r")
            elif char == "\t":
                escaped.append("\\t")
            elif code < 0x20 or code == 0x7F:
                escaped.append(f"\\u{{{code:x}}}")
            else:
                escaped.append(char)
        return '"' + "".join(escaped) + '"'

    def split_xml_name(name) -> tuple[str, str]:
        if not isinstance(name, str):
            return ("#comment" if name is ET.Comment else "#processing-instruction", "")
        if name.startswith("{") and "}" in name:
            namespace, local = name[1:].split("}", 1)
            return local, namespace
        return name, ""

    nodes: list[dict] = []
    attributes: list[tuple[int, str, str, str]] = []

    def visit(element, parent_index: int) -> None:
        index = len(nodes)
        kind, namespace = split_xml_name(element.tag)
        name = element.attrib.get("Name") or element.attrib.get(
            "{http://schemas.microsoft.com/winfx/2006/xaml}Name", ""
        )
        raw_width = element.attrib.get("Width", "")
        raw_height = element.attrib.get("Height", "")

        def numeric_dimension(raw: str) -> str:
            if not re.fullmatch(r"\s*[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?\s*", raw):
                return "None"
            value = float(raw)
            if not math.isfinite(value) or abs(value) > 3.402823466e38:
                return "None"
            return f"Some({value:.9g}f32)"

        attr_start = len(attributes)
        attributes.extend((index, *split_xml_name(key), value) for key, value in element.attrib.items())
        nodes.append({
            "kind": kind,
            "namespace": namespace,
            "name": name,
            "text": element.text or "",
            "tail": element.tail or "",
            "parent": parent_index,
            "attr_start": attr_start,
            "attr_count": len(element.attrib),
            "width": numeric_dimension(raw_width),
            "height": numeric_dimension(raw_height),
        })
        for child in list(element):
            visit(child, index)

    visit(root, -1)
    name_prefix = "Xaml" if source_kind == "XAML" else "Resx"
    const_prefix = source_kind.upper()
    out = [
        f"// {source_kind} is preserved as raw source/XML data; this does not implement its resource or runtime behavior.",
        f"pub struct {name_prefix}NodeSpec {{",
        "    pub kind: &'static str,",
        "    pub namespace_uri: &'static str,",
        "    pub name: &'static str,",
        "    pub text: &'static str,",
        "    pub tail: &'static str,",
        "    pub parent_index: i64,",
        "    pub attribute_start: usize,",
        "    pub attribute_count: usize,",
        "    pub width: Option<f32>,",
        "    pub height: Option<f32>,",
        "}",
        f"pub struct {name_prefix}AttributeSpec {{ pub element_index: usize, pub namespace_uri: &'static str, pub name: &'static str, pub value: &'static str }}",
        f"pub const {const_prefix}_SOURCE: &str = {rust_literal(src)};",
        f"pub const {const_prefix}_NODES: &[{name_prefix}NodeSpec] = &[",
    ]
    for node in nodes:
        out.append(
            f"    {name_prefix}NodeSpec {{ "
            f"kind: {rust_literal(node['kind'])}, namespace_uri: {rust_literal(node['namespace'])}, "
            f"name: {rust_literal(node['name'])}, text: {rust_literal(node['text'])}, tail: {rust_literal(node['tail'])}, "
            f"parent_index: {node['parent']}, attribute_start: {node['attr_start']}, attribute_count: {node['attr_count']}, "
            f"width: {node['width']}, height: {node['height']} "
            "},"
        )
    out.append("];")
    out.append(f"pub const {const_prefix}_ATTRIBUTES: &[{name_prefix}AttributeSpec] = &[")
    for element_index, namespace, name, value in attributes:
        out.append(
            f"    {name_prefix}AttributeSpec {{ element_index: {element_index}, namespace_uri: {rust_literal(namespace)}, name: {rust_literal(name)}, value: {rust_literal(value)} }},"
        )
    out.append("];")
    return "\n".join(out)


def transpile_ts(src: str) -> str:
    out = ["// Auto-transpiled from the explicitly supported TypeScript subset", ""]
    consumed_spans: list[tuple[int, int]] = []
    interface_pattern = re.compile(r"(?:export\s+)?interface\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{([^}]*)\}")
    function_pattern = re.compile(r"(?:export\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*:\s*([A-Za-z_][A-Za-z0-9_]*)\s*\{\s*return\s+([^;{}]+);\s*\}")
    supported_types = {"void", "boolean", "number", "string"}
    for m in interface_pattern.finditer(src):
        consumed_spans.append(m.span())
        out.append("#[derive(Debug, Clone, Default)]")
        out.append(f"pub struct {m.group(1)} {{")
        for ln in m.group(2).splitlines():
            ln = ln.strip().rstrip(";").rstrip(",")
            if not ln:
                continue
            fm = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([A-Za-z_][A-Za-z0-9_]*)", ln)
            if not fm or fm.group(2) not in supported_types:
                raise ValueError(f"unsupported TypeScript interface member in '{m.group(1)}': {ln[:120]!r}")
            out.append(f"    pub {fm.group(1)}: {TS_TYPE_MAP[fm.group(2)]},")
        out.append("}")
        out.append("")
    for m in function_pattern.finditer(src):
        consumed_spans.append(m.span())
        params = []
        parameter_names = set()
        for p in filter(None, (part.strip() for part in m.group(2).split(","))):
            pm = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([A-Za-z_][A-Za-z0-9_]*)", p)
            if not pm or pm.group(2) not in supported_types - {"void"}:
                raise ValueError(f"unsupported TypeScript parameter in '{m.group(1)}': {p[:120]!r}")
            if pm.group(1) in parameter_names:
                raise ValueError(f"duplicate TypeScript parameter in '{m.group(1)}': {pm.group(1)}")
            parameter_names.add(pm.group(1))
            params.append(f"{pm.group(1)}: {TS_TYPE_MAP[pm.group(2)]}")
        if m.group(3) not in supported_types:
            raise ValueError(f"unsupported TypeScript return type in '{m.group(1)}': {m.group(3)!r}")
        ret = TS_TYPE_MAP[m.group(3)]
        body = m.group(4).strip()
        if ret == "()":
            raise ValueError(f"value-returning TypeScript function cannot declare void: {m.group(1)}")
        if not re.fullmatch(r"[A-Za-z0-9_ .+*/%()\-]+", body):
            raise ValueError(f"unsupported TypeScript return expression in '{m.group(1)}': {body[:120]!r}")
        referenced_names = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", body))
        if not referenced_names.issubset(parameter_names):
            raise ValueError(f"TypeScript return expression in '{m.group(1)}' references unsupported names: {sorted(referenced_names - parameter_names)}")
        if ret == "f64":
            body = re.sub(r"(?<![.\w])(\d+)(?![.\w])", r"\1.0", body)
        out.append(f"pub fn {m.group(1)}({', '.join(params)}) -> {ret} {{ {body} }}")
    remaining = list(src)
    for start, end in consumed_spans:
        remaining[start:end] = " " * (end - start)
    remainder = "".join(remaining)
    remainder = re.sub(r"/\*.*?\*/|//[^\r\n]*", "", remainder, flags=re.S)
    if re.sub(r"[\s;]", "", remainder):
        fragment = re.sub(r"\s+", " ", remainder).strip()[:160]
        raise ValueError(f"unsupported or unconsumed TypeScript/JavaScript source: {fragment!r}")
    if not consumed_spans:
        raise ValueError("no supported TypeScript interface or typed function declarations were found")
    return "\n".join(out)


def escape_rust_str(s: str) -> str:
    return (
        s.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )


def rust_string_literal(value: str) -> str:
    escaped = []
    for char in value:
        code = ord(char)
        if char == "\\":
            escaped.append("\\\\")
        elif char == '"':
            escaped.append('\\"')
        elif char == "\n":
            escaped.append("\\n")
        elif char == "\r":
            escaped.append("\\r")
        elif char == "\t":
            escaped.append("\\t")
        elif code < 0x20 or code == 0x7F:
            escaped.append(f"\\u{{{code:x}}}")
        else:
            escaped.append(char)
    return '"' + "".join(escaped) + '"'


def transpile_qm(source_path: Path) -> str:
    """Preserve a complete Qt QM catalog as Rust static data, not a translator runtime."""
    from deep_cad_formats import parse_qm

    catalog = parse_qm(source_path)
    out = [
        "#[derive(Clone, Copy, Debug)]",
        "pub struct QmSectionSpec { pub tag: u8, pub size_bytes: usize, pub sha256: &'static str, pub raw_payload_hex: &'static str }",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct QmHashSpec { pub hash: u32, pub message_offset: u32 }",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct QmMessageSpec { pub source: &'static str, pub context: &'static str, pub comment: &'static str, pub translations: &'static [&'static str] }",
        f"pub const QM_SOURCE_SHA256: &str = {rust_string_literal(catalog['file_sha256'])};",
        f"pub const QM_LANGUAGE: Option<&str> = {('Some(' + rust_string_literal(catalog['language']) + ')') if catalog['language'] is not None else 'None'};",
        "pub static QM_SECTIONS: &[QmSectionSpec] = &[",
    ]
    for section in catalog["sections"]:
        payload_hex = section["payload_hex"] or ""
        out.append(
            "    QmSectionSpec { "
            f"tag: {section['tag']}, size_bytes: {section['size_bytes']}, "
            f"sha256: {rust_string_literal(section['sha256'])}, "
            f"raw_payload_hex: {rust_string_literal(payload_hex)} }},"
        )
    out.extend(["];", "pub static QM_HASH_RECORDS: &[QmHashSpec] = &["])
    for record in catalog["hash_records"]:
        out.append(
            f"    QmHashSpec {{ hash: {record['hash']}, message_offset: {record['message_offset']} }},"
        )
    out.extend(["];", "pub static QM_MESSAGES: &[QmMessageSpec] = &["])
    for entry in catalog["entries"]:
        translations = ", ".join(rust_string_literal(value) for value in entry["translations"])
        out.append(
            "    QmMessageSpec { "
            f"source: {rust_string_literal(entry.get('source', ''))}, "
            f"context: {rust_string_literal(entry.get('context', ''))}, "
            f"comment: {rust_string_literal(entry.get('comment', ''))}, "
            f"translations: &[{translations}] }},"
        )
    out.extend(["];", ""])
    return "\n".join(out)


def transpile_baml(source: bytes, source_name: str) -> str:
    if len(source) > 0xFFFFFFFF:
        raise ValueError(f"BAML source exceeds u32 span addressing: {len(source)} bytes")
    info = parse_msbaml_records(source, include_records=True, include_tables=True)
    if not info.get("valid_msbaml"):
        raise ValueError("BAML header is invalid; refusing partial Rust output")
    if not info.get("terminated_at_document_end") or info.get("trailing_bytes") != 0:
        raise ValueError(
            f"BAML record walk incomplete for {source_name}: "
            f"stop={info.get('stop_reason')}, trailing={info.get('trailing_bytes')}"
        )
    if info.get("table_decode_errors"):
        raise ValueError(f"BAML table decoding failed for {source_name}: {info['table_decode_errors'][:3]}")

    hex_source = source.hex()
    out = [
        "// Exact source bytes and record/table indexes; this does not implement WPF behavior.",
        "#[derive(Debug, Clone, Copy)]",
        "pub struct BamlRecordSpan { pub record_type: u8, pub offset: u32, pub length: u32 }",
        "#[derive(Debug, Clone, Copy)]",
        "pub struct BamlTypeSpec { pub type_id: u16, pub assembly_id: u16, pub serializer_id: Option<u16>, pub name: &'static str }",
        "#[derive(Debug, Clone, Copy)]",
        "pub struct BamlAttributeSpec { pub attribute_id: u16, pub owner_type_id: u16, pub usage: u8, pub name: &'static str }",
        "#[derive(Debug, Clone, Copy)]",
        "pub struct BamlStringSpec { pub string_id: u16, pub value: &'static str }",
        f"pub const BAML_SOURCE_NAME: &str = {rust_string_literal(source_name)};",
        f"pub const BAML_SOURCE_SHA256: &str = {rust_string_literal(hashlib.sha256(source).hexdigest())};",
        f"pub const BAML_SOURCE_LENGTH: usize = {len(source)};",
        "pub const BAML_SOURCE_HEX: &str = concat!(",
    ]
    out.extend(f"    {rust_string_literal(hex_source[i:i + 128])}," for i in range(0, len(hex_source), 128))
    out.extend([
        ");",
        "fn baml_hex_nibble(byte: u8) -> Option<u8> {",
        "    match byte { b'0'..=b'9' => Some(byte - b'0'), b'a'..=b'f' => Some(byte - b'a' + 10), _ => None }",
        "}",
        "pub fn baml_source_bytes() -> Option<Vec<u8>> {",
        "    let hex = BAML_SOURCE_HEX.as_bytes();",
        "    if hex.len() != BAML_SOURCE_LENGTH * 2 { return None; }",
        "    let mut bytes = Vec::with_capacity(BAML_SOURCE_LENGTH);",
        "    for pair in hex.chunks_exact(2) { bytes.push((baml_hex_nibble(pair[0])? << 4) | baml_hex_nibble(pair[1])?); }",
        "    Some(bytes)",
        "}",
        f"pub const BAML_RECORDS: &[BamlRecordSpan] = &[",
    ])
    out.extend(
        f"    BamlRecordSpan {{ record_type: {row['record_type']}, offset: {row['offset']}, length: {row['length']} }},"
        for row in info["record_spans"]
    )
    out.append("];\npub const BAML_ASSEMBLIES: &[(u16, &str)] = &[")
    out.extend(f"    ({record_id}, {rust_string_literal(name)})," for record_id, name in info["assembly_table"])
    out.append("];\npub const BAML_TYPES: &[BamlTypeSpec] = &[")
    for type_id, assembly_id, serializer_id, name in info["type_table"]:
        rust_serializer_id = f"Some({serializer_id})" if serializer_id is not None else "None"
        out.append(
            f"    BamlTypeSpec {{ type_id: {type_id}, assembly_id: {assembly_id}, "
            f"serializer_id: {rust_serializer_id}, name: {rust_string_literal(name)} }},"
        )
    out.append("];\npub const BAML_ATTRIBUTES: &[BamlAttributeSpec] = &[")
    out.extend(
        f"    BamlAttributeSpec {{ attribute_id: {attribute_id}, owner_type_id: {owner_id}, usage: {usage}, name: {rust_string_literal(name)} }},"
        for attribute_id, owner_id, usage, name in info["attribute_table"]
    )
    out.append("];\npub const BAML_STRINGS: &[BamlStringSpec] = &[")
    out.extend(
        f"    BamlStringSpec {{ string_id: {record_id}, value: {rust_string_literal(value)} }},"
        for record_id, value in info["string_table"]
    )
    out.append("];")
    return "\n".join(out)


def decode_source_text(data: bytes, requested_encoding: str | None = None) -> tuple[str, str]:
    """Decode source without dropping bytes; use an explicit codec when no BOM identifies it."""
    for bom, codec in ((b"\xef\xbb\xbf", "utf-8-sig"), (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16")):
        if data.startswith(bom):
            try:
                return data.decode(codec, errors="strict"), codec
            except UnicodeDecodeError as exc:
                raise ValueError(f"source has an invalid {codec} BOM payload: {exc}") from exc
    if requested_encoding:
        try:
            return data.decode(requested_encoding, errors="strict"), requested_encoding
        except (LookupError, UnicodeDecodeError) as exc:
            raise ValueError(f"source cannot be decoded strictly as {requested_encoding}: {exc}") from exc
    try:
        return data.decode("utf-8", errors="strict"), "utf-8"
    except UnicodeDecodeError as exc:
        raise ValueError(
            f"source is not UTF-8 at byte {exc.start}; specify its real source encoding with --encoding"
        ) from exc


def transpile_dcl(src: str) -> str:
    """Preserve DCL tile trees and raw attributes as Rust data; this does not implement DCL execution."""
    token_re = re.compile(
        r'(?P<space>\s+)|(?P<line>//[^\r\n]*)|(?P<block>/\*.*?\*/)|'
        r'(?P<string>"(?:\\.|[^"\\])*")|(?P<ident>[A-Za-z_$][A-Za-z0-9_$-]*)|'
        r'(?P<number>(?:\d+(?:\.\d*)?|\.\d+))|(?P<symbol>.)',
        re.S,
    )
    tokens = [(m.lastgroup, m.group(), m.start(), m.end()) for m in token_re.finditer(src)
              if m.lastgroup not in ("space", "line", "block")]
    pos = 0
    nodes, attrs = [], []

    def peek(value=None):
        if pos >= len(tokens):
            return False if value is not None else None
        return tokens[pos][1] == value if value is not None else tokens[pos][1]

    def take(expected=None):
        nonlocal pos
        if pos >= len(tokens):
            raise ValueError(f"DCL ended unexpectedly; expected {expected!r}")
        tok = tokens[pos]
        if expected is not None and tok[1] != expected:
            line = src.count("\n", 0, tok[2]) + 1
            raise ValueError(f"unsupported DCL syntax at line {line}: expected {expected!r}, got {tok[1]!r}")
        pos += 1
        return tok

    def add_node(name, kind, parent, reference=False):
        nodes.append((name, kind, parent, reference))
        return len(nodes) - 1

    def parse_body(parent):
        nonlocal pos
        take("{")
        while not peek("}"):
            if pos >= len(tokens):
                raise ValueError("DCL definition has an unterminated body")
            if peek(":"):
                take(":")
                kind = take()
                if kind[0] != "ident":
                    raise ValueError(f"unsupported DCL tile type {kind[1]!r}")
                child = add_node("", kind[1], parent)
                parse_body(child)
                continue
            item = take()
            if item[0] != "ident":
                line = src.count("\n", 0, item[2]) + 1
                raise ValueError(f"unsupported DCL body item at line {line}: {item[1]!r}")
            name = item[1]
            if peek(":"):
                take(":")
                kind = take()
                if kind[0] != "ident":
                    raise ValueError(f"unsupported DCL tile type {kind[1]!r}")
                child = add_node(name, kind[1], parent)
                parse_body(child)
            elif peek("="):
                take("=")
                if pos >= len(tokens):
                    raise ValueError(f"DCL attribute {name!r} has no value")
                start, depth = tokens[pos][2], 0
                while pos < len(tokens):
                    value = tokens[pos][1]
                    if value in ("(", "[", "{"):
                        depth += 1
                    elif value in (")", "]", "}"):
                        if depth == 0:
                            break
                        depth -= 1
                    if value == ";" and depth == 0:
                        break
                    pos += 1
                if pos >= len(tokens) or tokens[pos][1] != ";":
                    raise ValueError(f"DCL attribute {name!r} has no terminating semicolon")
                raw = src[start:tokens[pos][2]].strip()
                if not raw:
                    raise ValueError(f"DCL attribute {name!r} has an empty value")
                attrs.append((parent, name, raw))
                take(";")
            elif peek(";"):
                take(";")
                add_node(name, "", parent, True)
            else:
                line = src.count("\n", 0, item[2]) + 1
                raise ValueError(f"unsupported DCL construct at line {line} after {name!r}")
        take("}")

    roots = 0
    while pos < len(tokens):
        if peek("@"):
            take("@")
            directive = take()
            target = take()
            if directive[0] != "ident" or directive[1].lower() != "include" or target[0] != "string":
                line = src.count("\n", 0, directive[2]) + 1
                raise ValueError(f"unsupported DCL directive at line {line}")
            add_node(target[1], "include", -1, True)
            continue
        name = take()
        if name[0] != "ident":
            line = src.count("\n", 0, name[2]) + 1
            raise ValueError(f"unsupported top-level DCL syntax at line {line}: {name[1]!r}")
        take(":")
        kind = take()
        if kind[0] != "ident":
            raise ValueError(f"unsupported DCL definition type {kind[1]!r}")
        root = add_node(name[1], kind[1], -1)
        roots += 1
        parse_body(root)
        if peek(";"):
            take(";")
    if roots == 0:
        raise ValueError("DCL source contains no parsed tile definitions")

    out = [
        "// Auto-transpiled DCL data; tree/attributes are preserved, runtime behavior is not implemented",
        "pub struct DclNodeSpec { pub name: &'static str, pub kind: &'static str, pub parent: i32, pub is_reference: bool }",
        "pub struct DclAttributeSpec { pub node: usize, pub name: &'static str, pub raw_value: &'static str }",
        "pub const DCL_NODES: &[DclNodeSpec] = &[",
    ]
    for name, kind, parent, reference in nodes:
        out.append(
            f'    DclNodeSpec {{ name: "{escape_rust_str(name)}", kind: "{escape_rust_str(kind)}", '
            f'parent: {parent}, is_reference: {str(reference).lower()} }},'
        )
    out.extend(["];", "pub const DCL_ATTRIBUTES: &[DclAttributeSpec] = &["])
    for node, name, raw in attrs:
        out.append(
            f'    DclAttributeSpec {{ node: {node}, name: "{escape_rust_str(name)}", '
            f'raw_value: "{escape_rust_str(raw)}" }},'
        )
    out.append("];")
    return "\n".join(out)

def transpile_fxo_dxbc(blob: bytes, name: str) -> str:
    """Parse DirectX Compiled Shader (DXBC) chunks & generate Rust + wgpu WGSL binding spec."""
    import struct
    is_dxbc = blob[:4] == b"DXBC"
    chunks = []
    if is_dxbc and len(blob) >= 32:
        chunk_cnt = struct.unpack_from("<I", blob, 28)[0]
        for i in range(min(chunk_cnt, 32)):
            if 32 + (i + 1) * 4 > len(blob):
                break
            off = struct.unpack_from("<I", blob, 32 + i * 4)[0]
            if off + 8 <= len(blob):
                tag = blob[off:off + 4].decode("ascii", errors="replace")
                sz = struct.unpack_from("<I", blob, off + 4)[0]
                chunks.append((tag, sz))
    safe = re.sub(r"[^A-Za-z0-9_]", "_", name).upper()
    out = [
        f"// Auto-transpiled from DirectX Shader (.fxo DXBC) -> Rust/wgpu WGSL spec",
        "pub struct ShaderChunkSpec { pub tag: &'static str, pub size_bytes: u32 }",
        f"pub const SHADER_{safe}_IS_DXBC: bool = {'true' if is_dxbc else 'false'};",
        f"pub const SHADER_{safe}_CHUNKS: &[ShaderChunkSpec] = &[",
    ]
    for tag, sz in chunks:
        out.append(f'    ShaderChunkSpec {{ tag: "{escape_rust_str(tag)}", size_bytes: {sz} }},')
    out.append("];")
    return "\n".join(out)


def transpile_vlx_or_vba(blob: bytes, kind: str, name: str) -> str:
    """Extract symbols/procedures from compiled .vlx or OLE .dvb VBA projects into Rust."""
    syms = sorted({m.decode("ascii", errors="ignore") for m in re.findall(rb"[A-Za-z_][A-Za-z0-9_:-]{3,48}", blob)})[:80]
    safe = re.sub(r"[^A-Za-z0-9_]", "_", name).upper()
    out = [
        f"// Auto-transpiled from {kind} binary module into Rust symbol table",
        f"pub const {safe}_SYMBOLS: &[&str] = &[",
    ]
    for s in syms:
        out.append(f'    "{escape_rust_str(s)}",')
    out.append("];")
    return "\n".join(out)


def transpile_script_lines(src: str, kind: str, name: str) -> str:
    """Preserve the complete decoded text of generic script/data sources as Rust static data."""
    safe = re.sub(r"[^A-Za-z0-9_]", "_", name).upper()
    lines = src.splitlines()
    out = [
        f"// Complete decoded source text from {kind}; runtime semantics are not translated here.",
        f"pub const {safe}_SOURCE_TEXT: &str = {rust_string_literal(src)};",
        f"pub const {safe}_LINES: &[&str] = &[",
    ]
    for ln in lines:
        out.append(f"    {rust_string_literal(ln)},")
    out.append("];")
    return "\n".join(out)


def preserve_raw_bytes_as_rust(blob: bytes, name: str) -> str:
    """Preserve an undecoded source payload exactly as a Rust byte-slice constant."""
    safe = re.sub(r"[^A-Za-z0-9_]", "_", name).upper()
    digest = hashlib.sha256(blob).hexdigest()
    out = [
        "// Exact source bytes; decoding and runtime semantics are not established.",
        f'pub const {safe}_SOURCE_SHA256: &str = "{digest}";',
        f"pub const {safe}_SOURCE_BYTE_LENGTH: usize = {len(blob)};",
        f"pub const {safe}_SOURCE_BYTES: &[u8] = &[",
    ]
    for offset in range(0, len(blob), 16):
        chunk = blob[offset:offset + 16]
        out.append("    " + ", ".join(f"0x{byte:02X}" for byte in chunk) + ",")
    out.append("];")
    return "\n".join(out)


def transpile_python(src: str) -> str:
    """Translate a strict Python integer/bitwise subset; reject all unhandled syntax."""
    import ast
    tree = ast.parse(src)
    out = ["// Auto-transpiled from Python AST by polyglot_to_rust", ""]
    op_map = {
        ast.Add: "wrapping_add", ast.Sub: "wrapping_sub", ast.Mult: "wrapping_mul",
        ast.BitXor: "^", ast.BitAnd: "&", ast.BitOr: "|",
    }
    rust_reserved = {
        "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum",
        "extern", "false", "fn", "for", "gen", "if", "impl", "in", "let", "loop", "match",
        "mod", "move", "mut", "pub", "ref", "return", "self", "Self", "static", "struct",
        "super", "trait", "true", "type", "union", "unsafe", "use", "where", "while", "yield",
        "abstract", "become", "box", "do", "final", "macro", "override", "priv", "typeof", "unsized", "virtual",
    }

    def _unsupported(node: ast.AST, context: str) -> None:
        line = getattr(node, "lineno", "?")
        syntax = ast.dump(node, include_attributes=False)
        raise ValueError(f"Python-to-Rust cannot faithfully translate {context} at line {line}: {syntax}")

    def _validate_ident(name: str, node: ast.AST) -> None:
        if name in rust_reserved:
            _unsupported(node, f"Rust reserved identifier '{name}'")

    def _expr(node: ast.AST) -> str:
        if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
            if not -(1 << 63) <= node.value <= (1 << 63) - 1:
                _unsupported(node, "integer literal outside the signed i64 range")
            return f"{node.value}i64"
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.BinOp):
            op = op_map.get(type(node.op))
            if op is None:
                _unsupported(node, "binary operator")
            l, r = _expr(node.left), _expr(node.right)
            if op in ("wrapping_add", "wrapping_sub", "wrapping_mul"):
                return f"({l}).{op}({r})"
            if op:
                return f"(({l}) {op} ({r}))"
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            return f"-({_expr(node.operand)})"
        _unsupported(node, "expression")

    def _cmp(node: ast.AST) -> str:
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
            l, r = _expr(node.left), _expr(node.comparators[0])
            cm = {ast.Eq: "==", ast.NotEq: "!=", ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">="}.get(type(node.ops[0]))
            if cm:
                return f"({l}) {cm} ({r})"
        _unsupported(node, "comparison")

    def _returns_on_all_paths(stmts: list[ast.stmt]) -> bool:
        if not stmts:
            return False
        last = stmts[-1]
        if isinstance(last, ast.Return):
            return last.value is not None
        if isinstance(last, ast.If):
            return bool(last.orelse) and _returns_on_all_paths(last.body) and _returns_on_all_paths(last.orelse)
        return False

    def _emit_block(stmts: list[ast.stmt], declared: set[str], indent: str = "    ", nested: bool = False) -> list[str]:
        out_b: list[str] = []
        for index, st in enumerate(stmts):
            if isinstance(st, ast.Expr) and isinstance(st.value, ast.Constant) and isinstance(st.value.value, str):
                continue  # A function docstring has no executable behavior.
            elif isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
                name = st.targets[0].id
                _validate_ident(name, st.targets[0])
                if name in declared:
                    out_b.append(f"{indent}{name} = {_expr(st.value)};")
                elif nested:
                    _unsupported(st, "new local assignment inside a scoped block")
                else:
                    declared.add(name)
                    out_b.append(f"{indent}let mut {name}: i64 = {_expr(st.value)};")
            elif isinstance(st, ast.AugAssign) and isinstance(st.target, ast.Name):
                _validate_ident(st.target.id, st.target)
                if st.target.id not in declared:
                    _unsupported(st, "augmented assignment to an undeclared local")
                op = op_map.get(type(st.op))
                if op is None:
                    _unsupported(st, "augmented assignment operator")
                if op in ("wrapping_add", "wrapping_sub", "wrapping_mul"):
                    out_b.append(f"{indent}{st.target.id} = {st.target.id}.{op}({_expr(st.value)});")
                else:
                    out_b.append(f"{indent}{st.target.id} = {st.target.id} {op} ({_expr(st.value)});")
            elif isinstance(st, ast.For) and isinstance(st.target, ast.Name) and isinstance(st.iter, ast.Call) and isinstance(st.iter.func, ast.Name) and st.iter.func.id == "range" and st.iter.args:
                if len(st.iter.args) != 1 or st.iter.keywords or st.orelse:
                    _unsupported(st, "range loop (only range(stop) without keywords or else is supported)")
                loop_name = st.target.id
                _validate_ident(loop_name, st.target)
                if loop_name in declared or any(isinstance(n, ast.Name) and n.id == loop_name and isinstance(n.ctx, ast.Load) for later in stmts[index + 1:] for n in ast.walk(later)):
                    _unsupported(st, "range loop variable reused after the loop")
                if any(isinstance(n, ast.Name) and n.id == loop_name and isinstance(n.ctx, ast.Load) for n in ast.walk(st.iter)):
                    _unsupported(st, "range bound depends on its loop variable")
                bound = _expr(st.iter.args[0])
                out_b.append(f"{indent}for mut {loop_name} in 0i64..({bound}) {{")
                out_b.extend(_emit_block(st.body, declared | {loop_name}, indent + "    ", nested=True))
                out_b.append(f"{indent}}}")
            elif isinstance(st, ast.If):
                out_b.append(f"{indent}if {_cmp(st.test)} {{")
                out_b.extend(_emit_block(st.body, declared, indent + "    ", nested=True))
                if st.orelse:
                    out_b.append(f"{indent}}} else {{")
                    out_b.extend(_emit_block(st.orelse, declared, indent + "    ", nested=True))
                out_b.append(f"{indent}}}")
            elif isinstance(st, ast.Return) and st.value is not None:
                out_b.append(f"{indent}return {_expr(st.value)};")
            else:
                _unsupported(st, "statement")
        return out_b

    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            _validate_ident(node.name, node)
            if node.decorator_list or node.args.posonlyargs or node.args.vararg or node.args.kwonlyargs or node.args.kwarg or node.args.defaults or any(node.args.kw_defaults):
                _unsupported(node, "function signature (decorators, defaults, and non-positional parameters are unsupported)")
            for arg in node.args.args:
                _validate_ident(arg.arg, arg)
                if arg.annotation is not None and not (isinstance(arg.annotation, ast.Name) and arg.annotation.id == "int"):
                    _unsupported(arg, "non-integer parameter annotation")
            if node.returns is not None and not (isinstance(node.returns, ast.Name) and node.returns.id == "int"):
                _unsupported(node, "non-integer return annotation")
            if not _returns_on_all_paths(node.body):
                _unsupported(node, "function without an explicit integer return on every path")
            declared = {a.arg for a in node.args.args}
            args_rs = ", ".join(f"mut {a.arg}: i64" for a in node.args.args)
            body_rs = _emit_block(node.body, declared)
            out.append(f"pub fn {node.name}({args_rs}) -> i64 {{\n" + "\n".join(body_rs) + "\n}\n")
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            continue  # A module docstring has no executable behavior.
        else:
            _unsupported(node, "module-level statement")
    return "\n".join(out)


def transpile_zig(src: str) -> str:
    """Transpile Zig functions/consts/structs (e.g. EasyTouch native modules) to safe Rust."""
    zig_ty = {"i32": "i32", "i64": "i64", "u32": "u32", "u64": "u64", "f32": "f32", "f64": "f64", "bool": "bool", "usize": "usize", "isize": "isize", "void": "()"}
    out = []
    for raw_line in src.splitlines():
        ln = raw_line.strip()
        if not ln or ln.startswith("//"):
            if ln.startswith("//"):
                out.append(ln)
            continue
        m_fn = re.match(r"^(?:pub\s+)?fn\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*([A-Za-z0-9_]+)\s*\{(.*)$", ln)
        if m_fn:
            fname, params_raw, rty, rest = m_fn.groups()
            r_params = []
            for p in [x.strip() for x in params_raw.split(",") if x.strip()]:
                if ":" in p:
                    pn, pt = [x.strip() for x in p.split(":", 1)]
                    r_params.append(f"{pn}: {zig_ty.get(pt, pt)}")
            r_ret = "" if rty == "void" else f" -> {zig_ty.get(rty, rty)}"
            out.append(f"pub fn {fname}({', '.join(r_params)}){r_ret} {{{rest}")
            continue
        ln = re.sub(r"\bvar\s+", "let mut ", ln)
        ln = re.sub(r"\bconst\s+([A-Za-z_]\w*)\s*=", r"let \1 =", ln)
        ln = re.sub(r"^if\s*\((.+?)\)\s*return\s+(.+);$", r"if \1 { return \2; }", ln)
        out.append(ln)
    return "\n".join(out)


def transpile_file(inp: Path, source_encoding: str | None = None) -> tuple[str, str, str | None]:
    ext = inp.suffix.lower()
    if ext == ".qm":
        return "qm", transpile_qm(inp), None
    if ext == ".baml":
        return "baml", transpile_baml(inp.read_bytes(), inp.name), None
    if ext == ".fxo":
        return "fxo", transpile_fxo_dxbc(inp.read_bytes(), inp.stem), None
    if ext == ".vlx":
        return "vlx", transpile_vlx_or_vba(inp.read_bytes(), "VLX", inp.stem), None
    if ext == ".dvb":
        return "dvb", transpile_vlx_or_vba(inp.read_bytes(), "VBA_DVB", inp.stem), None

    txt, used_encoding = decode_source_text(inp.read_bytes(), source_encoding)
    if ext in (".c", ".h"):
        lines = [ln for ln in transpile_c_source(txt).splitlines() if not ln.lstrip().startswith(("#![", "//!"))]
        return "c", "\n".join(lines), used_encoding
    if ext in (".cpp", ".cc", ".cxx", ".hpp"):
        return "cpp", transpile_cpp(txt), used_encoding
    if ext == ".cs":
        return "cs", transpile_csharp(txt), used_encoding
    if ext in (".lsp", ".mnl"):
        return "lisp", transpile_lisp(txt), used_encoding
    if ext == ".dcl":
        return "dcl", transpile_dcl(txt), used_encoding
    if ext in (".xaml", ".resx"):
        source_kind = "XAML" if ext == ".xaml" else "RESX"
        return source_kind.lower(), transpile_xaml(txt, source_kind), used_encoding
    if ext == ".py":
        return "py", transpile_python(txt), used_encoding
    if ext in (".ts", ".js", ".mjs"):
        return "ts", transpile_ts(txt), used_encoding
    if ext == ".zig":
        return "zig", transpile_zig(txt), used_encoding
    if ext in (".scr", ".bat", ".cls", ".vbp", ".json", ".resjson", ".xml", ".xsl", ".html", ".htm", ".htt", ".css",
               ".txt", ".log", ".prp", ".prv", ".encoding", ".udl", ".rtf"):
        source_kind = "HTML" if ext in {".html", ".htm", ".htt"} else ext[1:].upper()
        return source_kind.lower(), transpile_script_lines(txt, source_kind, inp.stem), used_encoding
    raise SystemExit(f"Unsupported extension for polyglot transpiler: {ext}")


def emit_rust_crypto_primitives() -> str:
    """Zero-dependency Rust FNV-1a, CRC32-IEEE, and XTEA-64 primitives for transpiled polyglot crates."""
    return (
        "pub fn fnv1a_64(data: &[u8]) -> u64 {\n"
        "    let mut h: u64 = 0xcbf29ce484222325;\n"
        "    for &b in data { h ^= b as u64; h = h.wrapping_mul(0x100000001b3); }\n"
        "    h\n}\n"
        "pub fn crc32_ieee(data: &[u8]) -> u32 {\n"
        "    let mut crc: u32 = 0xFFFF_FFFF;\n"
        "    for &b in data { crc ^= b as u32; for _ in 0..8 { crc = if (crc & 1) != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 }; } }\n"
        "    !crc\n}\n"
        "pub fn xtea_decipher_64(mut v0: u32, mut v1: u32, k: &[u32; 4]) -> (u32, u32) {\n"
        "    let delta: u32 = 0x9E37_79B9;\n"
        "    let mut sum: u32 = delta.wrapping_mul(32);\n"
        "    for _ in 0..32 {\n"
        "        v1 = v1.wrapping_sub(((v0 << 4 ^ v0 >> 5).wrapping_add(v0)) ^ sum.wrapping_add(k[((sum >> 11) & 3) as usize]));\n"
        "        sum = sum.wrapping_sub(delta);\n"
        "        v0 = v0.wrapping_sub(((v1 << 4 ^ v1 >> 5).wrapping_add(v1)) ^ sum.wrapping_add(k[(sum & 3) as usize]));\n"
        "    }\n"
        "    (v0, v1)\n}\n"
    )


def translate_source_tree(
    input_dir: Path,
    output_dir: Path,
    manifest_path: Path,
    source_encoding: str | None = None,
    compile_rust: bool = False,
    extensions: list[str] | None = None,
) -> dict:
    """Convert real files recursively with per-file provenance and optional rustc compilation."""
    source_root = input_dir.resolve(strict=True)
    output_root = output_dir.resolve()
    manifest_file = manifest_path.resolve()
    if not source_root.is_dir():
        raise ValueError(f"input directory does not exist: {source_root}")

    def contains(parent: Path, child: Path) -> bool:
        try:
            child.relative_to(parent)
            return True
        except ValueError:
            return False

    if contains(source_root, output_root) or contains(output_root, source_root):
        raise ValueError("input and output directories must not overlap")
    if contains(source_root, manifest_file):
        raise ValueError("manifest must be written outside the input tree")
    if manifest_file.exists():
        raise ValueError(f"refusing to overwrite existing manifest: {manifest_file}")
    if output_root.exists() and any(output_root.iterdir()):
        raise ValueError(f"refusing to write into a non-empty output directory: {output_root}")

    selected_extensions = BATCH_SOURCE_EXTENSIONS if extensions is None else {
        (ext if ext.startswith(".") else f".{ext}").lower() for ext in extensions
    }
    unsupported_filters = selected_extensions - BATCH_SOURCE_EXTENSIONS
    if unsupported_filters:
        raise ValueError(f"unsupported batch extension filter(s): {', '.join(sorted(unsupported_filters))}")

    source_files: list[Path] = []
    scanned_files = 0
    skipped_symlink_directories = 0
    unsupported_counts: dict[str, int] = {}
    filtered_counts: dict[str, int] = {}
    scan_errors: list[str] = []

    def on_walk_error(exc: OSError) -> None:
        scan_errors.append(str(exc))

    for directory, child_dirs, filenames in os.walk(source_root, topdown=True, onerror=on_walk_error):
        current = Path(directory)
        kept_dirs = []
        for name in child_dirs:
            if (current / name).is_symlink():
                skipped_symlink_directories += 1
            else:
                kept_dirs.append(name)
        child_dirs[:] = sorted(kept_dirs)
        for filename in sorted(filenames, key=str.casefold):
            scanned_files += 1
            source_file = current / filename
            if source_file.is_symlink():
                unsupported_counts["<symlink>"] = unsupported_counts.get("<symlink>", 0) + 1
                continue
            extension = source_file.suffix.lower()
            if extension not in BATCH_SOURCE_EXTENSIONS:
                unsupported_counts[extension or "<no-extension>"] = unsupported_counts.get(extension or "<no-extension>", 0) + 1
                continue
            if extension in selected_extensions:
                source_files.append(source_file)
            else:
                filtered_counts[extension] = filtered_counts.get(extension, 0) + 1
    if scan_errors:
        raise ValueError("input tree scan was incomplete: " + " | ".join(scan_errors[:20]))

    if compile_rust:
        version = subprocess.run(["rustc", "--version"], capture_output=True, text=True, check=True).stdout.strip()
    else:
        version = None

    results: list[dict] = []
    translation_failures = 0
    source_read_failures = 0
    compile_failures = 0
    output_write_failures = 0
    output_path_failures = 0
    windows_path_limit = 220
    for file_number, source_file in enumerate(source_files, start=1):
        relative_source = source_file.relative_to(source_root)
        if file_number == 1 or file_number % 25 == 0:
            print(json.dumps({
                "stage": "source_translation_and_compile",
                "completed_files": file_number - 1,
                "eligible_files": len(source_files),
                "current_source": relative_source.as_posix(),
            }, ensure_ascii=False), flush=True)
        source_key = hashlib.sha256(relative_source.as_posix().encode("utf-8")).hexdigest()
        relative_rs = relative_source.parent / f"{relative_source.name}.rs"
        output_path_shortened = False
        if os.name == "nt" and len(str(output_root / relative_rs)) > windows_path_limit:
            relative_rs = Path("__long_paths__") / f"{source_key}.rs"
            output_path_shortened = True
        output_file = output_root / relative_rs
        crate_name = f"polyglot_{source_key[:16]}"
        relative_artifact = Path("rustc") / relative_source.parent / f"lib{crate_name}.rlib"
        if compile_rust and os.name == "nt" and len(str(output_root / relative_artifact)) > windows_path_limit:
            relative_artifact = Path("rustc") / "__long_paths__" / f"lib{source_key}.rlib"
            output_path_shortened = True
        if os.name == "nt" and (
            len(str(output_file)) > windows_path_limit
            or (compile_rust and len(str(output_root / relative_artifact)) > windows_path_limit)
        ):
            output_path_failures += 1
            results.append({
                "source_relative_path": relative_source.as_posix(),
                "source_relative_path_sha256": source_key,
                "output_rs_relative_path": relative_rs.as_posix(),
                "status": "OUTPUT_PATH_UNSUPPORTED",
                "stage": "output_path",
                "reason": f"output path remains over the {windows_path_limit}-character safe limit after deterministic shortening",
            })
            continue
        try:
            source_hash = hashlib.sha256(source_file.read_bytes()).hexdigest()
        except OSError as exc:
            source_read_failures += 1
            results.append({
                "source_relative_path": relative_source.as_posix(),
                "source_relative_path_sha256": source_key,
                "output_rs_relative_path": relative_rs.as_posix(),
                "status": "SOURCE_READ_FAILED",
                "stage": "source_read",
                "reason": str(exc),
            })
            continue
        record = {
            "source_relative_path": relative_source.as_posix(),
            "source_relative_path_sha256": source_key,
            "source_sha256": source_hash,
            "output_rs_relative_path": relative_rs.as_posix(),
        }
        if output_path_shortened:
            record["output_path_strategy"] = "sha256_shortened"
        try:
            language, rust_source, used_encoding = transpile_file(source_file, source_encoding)
        except (OSError, SyntaxError, UnicodeError, ValueError, SystemExit) as exc:
            translation_failures += 1
            record.update({
                "status": "TRANSLATION_REJECTED",
                "stage": "translation",
                "reason": str(exc),
            })
            results.append(record)
            continue

        try:
            output_file.parent.mkdir(parents=True, exist_ok=True)
            output_file.write_text(
                "#![allow(dead_code, non_camel_case_types, non_snake_case, unused_variables)]\n"
                + rust_source + "\n",
                encoding="utf-8",
            )
        except OSError as exc:
            output_write_failures += 1
            record.update({
                "status": "OUTPUT_WRITE_FAILED",
                "stage": "output_write",
                "reason": str(exc),
            })
            results.append(record)
            continue
        record.update({
            "language": language,
            "source_encoding": used_encoding,
            "output_rs_sha256": hashlib.sha256(output_file.read_bytes()).hexdigest(),
            "output_rs_lines": len(rust_source.splitlines()),
            "semantic_equivalence": "NOT_ESTABLISHED",
        })
        if not compile_rust:
            record["status"] = "TRANSLATED_SUBSET_UNVERIFIED"
            results.append(record)
            continue

        artifact_file = output_root / relative_artifact
        try:
            artifact_file.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            output_write_failures += 1
            record.update({
                "status": "RUST_ARTIFACT_PATH_FAILED",
                "stage": "rustc_output_path",
                "reason": str(exc),
            })
            results.append(record)
            continue
        command = [
            "rustc", "--edition=2024", "--crate-type", "lib", "--crate-name", crate_name,
            str(output_file), "-o", str(artifact_file),
        ]
        try:
            compiled = subprocess.run(command, capture_output=True, text=True, timeout=120)
        except subprocess.TimeoutExpired as exc:
            compile_failures += 1
            record.update({
                "status": "RUSTC_TIMEOUT",
                "rustc_version": version,
                "rustc_command": command,
                "reason": str(exc),
            })
            results.append(record)
            continue
        if compiled.returncode != 0:
            compile_failures += 1
            record.update({
                "status": "RUSTC_REJECTED",
                "rustc_version": version,
                "rustc_command": command,
                "compiler_output": (compiled.stdout + compiled.stderr)[-8000:],
            })
            results.append(record)
            continue
        record.update({
            "status": "COMPILED_SUBSET_UNVERIFIED",
            "rustc_version": version,
            "rustc_command": command,
            "rustc_artifact_relative_path": relative_artifact.as_posix(),
            "rustc_artifact_sha256": hashlib.sha256(artifact_file.read_bytes()).hexdigest(),
        })
        results.append(record)

    manifest_file.parent.mkdir(parents=True, exist_ok=True)
    translated = sum("output_rs_sha256" in item for item in results)
    compiled_count = sum(item["status"] == "COMPILED_SUBSET_UNVERIFIED" for item in results)
    manifest = {
        "generator": "polyglot_to_rust.py",
        "translator_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "input_root": str(source_root),
        "output_root": str(output_root),
        "selected_extensions": sorted(selected_extensions),
        "compile_rust": compile_rust,
        "compile_command_template": (
            "rustc --edition=2024 --crate-type lib --crate-name <path-hash> <output.rs> -o <artifact.rlib>"
            if compile_rust else None
        ),
        "source_encoding_override": source_encoding,
        "rustc_version": version,
        "semantic_equivalence": "NOT_ESTABLISHED",
        "summary": {
            "scanned_files": scanned_files,
            "skipped_symlink_directories": skipped_symlink_directories,
            "eligible_files": len(source_files),
            "translated_files": translated,
            "source_read_failed": source_read_failures,
            "translation_rejected": translation_failures,
            "rust_libraries_compiled": compiled_count,
            "rustc_rejected_or_timed_out": compile_failures,
            "output_write_failures": output_write_failures,
            "output_path_failures": output_path_failures,
            "ignored_files_by_extension": dict(sorted(unsupported_counts.items())),
            "supported_files_not_selected_by_extension": dict(sorted(filtered_counts.items())),
        },
        "files": results,
    }
    manifest_file.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest


def run_self_test(work_dir: Path) -> dict:
    import subprocess, tempfile
    work_dir.mkdir(parents=True, exist_ok=True)
    from cpp_rtti_reconstructor import recover_repr_c_struct_from_accesses
    from deep_asar_unpacker import analyze_js_obfuscation_and_env

    cpp_src = "int add_i32(int a, int b) { return a + b; }\n// *(_DWORD *)(a1 + 0x0); *(_QWORD *)(a1 + 0x8);\n"
    cs_src = "public class Vec2 { public double x; public double y; }\n"
    ts_src = "export function scale(v: number): number { return v * 2; }\n"
    xaml_src = '<TabSelectorRules><Rule Uid="TestRule" DisplayName="Demo"/></TabSelectorRules>'
    py_src = (
        "def mix_bits(x: int, y: int) -> int:\n"
        "    z = (x ^ y) + 0x9e3779b9\n"
        "    for i in range(4):\n"
        "        if (z & 1) == 1:\n"
        "            z ^= i\n"
        "        else:\n"
        "            z += 1\n"
        "    return z\n"
    )

    rs_cpp = transpile_cpp(cpp_src)
    rs_struct = recover_repr_c_struct_from_accesses("CppAccessNode", cpp_src)
    rs_cs = transpile_csharp(cs_src)
    js_diag = analyze_js_obfuscation_and_env(ts_src)
    rs_ts = f"// JS-Reverse route: {js_diag['recommended_route']}\n" + transpile_ts(ts_src)
    rs_xaml = transpile_xaml(xaml_src)
    rs_py = transpile_python(py_src)
    zig_src = "pub fn et_clamp_axis(v: i32, max_v: i32) i32 {\n    if (v < 0) return 0;\n    if (v > max_v) return max_v;\n    return v;\n}\n"
    rs_zig = transpile_zig(zig_src)

    combined = (
        "#![allow(dead_code, non_camel_case_types, non_snake_case, unused_variables, unused_mut)]\n"
        + f"pub mod m_cpp {{\n{rs_cpp}\n{rs_struct}\n}}\n"
        + f"pub mod m_cs {{\n{rs_cs}\n}}\n"
        + f"pub mod m_ts {{\n{rs_ts}\n}}\n"
        + f"pub mod m_xaml {{\n{rs_xaml}\n}}\n"
        + f"pub mod m_py {{\n{rs_py}\n}}\n"
        + f"pub mod m_crypto {{\n{emit_rust_crypto_primitives()}\n}}\n"
        + f"pub mod m_zig {{\n{rs_zig}\n}}\n"
    )
    out_rs = work_dir / "polyglot_bundle.rs"
    out_rs.write_text(combined, encoding="utf-8")
    subprocess.run(["rustc", "--crate-type", "lib", str(out_rs), "-o", str(work_dir / "polyglot_bundle.rlib")], check=True)
    return {"self_test": "PASSED", "languages_fused": ["cpp", "rev_struct_c", "csharp", "ts_js", "xaml", "python_ast", "zig"], "rustc_compiled": True}


def main():
    p = argparse.ArgumentParser(description="Multi-format Rust source translator; language support is syntax-subset-specific and fail-closed")
    p.add_argument("--self-test", action="store_true", help="Verify polyglot-to-Rust transpilation and rustc compilation")
    source_group = p.add_mutually_exclusive_group()
    source_group.add_argument("--input", help="Input source in a supported format; unsupported syntax is rejected without output")
    source_group.add_argument("--input-dir", help="Recursively convert supported real source files into Rust")
    p.add_argument("--out", help="Output .rs file for single-file mode")
    p.add_argument("--out-dir", help="New or empty output directory for batch mode")
    p.add_argument("--manifest", help="Required per-file provenance manifest for batch mode")
    p.add_argument("--compile-rust", action="store_true", help="Compile each translated real source as an independent Rust library")
    p.add_argument("--extensions", nargs="+", help="Batch-mode source extensions to include (default: all supported extensions)")
    p.add_argument("--encoding", help="Strict source codec for files without a BOM (for example cp1252 or cp950)")
    p.add_argument("--raw-bytes", action="store_true", help="Preserve one real input file as exact Rust &[u8] data without guessing its text encoding")
    args = p.parse_args()
    if args.self_test:
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            print(json.dumps(run_self_test(Path(td)), indent=2, ensure_ascii=False))
        return
    if args.input_dir:
        if args.raw_bytes:
            p.error("--raw-bytes is available only in single-file mode")
        if not args.out_dir or not args.manifest or args.out:
            p.error("Batch mode requires --input-dir, --out-dir and --manifest; do not pass --out")
        try:
            result = translate_source_tree(
                Path(args.input_dir), Path(args.out_dir), Path(args.manifest),
                source_encoding=args.encoding,
                compile_rust=args.compile_rust,
                extensions=args.extensions,
            )
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            print(json.dumps({"status": "BATCH_FAILED", "reason": str(exc)}, ensure_ascii=False))
            raise SystemExit(2) from exc
        print(json.dumps({"status": "BATCH_FINISHED", **result["summary"], "manifest": args.manifest}, ensure_ascii=False))
        if (
            result["summary"]["source_read_failed"]
            or result["summary"]["translation_rejected"]
            or result["summary"]["rustc_rejected_or_timed_out"]
            or result["summary"]["output_write_failures"]
            or result["summary"]["output_path_failures"]
        ):
            raise SystemExit(1)
        return
    if args.out_dir or args.manifest or args.compile_rust or args.extensions:
        p.error("--out-dir, --manifest, --compile-rust and --extensions require --input-dir")
    if not args.input or not args.out:
        p.error("Provide --self-test, (--input and --out), or (--input-dir, --out-dir and --manifest)")
    if args.raw_bytes and args.encoding:
        p.error("--raw-bytes preserves bytes and cannot be combined with --encoding")
    if args.raw_bytes:
        source_path = Path(args.input)
        out_p = Path(args.out)
        raw = source_path.read_bytes()
        rs = preserve_raw_bytes_as_rust(raw, source_path.stem)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(f"#![allow(dead_code, non_camel_case_types, non_snake_case, unused_variables)]\n{rs}\n", encoding="utf-8")
        print(json.dumps({
            "status": "RAW_BYTES_PRESERVED_UNDECODED",
            "source": str(source_path.resolve()),
            "source_size_bytes": len(raw),
            "source_sha256": hashlib.sha256(raw).hexdigest(),
            "output_rs": str(out_p),
            "semantic_equivalence": "NOT_ESTABLISHED",
        }, ensure_ascii=False))
        return
    try:
        lang, rs, source_encoding = transpile_file(Path(args.input), args.encoding)
    except (SyntaxError, ValueError, SystemExit) as exc:
        print(json.dumps({"status": "REJECTED", "reason": str(exc)}, ensure_ascii=False))
        raise SystemExit(2) from exc
    out_p = Path(args.out)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(f"#![allow(dead_code, non_camel_case_types, non_snake_case, unused_variables)]\n{rs}\n", encoding="utf-8")
    print(json.dumps({
        "status": "TRANSLATED_SUBSET_UNVERIFIED",
        "detected_lang": lang,
        "source_encoding": source_encoding,
        "output_rs": str(out_p),
        "lines": len(rs.splitlines()),
        "semantic_equivalence": "NOT_ESTABLISHED",
    }, ensure_ascii=False))


if __name__ == "__main__":
    main()

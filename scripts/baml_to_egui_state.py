"""WPF BAML to egui State Machine Generator (`baml_to_egui_state.py`).
Builds on `deep_baml_decompiler.py` to extract WPF controls, attributes,
DataBinding paths, Command/Event handlers, and Trigger conditions from MSBAML
streams and synthesize a compilable Rust `egui` state machine (`BamlAppState`,
`BamlAction`, `dispatch`, and `render` layout/interaction wiring).
"""
from __future__ import annotations

import argparse
import json
import re
import struct
import subprocess
import tempfile
from pathlib import Path

from deep_baml_decompiler import extract_baml_streams_from_pe, parse_msbaml_records


def _safe_rust_ident(name: str, prefix: str = "field_") -> str:
    s = re.sub(r"[^A-Za-z0-9_]", "_", name.strip()).strip("_").lower()
    if not s:
        s = prefix + "item"
    if s[0].isdigit():
        s = prefix + s
    if s in {"type", "match", "fn", "let", "mut", "impl", "pub", "mod", "use", "in", "as", "ref", "loop", "if", "else"}:
        s = prefix + s
    return s


def _build_synthetic_msbaml() -> bytes:
    """Create a valid MSBAML binary stream for offline self-testing."""
    sig = "MSBAML".encode("utf-16-le")
    buf = bytearray(struct.pack("<I", len(sig)) + sig + struct.pack("<HHHHHH", 0, 96, 0, 96, 0, 96))

    def add_var_rec(rec_type: int, payload: bytes) -> None:
        rec_sz = len(payload) + 1  # assumes rec_sz < 128
        buf.append(rec_type)
        buf.append(rec_sz)
        buf.extend(payload)

    def write_7bit_str(s: str) -> bytes:
        b = s.encode("utf-8")
        return bytes([len(b)]) + b

    # DocumentStart (type 1, 6 bytes)
    buf.append(1)
    buf.extend(b"\x00" * 6)

    # TypeInfo (type 29): tid(u16), asm_id(u16), len+name
    for tid, tname in [(1, "System.Windows.Window"), (2, "System.Windows.Controls.TextBox"),
                       (3, "System.Windows.Controls.CheckBox"), (4, "System.Windows.Controls.Button")]:
        add_var_rec(29, struct.pack("<HH", tid, 0) + write_7bit_str(tname))

    # AttributeInfo (type 30): aid(u16), owner_tid(u16), flags(u8), len+name
    for aid, otid, aname in [(1, 2, "Text"), (2, 3, "IsChecked"), (3, 4, "Content"), (4, 4, "Command")]:
        add_var_rec(30, struct.pack("<HHB", aid, otid, 0) + write_7bit_str(aname))

    # StringInfo (type 31): sid(u16), len+str
    for sid, sval in [(1, "{Binding UserName}"), (2, "{Binding RememberMe}"), (3, "Apply"), (4, "{Binding SubmitCommand}")]:
        add_var_rec(31, struct.pack("<H", sid) + write_7bit_str(sval))

    # Element tree + Properties (type 5: aid(u16) + utf8 val)
    def el_start(tid: int) -> None:
        buf.append(3)
        buf.extend(struct.pack("<HB", tid, 0))

    def el_end() -> None:
        buf.append(4)

    def prop(aid: int, val: str) -> None:
        add_var_rec(5, struct.pack("<H", aid) + val.encode("utf-8"))

    el_start(1)
    el_start(2); prop(1, "{Binding UserName}"); el_end()
    el_start(3); prop(2, "{Binding RememberMe}"); el_end()
    el_start(4); prop(3, "Apply"); prop(4, "{Binding SubmitCommand}"); el_end()
    el_end()
    buf.append(2)  # DocumentEnd
    return bytes(buf)


def extract_state_spec(parsed: dict, baml_name: str = "MainView.baml") -> dict:
    """Convert parsed MSBAML records into typed controls, bindings, and commands."""
    elements = parsed.get("elements_tree_preview", [])
    types_sample = parsed.get("types_sample", [])
    attrs_sample = parsed.get("attributes_sample", [])
    strings = parsed.get("strings_sample", []) + parsed.get("baml_ui_tokens", [])

    controls = []
    state_fields: dict[str, str] = {}
    actions: list[str] = []

    known_widgets = {"TextBox", "CheckBox", "Button", "ComboBox", "Slider", "TextBlock", "Label", "ListBox", "MenuItem", "TabItem", "RadioButton"}
    for el in elements + [f"<{t}>" for t in types_sample]:
        if el.startswith("<") and not el.startswith("</"):
            short = el.strip("<>").split(".")[-1]
            if short in known_widgets and short not in controls:
                controls.append(short)

    has_checkbox = "CheckBox" in controls or any("IsChecked" in a for a in attrs_sample)
    for s in strings:
        m = re.search(r"Binding\s+(?:Path=)?([A-Za-z0-9_.]+)", s)
        if m:
            fname = _safe_rust_ident(m.group(1).split(".")[-1])
            if "command" in fname or "click" in fname:
                act = "".join(w.capitalize() for w in fname.split("_"))
                if act not in actions:
                    actions.append(act)
            elif any(k in fname for k in ("remember", "enable", "checked", "visible", "active", "is_")):
                state_fields[fname] = "bool"
            elif any(k in fname for k in ("index", "count", "selected")):
                state_fields[fname] = "usize"
            elif any(k in fname for k in ("width", "height", "opacity", "value", "zoom")):
                state_fields[fname] = "f32"
            else:
                state_fields.setdefault(fname, "String")

    if has_checkbox and not any(t == "bool" for t in state_fields.values()):
        state_fields["is_checked"] = "bool"
    if not state_fields:
        state_fields["status_text"] = "String"
    if not actions:
        actions.append("Confirm")

    hex_colors = []
    triggers = []
    for s in strings:
        for hx in re.findall(r"#(?:[0-9A-Fa-f]{6}|[0-9A-Fa-f]{8})", s):
            if hx not in hex_colors:
                hex_colors.append(hx)
        for tr in ("IsMouseOver", "IsPressed", "IsEnabled", "IsFocused", "IsSelected", "DataTrigger", "EventTrigger"):
            if tr in s and tr not in triggers:
                triggers.append(tr)

    return {
        "baml_name": baml_name,
        "controls": controls,
        "state_fields": state_fields,
        "actions": actions,
        "hex_colors": hex_colors[:16],
        "triggers": triggers,
    }


def emit_rust_egui_module(spec: dict) -> str:
    """Emit a self-contained, rustc-compilable Rust egui state machine module."""
    fields = spec["state_fields"]
    actions = spec["actions"]
    controls = spec["controls"]

    field_lines = "\n".join(f"    pub {k}: {t}," for k, t in fields.items())
    action_lines = "\n".join(f"    {a}," for a in actions)
    match_arms = "\n".join(
        f"            BamlAction::{a} => {{ self.last_action = \"{a}\".to_string(); }}"
        for a in actions
    )

    widget_lines = []
    str_fields = [k for k, t in fields.items() if t == "String"]
    bool_fields = [k for k, t in fields.items() if t == "bool"]
    num_fields = [k for k, t in fields.items() if t in ("f32", "usize")]

    for k in str_fields:
        widget_lines.append(f"        ui.text_edit_singleline(&mut self.{k});")
    for k in bool_fields:
        widget_lines.append(f"        ui.checkbox(&mut self.{k}, \"{k}\");")
    for k in num_fields:
        widget_lines.append(f"        ui.label(format!(\"{k}: {{}}\", self.{k}));")
    for a in actions:
        widget_lines.append(f"        if ui.button(\"{a}\").clicked() {{ self.dispatch(BamlAction::{a}); }}")
    if not widget_lines:
        widget_lines.append("        ui.label(\"Empty BAML View\");")

    return f"""// Auto-generated from {spec['baml_name']}
// Controls detected: {', '.join(controls) if controls else 'none'}

pub trait EguiLikeUi {{
    fn label(&mut self, text: impl Into<String>);
    fn text_edit_singleline(&mut self, value: &mut String);
    fn checkbox(&mut self, checked: &mut bool, label: &str);
    fn button(&mut self, label: &str) -> EguiLikeResponse;
}}

#[derive(Default, Clone, Copy)]
pub struct EguiLikeResponse {{
    pub was_clicked: bool,
}}

impl EguiLikeResponse {{
    pub fn clicked(&self) -> bool {{ self.was_clicked }}
}}

#[derive(Debug, Clone)]
pub struct BamlStyleSpec {{
    pub palette_hex: &'static [&'static str],
    pub trigger_hints: &'static [&'static str],
}}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BamlAction {{
{action_lines}
}}

#[derive(Debug, Clone, Default)]
pub struct BamlAppState {{
{field_lines}
    pub anim_time: f32,
    pub last_action: String,
}}

impl BamlAppState {{
    pub fn dispatch(&mut self, action: BamlAction) {{
        match action {{
{match_arms}
        }}
    }}

    pub fn tick_animations(&mut self, dt_sec: f32) {{
        self.anim_time = (self.anim_time + dt_sec).max(0.0);
    }}

    pub fn render_with<U: EguiLikeUi>(&mut self, ui: &mut U) {{
{chr(10).join(widget_lines)}
    }}

    pub fn style_spec(&self) -> BamlStyleSpec {{
        BamlStyleSpec {{
            palette_hex: &[{', '.join(f'"{c}"' for c in spec.get('hex_colors', []))}],
            trigger_hints: &[{', '.join(f'"{t}"' for t in spec.get('triggers', []))}],
        }}
    }}

    #[cfg(feature = "egui")]
    pub fn show(&mut self, ui: &mut egui::Ui) {{
        self.render_with(ui);
    }}
}}

#[cfg(feature = "egui")]
impl EguiLikeUi for egui::Ui {{
    fn label(&mut self, text: impl Into<String>) {{ let _ = self.label(text.into()); }}
    fn text_edit_singleline(&mut self, value: &mut String) {{ let _ = self.text_edit_singleline(value); }}
    fn checkbox(&mut self, checked: &mut bool, label: &str) {{ let _ = self.checkbox(checked, label); }}
    fn button(&mut self, label: &str) -> EguiLikeResponse {{
        EguiLikeResponse {{ was_clicked: self.button(label).clicked() }}
    }}
}}
"""


def run_self_test() -> dict:
    blob = _build_synthetic_msbaml()
    parsed = parse_msbaml_records(blob)
    if not parsed.get("valid_msbaml"):
        raise AssertionError("Synthetic MSBAML failed to parse")
    spec = extract_state_spec(parsed, "SyntheticView.baml")
    rs_src = emit_rust_egui_module(spec)
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        rs_file = td_p / "baml_state_machine.rs"
        rlib_file = td_p / "baml_state_machine.rlib"
        rs_file.write_text(rs_src, encoding="utf-8")
        subprocess.run(["rustc", "--crate-type", "lib", str(rs_file), "-o", str(rlib_file)], check=True)
    return {
        "self_test": "PASSED",
        "controls": spec["controls"],
        "state_fields": spec["state_fields"],
        "actions": spec["actions"],
        "rustc_compiled": True,
    }


def main():
    p = argparse.ArgumentParser(description="WPF BAML to egui State Machine Generator")
    p.add_argument("--pe", help=".NET PE (.dll/.exe) containing .baml resources")
    p.add_argument("--out", help="Output directory for generated Rust state machine & spec JSON")
    p.add_argument("--self-test", action="store_true", help="Synthesize MSBAML -> Rust egui state machine -> rustc compile")
    args = p.parse_args()

    if args.self_test:
        print(json.dumps(run_self_test(), indent=2, ensure_ascii=False))
        return

    if not args.pe:
        p.error("--pe is required unless --self-test is passed")

    streams = extract_baml_streams_from_pe(Path(args.pe))
    specs = []
    rust_modules = []
    for i, st in enumerate(streams):
        parsed = parse_msbaml_records(st["bytes"])
        if parsed.get("valid_msbaml"):
            sp = extract_state_spec(parsed, st["name"])
            specs.append(sp)
            rust_modules.append((i, sp, emit_rust_egui_module(sp)))

    if args.out:
        out_dir = Path(args.out)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "baml_state_specs.json").write_text(json.dumps(specs, indent=2, ensure_ascii=False), encoding="utf-8")
        for i, sp, code in rust_modules:
            (out_dir / f"baml_view_{i}.rs").write_text(code, encoding="utf-8")

    print(json.dumps({"pe": args.pe, "baml_streams": len(streams), "valid_state_machines": len(specs)}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()

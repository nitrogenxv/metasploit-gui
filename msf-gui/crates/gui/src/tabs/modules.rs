//! Modules tab: search / list, detail pane, options editor, payload picker, preview, run/check.

use super::TabCtx;
use crate::theme;
use egui::{ComboBox, Id, RichText, ScrollArea, TextEdit, Ui};
use msf_core::engine::EngineHandle;
use msf_core::modules::{ModuleType, PayloadChoice, bare_name, build_commands, filter_modules};
use msf_core::net::{LocalIp, local_ips};
use msf_core::protocol::{Command, ModuleDetail, PayloadSpec, RunSpec};
use msf_rpc::ModuleOption;
use rmpv::Value;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// How long a "loading" spinner is shown before assuming the load failed (the error is a toast).
const LOAD_PATIENCE: Duration = Duration::from_secs(10);

/// Called by the tab registry right after a connection is established.
pub fn on_connected(engine: &EngineHandle) {
    engine.send(Command::ListModules {
        kind: ModuleType::Exploit,
    });
}

/// An option's server default as editable text.
pub fn default_text(opt: &ModuleOption) -> String {
    match &opt.default {
        None | Some(Value::Nil) => String::new(),
        Some(Value::String(s)) => s.as_str().unwrap_or_default().to_owned(),
        Some(other) => other.to_string(),
    }
}

/// `[type, value]` reference pair as one line.
pub fn reference_text(v: &Value) -> String {
    match v {
        Value::Array(a) if a.len() >= 2 => {
            let part = |x: &Value| x.as_str().map_or_else(|| x.to_string(), str::to_owned);
            format!("{}: {}", part(&a[0]), part(&a[1]))
        }
        other => other
            .as_str()
            .map_or_else(|| other.to_string(), str::to_owned),
    }
}

/// Options to show: required always, the rest unless `required_only`; advanced only when asked.
pub fn visible_options(
    opts: &[ModuleOption],
    required_only: bool,
    show_advanced: bool,
) -> Vec<&ModuleOption> {
    opts.iter()
        .filter(|o| !o.name.eq_ignore_ascii_case("PAYLOAD"))
        .filter(|o| o.required || (!required_only && (!o.advanced || show_advanced)))
        .collect()
}

/// Edited option values. `values` holds only deviations from the server default; each edit
/// is committed at most once per distinct value.
#[derive(Debug, Default)]
pub struct OptEditor {
    values: BTreeMap<String, String>,
    buffers: BTreeMap<String, String>,
    commits: usize,
}

impl OptEditor {
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// The value that would be used: committed override, else the server default.
    pub fn effective(&self, opt: &ModuleOption) -> String {
        self.values
            .get(&opt.name)
            .cloned()
            .unwrap_or_else(|| default_text(opt))
    }

    /// Commits `text`; returns whether anything changed. Blank reverts to the default.
    pub fn commit(&mut self, opt: &ModuleOption, text: &str) -> bool {
        let default = default_text(opt);
        let new = if text.trim().is_empty() {
            default.clone()
        } else {
            text.to_owned()
        };
        self.buffers.insert(opt.name.clone(), new.clone());
        if new == self.effective(opt) {
            return false;
        }
        if new == default {
            self.values.remove(&opt.name);
        } else {
            self.values.insert(opt.name.clone(), new);
        }
        self.commits += 1;
        true
    }

    /// Commits the pending text of `opt`'s edit box, if it has one.
    pub fn commit_buffer(&mut self, opt: &ModuleOption) -> bool {
        match self.buffers.get(&opt.name).cloned() {
            Some(t) => self.commit(opt, &t),
            None => false,
        }
    }

    pub fn flush(&mut self, opts: &[ModuleOption]) {
        for o in opts {
            self.commit_buffer(o);
        }
    }

    /// Overrides plus every required option's effective value: what is previewed and sent.
    pub fn spec_map(&self, opts: &[ModuleOption]) -> BTreeMap<String, String> {
        let mut m = self.values.clone();
        for o in opts.iter().filter(|o| o.required) {
            let v = self.effective(o);
            if !v.trim().is_empty() {
                m.entry(o.name.clone()).or_insert(v);
            }
        }
        m
    }

    /// Required options that still have no value.
    pub fn missing_required(&self, opts: &[ModuleOption]) -> Vec<String> {
        opts.iter()
            .filter(|o| o.required && !o.name.eq_ignore_ascii_case("PAYLOAD"))
            .filter(|o| self.effective(o).trim().is_empty())
            .map(|o| o.name.clone())
            .collect()
    }
}

pub struct ModulesUi {
    query: String,
    type_filter: Option<ModuleType>,
    required_only: bool,
    show_advanced: bool,
    /// Module whose detail was requested and has not arrived yet.
    awaiting: Option<(String, Instant)>,
    /// Name of the detail the editors currently belong to.
    detail_name: Option<String>,
    opts: OptEditor,
    payload_filter: String,
    payload: Option<String>,
    payload_detail_name: Option<String>,
    popts: OptEditor,
    /// LHOST / LPORT chosen for the previous payload, re-applied to the next one.
    carry: BTreeMap<String, String>,
    nics: Option<Result<Vec<LocalIp>, String>>,
}

impl Default for ModulesUi {
    fn default() -> Self {
        Self {
            query: String::new(),
            type_filter: Some(ModuleType::Exploit),
            required_only: false,
            show_advanced: false,
            awaiting: None,
            detail_name: None,
            opts: OptEditor::default(),
            payload_filter: String::new(),
            payload: None,
            payload_detail_name: None,
            popts: OptEditor::default(),
            carry: BTreeMap::new(),
            nics: None,
        }
    }
}

impl ModulesUi {
    fn nics(&mut self) -> &Result<Vec<LocalIp>, String> {
        self.nics
            .get_or_insert_with(|| local_ips().map_err(|e| e.to_string()))
    }

    fn nic_list(&mut self) -> Vec<LocalIp> {
        self.nics().clone().unwrap_or_default()
    }

    /// Fills an empty LHOST with the first local address; the user picks another from the dropdown.
    fn prefill_lhost(&mut self, which: Target, opts: &[ModuleOption]) {
        let first = self.nic_list().first().map(|n| n.ip.to_string());
        let Some(ip) = first else { return };
        let ed = match which {
            Target::Module => &mut self.opts,
            Target::Payload => &mut self.popts,
        };
        if let Some(o) = opts.iter().find(|o| o.name == "LHOST")
            && ed.effective(o).trim().is_empty()
        {
            ed.commit(o, &ip);
        }
    }

    /// Brings editor state in line with what the engine delivered.
    fn sync(&mut self, state: &msf_core::state::AppState) {
        if let (Some((n, _)), Some(d)) = (&self.awaiting, &state.selected_module)
            && &d.name == n
        {
            self.awaiting = None;
        }
        if let Some(d) = &state.selected_module
            && self.detail_name.as_deref() != Some(d.name.as_str())
        {
            self.detail_name = Some(d.name.clone());
            self.opts.reset();
            self.popts.reset();
            self.payload = None;
            self.payload_detail_name = None;
            self.payload_filter.clear();
            self.carry.clear();
            self.prefill_lhost(Target::Module, &d.options);
        }
        if let (Some(p), Some(pd)) = (&self.payload, &state.payload_detail)
            && same_payload(p, &pd.name)
            && self.payload_detail_name.as_deref() != Some(pd.name.as_str())
        {
            self.payload_detail_name = Some(pd.name.clone());
            let carry = std::mem::take(&mut self.carry);
            for (k, v) in carry {
                if let Some(o) = pd.options.iter().find(|o| o.name == k) {
                    self.popts.commit(o, &v);
                }
            }
            self.prefill_lhost(Target::Payload, &pd.options);
        }
    }
}

#[derive(Clone, Copy)]
enum Target {
    Module,
    Payload,
}

fn same_payload(a: &str, b: &str) -> bool {
    bare_name(ModuleType::Payload, a) == bare_name(ModuleType::Payload, b)
}

/// Names of `names` that belong to `kind` (all when `None`).
pub fn of_type(names: &[String], kind: Option<ModuleType>) -> Vec<&str> {
    names
        .iter()
        .map(String::as_str)
        .filter(|n| {
            kind.is_none_or(|k| {
                n.strip_prefix(k.as_str())
                    .is_some_and(|r| r.starts_with('/'))
            })
        })
        .collect()
}

pub fn show(ui: &mut Ui, cx: &mut TabCtx<'_>, s: &mut ModulesUi) {
    s.sync(cx.state);
    egui::Panel::left("modules_left")
        .resizable(true)
        .default_size(360.0)
        .show(ui, |ui| list_pane(ui, cx, s));
    let Some(detail) = cx.state.selected_module.as_ref() else {
        egui::CentralPanel::default().show(ui, |ui| {
            if s.awaiting.is_some() {
                ui.spinner();
            } else {
                ui.label(RichText::new("Select a module.").color(theme::MUTED));
            }
        });
        return;
    };
    egui::Panel::bottom("modules_run")
        .resizable(false)
        .show(ui, |ui| run_pane(ui, cx, s, detail));
    egui::CentralPanel::default().show(ui, |ui| {
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| detail_pane(ui, cx, s, detail));
    });
}

fn list_pane(ui: &mut Ui, cx: &mut TabCtx<'_>, s: &mut ModulesUi) {
    let search = |s: &ModulesUi, engine: &EngineHandle| {
        if !s.query.trim().is_empty() {
            engine.send(Command::SearchModules {
                query: s.query.trim().to_owned(),
            });
        } else if let Some(kind) = s.type_filter {
            engine.send(Command::ListModules { kind });
        }
    };
    ui.horizontal(|ui| {
        let r = ui.add(
            TextEdit::singleline(&mut s.query)
                .hint_text("filter, Enter = search server")
                .desired_width(ui.available_width() - 70.0),
        );
        let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if ui.button("Search").clicked() || enter {
            search(s, cx.engine);
        }
    });
    let before = s.type_filter;
    ComboBox::from_id_salt("modules_type")
        .selected_text(s.type_filter.map_or("All types", ModuleType::as_str))
        .show_ui(ui, |ui| {
            ui.selectable_value(&mut s.type_filter, None, "All types");
            for k in ModuleType::ALL {
                ui.selectable_value(&mut s.type_filter, Some(k), k.as_str());
            }
        });
    if s.type_filter != before {
        search(s, cx.engine);
    }
    let by_type = of_type(&cx.state.module_names, s.type_filter);
    let shown = filter_modules(&by_type, &s.query);
    ui.label(
        RichText::new(format!(
            "{} shown of {} loaded{}",
            shown.len(),
            by_type.len(),
            if shown.len() >= msf_core::modules::MAX_RESULTS {
                " (list capped, refine the filter)"
            } else {
                ""
            }
        ))
        .small()
        .color(theme::MUTED),
    );
    ui.separator();
    let row_h = ui.text_style_height(&egui::TextStyle::Body) + 4.0;
    ScrollArea::vertical()
        .auto_shrink([false, false])
        .show_rows(ui, row_h, shown.len(), |ui, range| {
            for name in &shown[range] {
                let on = s.awaiting.as_ref().map(|a| a.0.as_str()) == Some(*name)
                    || (s.awaiting.is_none() && s.detail_name.as_deref() == Some(*name));
                if ui.selectable_label(on, *name).clicked() {
                    select_module(s, cx.engine, name);
                }
            }
        });
}

fn select_module(s: &mut ModulesUi, engine: &EngineHandle, name: &str) {
    let Some(kind) = name.split('/').next().and_then(ModuleType::parse) else {
        return;
    };
    s.awaiting = Some((name.to_owned(), Instant::now()));
    engine.send(Command::LoadModule {
        kind,
        name: name.to_owned(),
    });
}

fn detail_pane(ui: &mut Ui, cx: &mut TabCtx<'_>, s: &mut ModulesUi, d: &ModuleDetail) {
    if s.awaiting
        .as_ref()
        .is_some_and(|(_, t)| t.elapsed() < LOAD_PATIENCE)
    {
        ui.horizontal(|ui| {
            ui.spinner();
            ui.label(RichText::new("loading module...").color(theme::MUTED));
        });
    }
    ui.heading(&d.name);
    if !d.info.name.is_empty() {
        ui.label(&d.info.name);
    }
    ui.horizontal_wrapped(|ui| {
        if !d.info.rank.is_empty() {
            ui.label(RichText::new(format!("rank: {}", d.info.rank)).color(theme::MUTED));
        }
        if !d.info.authors.is_empty() {
            ui.label(
                RichText::new(format!("authors: {}", d.info.authors.join(", ")))
                    .color(theme::MUTED),
            );
        }
    });
    if !d.info.description.is_empty() {
        ui.label(d.info.description.trim());
    }
    if !d.info.references.is_empty() {
        ui.collapsing("References", |ui| {
            for r in &d.info.references {
                ui.label(reference_text(r));
            }
        });
    }
    ui.separator();
    ui.horizontal(|ui| {
        ui.checkbox(&mut s.required_only, "Required only");
        ui.checkbox(&mut s.show_advanced, "Show advanced");
    });
    let nics = s.nic_list();
    if let Some(Err(e)) = &s.nics {
        ui.colored_label(
            theme::NEON_RED,
            format!("Cannot list network interfaces: {e}"),
        );
    }
    let missing = s.opts.missing_required(&d.options);
    options_grid(
        ui,
        "module_opts",
        visible_options(&d.options, s.required_only, s.show_advanced),
        &mut s.opts,
        &nics,
        &missing,
    );
    if d.kind.takes_payload() && !d.payloads.is_empty() {
        ui.separator();
        payload_picker(ui, cx, s, d, &nics);
    }
}

fn payload_picker(
    ui: &mut Ui,
    cx: &mut TabCtx<'_>,
    s: &mut ModulesUi,
    d: &ModuleDetail,
    nics: &[LocalIp],
) {
    ui.label(RichText::new("Payload").strong());
    ui.horizontal(|ui| {
        ui.add(
            TextEdit::singleline(&mut s.payload_filter)
                .hint_text("filter payloads")
                .desired_width(180.0),
        );
        let shown = filter_modules(&d.payloads, &s.payload_filter);
        let mut picked = None;
        ComboBox::from_id_salt("payload_pick")
            .width(360.0)
            .selected_text(s.payload.as_deref().unwrap_or("(none)"))
            .show_ui(ui, |ui| {
                ScrollArea::vertical().max_height(300.0).show(ui, |ui| {
                    for p in &shown {
                        if ui
                            .selectable_label(s.payload.as_deref() == Some(*p), *p)
                            .clicked()
                        {
                            picked = Some((*p).to_owned());
                        }
                    }
                });
            });
        ui.label(
            RichText::new(format!("{} shown of {}", shown.len(), d.payloads.len()))
                .small()
                .color(theme::MUTED),
        );
        if let Some(p) = picked {
            s.carry = ["LHOST", "LPORT"]
                .iter()
                .filter_map(|k| s.popts.values.get(*k).map(|v| ((*k).to_owned(), v.clone())))
                .collect();
            s.popts.reset();
            s.payload_detail_name = None;
            s.payload = Some(p.clone());
            cx.engine.send(Command::LoadModule {
                kind: ModuleType::Payload,
                name: p,
            });
        }
    });
    let Some(p) = s.payload.clone() else {
        ui.label(
            RichText::new("No payload chosen: msfrpcd will use the module default, if any.")
                .color(theme::MUTED),
        );
        return;
    };
    match cx
        .state
        .payload_detail
        .as_ref()
        .filter(|pd| same_payload(&p, &pd.name))
    {
        None => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(RichText::new("loading payload options...").color(theme::MUTED));
            });
        }
        Some(pd) => {
            let missing = s.popts.missing_required(&pd.options);
            options_grid(
                ui,
                "payload_opts",
                visible_options(&pd.options, s.required_only, s.show_advanced),
                &mut s.popts,
                nics,
                &missing,
            );
        }
    }
}

fn options_grid(
    ui: &mut Ui,
    salt: &str,
    opts: Vec<&ModuleOption>,
    ed: &mut OptEditor,
    nics: &[LocalIp],
    missing: &[String],
) {
    if opts.is_empty() {
        ui.label(RichText::new("No options to show.").color(theme::MUTED));
        return;
    }
    egui::Grid::new(salt)
        .num_columns(3)
        .striped(true)
        .show(ui, |ui| {
            for o in opts {
                let miss = missing.contains(&o.name);
                let mut label =
                    RichText::new(format!("{}{}", o.name, if o.required { " *" } else { "" }));
                if miss {
                    label = label.color(theme::NEON_RED);
                }
                ui.label(label).on_hover_text(&o.desc);
                option_editor(ui, salt, o, ed, nics);
                ui.label(RichText::new(&o.kind).small().color(theme::MUTED));
                ui.end_row();
            }
        });
}

fn option_editor(ui: &mut Ui, salt: &str, o: &ModuleOption, ed: &mut OptEditor, nics: &[LocalIp]) {
    let eff = ed.effective(o);
    if o.kind == "bool" {
        let mut on = eff.eq_ignore_ascii_case("true");
        if ui.checkbox(&mut on, "").changed() {
            ed.commit(o, if on { "true" } else { "false" });
        }
    } else if !o.enums.is_empty() {
        ComboBox::from_id_salt((salt, &o.name))
            .selected_text(eff.clone())
            .show_ui(ui, |ui| {
                for e in &o.enums {
                    if ui.selectable_label(&eff == e, e).clicked() {
                        ed.commit(o, e);
                    }
                }
            });
    } else {
        ui.horizontal(|ui| {
            let buf = ed.buffers.entry(o.name.clone()).or_insert(eff);
            let r = ui.add(
                TextEdit::singleline(buf)
                    .id(Id::unique((salt, "edit", &o.name)))
                    .desired_width(280.0),
            );
            // Enter and click-away both end in `lost_focus`; `commit` ignores a repeat of the same value.
            if r.lost_focus() {
                ed.commit_buffer(o);
            }
            if o.name == "LHOST" && !nics.is_empty() {
                ComboBox::from_id_salt((salt, "nic"))
                    .selected_text("NIC")
                    .show_ui(ui, |ui| {
                        for n in nics {
                            let ip = n.ip.to_string();
                            if ui
                                .selectable_label(false, format!("{}  {ip}", n.name))
                                .clicked()
                            {
                                ed.commit(o, &ip);
                            }
                        }
                    });
            }
        });
    }
}

/// What Run / Check would send for the current editor state.
fn build_spec(s: &ModulesUi, d: &ModuleDetail, payload_detail: Option<&ModuleDetail>) -> RunSpec {
    let payload = if d.kind.takes_payload() {
        s.payload.as_ref().map(|p| PayloadSpec {
            name: p.clone(),
            options: payload_detail.map_or_else(BTreeMap::new, |pd| s.popts.spec_map(&pd.options)),
        })
    } else {
        None
    };
    RunSpec {
        kind: d.kind,
        name: d.name.clone(),
        options: s.opts.spec_map(&d.options),
        payload,
    }
}

fn run_pane(ui: &mut Ui, cx: &mut TabCtx<'_>, s: &mut ModulesUi, d: &ModuleDetail) {
    let pd = cx.state.payload_detail.as_ref().filter(|pd| {
        s.payload
            .as_deref()
            .is_some_and(|p| same_payload(p, &pd.name))
    });
    let spec = build_spec(s, d, pd);
    let choice = spec.payload.as_ref().map(|p| PayloadChoice {
        name: &p.name,
        options: &p.options,
    });
    let preview = build_commands(d.kind, &d.name, &spec.options, choice).join("\n");
    ui.add_space(4.0);
    ui.label(RichText::new("Command preview").small().color(theme::MUTED));
    ui.add(
        TextEdit::multiline(&mut preview.as_str())
            .font(egui::TextStyle::Monospace)
            .desired_rows(3)
            .desired_width(f32::INFINITY),
    );
    let mut missing = s.opts.missing_required(&d.options);
    if let Some(pd) = pd {
        missing.extend(s.popts.missing_required(&pd.options));
    }
    let loading =
        s.awaiting.is_some() || (s.payload.is_some() && pd.is_none()) || cx.state.running.is_some();
    ui.horizontal(|ui| {
        let ready = missing.is_empty() && !loading;
        if ui.add_enabled(ready, egui::Button::new("Run")).clicked() {
            flush(s, d, pd);
            cx.engine.send(Command::RunModule(build_spec(s, d, pd)));
        }
        if ui.add_enabled(ready, egui::Button::new("Check")).clicked() {
            flush(s, d, pd);
            cx.engine.send(Command::CheckModule(build_spec(s, d, pd)));
        }
        if ui.button("Copy preview").clicked() {
            ui.ctx().copy_text(preview.clone());
        }
        if !missing.is_empty() {
            ui.colored_label(theme::WARN, format!("required: {}", missing.join(", ")));
        }
    });
    if let Some((kind, name, check)) = &cx.state.running {
        ui.horizontal(|ui| {
            ui.spinner();
            ui.label(format!(
                "{} {} {name}...",
                if *check { "checking" } else { "running" },
                kind.as_str()
            ));
        });
    } else if let Some(r) = &cx.state.last_run {
        let job = r
            .job_id
            .map_or_else(|| "no job".to_owned(), |j| format!("job {j}"));
        ui.colored_label(
            theme::NEON_GREEN,
            format!(
                "{} {} submitted ({job}, uuid {})",
                r.name,
                if r.check { "check" } else { "run" },
                r.uuid
            ),
        );
    }
}

fn flush(s: &mut ModulesUi, d: &ModuleDetail, pd: Option<&ModuleDetail>) {
    s.opts.flush(&d.options);
    if let Some(pd) = pd {
        s.popts.flush(&pd.options);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opt(name: &str, required: bool, advanced: bool, default: Option<Value>) -> ModuleOption {
        ModuleOption {
            name: name.into(),
            kind: "string".into(),
            required,
            advanced,
            default,
            ..ModuleOption::default()
        }
    }

    #[test]
    fn default_text_forms() {
        assert_eq!(default_text(&opt("A", false, false, None)), "");
        assert_eq!(default_text(&opt("A", false, false, Some(Value::Nil))), "");
        assert_eq!(
            default_text(&opt("A", false, false, Some(Value::from("/x")))),
            "/x"
        );
        assert_eq!(
            default_text(&opt("A", false, false, Some(Value::from(4444)))),
            "4444"
        );
        assert_eq!(
            default_text(&opt("A", false, false, Some(Value::Boolean(true)))),
            "true"
        );
    }

    #[test]
    fn commit_fires_once_per_value() {
        let o = opt("RPORT", true, false, Some(Value::from(80)));
        let mut ed = OptEditor::default();
        assert!(!ed.commit(&o, "80"), "same as default: no commit");
        assert!(ed.commit(&o, "8080"));
        assert!(
            !ed.commit(&o, "8080"),
            "focus-lost after Enter must not commit twice"
        );
        assert_eq!(ed.commits, 1);
        assert_eq!(ed.effective(&o), "8080");
        assert!(ed.commit(&o, ""), "blank reverts to the default");
        assert_eq!(ed.effective(&o), "80");
        assert!(ed.values.is_empty());
        assert_eq!(ed.commits, 2);
    }

    #[test]
    fn buffer_commit_and_flush() {
        let o = opt("RHOSTS", true, false, None);
        let mut ed = OptEditor::default();
        assert!(!ed.commit_buffer(&o), "no buffer, nothing to commit");
        ed.buffers.insert("RHOSTS".into(), "10.0.0.1".into());
        ed.flush(std::slice::from_ref(&o));
        ed.flush(std::slice::from_ref(&o));
        assert_eq!(ed.commits, 1);
        assert_eq!(ed.spec_map(std::slice::from_ref(&o))["RHOSTS"], "10.0.0.1");
    }

    #[test]
    fn required_defaults_are_sent_and_missing_reported() {
        let opts = vec![
            opt("RHOSTS", true, false, None),
            opt("RPORT", true, false, Some(Value::from(9999))),
            opt("THREADS", false, false, Some(Value::from(1))),
        ];
        let mut ed = OptEditor::default();
        assert_eq!(ed.missing_required(&opts), ["RHOSTS"]);
        let m = ed.spec_map(&opts);
        assert_eq!(m.get("RPORT").map(String::as_str), Some("9999"));
        assert!(!m.contains_key("THREADS") && !m.contains_key("RHOSTS"));
        ed.commit(&opts[0], "1.2.3.4");
        assert!(ed.missing_required(&opts).is_empty());
    }

    #[test]
    fn option_visibility() {
        let opts = vec![
            opt("R", true, false, None),
            opt("O", false, false, None),
            opt("A", false, true, None),
            opt("RA", true, true, None),
            opt("PAYLOAD", true, false, None),
        ];
        let names = |v: Vec<&ModuleOption>| v.iter().map(|o| o.name.clone()).collect::<Vec<_>>();
        assert_eq!(
            names(visible_options(&opts, false, false)),
            ["R", "O", "RA"]
        );
        assert_eq!(
            names(visible_options(&opts, false, true)),
            ["R", "O", "A", "RA"]
        );
        assert_eq!(names(visible_options(&opts, true, true)), ["R", "RA"]);
    }

    #[test]
    fn type_filter_uses_prefix() {
        let names: Vec<String> = ["exploit/a/b", "auxiliary/x", "exploitation/y"]
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(of_type(&names, Some(ModuleType::Exploit)), ["exploit/a/b"]);
        assert_eq!(of_type(&names, None).len(), 3);
    }

    #[test]
    fn reference_pairs() {
        let v = Value::Array(vec![Value::from("CVE"), Value::from("2017-1")]);
        assert_eq!(reference_text(&v), "CVE: 2017-1");
        assert_eq!(reference_text(&Value::from("x")), "x");
    }
}

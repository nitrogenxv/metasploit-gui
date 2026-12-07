//! Listener tab: starts `exploit/multi/handler` for a chosen payload. Also hosts the small
//! pieces the Payload tab shares (payload picker, LHOST/LPORT form, error watcher).

use super::TabCtx;
use crate::theme;
use egui::{ComboBox, RichText, ScrollArea, TextEdit, Ui};
use msf_core::modules::filter_modules;
use msf_core::net::{LocalIp, local_ips};
use msf_core::protocol::{Command, ListenerSpec, UserError};
use msf_core::state::{AppState, ListenerStatus};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

const CTX: &str = "Start listener";
const HANDLER: &str = "exploit/multi/handler";
/// How long the payload list shows a spinner before it is assumed the load failed.
const LOAD_PATIENCE: Duration = Duration::from_secs(10);

/// Same rule as the engine: IPv4/IPv6 literal or hostname characters only.
pub fn valid_lhost(host: &str) -> bool {
    let host = host.trim();
    !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-'))
}

/// 1-65535, no default.
pub fn parse_lport(text: &str) -> Option<u16> {
    text.trim().parse::<u16>().ok().filter(|p| *p != 0)
}

/// LHOST / LPORT form with a dropdown of local addresses.
#[derive(Default)]
pub struct Endpoint {
    pub lhost: String,
    pub lport: String,
    nics: Option<Result<Vec<LocalIp>, String>>,
}

impl Endpoint {
    pub fn validate(&self) -> Result<(String, u16), String> {
        if !valid_lhost(&self.lhost) {
            return Err("LHOST is required (letters, digits, . : - only)".into());
        }
        let port = parse_lport(&self.lport).ok_or("LPORT is required (1-65535)")?;
        Ok((self.lhost.trim().to_owned(), port))
    }

    pub fn show(&mut self, ui: &mut Ui, salt: &str) {
        let nics = self
            .nics
            .get_or_insert_with(|| local_ips().map_err(|e| e.to_string()));
        egui::Grid::new((salt, "endpoint"))
            .num_columns(2)
            .show(ui, |ui| {
                ui.label("LHOST *");
                ui.horizontal(|ui| {
                    ui.add(
                        TextEdit::singleline(&mut self.lhost)
                            .hint_text("address or hostname")
                            .desired_width(240.0),
                    );
                    if let Ok(list) = nics
                        && !list.is_empty()
                    {
                        ComboBox::from_id_salt((salt, "nic"))
                            .selected_text("NIC")
                            .show_ui(ui, |ui| {
                                for n in list {
                                    if ui
                                        .selectable_label(false, format!("{}  {}", n.name, n.ip))
                                        .clicked()
                                    {
                                        self.lhost = n.ip.to_string();
                                    }
                                }
                            });
                    }
                });
                ui.end_row();
                ui.label("LPORT *");
                ui.add(
                    TextEdit::singleline(&mut self.lport)
                        .hint_text("1-65535")
                        .desired_width(100.0),
                );
                ui.end_row();
            });
        if let Err(e) = nics {
            ui.colored_label(
                theme::NEON_RED,
                format!("Cannot list network interfaces: {e}"),
            );
        }
    }
}

/// Payload dropdown with a text filter, reading `AppState::payload_names` (which the engine
/// fetches once per connection when any picker asks).
#[derive(Default)]
pub struct PayloadPicker {
    pub filter: String,
    /// Chosen payload, type-prefixed; empty when none.
    pub selected: String,
    requested: Option<Instant>,
}

impl PayloadPicker {
    /// Asks for the list when it is missing; forgets the request while disconnected so the
    /// next connection asks again.
    fn sync(&mut self, cx: &TabCtx<'_>) {
        if !cx.state.is_connected() {
            self.requested = None;
        } else if self.requested.is_none() && cx.state.payload_names.is_empty() {
            self.requested = Some(Instant::now());
            cx.engine.send(Command::ListPayloads);
        }
    }

    pub fn show(&mut self, ui: &mut Ui, cx: &TabCtx<'_>, salt: &str) {
        self.sync(cx);
        let names = &cx.state.payload_names;
        ui.horizontal(|ui| {
            ui.add(
                TextEdit::singleline(&mut self.filter)
                    .hint_text("filter payloads")
                    .desired_width(180.0),
            );
            let shown = filter_modules(names, &self.filter);
            let mut picked = None;
            let label = if self.selected.is_empty() {
                "(choose a payload)"
            } else {
                self.selected.as_str()
            };
            ComboBox::from_id_salt((salt, "payload"))
                .width(380.0)
                .selected_text(label)
                .show_ui(ui, |ui| {
                    ScrollArea::vertical().max_height(300.0).show(ui, |ui| {
                        for p in &shown {
                            if ui.selectable_label(self.selected == *p, *p).clicked() {
                                picked = Some((*p).to_owned());
                            }
                        }
                    });
                });
            ui.label(
                RichText::new(format!("{} shown of {}", shown.len(), names.len()))
                    .small()
                    .color(theme::MUTED),
            );
            if let Some(p) = picked {
                self.selected = p;
            }
        });
        if names.is_empty() {
            let waiting = self.requested.is_some_and(|t| t.elapsed() < LOAD_PATIENCE);
            ui.horizontal(|ui| {
                if waiting {
                    ui.spinner();
                    ui.label(RichText::new("loading payload list...").color(theme::MUTED));
                } else {
                    ui.colored_label(theme::WARN, "Payload list not loaded (see errors).");
                    if ui.button("Retry").clicked() {
                        self.requested = None;
                    }
                }
            });
        }
    }
}

/// Spots a new error of one context that arrived after `arm`.
pub struct ErrWatch {
    ctx: &'static str,
    count: usize,
    last: Option<UserError>,
}

impl ErrWatch {
    pub fn arm(ctx: &'static str, state: &AppState) -> Self {
        let (count, last) = Self::snapshot(ctx, state);
        Self {
            ctx,
            count,
            last: last.cloned(),
        }
    }

    fn snapshot<'a>(ctx: &str, state: &'a AppState) -> (usize, Option<&'a UserError>) {
        let mut mine = state.toasts.iter().filter(|e| e.context == ctx);
        (mine.clone().count(), mine.next_back())
    }

    pub fn error<'a>(&self, state: &'a AppState) -> Option<&'a UserError> {
        let (count, last) = Self::snapshot(self.ctx, state);
        if count == self.count && last == self.last.as_ref() {
            None
        } else {
            last
        }
    }
}

#[derive(Default)]
pub struct ListenerUi {
    pub picker: PayloadPicker,
    pub endpoint: Endpoint,
    /// Extra module options as (name, value); rows with an empty name or value are ignored.
    pub extra: Vec<(String, String)>,
    watch: Option<ErrWatch>,
    baseline: Option<ListenerStatus>,
}

impl ListenerUi {
    /// What Start would send, or why it cannot be sent yet.
    pub fn spec(&self) -> Result<ListenerSpec, String> {
        if self.picker.selected.is_empty() {
            return Err("choose a payload".into());
        }
        let (lhost, lport) = self.endpoint.validate()?;
        let options: BTreeMap<String, String> = self
            .extra
            .iter()
            .map(|(k, v)| (k.trim(), v.trim()))
            .filter(|(k, v)| !k.is_empty() && !v.is_empty())
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        Ok(ListenerSpec {
            payload: self.picker.selected.clone(),
            lhost,
            lport,
            options,
        })
    }
}

pub fn show(ui: &mut Ui, cx: &mut TabCtx<'_>, s: &mut ListenerUi) {
    ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.heading("Listener");
            ui.label(
                RichText::new(format!("Starts {HANDLER} as a background job.")).color(theme::MUTED),
            );
            ui.add_space(6.0);
            ui.label(RichText::new("Payload").strong());
            s.picker.show(ui, cx, "listener");
            ui.add_space(6.0);
            s.endpoint.show(ui, "listener");
            ui.add_space(6.0);
            extra_rows(ui, &mut s.extra);
            ui.separator();
            start_row(ui, cx, s);
        });
}

fn extra_rows(ui: &mut Ui, extra: &mut Vec<(String, String)>) {
    ui.label(RichText::new("Extra options").strong());
    let mut remove = None;
    for (i, (k, v)) in extra.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.add(
                TextEdit::singleline(k)
                    .hint_text("OPTION")
                    .desired_width(160.0),
            );
            ui.add(
                TextEdit::singleline(v)
                    .hint_text("value")
                    .desired_width(220.0),
            );
            if ui.small_button("remove").clicked() {
                remove = Some(i);
            }
        });
    }
    if let Some(i) = remove {
        extra.remove(i);
    }
    if ui.button("+ option").clicked() {
        extra.push((String::new(), String::new()));
    }
}

fn start_row(ui: &mut Ui, cx: &mut TabCtx<'_>, s: &mut ListenerUi) {
    let spec = s.spec();
    ui.horizontal(|ui| {
        let ready = spec.is_ok();
        if ui
            .add_enabled(ready, egui::Button::new("Start listener"))
            .clicked()
            && let Ok(spec) = &spec
        {
            s.watch = Some(ErrWatch::arm(CTX, cx.state));
            s.baseline = cx.state.listener_status.clone();
            cx.engine.send(Command::StartListener(spec.clone()));
        }
        if let Err(why) = &spec {
            ui.colored_label(theme::WARN, why);
        }
    });
    let Some(watch) = &s.watch else { return };
    if let Some(e) = watch.error(cx.state) {
        ui.colored_label(theme::NEON_RED, e.to_string());
        return;
    }
    let st = cx.state;
    match &st.listener_status {
        Some(l) if st.listener_status != s.baseline => {
            ui.colored_label(theme::NEON_GREEN, started_text(l));
        }
        _ => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(RichText::new("starting listener...").color(theme::MUTED));
            });
        }
    }
}

/// `listener started (job 7, uuid u-1)`.
pub fn started_text(l: &ListenerStatus) -> String {
    let job = l
        .job_id
        .map_or_else(|| "no job".to_owned(), |j| format!("job {j}"));
    format!("listener started ({job}, uuid {})", l.uuid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lhost_rules_match_engine() {
        for ok in ["10.0.0.1", "fe80::1", "my-host.lan", " 1.2.3.4 "] {
            assert!(valid_lhost(ok), "{ok}");
        }
        for bad in ["", "  ", "a b", "1.2.3.4;ls", "h/x", "\u{3b1}"] {
            assert!(!valid_lhost(bad), "{bad}");
        }
    }

    #[test]
    fn lport_rules() {
        assert_eq!(parse_lport(" 4444 "), Some(4444));
        assert_eq!(parse_lport("65535"), Some(65535));
        for bad in ["", "0", "65536", "-1", "80a"] {
            assert_eq!(parse_lport(bad), None, "{bad}");
        }
    }

    #[test]
    fn spec_needs_payload_host_and_port() {
        let mut s = ListenerUi::default();
        assert!(s.spec().is_err());
        s.picker.selected = "payload/x/y".into();
        s.endpoint.lhost = "10.0.0.1".into();
        assert!(s.spec().is_err(), "LPORT has no default");
        s.endpoint.lport = "4444".into();
        s.extra = vec![("A".into(), " 1 ".into()), (String::new(), "x".into())];
        let spec = s.spec().unwrap();
        assert_eq!(spec.lport, 4444);
        assert_eq!(spec.options.len(), 1);
        assert_eq!(spec.options["A"], "1");
    }
}

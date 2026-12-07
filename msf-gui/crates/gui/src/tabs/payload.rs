//! Payload tab: asks msfrpcd to generate a payload file and saves the returned bytes where
//! the user chooses. Nothing is ever executed.

use super::TabCtx;
use super::listener::{Endpoint, ErrWatch, PayloadPicker};
use crate::theme;
use egui::{ComboBox, RichText, TextEdit, Ui};
use msf_core::protocol::{Command, PayloadGenSpec};
use std::collections::BTreeMap;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::Duration;

const CTX: &str = "Generate payload";
const FORMATS: [&str; 15] = [
    "exe", "elf", "raw", "dll", "msi", "psh", "py", "vba", "war", "jar", "asp", "aspx", "macho",
    "c", "hex",
];

type SaveResult = Result<String, String>;

pub struct PayloadUi {
    pub picker: PayloadPicker,
    pub endpoint: Endpoint,
    pub format: String,
    /// Optional encoder module name; blank = none.
    pub encoder: String,
    watch: Option<ErrWatch>,
    saving: Option<Receiver<SaveResult>>,
    save_msg: Option<SaveResult>,
}

impl Default for PayloadUi {
    fn default() -> Self {
        Self {
            picker: PayloadPicker::default(),
            endpoint: Endpoint::default(),
            format: "exe".into(),
            encoder: String::new(),
            watch: None,
            saving: None,
            save_msg: None,
        }
    }
}

impl PayloadUi {
    /// What Generate would send, or why it cannot be sent yet.
    pub fn spec(&self) -> Result<PayloadGenSpec, String> {
        if self.picker.selected.is_empty() {
            return Err("choose a payload".into());
        }
        let (lhost, lport) = self.endpoint.validate()?;
        let enc = self.encoder.trim();
        Ok(PayloadGenSpec {
            payload: self.picker.selected.clone(),
            lhost,
            lport,
            format: self.format.clone(),
            encoder: (!enc.is_empty()).then(|| enc.to_owned()),
            options: BTreeMap::new(),
        })
    }
}

/// `windows/meterpreter/reverse_tcp` + `exe` -> `meterpreter_reverse_tcp.exe`.
pub fn default_file_name(payload: &str, format: &str) -> String {
    let bare = payload.strip_prefix("payload/").unwrap_or(payload);
    let parts: Vec<&str> = bare.split('/').filter(|p| !p.is_empty()).collect();
    let tail = parts[parts.len().saturating_sub(2)..].join("_");
    let stem = if tail.is_empty() { "payload" } else { &tail };
    let ext = if format == "raw" { "bin" } else { format };
    format!("{stem}.{ext}")
}

/// Opens the native save dialog and writes `bytes` on a helper thread, so the UI never blocks.
fn start_save(
    ctx: &egui::Context,
    bytes: Vec<u8>,
    name: String,
) -> Result<Receiver<SaveResult>, String> {
    let (tx, rx) = mpsc::channel();
    let ctx = ctx.clone();
    std::thread::Builder::new()
        .name("save-payload".into())
        .spawn(move || {
            let r = match rfd::FileDialog::new().set_file_name(name).save_file() {
                None => Ok("save cancelled".to_owned()),
                Some(path) => std::fs::write(&path, &bytes)
                    .map(|()| format!("saved {} bytes to {}", bytes.len(), path.display()))
                    .map_err(|e| format!("cannot write {}: {e}", path.display())),
            };
            // The receiver is gone only when the tab was reset; nothing left to tell.
            let _ = tx.send(r);
            ctx.request_repaint();
        })
        .map_err(|e| format!("cannot open the save dialog: {e}"))?;
    Ok(rx)
}

pub fn show(ui: &mut Ui, cx: &mut TabCtx<'_>, s: &mut PayloadUi) {
    poll_save(ui, s);
    ui.heading("Payload");
    ui.label(
        RichText::new("Generates a payload file on the daemon and saves it locally.")
            .color(theme::MUTED),
    );
    ui.add_space(6.0);
    ui.label(RichText::new("Payload").strong());
    s.picker.show(ui, cx, "payload");
    ui.add_space(6.0);
    s.endpoint.show(ui, "payload");
    ui.horizontal(|ui| {
        ui.label("Format");
        ComboBox::from_id_salt("payload_format")
            .selected_text(s.format.as_str())
            .show_ui(ui, |ui| {
                for f in FORMATS {
                    ui.selectable_value(&mut s.format, f.to_owned(), f);
                }
            });
        ui.label("Encoder");
        ui.add(
            TextEdit::singleline(&mut s.encoder)
                .hint_text("optional, e.g. x86/shikata_ga_nai")
                .desired_width(240.0),
        );
    });
    ui.separator();
    generate_row(ui, cx, s);
    result_row(ui, cx, s);
}

fn generate_row(ui: &mut Ui, cx: &TabCtx<'_>, s: &mut PayloadUi) {
    let spec = s.spec();
    ui.horizontal(|ui| {
        if ui
            .add_enabled(spec.is_ok(), egui::Button::new("Generate"))
            .clicked()
            && let Ok(spec) = &spec
        {
            s.watch = Some(ErrWatch::arm(CTX, cx.state));
            cx.engine.send(Command::GeneratePayload(spec.clone()));
        }
        if let Err(why) = &spec {
            ui.colored_label(theme::WARN, why);
        }
    });
    if let Some(e) = s.watch.as_ref().and_then(|w| w.error(cx.state)) {
        ui.colored_label(theme::NEON_RED, e.to_string());
    }
}

fn result_row(ui: &mut Ui, cx: &TabCtx<'_>, s: &mut PayloadUi) {
    if let Some(g) = &cx.state.generated_payload {
        ui.horizontal(|ui| {
            ui.colored_label(
                theme::NEON_GREEN,
                format!("{}: {} bytes", g.payload, g.bytes.len()),
            );
            let idle = s.saving.is_none();
            if ui
                .add_enabled(idle, egui::Button::new("Save as..."))
                .clicked()
            {
                let name = default_file_name(&g.payload, &s.format);
                match start_save(ui.ctx(), g.bytes.clone(), name) {
                    Ok(rx) => {
                        s.saving = Some(rx);
                        s.save_msg = None;
                    }
                    Err(e) => s.save_msg = Some(Err(e)),
                }
            }
        });
    }
    if s.saving.is_some() {
        ui.label(RichText::new("waiting for the save dialog...").color(theme::MUTED));
    }
    match &s.save_msg {
        Some(Ok(m)) => ui.colored_label(theme::NEON_GREEN, m),
        Some(Err(e)) => ui.colored_label(theme::NEON_RED, e),
        None => ui.label(""),
    };
}

fn poll_save(ui: &Ui, s: &mut PayloadUi) {
    let polled = s.saving.as_ref().map(Receiver::try_recv);
    match polled {
        Some(Ok(r)) => {
            s.saving = None;
            s.save_msg = Some(r);
        }
        Some(Err(TryRecvError::Disconnected)) => {
            s.saving = None;
            s.save_msg = Some(Err("the save dialog closed unexpectedly".into()));
        }
        Some(Err(TryRecvError::Empty)) => {
            ui.ctx().request_repaint_after(Duration::from_millis(200))
        }
        None => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names() {
        assert_eq!(
            default_file_name("payload/windows/meterpreter/reverse_tcp", "exe"),
            "meterpreter_reverse_tcp.exe"
        );
        assert_eq!(default_file_name("cmd/x", "raw"), "cmd_x.bin");
        assert_eq!(default_file_name("", "elf"), "payload.elf");
    }

    #[test]
    fn spec_validation_and_encoder() {
        let mut s = PayloadUi::default();
        assert!(s.spec().is_err());
        s.picker.selected = "payload/a/b".into();
        s.endpoint.lhost = "10.0.0.1".into();
        s.endpoint.lport = "0".into();
        assert!(s.spec().is_err());
        s.endpoint.lport = "4444".into();
        assert_eq!(s.spec().unwrap().encoder, None);
        s.encoder = " x86/foo ".into();
        let spec = s.spec().unwrap();
        assert_eq!(spec.encoder.as_deref(), Some("x86/foo"));
        assert_eq!(spec.format, "exe");
    }
}

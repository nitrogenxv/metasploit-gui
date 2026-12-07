//! Sessions tab: session table plus a shell / Meterpreter I/O pane for the selected session.
//! Meterpreter sessions additionally get screenshot, download/upload, autoroute and a SOCKS
//! proxy starter. Every value that ends up on a meterpreter command line is validated first
//! so it cannot inject a second command.

use super::TabCtx;
use crate::theme;
use crate::widgets::{History, command_line, scrollback_view};
use egui::{Id, RichText, ScrollArea, Ui};
use msf_core::modules::ModuleType;
use msf_core::protocol::{Command, RunSpec};
use msf_core::state::Scrollback;
use msf_rpc::Session;
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

#[derive(Default)]
struct Pane {
    input: String,
    history: History,
    dl_remote: String,
    dl_local: String,
    up_local: String,
    up_remote: String,
    subnet: String,
    socks_port: String,
    extras_error: Option<String>,
}

/// Rejects anything that could start a second line on the wire (the engine appends `\n`
/// after every meterpreter write).
fn reject_control_chars(s: &str) -> Result<(), String> {
    if s.is_empty() {
        return Err("must not be empty".into());
    }
    if s.chars().any(|c| c.is_control()) {
        return Err("must not contain control characters".into());
    }
    Ok(())
}

/// Quotes an argument for a meterpreter command line only if it needs it (contains
/// whitespace or a quote), escaping backslashes and quotes.
fn quote_arg(s: &str) -> String {
    if s.chars().any(|c| c.is_whitespace() || c == '"') {
        let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        s.to_owned()
    }
}

/// Builds `download <remote> <local>`.
pub fn build_download_cmd(remote: &str, local: &str) -> Result<String, String> {
    reject_control_chars(remote).map_err(|e| format!("remote path {e}"))?;
    reject_control_chars(local).map_err(|e| format!("local path {e}"))?;
    Ok(format!(
        "download {} {}",
        quote_arg(remote),
        quote_arg(local)
    ))
}

/// Builds `upload <local> <remote>`.
pub fn build_upload_cmd(local: &str, remote: &str) -> Result<String, String> {
    reject_control_chars(local).map_err(|e| format!("local path {e}"))?;
    reject_control_chars(remote).map_err(|e| format!("remote path {e}"))?;
    Ok(format!("upload {} {}", quote_arg(local), quote_arg(remote)))
}

/// Validates an IPv4 CIDR subnet (e.g. `10.0.0.0/24`); a value that parses this way cannot
/// carry shell-dangerous characters.
pub fn validate_subnet(subnet: &str) -> Result<(), String> {
    reject_control_chars(subnet)?;
    let (addr, mask) = subnet
        .split_once('/')
        .ok_or_else(|| "expected <address>/<mask>, e.g. 10.0.0.0/24".to_string())?;
    addr.parse::<Ipv4Addr>()
        .map_err(|_| "invalid IPv4 address".to_string())?;
    let mask: u8 = mask.parse().map_err(|_| "invalid mask".to_string())?;
    if mask > 32 {
        return Err("mask must be 0-32".into());
    }
    Ok(())
}

/// Builds `run autoroute -s <subnet>`.
pub fn build_autoroute_cmd(subnet: &str) -> Result<String, String> {
    validate_subnet(subnet)?;
    Ok(format!("run autoroute -s {subnet}"))
}

/// Validates a TCP port field (1-65535, no leading/trailing junk).
pub fn validate_port(s: &str) -> Result<u16, String> {
    reject_control_chars(s)?;
    let port: u16 = s.trim().parse().map_err(|_| "invalid port".to_string())?;
    if port == 0 {
        return Err("port must be 1-65535".into());
    }
    Ok(port)
}

/// Builds the `auxiliary/server/socks_proxy` run spec for the given local port.
pub fn build_socks_spec(port: &str) -> Result<RunSpec, String> {
    let port = validate_port(port)?;
    let mut options = BTreeMap::new();
    options.insert("SRVPORT".to_string(), port.to_string());
    Ok(RunSpec {
        kind: ModuleType::Auxiliary,
        name: "server/socks_proxy".to_string(),
        options,
        payload: None,
    })
}

#[derive(Default)]
pub struct SessionsUi {
    selected: Option<u32>,
    panes: BTreeMap<u32, Pane>,
    /// Sessions whose engine reader we started (at most the selected one).
    opened: BTreeSet<u32>,
}

/// Commands that make the engine's readers match the pane: only the selected session that
/// still exists is open; anything else previously opened (deselected, closed, gone) is closed.
fn reader_commands(
    opened: &mut BTreeSet<u32>,
    selected: Option<u32>,
    sessions: &[Session],
) -> Vec<Command> {
    let wanted = selected.filter(|id| sessions.iter().any(|x| x.id == *id));
    let mut cmds: Vec<Command> = opened
        .iter()
        .filter(|id| Some(**id) != wanted)
        .map(|&id| Command::SessionClose { id })
        .collect();
    opened.retain(|id| Some(*id) == wanted);
    if let Some(id) = wanted
        && opened.insert(id)
    {
        cmds.push(Command::SessionOpen { id });
    }
    cmds
}

/// Meterpreter sessions take Meterpreter commands; everything else is a plain shell.
pub fn is_meterpreter(s: &Session) -> bool {
    s.kind.eq_ignore_ascii_case("meterpreter")
}

/// Meterpreter-only post-exploitation shortcuts: screenshot, download/upload, autoroute,
/// SOCKS proxy. Every field is validated before anything is sent; failures show inline
/// instead of going to the session.
fn meterpreter_extras(ui: &mut Ui, cx: &mut TabCtx<'_>, id: u32, pane: &mut Pane) {
    ui.group(|ui| {
        ui.horizontal(|ui| {
            if ui.button("Screenshot").clicked() {
                cx.engine.send(Command::SessionMeterpreter {
                    id,
                    cmd: "screenshot".to_string(),
                });
            }
            ui.separator();
            ui.label("Download");
            ui.add(
                egui::TextEdit::singleline(&mut pane.dl_remote)
                    .hint_text("remote path")
                    .desired_width(140.0),
            );
            ui.add(
                egui::TextEdit::singleline(&mut pane.dl_local)
                    .hint_text("local path")
                    .desired_width(140.0),
            );
            if ui.button("Go").clicked() {
                match build_download_cmd(&pane.dl_remote, &pane.dl_local) {
                    Ok(cmd) => {
                        pane.extras_error = None;
                        cx.engine.send(Command::SessionMeterpreter { id, cmd });
                    }
                    Err(e) => pane.extras_error = Some(format!("Download: {e}")),
                }
            }
        });
        ui.horizontal(|ui| {
            ui.label("Upload");
            ui.add(
                egui::TextEdit::singleline(&mut pane.up_local)
                    .hint_text("local path")
                    .desired_width(140.0),
            );
            ui.add(
                egui::TextEdit::singleline(&mut pane.up_remote)
                    .hint_text("remote path")
                    .desired_width(140.0),
            );
            if ui.button("Go").clicked() {
                match build_upload_cmd(&pane.up_local, &pane.up_remote) {
                    Ok(cmd) => {
                        pane.extras_error = None;
                        cx.engine.send(Command::SessionMeterpreter { id, cmd });
                    }
                    Err(e) => pane.extras_error = Some(format!("Upload: {e}")),
                }
            }
        });
        ui.horizontal(|ui| {
            ui.label("Autoroute");
            ui.add(
                egui::TextEdit::singleline(&mut pane.subnet)
                    .hint_text("subnet, e.g. 10.0.0.0/24")
                    .desired_width(160.0),
            );
            if ui.button("Go").clicked() {
                match build_autoroute_cmd(&pane.subnet) {
                    Ok(cmd) => {
                        pane.extras_error = None;
                        cx.engine.send(Command::SessionMeterpreter { id, cmd });
                    }
                    Err(e) => pane.extras_error = Some(format!("Autoroute: {e}")),
                }
            }
            ui.separator();
            ui.label("SOCKS proxy port");
            ui.add(
                egui::TextEdit::singleline(&mut pane.socks_port)
                    .hint_text("e.g. 1080")
                    .desired_width(70.0),
            );
            if ui.button("Start").clicked() {
                match build_socks_spec(&pane.socks_port) {
                    Ok(spec) => {
                        pane.extras_error = None;
                        cx.engine.send(Command::RunModule(spec));
                    }
                    Err(e) => pane.extras_error = Some(format!("SOCKS: {e}")),
                }
            }
        });
        if let Some(err) = &pane.extras_error {
            ui.label(RichText::new(err).color(theme::NEON_RED));
        } else if let Some(last) = &cx.state.last_run {
            ui.label(
                RichText::new(format!("Last run: {} (job {:?})", last.name, last.job_id))
                    .color(theme::MUTED),
            );
        }
    });
}

pub fn show(ui: &mut Ui, cx: &mut TabCtx<'_>, s: &mut SessionsUi) {
    let sessions = &cx.state.sessions;
    if s.selected
        .is_some_and(|id| !sessions.iter().any(|x| x.id == id))
    {
        s.selected = None;
    }
    s.panes.retain(|id, _| sessions.iter().any(|x| x.id == *id));
    for cmd in reader_commands(&mut s.opened, s.selected, sessions) {
        cx.engine.send(cmd);
    }

    egui::Panel::top("sessions_table")
        .resizable(true)
        .default_size(170.0)
        .show(ui, |ui| {
            if sessions.is_empty() {
                ui.label(RichText::new("No sessions.").color(theme::MUTED));
                return;
            }
            ScrollArea::both()
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    egui::Grid::new("sessions_grid")
                        .striped(true)
                        .num_columns(6)
                        .show(ui, |ui| {
                            for h in ["ID", "Type", "Target", "Via exploit", "Via payload", "Info"]
                            {
                                ui.label(RichText::new(h).strong());
                            }
                            ui.end_row();
                            for x in sessions {
                                let on = s.selected == Some(x.id);
                                if ui.selectable_label(on, x.id.to_string()).clicked() {
                                    s.selected = Some(x.id);
                                }
                                ui.label(&x.kind);
                                ui.label(if x.target_host.is_empty() {
                                    &x.tunnel_peer
                                } else {
                                    &x.target_host
                                });
                                ui.label(&x.via_exploit);
                                ui.label(&x.via_payload);
                                ui.label(&x.info);
                                ui.end_row();
                            }
                        });
                });
        });

    let Some(sess) = s
        .selected
        .and_then(|id| sessions.iter().find(|x| x.id == id))
    else {
        ui.label(RichText::new("Select a session to open it.").color(theme::MUTED));
        return;
    };
    let id = sess.id;
    let meterpreter = is_meterpreter(sess);
    ui.horizontal(|ui| {
        ui.label(RichText::new(format!("Session {id} ({})", sess.kind)).strong());
        if ui.button("Stop session").clicked() {
            cx.engine.send(Command::SessionStop { id });
        }
        if ui.button("Close").clicked() {
            s.selected = None;
        }
    });
    let pane = s.panes.entry(id).or_default();
    if meterpreter {
        meterpreter_extras(ui, cx, id, pane);
    }
    egui::Panel::bottom(("session_input_panel", id))
        .show_separator_line(false)
        .show(ui, |ui| {
            ui.add_space(4.0);
            let hint = if meterpreter {
                "meterpreter command, Enter to send"
            } else {
                "shell command, Enter to send"
            };
            if let Some(line) = command_line(
                ui,
                Id::unique(("session_input", id)),
                &mut pane.input,
                &mut pane.history,
                hint,
            ) {
                cx.engine.send(if meterpreter {
                    Command::SessionMeterpreter { id, cmd: line }
                } else {
                    Command::SessionWrite { id, data: line }
                });
            }
        });
    egui::CentralPanel::default().show(ui, |ui| {
        let empty = Scrollback::new();
        let out = cx.state.session_output.get(&id).unwrap_or(&empty);
        scrollback_view(ui, ("session_scroll", id), out);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meterpreter_detection() {
        let mut s = Session::default();
        assert!(!is_meterpreter(&s));
        s.kind = "meterpreter".into();
        assert!(is_meterpreter(&s));
        s.kind = "shell".into();
        assert!(!is_meterpreter(&s));
    }

    fn sess(id: u32) -> Session {
        Session {
            id,
            ..Session::default()
        }
    }

    #[test]
    fn reader_opens_selected_once_and_closes_on_switch_close_or_vanish() {
        let list = [sess(1), sess(2)];
        let mut opened = BTreeSet::new();
        assert!(reader_commands(&mut opened, None, &list).is_empty());
        let c = reader_commands(&mut opened, Some(1), &list);
        assert!(matches!(c[..], [Command::SessionOpen { id: 1 }]));
        assert!(reader_commands(&mut opened, Some(1), &list).is_empty());
        let c = reader_commands(&mut opened, Some(2), &list);
        assert!(matches!(
            c[..],
            [
                Command::SessionClose { id: 1 },
                Command::SessionOpen { id: 2 }
            ]
        ));
        let c = reader_commands(&mut opened, None, &list);
        assert!(matches!(c[..], [Command::SessionClose { id: 2 }]));
        reader_commands(&mut opened, Some(1), &list);
        let c = reader_commands(&mut opened, Some(1), &[sess(2)]);
        assert!(matches!(c[..], [Command::SessionClose { id: 1 }]));
        assert!(opened.is_empty());
    }

    #[test]
    fn download_builds_plain_paths() {
        assert_eq!(
            build_download_cmd("/tmp/x", "C:/loot/x").unwrap(),
            "download /tmp/x C:/loot/x"
        );
    }

    #[test]
    fn download_quotes_paths_with_spaces() {
        assert_eq!(
            build_download_cmd("/tmp/a b", "C:/loot/c d").unwrap(),
            "download \"/tmp/a b\" \"C:/loot/c d\""
        );
    }

    #[test]
    fn upload_builds_in_local_remote_order() {
        assert_eq!(
            build_upload_cmd("local.txt", "/tmp/remote.txt").unwrap(),
            "upload local.txt /tmp/remote.txt"
        );
    }

    #[test]
    fn quoting_escapes_embedded_quotes_and_backslashes() {
        assert_eq!(quote_arg(r#"a\b"c"#), r#""a\\b\"c""#);
        assert_eq!(quote_arg("plain"), "plain");
    }

    #[test]
    fn path_rejects_newline_injection() {
        let err = build_download_cmd("/tmp/x\ndestroy", "/tmp/y").unwrap_err();
        assert!(err.contains("control"), "{err}");
    }

    #[test]
    fn path_rejects_empty() {
        assert!(build_download_cmd("", "/tmp/y").is_err());
        assert!(build_upload_cmd("/tmp/x", "").is_err());
    }

    #[test]
    fn autoroute_builds_from_valid_cidr() {
        assert_eq!(
            build_autoroute_cmd("10.0.0.0/24").unwrap(),
            "run autoroute -s 10.0.0.0/24"
        );
    }

    #[test]
    fn autoroute_rejects_non_ipv4() {
        assert!(build_autoroute_cmd("not-an-ip/24").is_err());
        assert!(build_autoroute_cmd("10.0.0.0").is_err());
        assert!(build_autoroute_cmd("10.0.0.0/99").is_err());
    }

    #[test]
    fn autoroute_rejects_shell_injection_attempt() {
        let err = build_autoroute_cmd("10.0.0.0/24; rm -rf /").unwrap_err();
        assert!(err.contains("mask"), "{err}");
    }

    #[test]
    fn autoroute_rejects_control_chars() {
        assert!(build_autoroute_cmd("10.0.0.0/24\n evil").is_err());
    }

    #[test]
    fn port_accepts_valid_range() {
        assert_eq!(validate_port("1").unwrap(), 1);
        assert_eq!(validate_port("65535").unwrap(), 65535);
        assert_eq!(validate_port(" 1080 ").unwrap(), 1080);
    }

    #[test]
    fn port_rejects_zero_and_out_of_range_and_junk() {
        assert!(validate_port("0").is_err());
        assert!(validate_port("65536").is_err());
        assert!(validate_port("abc").is_err());
        assert!(validate_port("80\n").is_err());
        assert!(validate_port("").is_err());
    }

    #[test]
    fn socks_spec_has_no_hardcoded_port() {
        let spec = build_socks_spec("4455").unwrap();
        assert_eq!(spec.kind, ModuleType::Auxiliary);
        assert_eq!(spec.name, "server/socks_proxy");
        assert_eq!(
            spec.options.get("SRVPORT").map(String::as_str),
            Some("4455")
        );
        assert!(spec.payload.is_none());
    }

    #[test]
    fn socks_spec_rejects_bad_port() {
        assert!(build_socks_spec("notaport").is_err());
    }
}

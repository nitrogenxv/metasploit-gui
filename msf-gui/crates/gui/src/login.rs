//! Login screen: connection form, TLS mode (verify / TOFU pin / insecure), password sources,
//! remote-host warning, cancelable async connect, neon animation.

use crate::config::{Settings, TlsMode, is_loopback, pin_key};
use crate::theme;
use crate::widgets::neon;
use egui::text_edit::TextEditState;
use egui::{Align2, Color32, Frame, Id, Key, RichText, ScrollArea, Sense, TextEdit, Ui, Vec2};
use msf_core::engine::EngineHandle;
use msf_core::protocol::{Command, ConnectParams, TlsPolicy};
use msf_core::state::{AppState, ConnStatus};
use msf_rpc::{fetch_server_fingerprint, format_fingerprint};
use secrecy::{ExposeSecret, SecretString};
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use tokio::runtime::Handle;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

const KEYRING_SERVICE: &str = "msf-gui";
const ENV_PASSWORD: &str = "MSF_RPC_PASSWORD";

// ---------------------------------------------------------------- pure helpers

/// Result of comparing a stored pin with the certificate the server presents now.
#[derive(Debug, PartialEq, Eq)]
pub enum PinCheck {
    /// Nothing stored for this host:port: ask the user.
    FirstUse,
    Match,
    Mismatch {
        expected: String,
        seen: String,
    },
}

pub fn check_pin(stored: Option<[u8; 32]>, seen: &[u8; 32]) -> PinCheck {
    match stored {
        None => PinCheck::FirstUse,
        Some(p) if p == *seen => PinCheck::Match,
        Some(p) => PinCheck::Mismatch {
            expected: format_fingerprint(&p),
            seen: format_fingerprint(seen),
        },
    }
}

pub fn mismatch_message(host: &str, port: u16, expected: &str, seen: &str) -> String {
    format!(
        "Pinned certificate mismatch for {host}:{port}. The server now presents a different \
         certificate (possible man-in-the-middle, or the certificate was regenerated).\n\
         Pinned: {expected}\nSeen:   {seen}\n\
         Not connecting. If you trust the change, remove the pin for this host from the config file."
    )
}

pub fn parse_port(s: &str) -> Result<u16, String> {
    match s.trim().parse::<u16>() {
        Ok(p) if p > 0 => Ok(p),
        _ => Err(format!(
            "port must be a number from 1 to 65535, got {:?}",
            s.trim()
        )),
    }
}

/// Keyring account name for a connection target.
pub fn keyring_account(user: &str, host: &str, port: u16) -> String {
    format!("{}@{}", user.trim(), pin_key(host, port))
}

fn keyring_entry(account: &str) -> Result<keyring::Entry, String> {
    keyring::Entry::new(KEYRING_SERVICE, account).map_err(|e| e.to_string())
}

fn keyring_get(account: &str) -> Result<Option<SecretString>, String> {
    match keyring_entry(account)?.get_password() {
        Ok(p) => Ok(Some(SecretString::from(p))),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

fn keyring_set(account: &str, pw: &SecretString) -> Result<(), String> {
    keyring_entry(account)?
        .set_password(pw.expose_secret())
        .map_err(|e| e.to_string())
}

fn keyring_delete(account: &str) -> Result<(), String> {
    match keyring_entry(account)?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

/// What the user confirmed in the remote-host banner. Any change to the target or to SSL
/// invalidates the confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteOk {
    host: String,
    port: String,
    use_ssl: bool,
}

impl RemoteOk {
    pub fn new(host: &str, port: &str, use_ssl: bool) -> Self {
        Self {
            host: host.trim().to_owned(),
            port: port.trim().to_owned(),
            use_ssl,
        }
    }
}

/// Whether credentials may be sent: loopback always, otherwise only if `ok` was given for
/// exactly this host, port and SSL setting.
pub fn remote_allowed(ok: Option<&RemoteOk>, host: &str, port: &str, use_ssl: bool) -> bool {
    is_loopback(host) || ok == Some(&RemoteOk::new(host, port, use_ssl))
}

/// Warning shown above the confirmation checkbox for a non-loopback host.
pub fn remote_warning(host: &str, use_ssl: bool) -> String {
    let base = format!(
        "WARNING: {host} is not this machine. Your username and password will be sent to a remote host"
    );
    if use_ssl {
        format!("{base}.")
    } else {
        format!(
            "{base} over plain HTTP (SSL is off): they travel unencrypted and anyone on the network path can read them."
        )
    }
}

/// Help text for the TLS mode selector: what each mode really checks.
pub fn tls_help(mode: TlsMode) -> &'static str {
    match mode {
        TlsMode::Verify => {
            "Verify: normal validation of the server certificate against the public CA roots, \
             including host name and expiry. msfrpcd's default self-signed certificate fails \
             this; use Pin for it."
        }
        TlsMode::Pin => {
            "Pin certificate: the server's leaf certificate must have the SHA-256 fingerprint \
             you accepted on first use, and the server must prove it holds the matching key \
             (signature is verified). Host name, expiry and the CA chain are NOT checked."
        }
        TlsMode::Insecure => {
            "Insecure: any certificate is accepted without any check. Anyone on the network \
             path can impersonate the server and read your password. Lab use only."
        }
    }
}

/// Host as accepted by the TLS layer: without IPv6 brackets.
fn bare_host(h: &str) -> &str {
    h.trim().trim_start_matches('[').trim_end_matches(']')
}

// ---------------------------------------------------------------- state

/// A connect request waiting for the TLS decision.
struct Pending {
    params: ConnectParams,
    account: String,
    remember: bool,
    /// The keyring entry existed on purpose before and the user turned the checkbox off.
    forget: bool,
}

struct Fetch {
    rx: Receiver<Result<[u8; 32], String>>,
    task: JoinHandle<()>,
    pending: Pending,
}

enum Phase {
    Idle,
    /// Reading the server certificate fingerprint off the UI thread.
    Fetching(Fetch),
    /// Waiting for the user to accept a new fingerprint.
    Confirm([u8; 32], Pending),
}

/// Stable id of the password `TextEdit`, so its egui state can be found and scrubbed.
pub fn password_edit_id() -> Id {
    Id::unique("login_password")
}

/// Drops the undo history of the password field. egui's `TextEdit` copies the field text
/// (plaintext, even with `.password(true)`) into its undoer every frame and offers no switch
/// to turn that off, so the history is emptied right after the widget ran: undo is effectively
/// disabled for this field. Limits: the copy still exists inside the frame that drew the
/// field, and copies made by the OS (IME, clipboard managers, accessibility tree, swap) or by
/// egui's per-frame text layout are outside our control; `Zeroizing` covers only our buffer.
pub fn scrub_password_edit(ctx: &egui::Context) {
    let id = password_edit_id();
    if let Some(mut st) = TextEditState::load(ctx, id) {
        st.clear_undoer();
        st.store(ctx, id);
    }
}

pub struct LoginState {
    pub host: String,
    pub port: String,
    pub user: String,
    /// Form buffer; wiped when moved into a connect request and on drop.
    pub password: Zeroizing<String>,
    pub use_ssl: bool,
    pub tls_mode: TlsMode,
    pub remember: bool,
    /// What the user ticked "send credentials to a remote host" for.
    pub remote_ok_for: Option<RemoteOk>,
    pub error: Option<String>,
    env_password: Option<SecretString>,
    phase: Phase,
    /// Credentials of the connect attempt in flight, to store in the keyring on success.
    in_flight: Option<Pending>,
}

impl LoginState {
    pub fn new(settings: &Settings, env_password: Option<String>) -> Self {
        let c = &settings.config;
        let env_password = env_password.map(SecretString::from);
        Self {
            host: c.host.clone(),
            port: c.port.to_string(),
            user: c.user.clone(),
            password: Zeroizing::new(
                env_password
                    .as_ref()
                    .map_or_else(String::new, |p| p.expose_secret().to_owned()),
            ),
            use_ssl: c.use_ssl,
            tls_mode: c.tls_mode,
            remember: c.remember_in_keyring,
            remote_ok_for: None,
            error: None,
            env_password,
            phase: Phase::Idle,
            in_flight: None,
        }
    }

    /// Reads `MSF_RPC_PASSWORD` (empty counts as unset).
    pub fn env_password() -> Option<String> {
        std::env::var(ENV_PASSWORD).ok().filter(|p| !p.is_empty())
    }

    pub fn remote_confirmed(&self) -> bool {
        remote_allowed(
            self.remote_ok_for.as_ref(),
            &self.host,
            &self.port,
            self.use_ssl,
        )
    }

    pub fn busy(&self, state: &AppState) -> bool {
        !matches!(self.phase, Phase::Idle) || state.conn == ConnStatus::Connecting
    }

    /// Validates the form and starts connecting (possibly after a fingerprint fetch).
    pub fn start(
        &mut self,
        settings: &mut Settings,
        state: &mut AppState,
        engine: &EngineHandle,
        rt: &Handle,
        ctx: &egui::Context,
    ) {
        self.error = None;
        if self.busy(state) {
            return;
        }
        let pending = match self.build_pending(settings) {
            Ok(p) => p,
            Err(e) => {
                self.error = Some(e);
                return;
            }
        };
        // The password now lives in `pending`; forget everything egui kept for the field.
        TextEditState::default().store(ctx, password_edit_id());
        let (host, port) = (pending.params.host.clone(), pending.params.port);
        // Remember the (non-secret) form values even if the connect fails.
        let c = &mut settings.config;
        c.host = host.clone();
        c.port = port;
        c.user = pending.params.user.clone();
        c.use_ssl = self.use_ssl;
        c.tls_mode = self.tls_mode;
        c.remember_in_keyring = self.remember;
        if let Err(e) = settings.save() {
            self.error = Some(e.to_string());
        }
        if self.use_ssl && self.tls_mode == TlsMode::Pin {
            let (tx, rx) = channel();
            let ctx = ctx.clone();
            let bare = bare_host(&host).to_owned();
            let task = rt.spawn(async move {
                let r = fetch_server_fingerprint(&bare, port)
                    .await
                    .map_err(|e| e.to_string());
                // The receiver is gone only after Cancel; nobody is waiting for the answer.
                let _ = tx.send(r);
                ctx.request_repaint();
            });
            self.phase = Phase::Fetching(Fetch { rx, task, pending });
        } else {
            let tls = if self.use_ssl && self.tls_mode == TlsMode::Insecure {
                TlsPolicy::InsecureAcceptAny
            } else {
                TlsPolicy::Verify
            };
            self.send_connect(pending, tls, state, engine);
        }
    }

    fn build_pending(&mut self, settings: &Settings) -> Result<Pending, String> {
        let host = self.host.trim().to_owned();
        if host.is_empty() {
            return Err("host is empty".into());
        }
        let port = parse_port(&self.port)?;
        if !self.remote_confirmed() {
            return Err(format!(
                "tick the box to confirm sending credentials to remote host {host}"
            ));
        }
        let user = self.user.trim().to_owned();
        let account = keyring_account(&user, &host, port);
        // The typed password moves into the SecretString; the form buffer is left empty.
        let password = if self.password.is_empty() {
            if !self.remember {
                return Err("password is empty".into());
            }
            keyring_get(&account)
                .map_err(|e| format!("OS keyring: {e}"))?
                .ok_or_else(|| "password is empty and the OS keyring has none stored".to_owned())?
        } else {
            SecretString::from(std::mem::take(&mut *self.password))
        };
        Ok(Pending {
            params: ConnectParams {
                host,
                port,
                user,
                password,
                tls: TlsPolicy::Verify,
                use_ssl: self.use_ssl,
            },
            account,
            remember: self.remember,
            forget: !self.remember && settings.config.remember_in_keyring,
        })
    }

    fn send_connect(
        &mut self,
        mut pending: Pending,
        tls: TlsPolicy,
        state: &mut AppState,
        engine: &EngineHandle,
    ) {
        pending.params.tls = tls;
        state.mark_connecting();
        engine.send(Command::Connect(pending.params.clone()));
        self.phase = Phase::Idle;
        self.in_flight = Some(pending);
    }

    pub fn cancel(&mut self, state: &mut AppState, engine: &EngineHandle) {
        if let Phase::Fetching(f) = std::mem::replace(&mut self.phase, Phase::Idle) {
            f.task.abort();
        }
        self.in_flight = None;
        self.restore_env_password();
        if state.conn == ConnStatus::Connecting {
            engine.send(Command::CancelConnect);
        }
    }

    /// Collects the fingerprint fetch result. Call every frame.
    pub fn poll(&mut self, settings: &Settings, state: &mut AppState, engine: &EngineHandle) {
        let Phase::Fetching(f) = &self.phase else {
            return;
        };
        let got = match f.rx.try_recv() {
            Ok(r) => r,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err("fingerprint task ended unexpectedly".into()),
        };
        let Phase::Fetching(f) = std::mem::replace(&mut self.phase, Phase::Idle) else {
            return;
        };
        let pending = f.pending;
        match got {
            Err(e) => {
                self.error = Some(format!("Cannot read the server certificate: {e}"));
                self.restore_env_password();
            }
            Ok(fp) => {
                let (host, port) = (pending.params.host.clone(), pending.params.port);
                match check_pin(settings.config.pin(&host, port), &fp) {
                    PinCheck::Match => {
                        self.send_connect(pending, TlsPolicy::PinnedSha256(fp), state, engine)
                    }
                    PinCheck::FirstUse => self.phase = Phase::Confirm(fp, pending),
                    PinCheck::Mismatch { expected, seen } => {
                        self.error = Some(mismatch_message(&host, port, &expected, &seen));
                        self.restore_env_password();
                    }
                }
            }
        }
    }

    /// Call when the engine reported `Connected`. Returns errors to show (keyring failures).
    pub fn on_connected(&mut self) -> Vec<String> {
        let mut errs = Vec::new();
        if let Some(p) = self.in_flight.take() {
            if p.remember {
                if let Err(e) = keyring_set(&p.account, &p.params.password) {
                    errs.push(format!(
                        "Could not store the password in the OS keyring: {e}"
                    ));
                }
            } else if p.forget
                && let Err(e) = keyring_delete(&p.account)
            {
                errs.push(format!(
                    "Could not remove the password from the OS keyring: {e}"
                ));
            }
        }
        self.restore_env_password();
        errs
    }

    /// Refills the form buffer from `MSF_RPC_PASSWORD` (or empties it) after the typed
    /// password was handed over.
    fn restore_env_password(&mut self) {
        self.password = Zeroizing::new(
            self.env_password
                .as_ref()
                .map_or_else(String::new, |p| p.expose_secret().to_owned()),
        );
    }

    /// Call when the engine reported `ConnectFailed`.
    pub fn on_failed(&mut self) {
        self.in_flight = None;
        self.restore_env_password();
    }

    // ------------------------------------------------------------ drawing

    pub fn show(
        &mut self,
        ui: &mut Ui,
        settings: &mut Settings,
        state: &mut AppState,
        engine: &EngineHandle,
        rt: &Handle,
    ) {
        // The animation runs only while this screen exists.
        ui.ctx().request_repaint();
        let t = ui.input(|i| i.time);
        self.poll(settings, state, engine);
        let ctx = ui.ctx().clone();
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.set_max_width(420.0);
                    ui.add_space(12.0);
                    let (rect, _) = ui.allocate_exact_size(
                        Vec2::new(ui.available_width(), 210.0),
                        Sense::hover(),
                    );
                    neon::emblem(&ui.painter_at(rect), rect.center(), 80.0, t);
                    let (rect, _) = ui
                        .allocate_exact_size(Vec2::new(ui.available_width(), 44.0), Sense::hover());
                    neon::typewriter_title(
                        &ui.painter_at(rect),
                        rect.center(),
                        "MSF // RPC CONSOLE",
                        t,
                    );
                    ui.add_space(8.0);
                    self.form(ui, settings, state, engine, rt, &ctx);
                });
            });
        self.confirm_window(&ctx, settings, state, engine);
    }

    fn form(
        &mut self,
        ui: &mut Ui,
        settings: &mut Settings,
        state: &mut AppState,
        engine: &EngineHandle,
        rt: &Handle,
        ctx: &egui::Context,
    ) {
        let busy = self.busy(state);
        let mut submit = false;
        ui.add_enabled_ui(!busy, |ui| {
            egui::Grid::new("login_grid")
                .num_columns(2)
                .spacing([10.0, 8.0])
                .show(ui, |ui| {
                    let mut field = |ui: &mut Ui, label: &str, edit: TextEdit<'_>| {
                        ui.label(label);
                        let r = ui.add(edit.desired_width(260.0));
                        submit |= r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                        ui.end_row();
                    };
                    field(ui, "Host", TextEdit::singleline(&mut self.host));
                    field(ui, "Port", TextEdit::singleline(&mut self.port));
                    field(ui, "User", TextEdit::singleline(&mut self.user));
                    field(
                        ui,
                        "Password",
                        TextEdit::singleline(&mut *self.password)
                            .password(true)
                            .id(password_edit_id()),
                    );
                });
            scrub_password_edit(ctx);
            if self.env_password.is_some() {
                ui.label(
                    RichText::new(format!("password prefilled from {ENV_PASSWORD}"))
                        .small()
                        .color(theme::MUTED),
                );
            }
            ui.checkbox(&mut self.use_ssl, "Use SSL");
            ui.add_enabled_ui(self.use_ssl, |ui| {
                egui::ComboBox::from_label("TLS")
                    .selected_text(self.tls_mode.label())
                    .width(300.0)
                    .show_ui(ui, |ui| {
                        for m in TlsMode::ALL {
                            ui.selectable_value(&mut self.tls_mode, m, m.label())
                                .on_hover_text(tls_help(m));
                        }
                    })
                    .response
                    .on_hover_text(tls_help(self.tls_mode));
            });
            if self.use_ssl {
                ui.label(
                    RichText::new(tls_help(self.tls_mode))
                        .small()
                        .color(theme::MUTED),
                );
            }
            if self.use_ssl && self.tls_mode == TlsMode::Insecure {
                ui.colored_label(
                    theme::WARN,
                    "Any certificate will be accepted: a man-in-the-middle can read your password.",
                );
            }
            ui.checkbox(&mut self.remember, "Remember password in OS keyring");
            self.remote_banner(ui);
        });

        let allowed = self.remote_confirmed();
        ui.add_space(8.0);
        if busy {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(match self.phase {
                    Phase::Fetching(_) => "Reading server certificate...",
                    Phase::Confirm(..) => "Waiting for certificate confirmation...",
                    Phase::Idle => "Connecting...",
                });
                if ui.button("Cancel").clicked() {
                    self.cancel(state, engine);
                }
            });
        } else if neon::neon_button(ui, "Connect", allowed).clicked() || (submit && allowed) {
            self.start(settings, state, engine, rt, ctx);
        }

        if let Some(e) = &self.error {
            ui.add_space(6.0);
            ui.colored_label(theme::NEON_RED, e);
        } else if let ConnStatus::Failed(e) = &state.conn {
            ui.add_space(6.0);
            ui.colored_label(theme::NEON_RED, e.to_string());
        }
    }

    fn remote_banner(&mut self, ui: &mut Ui) {
        if is_loopback(&self.host) {
            return;
        }
        let host = self.host.trim().to_owned();
        let key = RemoteOk::new(&self.host, &self.port, self.use_ssl);
        Frame::new()
            .stroke(egui::Stroke::new(1.5, theme::WARN))
            .fill(Color32::from_rgba_unmultiplied(0xff, 0xb0, 0x2e, 24))
            .inner_margin(8.0)
            .corner_radius(4.0)
            .show(ui, |ui| {
                ui.colored_label(
                    theme::WARN,
                    RichText::new(remote_warning(&host, self.use_ssl)).strong(),
                );
                let mut ok = self.remote_ok_for.as_ref() == Some(&key);
                if ui
                    .checkbox(&mut ok, format!("I understand, send credentials to {host}"))
                    .changed()
                {
                    self.remote_ok_for = ok.then_some(key);
                }
            });
    }

    fn confirm_window(
        &mut self,
        ctx: &egui::Context,
        settings: &mut Settings,
        state: &mut AppState,
        engine: &EngineHandle,
    ) {
        let Phase::Confirm(fp, _) = &self.phase else {
            return;
        };
        let fp = *fp;
        let mut accept = false;
        let mut reject = false;
        egui::Window::new("Trust this server certificate?")
            .collapsible(false)
            .resizable(false)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                ui.label("First connection to this server. Compare the SHA-256 fingerprint with the one shown by your msfrpcd host before accepting:");
                ui.add_space(6.0);
                ui.add(egui::Label::new(RichText::new(format_fingerprint(&fp)).monospace()).selectable(true));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    accept = ui.button("Trust and connect").clicked();
                    reject = ui.button("Cancel").clicked();
                });
            });
        if accept || reject {
            self.resolve_confirm(accept, settings, state, engine);
        }
    }

    /// The fingerprint awaiting the user's decision, if any.
    pub fn pending_fingerprint(&self) -> Option<[u8; 32]> {
        match &self.phase {
            Phase::Confirm(fp, _) => Some(*fp),
            _ => None,
        }
    }

    /// Answers the "trust this certificate?" question: accept stores the pin and connects.
    pub fn resolve_confirm(
        &mut self,
        accept: bool,
        settings: &mut Settings,
        state: &mut AppState,
        engine: &EngineHandle,
    ) {
        let Phase::Confirm(fp, pending) = std::mem::replace(&mut self.phase, Phase::Idle) else {
            return;
        };
        if !accept {
            self.restore_env_password();
            return;
        }
        settings
            .config
            .set_pin(&pending.params.host, pending.params.port, &fp);
        if let Err(e) = settings.save() {
            self.error = Some(format!("Could not save the pin: {e}"));
        }
        self.send_connect(pending, TlsPolicy::PinnedSha256(fp), state, engine);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_logic() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        assert_eq!(check_pin(None, &a), PinCheck::FirstUse);
        assert_eq!(check_pin(Some(a), &a), PinCheck::Match);
        match check_pin(Some(a), &b) {
            PinCheck::Mismatch { expected, seen } => {
                assert_eq!(expected, format_fingerprint(&a));
                assert_eq!(seen, format_fingerprint(&b));
                let m = mismatch_message("h", 1, &expected, &seen);
                assert!(m.contains("mismatch") && m.contains(&expected) && m.contains(&seen));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn port_parsing() {
        assert_eq!(parse_port(" 55553 "), Ok(55553));
        for bad in ["", "0", "70000", "abc", "-1"] {
            assert!(parse_port(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn keyring_account_is_per_target() {
        assert_eq!(keyring_account(" msf ", "Host", 1), "msf@host:1");
        assert_ne!(keyring_account("a", "h", 1), keyring_account("a", "h", 2));
    }

    #[test]
    fn remote_needs_confirmation_for_that_host_only() {
        let mut l = LoginState::new(&Settings::in_memory(crate::config::Config::default()), None);
        assert!(l.remote_confirmed(), "default host is loopback");
        l.host = "10.1.1.1".into();
        assert!(!l.remote_confirmed());
        l.remote_ok_for = Some(RemoteOk::new("10.1.1.1", &l.port, l.use_ssl));
        assert!(l.remote_confirmed());
        l.host = "10.1.1.2".into();
        assert!(
            !l.remote_confirmed(),
            "approval does not carry to another host"
        );
    }

    #[test]
    fn remote_confirmation_is_tied_to_host_port_and_ssl() {
        let ok = RemoteOk::new(" 10.1.1.1 ", " 55553", true);
        assert!(remote_allowed(Some(&ok), "10.1.1.1", "55553", true));
        assert!(!remote_allowed(Some(&ok), "10.1.1.1", "55553", false));
        assert!(!remote_allowed(Some(&ok), "10.1.1.1", "55554", true));
        assert!(!remote_allowed(Some(&ok), "10.1.1.2", "55553", true));
        assert!(!remote_allowed(None, "10.1.1.1", "55553", true));
        assert!(remote_allowed(None, "127.0.0.1", "1", false), "loopback");
    }

    #[test]
    fn warning_and_help_texts_state_the_facts() {
        assert!(remote_warning("h", false).contains("plain HTTP"));
        assert!(!remote_warning("h", true).contains("plain HTTP"));
        let pin = tls_help(TlsMode::Pin);
        assert!(pin.contains("fingerprint") && pin.contains("NOT checked"));
        assert!(tls_help(TlsMode::Insecure).contains("any certificate"));
    }

    #[test]
    fn typed_password_is_wiped_once_connect_is_built() {
        let mut l = LoginState::new(&Settings::in_memory(crate::config::Config::default()), None);
        l.password = Zeroizing::new("hunter2".to_owned());
        let pending = l.build_pending(&Settings::in_memory(crate::config::Config::default()));
        assert!(l.password.is_empty(), "form buffer cleared");
        assert!(pending.is_ok_and(|p| p.params.password.expose_secret() == "hunter2"));
    }

    #[test]
    fn env_password_is_restored_after_failure() {
        let mut l = LoginState::new(
            &Settings::in_memory(crate::config::Config::default()),
            Some("envpw".into()),
        );
        assert_eq!(l.password.as_str(), "envpw");
        let _ = l.build_pending(&Settings::in_memory(crate::config::Config::default()));
        assert!(l.password.is_empty());
        l.on_failed();
        assert_eq!(l.password.as_str(), "envpw");
    }

    #[test]
    fn bare_host_strips_brackets() {
        assert_eq!(bare_host("[::1]"), "::1");
        assert_eq!(bare_host(" 10.0.0.1 "), "10.0.0.1");
    }
}

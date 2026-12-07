# PLAN.md — Rust rewrite of the Metasploit RPC GUI

## 1. Goal, scope, non-goals
Rewrite the Python/Tkinter `msf_gui.py` (~2160 lines) as a native Rust desktop app that is a **pure client of `msfrpcd`**, for the owner's authorized lab (VMs/WSL they own).

**Scope:** one msfrpcd connection over MessagePack-RPC-over-HTTP(S); tabs Modules, Recon, Targets, Console, Listener, Payload, Sessions, Loot, Jobs; parity with the Python feature set, with the known bugs designed out.

**Non-goals:** no vendored Metasploit code, no exploit/payload code, no local exploit execution, no bundling of msfrpcd, no multi-server management, no telemetry. Default `127.0.0.1:55553`, user `msf`, SSL on. Non-loopback hosts get a visible warning (section 6).

## 2. Feature-parity checklist (P0 must-ship, P1 next, P2 nice; ⚑ = bug fixed by design)
**Connect/Login**
- [ ] Host/port/user/password/SSL fields, Enter = connect (P0)
- [ ] Async connect with timeout + cancel, never blocks UI ⚑ (P0)
- [ ] `has_db` probe via `db.workspaces` (P1)
- [ ] Neon-aperture animated login look (P2)

**Modules**
- [ ] Search/filter by type, detail pane, options editor with inline edit (P0)
- [ ] Advanced-options toggle, command preview (P0)
- [ ] Correct `use <fullname>` preview, no double prefix ⚑ (P0)
- [ ] Payload picker that surfaces and applies payload options (LHOST/LPORT) ⚑ (P0)
- [ ] Single-fire inline commit ⚑ (P0); Run + check (P0)

**Recon**
- [ ] Console-portscan backend (P0); db_nmap backend (P1); WSL-nmap XML backend behind trait (P1)
- [ ] Module suggestions + check-vuln (P1); non-multiplying poll ⚑ (P0)

**Targets**
- [ ] Canvas host cards, OS icons, owned/vuln borders (P1)
- [ ] Right-click: suggestions, attack, check-all (P1); save/load workspace (P1)
- [ ] "Hail mary" bounded fan-out (P2)

**Console**
- [ ] Console tabs create/read/write/destroy (P0)
- [ ] Poll with backoff, reader survives transient errors, errors surfaced ⚑ (P0)
- [ ] ANSI escape parsing (color + strip), no literal `\033` ⚑ (P0)
- [ ] Writes off the UI thread ⚑ (P0)

**Listener / Payload**
- [ ] multi/handler listener (P0); NIC picker for LHOST (all IPv4) ⚑ (P0)
- [ ] Payload generate via `module.execute` (P1); configurable ports, no hardcoded 1080/4444 ⚑ (P1)

**Sessions / Loot / Jobs**
- [ ] Sessions list + shell window read/write/stop (P0)
- [ ] Meterpreter extras: screenshot, download/upload, autoroute, SOCKS (P1, configurable port ⚑)
- [ ] Loot list (P1); Jobs list/stop + history via `diff_jobs` (P1)

## 3. GUI framework: egui/eframe (decided)
Immediate-mode, single binary, simple MSVC build, no web runtime. The app is a live dashboard of polled RPC state, so recomputing the UI each frame from one store fits and removes the retained-widget bookkeeping behind the Tk bugs ("poll loops multiply", "inline commit fires twice").
- **Tauri** rejected: webview + JS toolchain + IPC boundary for a local tool.
- **Iced** rejected: viable, but more ceremony and weaker custom-canvas story.
- **Slint** rejected: separate DSL, smaller ecosystem, overkill.

**Neon login:** egui `Painter` on a full-window `Area`; rotating ring arcs with per-frame alpha, `request_repaint()` to animate, additive strokes for glow. No assets.
**Targets map:** host cards are `Rect`s drawn by `Painter`; OS icons as embedded textures; owned/vuln as stroke color/width; `response.interact()` for click + context menu.

## 4. Workspace layout
```
msf-gui/
  Cargo.toml                 # [workspace], shared profiles
  crates/
    msf-rpc/                 # transport + typed RPC client (no UI)
      src/ transport.rs codec.rs client.rs auth.rs error.rs types/{module,session,job,host,console}.rs
    core/                    # headless logic, no egui
      src/ state.rs reducer.rs command.rs net.rs jobs.rs
           parse/{nmap,hashdump,ports,os}.rs  console/{poller,ansi,backoff}.rs
    gui/                     # egui/eframe bin
      src/ main.rs app.rs login.rs runtime.rs
           tabs/{modules,recon,targets,console,listener,payload,sessions,loot,jobs}.rs
           widgets/{neon,hostcard}.rs
  test-crates/
    mock-msfrpcd/            # axum server speaking the MessagePack-RPC dialect
      src/ main.rs scenarios.rs
```
**Key types:**
```rust
#[async_trait] trait RpcTransport { async fn call(&self, method:&str, args:&[Value]) -> Result<Value, RpcError>; }
struct HttpTransport { client: reqwest::Client, url: Url, tls: TlsPolicy }   // real
struct FakeTransport { .. }                                                  // tests
struct MsfClient<T: RpcTransport> { tx: T, token: RwLock<Option<Secret<String>>>, creds: Creds }
// on "invalid token": auth.login once, retry once, else surface
trait ScanBackend { async fn scan(&self, target:&str) -> Result<Vec<HostScan>, ScanError>; }
enum Event { Connected, Modules(..), ConsoleData{id:u32,text:String}, Jobs(..), Error(UserError), .. }
enum Command { Connect(Creds,TlsPolicy), RunModule(RunSpec), ConsoleWrite{id:u32,data:String}, .. }
fn reduce(state:&mut AppState, ev:Event);   // pure, headless-tested
```
Port the proven pure helpers: `parse_open_ports(_by_host)`, `parse_hashdump`, `parse_nmap_xml`, `os_from_name`/`guess_os`, `filter_modules` (cap 500), `build_commands` (fixed prefix), `diff_jobs`, `reader_backoff`, `local_ips`.

## 5. Async model
One multi-thread **tokio** runtime owned by `gui::runtime`. UI and runtime talk over channels: `Sender<Command>` (UI→runtime) and an mpsc `Receiver<Event>` drained each frame. **The egui thread never awaits or does I/O.** Connect/search/execute/scan spawn tasks; results return as `Event`s and the runtime calls `ctx.request_repaint()`.
- **Polling:** one `tokio::time::interval` task per concern (console 200 ms, sessions+jobs 1 s), each guarded so a scan or tab open cannot spawn duplicates ⚑.
- **Cancellation:** `CancellationToken` per cancelable op (Connect, scans).
- **Backoff:** console reader uses the ported `reader_backoff`, resets on success, emits `Event::Error`, keeps running, stops only after N consecutive failures.

## 6. Security hygiene
- Password never hardcoded or logged. Sources in order: `MSF_RPC_PASSWORD` env → OS keyring (`keyring`) → interactive prompt. Held in `secrecy::Secret<String>`, zeroized on drop, never in `Debug` or error text.
- **TLS verify ON by default.** For self-signed lab certs: per-connection opt-out via trust-on-first-use SHA-256 fingerprint pin (shown on first connect, stored in config, must match later). Blanket `danger_accept_invalid_certs` only behind a checkbox labeled insecure.
- Default host `127.0.0.1`; any non-loopback host shows a banner before auth.
- `#![forbid(unsafe_code)]` in every crate. `tracing` with secret fields as `Secret` so they cannot be formatted. `pass.txt` stays untouched and gitignored.

## 7. Error handling
- `msf-rpc` and `core` use `thiserror`; no `unwrap`/`expect`/`panic` outside tests (`-D clippy::unwrap_used -D clippy::expect_used` on libs).
- `gui` uses `anyhow` at the edge; every failure becomes `Event::Error(UserError)` shown in a toast/status line. No bare swallow. RPC errors carry method name and server message.

## 8. Milestones
Owners: implementer / tester / janitor. Files are disjoint per task.
- **M0 Toolchain (blocks all).** implementer. `rust-toolchain.toml`, root `Cargo.toml`. Install rustup stable + `x86_64-pc-windows-msvc` (cargo is NOT installed; needs VS Build Tools). Exit: empty workspace builds.
- **M1 `msf-rpc`.** implementer. `crates/msf-rpc/**`. Transport trait, `HttpTransport` (reqwest + rmp-serde, timeouts, retry, re-auth, disconnect), typed structs for auth, core.version, db.workspaces, modules.*, module.*, consoles.*, sessions.*, jobs.*. Exit: compiles, method→type doc.
- **M2 `mock-msfrpcd`** (parallel with M1). tester. `test-crates/mock-msfrpcd/**`. Axum mock: auth, module search, console stream first; remaining scenarios added later. Needs M1 type names early.
- **M3 `core`** (needs M1). implementer. `crates/core/**`. Helper ports, ANSI, poller/backoff, job diff, state/reducer, `ScanBackend`. Exit: headless tests green.
- **M4 `gui` shell** (needs M1, M3). implementer. `gui/src/{app,runtime,login}.rs`, `tabs/{modules,console,sessions}.rs`, `widgets/neon.rs`. Exit: connect to mock, run module, stream console, list sessions.
- **M5 remaining tabs** (parallel after M4): (a) recon + targets + hostcard; (b) listener + payload; (c) jobs + loot.
- **M6 Hardening.** tester. Token-expiry/disconnect paths, TLS pin review, optional real-msfrpcd pass.
- **M7 Cleanup/release.** janitor. fmt/clippy, README, `CLAUDE.md`, release profile.
Parallel-safe: M1‖M2; M5a‖M5b‖M5c. Gates: M0→M1→{M3,M4}→M5→M6→M7.

## 9. Test strategy
- **mock-msfrpcd** scenarios: auth success/failure, token expiry → re-auth, console streaming (partial reads, ANSI), module listing/options, sessions read/write, RPC error objects, mid-stream disconnect.
- **Headless `core` tests:** Python demo tests ported, plus regressions for double-prefix preview, payload-options merge, backoff reset, `diff_jobs`.
- **Real msfrpcd:** behind cargo feature `real-msfd`, off by default, manual.
- **Gates:** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`.

## 10. Platform notes
- **WSL nmap** is one `ScanBackend` impl (`wsl.exe nmap ... -oX -`, parsed by the ported `parse_nmap_xml`), optional and off the critical path. Console-portscan and db_nmap need no WSL.
- **Release profile:** `opt-level=3`, `lto="fat"`, `codegen-units=1`, `strip=true`. `panic="abort"` only if the reviewer confirms no task relies on unwinding (an aborting panic kills the whole app, including background polling); otherwise keep unwind. Embed `icon.ico` via `winres`.

## 11. Risks and open questions (default in italics)
1. **Rust toolchain/MSVC linker missing.** *M0 installs rustup + VS Build Tools; fall back to the gnu target if blocked.*
2. **Exact msfrpcd MessagePack dialect** (framing, error object shape) is hidden by pymetasploit3. *Capture real traffic against the lab box early in M1 and encode it in the mock; M1 types stay provisional until verified. Needs your running msfrpcd.*
3. **Self-signed TLS UX.** *TOFU fingerprint pin by default; blanket accept only behind an insecure checkbox.*
4. **Meterpreter extras** depend on session type/version. *P1; feature-detect, hide inapplicable controls.*
5. **Neon login fidelity.** *Painter-based approximation, P2; behavior parity, not pixel parity.*
6. **"Hail mary" fan-out load.** *Keep the cap of 12 as a config constant, run sequentially with a small delay.*

## Source references
`msf_gui.py` (RPC calls, helpers, tab behavior), `BUGS.md` (bugs to design out), `test_msf_gui.py` (tests to port), `SETUP.md` + `msf_launch.sh` (msfrpcd launch), `login_design_prompt.md` (neon login spec).

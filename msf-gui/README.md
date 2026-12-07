# msf-gui

A native Rust desktop client (egui/eframe) for Metasploit's `msfrpcd` RPC daemon. The GUI is a pure
client: it talks MessagePack-RPC over HTTP(S) to a daemon you run yourself and does not run any
exploit or payload locally.

Intended for **authorized lab use only** (VMs, WSL instances, CTF boxes, or engagements you have
written permission for).

- No Metasploit code is vendored in this repository. msfrpcd is not bundled.
- No exploit or payload code is included. The GUI only forwards module names and options to msfrpcd.
- Single daemon connection. No multi-server management, no telemetry.

## Requirements

- Rust stable via [rustup](https://rustup.rs). `rust-toolchain.toml` pins the `stable` channel and
  adds `rustfmt` and `clippy`. The crates use edition 2024, so a recent stable toolchain is required.
- Windows: MSVC toolchain (Visual Studio Build Tools, "Desktop development with C++" workload).
- For a real daemon: WSL2 with Kali Linux and Metasploit Framework installed inside it.

## Build, run, test

```powershell
cd "C:\ICSD\03 Projects\Metasploit GUI\msf-gui"
cargo build --release                 # release binary, LTO fat, stripped
cargo run -p msf-gui                  # run the GUI from source
cargo test --workspace                # unit and integration tests (mock daemon, no real msfrpcd)
cargo fmt --check
cargo clippy --all-targets -- -D warnings
```

### Mock daemon

`mock-msfrpcd` (in `test-crates/`) is an axum server that speaks the same dialect as `WIRE.md`. It is
for manual testing of the GUI without Metasploit:

```powershell
cargo run -p mock-msfrpcd -- --port 55553 [--tls]
```

- Login is `msf` / `msf`. These credentials exist only in the mock.
- `--tls` serves HTTPS with a self-signed certificate. Use TLS mode "Pin" or "Insecure" in the GUI
  for it.

### Optional tests against a real msfrpcd

These are behind the `real-msfd` feature, are off by default, and are **read-only** (they call
inspection methods such as `core.version`, `db.status` and `module.search`; they do not run modules,
create consoles or stop sessions):

```powershell
$env:MSF_RPC_PASSWORD = "<your password>"
cargo test -p msf-rpc --features real-msfd -- --nocapture
```

| Variable | Default | Meaning |
|---|---|---|
| `MSF_RPC_PASSWORD` | (required) | Without it each test prints a notice and passes without running |
| `MSF_RPC_HOST` | `127.0.0.1` | Daemon host |
| `MSF_RPC_PORT` | `55553` | Daemon port |
| `MSF_RPC_USER` | `msf` | Daemon user |
| `MSF_RPC_SSL` | `1` | Set `0` for plain HTTP |
| `MSF_RPC_INSECURE_TLS` | `0` | Set `1` to accept any certificate (lab only) |

## Starting the real msfrpcd in WSL

Inside the Kali/WSL shell:

```bash
msfrpcd -U msf -P '<password>' -a 127.0.0.1 -p 55553
```

- SSL is on by default (self-signed certificate). Keep "Use SSL" checked in the GUI.
- The password is yours to choose. Keep it in your own secret store and never commit it, paste it into
  scripts that live in the repository, or put it in a shell history file.
- A launcher script can start the daemon idempotently at login. Have it read the password from a file
  outside the repository, not embed it.
- If `127.0.0.1` does not reach WSL, use the WSL address from `wsl hostname -I` as the host.

## Configuration

- File: `%APPDATA%\msf-gui\config.json` (the per-user config directory). A missing file means defaults.
- Stores: host, port, user, SSL flag, TLS mode, the "remember password in OS keyring" flag, and the
  certificate pins (`host:port` to SHA-256 fingerprint).
- **Never stores the password.** The config file is covered by a test that fails if a password-like
  field appears.
- A broken config file does not stop the app: defaults are used and the parse error is shown.
- Password sources, in order: the password field, the `MSF_RPC_PASSWORD` environment variable (an
  empty value counts as unset), or the OS keyring if you opted in.
- Keyring (opt-in): the "remember" checkbox stores the password after a successful connect, under
  service `msf-gui` with an account derived from user, host and port. Unchecking it removes the entry.

## Security model

- **TLS verify is the default.** Certificates are checked against the built-in webpki root set.
- **Pin (trust on first use).** For a self-signed daemon, the GUI fetches the leaf certificate, shows its
  SHA-256 fingerprint, and stores it in the config after you accept. On later connections the leaf
  certificate's SHA-256 must equal the stored pin, and the handshake signature must verify (so the
  server must hold the private key of that certificate).
  - Not checked in pin mode: the certificate chain, the hostname, and the validity period. The pin is the
    trust anchor.
- **Insecure mode** accepts any certificate. Only the handshake signature is verified. It is open to
  man-in-the-middle attacks and is labeled as lab only in the UI.
- **Non-loopback hosts.** Loopback (`127.0.0.0/8`, `::1`, `localhost`) is accepted without warning. Any
  other host shows a warning that credentials will leave the machine and requires an explicit
  confirmation before connecting.
- **No redirects.** The HTTP client does not follow redirects, so the login body cannot be re-sent to
  another location. Proxies are disabled.
- **Limits.** Request timeout 60 s, connect timeout 10 s, two connect retries with short backoff.
  Response body capped at 16 MiB (checked by Content-Length and while streaming). Decoded MessagePack is
  capped at 1,000,000 values and nesting depth 64. Scan output is capped (4 MiB of text, 64 KiB per
  partial line, 100,000 tracked open ports).
- **Input validation.** Module names, option values and console input are sent as typed MessagePack
  values, never spliced into a command string. Suggestion terms are capped (6 terms, 64 characters).
- **Child processes and logs.** `MSF_RPC_PASSWORD` is removed from child process environments (the WSL
  nmap backend starts `wsl.exe`). Secrets are not logged; errors carry the method and server message.

### Known zeroize limits

- The password is held in a `Zeroizing` buffer and moved into the connect request. The buffer is wiped on
  drop.
- egui's `TextEdit` copies the field text into its undo history each frame. The GUI empties that history
  after the widget runs, which effectively disables undo for the field, but the copy still exists inside
  the frame that drew it.
- IME, the clipboard, accessibility trees, OS swap and page files can hold copies the app cannot wipe.
- The `auth.login` request body and reply are transient `Vec`, `Bytes` and `rmpv::Value` buffers and are
  not zeroized (accepted limitation, documented in `msf-rpc/src/transport.rs`).
- The auth token is held in memory for the session.

## Features by tab

- **Login.** Host, port, user, SSL, TLS mode (verify, pin, insecure), password sources, remote-host
  warning, cancelable async connect, animated login screen.
- **Modules.** Search and type filter (exploit, auxiliary, post, payload, encoder, nop, evasion), module
  info and options, option editing, compatible payload list, Check and Run.
- **Recon.** Port scanning through three backends: console `portscan`, `db_nmap` (writes to the msf
  database), and WSL `nmap` with XML output. Scans run in a console and are polled without multiplying
  pollers. Module suggestions and check for discovered services.
- **Targets.** Host cards from the msf database (`db.hosts`), owned and vulnerable markers, per-host
  "Suggest modules" from service names.
- **Console.** Console tabs (create, read, write, destroy). Output polled every 200 ms with backoff after
  errors; the reader stops after five consecutive failures and reports the error. ANSI colors are parsed
  and escape sequences stripped. Writes run off the UI thread.
- **Listener.** Starts a `multi/handler` listener. LHOST can be picked from the local IPv4 addresses.
- **Payload.** Payload generation through `module.execute`, with configurable LHOST and LPORT.
- **Sessions.** Session list, shell window (read, write, stop), and Meterpreter extras (run single
  command, read and write) for Meterpreter sessions.
- **Loot.** Loot list from `db.loots`.
- **Jobs.** Job list, job info and stop. Job changes between polls are computed by diffing the list.

## Architecture

Three crates under `crates/` and one test crate under `test-crates/`, in a Cargo workspace:

| Crate | Role |
|---|---|
| `crates/msf-rpc` | Transport, MessagePack codec with limits, TLS policy and pinning, typed client. No UI. Methods in `METHODS.md`. |
| `crates/core` (`msf-core`) | Headless logic: `Command`/`Event` engine, reducer and `AppState`, ANSI and backoff, scan backends and parsers. No egui. |
| `crates/gui` (`msf-gui`) | eframe binary: app shell, login, config, theme, tabs under `src/tabs/`, widgets. |
| `test-crates/mock-msfrpcd` | axum mock daemon for the tests and manual runs. |

`WIRE.md` (this directory) is the wire specification shared by the client and the mock. It is marked
provisional until verified against a real daemon.

**Engine and async model.** The UI thread never awaits or does I/O. It sends `Command`s to the engine
over a channel and drains `Event`s once per frame. The engine runs on a multi-thread tokio runtime owned
by the binary. Each command runs as a task, cancelable where it makes sense (connect, scans). Results
return as `Event`s, and the runtime calls egui's `request_repaint` to wake the window. Errors become
`Event::Error` and are shown in the status area, never swallowed. Polling loops are started once per
concern and guarded against duplicates.

## Known gaps

- Right-click "attack" on a host is not implemented.
- "Check all" for a host's services is not implemented.
- "Hail mary" bounded fan-out is not implemented.
- Real workspace save and load (to and from a file) is not implemented.
- Cancelling a WSL nmap scan stops the GUI-side wait, but the `nmap` process inside WSL can keep running
  until its own timeout (20 minutes).
- The GUI has not been visually verified by the author (no screenshot-based check of layout or rendering).
- The wire format is not yet verified against a real msfrpcd. Everything in `WIRE.md` is provisional
  until the optional `real-msfd` tests have been run against a real daemon.

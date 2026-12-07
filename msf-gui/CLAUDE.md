# msf-gui: working notes

## Commands
- Build: `cargo build` (release: `cargo build --release`), run GUI: `cargo run -p msf-gui`
- Format: `cargo fmt --check`
- Lint: `cargo clippy --all-targets -- -D warnings`
- Test: `cargo test --workspace` (real daemon: `cargo test -p msf-rpc --features real-msfd`, needs env vars)
- Mock daemon: `cargo run -p mock-msfrpcd -- --port 55553 [--tls]` (login msf/msf, mock only)

## Module map
- `crates/msf-rpc`: transport.rs (HTTP, body limit), codec.rs (msgpack limits), client.rs (typed methods), tls.rs (verify/pin/insecure), types.rs, error.rs, testing.rs
- `crates/core` (msf-core): engine/mod.rs (Command/Event engine), engine/*.rs (per-concern tasks), reducer.rs, state.rs, protocol.rs, console/ansi.rs, console/backoff.rs, parse/*, modules.rs, jobs.rs
- `crates/gui` (msf-gui): main.rs, app.rs, login.rs, config.rs, tabs/mod.rs (registry), tabs/*.rs, widgets/*.rs
- `test-crates/mock-msfrpcd`: main.rs, state.rs, lib.rs. Wire spec: `WIRE.md`

## Conventions
- No `unwrap`/`expect`/`panic` outside tests. No `#[allow]`. `unsafe` is forbidden.
- Errors become `Event::Error`; never swallow them.
- The UI thread never blocks: no await or I/O in egui code.
- Never log secrets (password, token). Use `Secret`/`Zeroizing` types.
- Tab contract: each tab is `<Name>Ui` plus `show(ui, cx, ui_state)`, wired once in tabs/mod.rs.
- `core` stays UI-free (no egui imports).
- `WIRE.md` is the wire spec; change it before changing client or mock encoding.
- File ownership and new features go through Command/Event (add a variant, handle it in the engine and reducer).

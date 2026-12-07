//! The password `TextEdit` must not leave plaintext copies in egui's text-edit state.

use egui::text_edit::TextEditState;
use egui::{CentralPanel, Event, Id, RawInput, TextEdit};
use msf_core::engine::{Engine, HttpConnector};
use msf_gui::app::App;
use msf_gui::config::{Config, Settings};
use msf_gui::login::password_edit_id;
use std::sync::Arc;

const PW: &str = "hunter2-secret";

fn frame_at(ctx: &egui::Context, app: &mut App, time: f64, typed: Option<&str>) {
    let mut input = RawInput {
        time: Some(time),
        ..RawInput::default()
    };
    if let Some(t) = typed {
        input.events.push(Event::Text(t.to_owned()));
    }
    ctx.run_ui(input, |ui| app.frame(ui))
        .drop_without_applying_deltas();
}

/// True if egui's undo history of the field `id` holds an entry other than the empty text.
fn has_undo_history(ctx: &egui::Context, id: Id) -> bool {
    TextEditState::load(ctx, id).is_some_and(|st| {
        st.undoer()
            .has_undo(&(egui::text_selection::CCursorRange::default(), String::new()))
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn password_text_is_not_kept_in_the_undo_history() {
    // Control: a plain password TextEdit does keep plaintext in the undoer, so the
    // assertions below would fail if the scrubbing stopped working.
    let ctx = egui::Context::default();
    let control_id = Id::unique("control");
    let mut control = String::new();
    for (t, typed) in [(0.0, None), (0.1, Some(PW)), (2.0, None), (4.0, None)] {
        if t > 0.0 {
            ctx.memory_mut(|m| m.request_focus(control_id));
        }
        let mut input = RawInput {
            time: Some(t),
            ..RawInput::default()
        };
        if let Some(text) = typed {
            input.events.push(Event::Text(text.to_owned()));
        }
        ctx.run_ui(input, |ui| {
            CentralPanel::default().show(ui, |ui| {
                ui.add(
                    TextEdit::singleline(&mut control)
                        .password(true)
                        .id(control_id),
                );
            });
        })
        .drop_without_applying_deltas();
    }
    assert_eq!(control, PW, "the control field received the text");
    assert!(
        has_undo_history(&ctx, control_id),
        "egui keeps a plaintext undo history for password fields"
    );

    // The login form: type the password, let time pass, then press Connect.
    let ctx = egui::Context::default();
    let c2 = ctx.clone();
    let engine = Engine::spawn(
        tokio::runtime::Handle::current(),
        HttpConnector,
        Arc::new(move || c2.request_repaint()),
    );
    let settings = Settings::in_memory(Config {
        port: 1, // nothing listens here; the connect attempt fails, which is fine
        use_ssl: false,
        ..Config::default()
    });
    let mut app = App::new(engine, tokio::runtime::Handle::current(), settings, None);
    let id = password_edit_id();

    frame_at(&ctx, &mut app, 0.0, None);
    ctx.memory_mut(|m| m.request_focus(id));
    frame_at(&ctx, &mut app, 0.1, Some(PW));
    frame_at(&ctx, &mut app, 2.0, None);
    frame_at(&ctx, &mut app, 4.0, None);
    assert_eq!(
        app.login.password.as_str(),
        PW,
        "password reached the form buffer"
    );
    assert!(
        !has_undo_history(&ctx, id),
        "typing alone must not leave plaintext in the undo history"
    );

    app.connect(&ctx);
    assert!(
        app.login.password.is_empty(),
        "buffer moved into the connect request"
    );
    assert!(
        !has_undo_history(&ctx, id),
        "after Connect the field state holds no password text"
    );
    frame_at(&ctx, &mut app, 6.0, None);
    assert!(
        !has_undo_history(&ctx, id),
        "and it stays clean on later frames"
    );
}

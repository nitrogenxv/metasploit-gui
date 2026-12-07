//! Thin egui front end over `msf-core`'s headless engine. All application logic lives in
//! `msf-core`; this crate only draws `AppState` and sends `Command`s.

pub mod app;
pub mod config;
pub mod login;
pub mod tabs;
pub mod theme;
pub mod widgets;

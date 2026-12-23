//! `rootvault-kde`: the Rootvault desktop app for KDE Plasma and other Qt desktops
//! (Qt 6 + Kirigami). `rootvault-gnome` is the same app for GNOME; both share
//! `rootvault-desktop`.
//!
//! QML only draws and reacts; every core call runs on the worker thread of
//! `rootvault_desktop::backend` through [`controller`]. Locking drops all keys there
//! (design.md §9).

mod app;
mod controller;
mod dbus;
mod editor;
mod ops;
mod qr;
mod queries;
mod view;

fn main() {
    if std::env::var_os("TSS2_LOG").is_none() {
        // The TPM library logs every failed authorization to stderr. Safe: no other
        // threads exist yet.
        unsafe { std::env::set_var("TSS2_LOG", "all+NONE") };
    }
    // Kept alive for the whole run: it owns the app ID on the session bus.
    let _bus = match dbus::claim() {
        dbus::Start::Forwarded => return,
        dbus::Start::Primary(conn, rx) => {
            *controller::APP_EVENTS.lock().unwrap() = Some(rx);
            Some(conn)
        }
        dbus::Start::Alone => None,
    };
    std::process::exit(app::ffi::run_app());
}

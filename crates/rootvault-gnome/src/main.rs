//! `rootvault-gnome`: the Rootvault desktop app for GNOME and other GTK desktops
//! (GTK 4 + libadwaita). `rootvault-kde` is the same app for KDE Plasma; both share
//! `rootvault-desktop`.
//!
//! The UI thread only draws and reacts; every core call runs on the worker thread in
//! [`backend`]. Locking drops all keys there (design.md §9).

mod audit;
mod autofill_rule;
mod browser;
mod clipboard;
#[cfg(debug_assertions)]
mod debug_script;
mod devices;
mod editor;
mod filter_panel;
mod generator;
mod launcher;
mod links;
mod manage;
mod paper;
mod prefs;
mod qr;
mod security;
mod store;
mod session_watch;
mod transfer;
mod tray;
mod ui;
mod vault;
mod widgets;
mod wifi;

use adw::prelude::*;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use gtk::{gio, glib};
use rootvault_core::Home;
use rootvault_desktop::{backend, config};
use rootvault_core::crypto::KdfProfile;

fn main() -> glib::ExitCode {
    if std::env::var_os("TSS2_LOG").is_none() {
        // The TPM library logs every failed authorization to stderr. Safe: no other
        // threads exist yet.
        unsafe { std::env::set_var("TSS2_LOG", "all+NONE") };
    }
    let home = match Home::from_env() {
        Ok(h) => h,
        Err(e) => {
            eprintln!("rootvault-gnome: {e}");
            return glib::ExitCode::FAILURE;
        }
    };
    let insecure = cfg!(debug_assertions) && std::env::var_os("ROOTVAULT_INSECURE_TEST").is_some();
    let profile = if insecure { KdfProfile::insecure_test() } else { KdfProfile::standard() };
    // A separate home (tests, demos) must not hand its start over to a running instance
    // that uses the real one.
    let flags = if std::env::var_os("ROOTVAULT_HOME").is_some() { gio::ApplicationFlags::NON_UNIQUE } else { gio::ApplicationFlags::empty() };
    let app = adw::Application::builder().application_id(config::APP_ID).flags(flags).build();
    let hardened = Rc::new(Cell::new(false));
    let h = hardened.clone();
    app.connect_startup(move |_| {
        // Not first thing in `main`: a process that is not dumpable owns its /proc entries
        // as root, and xdg-desktop-portal then cannot identify it and refuses every call.
        // GTK and libadwaita have read the portal settings (dark style, accent color, font)
        // synchronously by now, and the portal keeps the app's identity for the connection.
        // No secret is in memory yet.
        h.set(rootvault_core::harden::disable_core_dumps());
        widgets::load_css();
        gtk::Window::set_default_icon_name(config::APP_ID);
        // Debug builds run from the source tree, where the icon is not installed.
        #[cfg(debug_assertions)]
        if let Some(d) = gtk::gdk::Display::default() {
            gtk::IconTheme::for_display(&d).add_search_path(concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/icons"));
        }
    });
    // The one strong reference to the UI: everything else (signal handlers, timers,
    // pages) holds weak ones, so the UI lives exactly as long as the application.
    let holder: Rc<RefCell<Option<Rc<ui::Ui>>>> = Rc::default();
    let held = holder.clone();
    app.connect_activate(move |app| {
        if let Some(ui) = held.borrow().as_ref() {
            ui.show_window();
            return;
        }
        let ui = ui::Ui::new(app, home.clone(), profile, !insecure);
        if !hardened.get() {
            ui.toast("Could not turn off core dumps; a crash could write secrets to disk.");
        }
        ui.start();
        #[cfg(debug_assertions)]
        debug_script::start(&ui);
        held.replace(Some(ui));
    });
    app.connect_shutdown(move |_| {
        holder.replace(None);
    });
    // GApplication parses the command line; Rootvault has no options of its own.
    app.run_with_args(&std::env::args().take(1).collect::<Vec<_>>())
}

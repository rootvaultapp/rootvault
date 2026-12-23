//! The browser extension's socket (design.md §15), GTK side: the server and the
//! connection threads are in `rootvault_desktop::browser`; this module answers their
//! messages on the UI thread (pairing dialog, copy, idle timer).

use std::rc::Rc;
use std::sync::mpsc;

use adw::prelude::*;
use rootvault_desktop::browser::{self, UiMsg};
pub use rootvault_desktop::browser::Link;

use crate::ui::Ui;

/// Write the host manifests and start listening. Returns what was set up.
pub fn start(ui: &Rc<Ui>) -> Result<(Link, rootvault_core::browser::Installed), String> {
    let (link, installed, rx) = browser::start(&ui.home, &ui.backend)?;
    let weak = Rc::downgrade(ui);
    Ui::spawn(async move {
        while let Ok(msg) = rx.recv().await {
            let Some(ui) = weak.upgrade() else { break };
            handle(&ui, msg);
        }
    });
    Ok((link, installed))
}

pub use browser::{add_custom_dir, custom_dirs, remove_custom_dir, stop};

fn handle(ui: &Rc<Ui>, msg: UiMsg) {
    match msg {
        UiMsg::Pair { name, code, reply } => ask_pairing(ui, &name, &code, reply),
        UiMsg::ShowUnlock => ui.show_window(),
        UiMsg::Copy { value, what, epoch } => {
            if ui.is_unlocked() && ui.epoch() == epoch {
                ui.copy(&value, what != "User name", &what);
            }
        }
        UiMsg::Touch => ui.touch(),
        UiMsg::Changed => {
            let ui2 = ui.clone();
            let job = ui.call(|c| c.view());
            Ui::spawn(async move {
                if let Some(v) = job.await {
                    ui2.set_view(v);
                }
            });
        }
    }
}

fn ask_pairing(ui: &Rc<Ui>, name: &str, code: &rootvault_core::pairing::Code, reply: mpsc::Sender<bool>) {
    ui.show_window();
    let dialog = adw::AlertDialog::builder()
        .heading("Allow a browser?")
        .body(browser::pairing_question(name))
        .body_use_markup(false)
        .close_response("deny")
        .default_response("deny")
        .build();
    let code = crate::widgets::code_widget(code);
    code.set_margin_top(6);
    dialog.set_extra_child(Some(&code));
    dialog.add_responses(&[("deny", "Deny"), ("allow", "Allow")]);
    dialog.set_response_appearance("allow", adw::ResponseAppearance::Suggested);
    dialog.connect_response(None, move |_, r| {
        let _ = reply.send(r == "allow");
    });
    ui.present(&dialog);
}

/// The paired browsers for the settings.
pub fn paired(ui: &Ui) -> Vec<rootvault_core::browser::PairedBrowser> {
    browser::paired(&ui.home)
}

/// Remove a paired browser and close its connections.
pub fn forget(ui: &Ui, client: &str) -> Result<(), String> {
    browser::forget(&ui.home, ui.browser.borrow().as_ref(), client)
}

//! Optional system tray icon (`rootvault_desktop::tray`); this module routes its menu to
//! the window. GNOME shows tray icons only with the AppIndicator extension.

use std::rc::Rc;

use gtk::glib;
use rootvault_desktop::tray::{self, TrayEvent};

pub use tray::TrayHandle;

use crate::ui::Ui;

/// Show the tray icon. Fails when the desktop has no StatusNotifierItem host.
pub fn start(ui: &Rc<Ui>) -> Result<TrayHandle, String> {
    let (handle, rx) = tray::start(ui.is_unlocked())?;
    let weak = Rc::downgrade(ui);
    glib::spawn_future_local(async move {
        while let Ok(ev) = rx.recv().await {
            let Some(ui) = weak.upgrade() else { break };
            match ev {
                TrayEvent::Open => ui.show_window(),
                TrayEvent::Lock => ui.lock("Locked."),
                TrayEvent::Quit => ui.quit(),
            }
        }
    });
    Ok(handle)
}

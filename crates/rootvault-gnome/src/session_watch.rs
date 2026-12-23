//! Lock on suspend (always) and on screen lock (if the user wants it). The D-Bus side is
//! `rootvault_desktop::lock_watch`.

use std::rc::Rc;

use gtk::glib;
use rootvault_desktop::lock_watch::{self, LockEvent};

use crate::ui::Ui;

pub fn start(ui: &Rc<Ui>) {
    let rx = lock_watch::start();
    let weak = Rc::downgrade(ui);
    glib::spawn_future_local(async move {
        while let Ok(ev) = rx.recv().await {
            let Some(ui) = weak.upgrade() else { break };
            match ev {
                LockEvent::Suspend => ui.lock("Locked because the computer went to sleep."),
                LockEvent::ScreenLock if ui.settings.borrow().lock_on_screen_lock => ui.lock("Locked because the screen was locked."),
                LockEvent::ScreenLock => {}
            }
        }
    });
}

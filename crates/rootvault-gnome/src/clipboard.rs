//! Copying to the clipboard: over Wayland data-control where the compositor has it
//! (`rootvault_desktop::clipboard`, which can mark secrets for clipboard managers),
//! otherwise through GTK. GNOME's Mutter has no data-control, so on GNOME copies go
//! through GTK; GNOME keeps no clipboard history by itself. Under X11 the GTK fallback
//! cannot hide secrets from clipboard managers.

use gtk::gdk;
use gtk::prelude::*;
use rootvault_desktop::clipboard::{self as dc, Served};

/// What Rootvault put on the clipboard, to clear it later only if it is still there.
pub enum Copied {
    DataControl(Served),
    /// Set through GTK; still ours while the clipboard holds this provider.
    Gtk(gdk::ContentProvider),
}

/// Put `value` on the clipboard; `secret` asks clipboard managers not to keep it.
pub fn copy(display: &gdk::Display, value: &str, secret: bool) -> Result<Copied, String> {
    if dc::on_wayland() {
        match dc::copy(value, secret) {
            Ok(c) => return Ok(Copied::DataControl(c)),
            Err(e) => eprintln!("clipboard: data-control not available ({e}); copying through GTK"),
        }
    }
    let provider = gdk::ContentProvider::for_value(&value.to_value());
    display.clipboard().set_content(Some(&provider)).map_err(|e| e.to_string())?;
    Ok(Copied::Gtk(provider))
}

/// Empty the clipboard if it still holds this copy.
pub fn clear(display: &gdk::Display, c: Copied) {
    match c {
        Copied::DataControl(s) => s.clear(),
        Copied::Gtk(p) => {
            if display.clipboard().content().is_some_and(|c| c == p) {
                let _ = display.clipboard().set_content(None::<&gdk::ContentProvider>);
            }
        }
    }
}

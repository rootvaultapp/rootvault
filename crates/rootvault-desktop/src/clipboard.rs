//! Copying to the clipboard over the Wayland data-control protocol (`wl-clipboard-rs`),
//! as the TUI does.
//!
//! Toolkits cannot mark a copy as secret for clipboard managers reliably: Klipper skips
//! its history when the copy offers `x-kde-passwordManagerHint` with the content `secret`,
//! but GTK sends that format empty (it drops MIME types without a `/` when another app
//! asks for them), and Klipper then keeps the password. Data-control offers the hint
//! itself. Compositors without data-control (GNOME's Mutter, X11) get the toolkit's own
//! clipboard as the fallback; each app does that part.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::sync_channel;

/// A copy served by a data-control thread. `alive` turns `false` once another app takes
/// the clipboard or it is cleared.
pub struct Served {
    alive: Arc<AtomicBool>,
}

impl Served {
    pub fn still_ours(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    /// Empty the clipboard if it still holds this copy.
    pub fn clear(self) {
        if !self.still_ours() {
            return;
        }
        use wl_clipboard_rs::copy::{ClipboardType, Seat};
        // Cancels our source too, which ends the serving thread.
        if let Err(e) = wl_clipboard_rs::copy::clear(ClipboardType::Regular, Seat::All) {
            eprintln!("clipboard: cannot clear: {e}");
        }
    }
}

/// Whether this session runs on Wayland (data-control is worth a try).
pub fn on_wayland() -> bool {
    std::env::var_os("WAYLAND_DISPLAY").is_some()
}

/// Copy `value`; `secret` asks clipboard managers not to keep it. Fails when the
/// compositor has no data-control protocol; the app then uses its toolkit.
pub fn copy(value: &str, secret: bool) -> Result<Served, String> {
    use wl_clipboard_rs::copy::{MimeType, Options, Source};
    let mut opts = Options::new();
    // `sensitive` offers `x-kde-passwordManagerHint: secret`; `prepare_copy` requires
    // `foreground` (this thread serves the copy itself).
    opts.sensitive(secret).foreground(true);
    let source = Source::Bytes(value.as_bytes().into());
    let alive = Arc::new(AtomicBool::new(true));
    let flag = alive.clone();
    // A prepared copy is not `Send`, so it is prepared on the thread that serves it; the
    // channel reports whether that worked.
    let (tx, rx) = sync_channel(1);
    std::thread::Builder::new()
        .name("clipboard".into())
        .spawn(move || match opts.prepare_copy(source, MimeType::Text) {
            Ok(prepared) => {
                let _ = tx.send(Ok(()));
                // Returns when another app takes the clipboard or it is cleared.
                let _ = prepared.serve();
                flag.store(false, Ordering::SeqCst);
            }
            Err(e) => {
                flag.store(false, Ordering::SeqCst);
                let _ = tx.send(Err(e.to_string()));
            }
        })
        .map_err(|e| e.to_string())?;
    rx.recv().map_err(|e| e.to_string())??;
    Ok(Served { alive })
}

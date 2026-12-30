//! The parts of the Rootvault desktop apps that do not depend on a toolkit. Both
//! `rootvault-gnome` (GTK 4 + libadwaita) and `rootvault-kde` (Qt 6 + Kirigami) use them,
//! so the two apps behave the same and share one settings file (design.md §9).
//!
//! Everything here talks to the UI thread through `async_channel` receivers; each app
//! drains them on its own main loop.

pub mod backend;
pub mod browser;
pub mod clipboard;
pub mod config;
pub mod dates;
pub mod lock_watch;
pub mod print;
pub mod tray;
pub mod qr;
pub mod wifi;

/// Write a file only its owner can read; the user chose to overwrite in the file dialog.
pub fn save_private(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let write = || {
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
        // Folders without Unix permissions (USB sticks, network mounts) may refuse this.
        let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
        f.write_all(bytes)?;
        f.sync_all()
    };
    write().map_err(|e: std::io::Error| e.to_string())
}

pub use backend::{Backend, Core, MemberView, View};
pub use config::{APP_ID, GuiSettings};

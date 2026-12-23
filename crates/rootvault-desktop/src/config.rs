//! App identity and the desktop app's own settings (`gui.json` in the Rootvault home).

use std::path::PathBuf;

use rootvault_core::Home;
use serde::{Deserialize, Serialize};

/// Reverse-DNS application id: D-Bus name, Wayland app id, desktop file, icon and
/// AppStream id, the same for both apps. Change it in `rootvault_core::desktop_app` and
/// rename the files in `packaging/` to match.
pub const APP_ID: &str = rootvault_core::desktop_app::APP_ID;

/// Settings of the desktop app. They hold no vault data: the vault list, store paths and
/// everything else stay in the encrypted local state (design.md §6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GuiSettings {
    /// Lock after this many minutes without input in Rootvault's windows (0 = never).
    pub idle_lock_minutes: u32,
    /// Lock when the screen locks.
    pub lock_on_screen_lock: bool,
    /// Show an icon in the system tray; closing the window then keeps Rootvault running
    /// (locked) instead of quitting.
    pub tray: bool,
    /// Seconds until a copied value is cleared from the clipboard (0 = never).
    pub clipboard_seconds: u32,
    /// Listen for the browser extension (design.md §15).
    pub browser_extension: bool,
    /// Window size.
    pub width: i32,
    pub height: i32,
}

impl Default for GuiSettings {
    fn default() -> Self {
        GuiSettings { idle_lock_minutes: 15, lock_on_screen_lock: true, tray: false, clipboard_seconds: 30, browser_extension: false, width: 1000, height: 680 }
    }
}

impl GuiSettings {
    fn path(home: &Home) -> PathBuf {
        home.settings_path().with_file_name("gui.json")
    }

    /// The saved settings, or the defaults when there are none or they cannot be read.
    pub fn load(home: &Home) -> GuiSettings {
        std::fs::read(Self::path(home)).ok().and_then(|b| serde_json::from_slice(&b).ok()).map(GuiSettings::sanitized).unwrap_or_default()
    }

    pub fn save(&self, home: &Home) -> std::io::Result<()> {
        let path = Self::path(home);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?)?;
        std::fs::rename(tmp, path)
    }

    fn sanitized(mut self) -> GuiSettings {
        // GTK and Qt read a size of 0 or less as "no default size". Anything smaller than
        // the window's minimum is raised by the toolkit itself. 32767 is the largest image
        // surface Cairo can draw (GTK's fallback renderer) and below Qt's largest widget
        // size (16777215), far beyond any screen today.
        const MAX: i32 = 32767;
        let d = GuiSettings::default();
        self.width = if self.width > 0 { self.width.min(MAX) } else { d.width };
        self.height = if self.height > 0 { self.height.min(MAX) } else { d.height };
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_roundtrip_and_sanitize() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(dir.path());
        assert_eq!(GuiSettings::load(&home), GuiSettings::default());
        let s = GuiSettings { idle_lock_minutes: 5, lock_on_screen_lock: false, tray: true, clipboard_seconds: 2, ..Default::default() };
        s.save(&home).unwrap();
        let back = GuiSettings::load(&home);
        assert_eq!(back.idle_lock_minutes, 5);
        assert!(back.tray && !back.lock_on_screen_lock);
        assert_eq!(back.clipboard_seconds, 2, "the user's own choice is kept");
        std::fs::write(dir.path().join("gui.json"), b"{\"idle_lock_minutes\": 4294967295, \"clipboard_seconds\": 0}").unwrap();
        let s = GuiSettings::load(&home);
        assert_eq!((s.idle_lock_minutes, s.clipboard_seconds), (u32::MAX, 0));
        std::fs::write(dir.path().join("gui.json"), b"{\"width\": 7680, \"height\": 4320}").unwrap();
        assert_eq!((GuiSettings::load(&home).width, GuiSettings::load(&home).height), (7680, 4320), "an 8K screen");
        std::fs::write(dir.path().join("gui.json"), b"{\"width\": 0, \"height\": 2147483647}").unwrap();
        assert_eq!((GuiSettings::load(&home).width, GuiSettings::load(&home).height), (1000, 32767));
        std::fs::write(dir.path().join("gui.json"), b"not json").unwrap();
        assert_eq!(GuiSettings::load(&home), GuiSettings::default());
    }
}

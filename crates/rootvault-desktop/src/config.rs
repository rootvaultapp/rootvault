//! App identity and the desktop app's own settings.

pub use rootvault_core::gui_settings::GuiSettings;

/// Reverse-DNS application id: D-Bus name, Wayland app id, desktop file, icon and
/// AppStream id, the same for both apps. Change it in `rootvault_core::desktop_app` and
/// rename the files in `packaging/` to match.
pub const APP_ID: &str = rootvault_core::desktop_app::APP_ID;

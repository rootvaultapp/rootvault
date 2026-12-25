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
pub mod lock_watch;
pub mod tray;
pub mod qr;
pub mod wifi;

pub use backend::{Backend, Core, MemberView, View};
pub use config::{APP_ID, GuiSettings};

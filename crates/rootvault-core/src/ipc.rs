//! The local connection between the app and `rootvault-native-host` (design.md §15): a Unix
//! socket, on Windows a named pipe. Both sides offer the same small interface, named after
//! the standard library's Unix sockets: [`Stream`] (`connect`, `try_clone`, timeouts,
//! `shutdown`, `Read` and `Write`) and [`Listener`] (`bind`, `accept`).
//!
//! Only processes of the same user can talk to each other over it, in both directions of
//! the connection: see `unix.rs` and `windows.rs` for how each system ensures that.

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::{Listener, Stream};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::own_user_id;
#[cfg(windows)]
pub use windows::{Listener, Stream};

#[cfg(test)]
mod tests;

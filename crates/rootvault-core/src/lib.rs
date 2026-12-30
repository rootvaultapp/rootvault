//! Rootvault core library: storage format, membership chain, snapshots and merge logic.

pub mod assetlinks;
pub mod autofill;
pub mod browser;
pub mod chain;
pub mod crypto;
pub mod desktop_app;
pub mod device;
pub mod encoding;
pub mod error;
pub mod export;
pub mod flows;
pub mod audit;
pub mod gc;
pub mod gui_settings;
pub mod inject;
pub mod ipc;
pub mod generator;
pub mod harden;
#[cfg(windows)]
pub mod hello;
pub mod hlc;
pub mod keystore;
pub mod model;
#[cfg(windows)]
mod ncrypt;
pub mod ops;
pub mod pairing;
pub mod paper;
#[cfg(feature = "qr")]
pub mod qr;
pub mod snapshot;
pub mod ssh;
pub mod store;
pub mod strength;
pub mod templates;
pub mod totp;
pub mod tpm;
pub mod travel;
pub mod update;
pub mod vault;
pub mod wifi;

pub use error::{Error, Result};
pub use vault::{App, Home, Session};

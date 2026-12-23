use thiserror::Error;

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("format error: {0}")]
    Format(String),
    #[error("cryptographic failure: {0}")]
    Crypto(&'static str),
    #[error("decryption failed (wrong key or tampered data)")]
    Decrypt,
    #[error("wrong password or unlock secret")]
    WrongPassword,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("already exists: {0}")]
    Exists(String),
    #[error("vault is read-only because of an unresolved security alert")]
    ReadOnly,
    /// The vault was changed by a newer build that needs readers of this state version.
    #[error("this vault was changed by a newer version of Rootvault; update Rootvault to edit it on this device")]
    NeedsUpdate(u32),
    #[error("this device has been revoked from the vault")]
    Revoked,
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("security alert: {0}")]
    Security(String),
    /// The vault store cannot be reached right now (network, timeout, server error).
    #[error("store not reachable: {0}")]
    Unreachable(String),
    /// The vault store rejected this device's credentials.
    #[error("store login failed: {0}")]
    Auth(String),
    #[error("TPM: {0}")]
    Tpm(String),
}

impl Error {
    pub fn invalid(msg: impl Into<String>) -> Self {
        Error::Invalid(msg.into())
    }
}

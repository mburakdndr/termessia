use thiserror::Error;

/// Unified error type for `termessia-core`.
///
/// Security invariant: Error messages must NEVER include plaintext secrets,
/// master passwords, recovery keys, or private keys.
#[derive(Debug, Error)]
pub enum TermessiaError {
    #[error("invalid vault format: {0}")]
    InvalidFormat(String),

    #[error("unsupported vault format version: {found} (supported: {supported})")]
    UnsupportedVersion { found: u32, supported: u32 },

    #[error("authentication failed: invalid master password, recovery key, or tampered vault")]
    AuthenticationFailed,

    #[error("invalid recovery key: {0}")]
    InvalidRecoveryKey(String),

    #[error("invalid key derivation parameters: {0}")]
    InvalidKdfParams(String),

    #[error("cryptographic operation failed: {0}")]
    Crypto(String),

    #[error("vault not found at path: {0}")]
    VaultNotFound(String),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("storage I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("keyring error: {0}")]
    Keyring(String),

    #[error("SSH connection error: {0}")]
    Ssh(String),
}

pub type Result<T> = std::result::Result<T, TermessiaError>;

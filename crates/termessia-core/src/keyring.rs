use std::collections::HashMap;
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::KEY_LEN;
use crate::error::{Result, TermessiaError};
use crate::secret::KeyMaterial;

/// Service identifier registered in the OS credential manager.
pub const KEYRING_SERVICE: &str = "termessia";

/// Abstraction over the operating system's secure credential store ("Remember me").
///
/// Uses macOS Keychain, Windows Credential Manager, or Linux Secret Service via
/// `OsKeyring`, and provides `MemoryKeyring` for isolated automated tests.
pub trait KeyringStore: Send + Sync {
    /// Stores the 256-bit vault DEK for a specific `vault_id`.
    fn store_vault_key(&self, vault_id: Uuid, dek: &KeyMaterial) -> Result<()>;

    /// Loads the stored 256-bit vault DEK for `vault_id`, or `Ok(None)` if not remembered.
    fn load_vault_key(&self, vault_id: Uuid) -> Result<Option<KeyMaterial>>;

    /// Deletes the remembered vault DEK for `vault_id` (succeeds even if already absent).
    fn delete_vault_key(&self, vault_id: Uuid) -> Result<()>;
}

/// Native OS credential store backed by `keyring` (macOS Keychain, Windows
/// Credential Manager, Linux Secret Service).
#[derive(Debug, Default, Clone, Copy)]
pub struct OsKeyring;

impl OsKeyring {
    fn account_name(vault_id: Uuid) -> String {
        format!("vault:{vault_id}")
    }

    /// Checks whether the platform credential store is available on this OS.
    pub fn is_available() -> bool {
        keyring::Entry::store_status().is_ok()
    }
}

impl KeyringStore for OsKeyring {
    fn store_vault_key(&self, vault_id: Uuid, dek: &KeyMaterial) -> Result<()> {
        let account = Self::account_name(vault_id);
        let entry = keyring::Entry::new(KEYRING_SERVICE, &account)
            .map_err(|e| TermessiaError::Keyring(e.to_string()))?;
        let encoded = Zeroizing::new(BASE64.encode(dek.expose_bytes()));
        entry
            .set_password(&encoded)
            .map_err(|e| TermessiaError::Keyring(e.to_string()))
    }

    fn load_vault_key(&self, vault_id: Uuid) -> Result<Option<KeyMaterial>> {
        let account = Self::account_name(vault_id);
        let entry = keyring::Entry::new(KEYRING_SERVICE, &account)
            .map_err(|e| TermessiaError::Keyring(e.to_string()))?;

        match entry.get_password() {
            Ok(raw) => {
                let raw = Zeroizing::new(raw);
                let decoded = Zeroizing::new(BASE64.decode(raw.as_str()).map_err(|_| {
                    TermessiaError::Keyring("stored vault key in OS keyring is corrupted".into())
                })?);
                if decoded.len() != KEY_LEN {
                    return Err(TermessiaError::Keyring(
                        "stored vault key in OS keyring has invalid length".into(),
                    ));
                }
                let dek = KeyMaterial::from_slice(&decoded).ok_or_else(|| {
                    TermessiaError::Keyring("failed to reconstruct vault key".into())
                })?;
                Ok(Some(dek))
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(TermessiaError::Keyring(e.to_string())),
        }
    }

    fn delete_vault_key(&self, vault_id: Uuid) -> Result<()> {
        let account = Self::account_name(vault_id);
        let entry = keyring::Entry::new(KEYRING_SERVICE, &account)
            .map_err(|e| TermessiaError::Keyring(e.to_string()))?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(TermessiaError::Keyring(e.to_string())),
        }
    }
}

/// In-memory `KeyringStore` implementation for unit/integration tests and
/// headless environments without touching the user's real OS Keychain.
#[derive(Debug, Default)]
pub struct MemoryKeyring {
    entries: Mutex<HashMap<Uuid, KeyMaterial>>,
}

impl MemoryKeyring {
    pub fn new() -> Self {
        Self::default()
    }
}

impl KeyringStore for MemoryKeyring {
    fn store_vault_key(&self, vault_id: Uuid, dek: &KeyMaterial) -> Result<()> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| TermessiaError::Keyring("memory keyring mutex poisoned".into()))?;
        guard.insert(vault_id, dek.clone());
        Ok(())
    }

    fn load_vault_key(&self, vault_id: Uuid) -> Result<Option<KeyMaterial>> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| TermessiaError::Keyring("memory keyring mutex poisoned".into()))?;
        Ok(guard.get(&vault_id).cloned())
    }

    fn delete_vault_key(&self, vault_id: Uuid) -> Result<()> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| TermessiaError::Keyring("memory keyring mutex poisoned".into()))?;
        guard.remove(&vault_id);
        Ok(())
    }
}

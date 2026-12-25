use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{
    KEY_LEN, KdfParams, KeySlot, RecoveryKey, SALT_LEN, XNONCE_LEN, decode_fixed_b64, decrypt_aead,
    derive_password_kek, derive_recovery_kek, encode_b64, encrypt_aead, random_bytes, unwrap_dek,
    wrap_dek,
};
use crate::error::{Result, TermessiaError};
use crate::models::{MergeSummary, VaultData};
use crate::secret::{KeyMaterial, SecretString};

/// Canonical vault filename.
pub const VAULT_FILENAME: &str = "vault.termessia";

/// 8-byte file magic identifying a Termessia encrypted vault.
pub const VAULT_MAGIC: [u8; 8] = *b"TRMSVLT\0";

/// Current binary envelope version.
pub const VAULT_FORMAT_VERSION: u32 = 1;

/// Safety cap on header length (1 MiB) to protect against malformed files.
const MAX_HEADER_LEN: usize = 1024 * 1024;

/// Unencrypted (but AEAD-authenticated) vault header metadata.
///
/// Contains ZERO secrets: only vault UUID, timestamps, KDF parameters,
/// wrapped key slots, and the payload nonce. The entire serialized header
/// (along with magic and version) is authenticated as AAD for the encrypted payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultHeader {
    pub vault_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub kdf_params: KdfParams,
    pub password_slot: KeySlot,
    pub recovery_slot: KeySlot,
    pub payload_nonce_b64: String,
}

/// An unlocked Termessia vault held in memory.
///
/// The 256-bit Data Encryption Key (`dek`) is automatically zeroized on drop.
pub struct Vault {
    header: VaultHeader,
    dek: KeyMaterial,
    pub data: VaultData,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault")
            .field("vault_id", &self.header.vault_id)
            .field("updated_at", &self.header.updated_at)
            .field("hosts_count", &self.data.hosts.len())
            .field("dek", &"[REDACTED]")
            .finish()
    }
}

impl Vault {
    /// Creates a brand-new encrypted vault protected by `master_password` and
    /// returns both the unlocked `Vault` and the newly generated 256-bit `RecoveryKey`.
    pub fn create(
        master_password: &SecretString,
        kdf_params: KdfParams,
    ) -> Result<(Self, RecoveryKey)> {
        if master_password.is_empty() {
            return Err(TermessiaError::InvalidFormat(
                "master password cannot be empty".into(),
            ));
        }

        let vault_id = Uuid::new_v4();
        let now = Utc::now();
        let dek = KeyMaterial::from_bytes(random_bytes::<KEY_LEN>()?);
        let recovery_key = RecoveryKey::generate()?;

        let password_salt = random_bytes::<SALT_LEN>()?;
        let password_kek =
            derive_password_kek(master_password.expose_secret().as_bytes(), &password_salt, &kdf_params)?;
        let password_aad = slot_aad(vault_id, "password");
        let password_slot = wrap_dek(&password_kek, &dek, password_salt, &password_aad)?;

        let recovery_salt = random_bytes::<SALT_LEN>()?;
        let recovery_kek = derive_recovery_kek(&recovery_key, &recovery_salt)?;
        let recovery_aad = slot_aad(vault_id, "recovery");
        let recovery_slot = wrap_dek(&recovery_kek, &dek, recovery_salt, &recovery_aad)?;

        let initial_nonce = random_bytes::<XNONCE_LEN>()?;
        let header = VaultHeader {
            vault_id,
            created_at: now,
            updated_at: now,
            kdf_params,
            password_slot,
            recovery_slot,
            payload_nonce_b64: encode_b64(&initial_nonce),
        };

        Ok((
            Self {
                header,
                dek,
                data: VaultData::new(),
            },
            recovery_key,
        ))
    }

    pub fn vault_id(&self) -> Uuid {
        self.header.vault_id
    }

    pub fn header(&self) -> &VaultHeader {
        &self.header
    }

    /// Returns a reference to the in-memory DEK (e.g. for storing in the OS keyring
    /// when the user explicitly opts into "Remember me").
    pub fn dek(&self) -> &KeyMaterial {
        &self.dek
    }

    /// Parses and returns the unencrypted header from raw `vault.termessia` bytes
    /// without decrypting the payload (useful for discovering `vault_id` for keyring lookup).
    pub fn inspect_header(bytes: &[u8]) -> Result<VaultHeader> {
        let parsed = parse_envelope(bytes)?;
        Ok(parsed.header)
    }

    /// Unlocks a vault from raw `vault.termessia` bytes using the master password.
    pub fn from_bytes_with_password(bytes: &[u8], master_password: &SecretString) -> Result<Self> {
        let parsed = parse_envelope(bytes)?;
        let salt = parsed.header.password_slot.salt_bytes()?;
        let kek = derive_password_kek(
            master_password.expose_secret().as_bytes(),
            &salt,
            &parsed.header.kdf_params,
        )?;
        let aad = slot_aad(parsed.header.vault_id, "password");
        let dek = unwrap_dek(&kek, &parsed.header.password_slot, &aad)?;
        Self::decrypt_parsed(parsed, dek)
    }

    /// Unlocks a vault from raw `vault.termessia` bytes using the 256-bit recovery key.
    pub fn from_bytes_with_recovery_key(bytes: &[u8], recovery_key: &RecoveryKey) -> Result<Self> {
        let parsed = parse_envelope(bytes)?;
        let salt = parsed.header.recovery_slot.salt_bytes()?;
        let kek = derive_recovery_kek(recovery_key, &salt)?;
        let aad = slot_aad(parsed.header.vault_id, "recovery");
        let dek = unwrap_dek(&kek, &parsed.header.recovery_slot, &aad)?;
        Self::decrypt_parsed(parsed, dek)
    }

    /// Unlocks a vault directly with a cached DEK retrieved from the OS keyring.
    pub fn from_bytes_with_dek(bytes: &[u8], dek: KeyMaterial) -> Result<Self> {
        let parsed = parse_envelope(bytes)?;
        Self::decrypt_parsed(parsed, dek)
    }

    fn decrypt_parsed(parsed: ParsedEnvelope<'_>, dek: KeyMaterial) -> Result<Self> {
        let payload_nonce =
            decode_fixed_b64::<XNONCE_LEN>(&parsed.header.payload_nonce_b64, "payload nonce")?;
        let plaintext = decrypt_aead(&dek, payload_nonce, parsed.ciphertext, parsed.header_aad)?;
        let data: VaultData = serde_json::from_slice(&plaintext)
            .map_err(|e| TermessiaError::Serialization(e.to_string()))?;

        Ok(Self {
            header: parsed.header,
            dek,
            data,
        })
    }

    /// Serializes and encrypts the vault into the authenticated `vault.termessia` binary format.
    ///
    /// A brand-new random 192-bit XChaCha20-Poly1305 nonce is generated on every call,
    /// the entire header prefix is authenticated via AAD, and the intermediate plaintext
    /// JSON buffer is immediately zeroized.
    pub fn to_bytes(&mut self) -> Result<Vec<u8>> {
        let payload_nonce = random_bytes::<XNONCE_LEN>()?;
        self.header.updated_at = Utc::now();
        self.header.payload_nonce_b64 = encode_b64(&payload_nonce);

        let header_bytes = serde_json::to_vec(&self.header)
            .map_err(|e| TermessiaError::Serialization(e.to_string()))?;
        if header_bytes.len() > MAX_HEADER_LEN {
            return Err(TermessiaError::InvalidFormat(
                "serialized header exceeds maximum allowed size".into(),
            ));
        }

        let header_len_u32 = u32::try_from(header_bytes.len())
            .map_err(|_| TermessiaError::InvalidFormat("header too large".into()))?;

        // Build authenticated prefix: magic || version_le || header_len_le || header_bytes
        let mut out = Vec::with_capacity(8 + 4 + 4 + header_bytes.len() + 256);
        out.extend_from_slice(&VAULT_MAGIC);
        out.extend_from_slice(&VAULT_FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&header_len_u32.to_le_bytes());
        out.extend_from_slice(&header_bytes);

        // Plaintext JSON buffer is wrapped in Zeroizing so it is wiped as soon as encryption finishes.
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&self.data)
                .map_err(|e| TermessiaError::Serialization(e.to_string()))?,
        );

        let ciphertext = encrypt_aead(&self.dek, payload_nonce, &plaintext, &out)?;
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Replaces the master password by deriving a fresh KEK with a new random salt
    /// and re-wrapping the vault DEK. The existing recovery key remains valid.
    pub fn change_master_password(
        &mut self,
        new_password: &SecretString,
        kdf_params: KdfParams,
    ) -> Result<()> {
        if new_password.is_empty() {
            return Err(TermessiaError::InvalidFormat(
                "master password cannot be empty".into(),
            ));
        }

        let salt = random_bytes::<SALT_LEN>()?;
        let kek = derive_password_kek(new_password.expose_secret().as_bytes(), &salt, &kdf_params)?;
        let aad = slot_aad(self.header.vault_id, "password");
        let slot = wrap_dek(&kek, &self.dek, salt, &aad)?;

        self.header.kdf_params = kdf_params;
        self.header.password_slot = slot;
        self.header.updated_at = Utc::now();
        Ok(())
    }

    /// Generates a new 256-bit recovery key and replaces the recovery slot.
    /// The previous recovery key is immediately invalidated once saved.
    pub fn rotate_recovery_key(&mut self) -> Result<RecoveryKey> {
        let new_key = RecoveryKey::generate()?;
        let salt = random_bytes::<SALT_LEN>()?;
        let kek = derive_recovery_kek(&new_key, &salt)?;
        let aad = slot_aad(self.header.vault_id, "recovery");
        let slot = wrap_dek(&kek, &self.dek, salt, &aad)?;

        self.header.recovery_slot = slot;
        self.header.updated_at = Utc::now();
        Ok(new_key)
    }

    /// Merges records from another decrypted `VaultData` into this vault.
    pub fn merge_from(&mut self, other: &VaultData) -> MergeSummary {
        let (merged, summary) = self.data.merge(other);
        self.data = merged;
        if summary.has_changes() {
            self.header.updated_at = Utc::now();
        }
        summary
    }
}

struct ParsedEnvelope<'a> {
    header: VaultHeader,
    header_aad: &'a [u8],
    ciphertext: &'a [u8],
}

fn parse_envelope(bytes: &[u8]) -> Result<ParsedEnvelope<'_>> {
    const PREFIX_LEN: usize = 8 + 4 + 4;
    if bytes.len() < PREFIX_LEN {
        return Err(TermessiaError::InvalidFormat(
            "vault file is truncated".into(),
        ));
    }

    if bytes[..8] != VAULT_MAGIC {
        return Err(TermessiaError::InvalidFormat(
            "not a Termessia vault file (invalid magic bytes)".into(),
        ));
    }

    let version = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    if version != VAULT_FORMAT_VERSION {
        return Err(TermessiaError::UnsupportedVersion {
            found: version,
            supported: VAULT_FORMAT_VERSION,
        });
    }

    let header_len = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
    if header_len == 0 || header_len > MAX_HEADER_LEN {
        return Err(TermessiaError::InvalidFormat(format!(
            "invalid header length: {header_len}"
        )));
    }

    let header_end = PREFIX_LEN
        .checked_add(header_len)
        .ok_or_else(|| TermessiaError::InvalidFormat("header length overflow".into()))?;
    if bytes.len() <= header_end {
        return Err(TermessiaError::InvalidFormat(
            "vault file is missing encrypted payload".into(),
        ));
    }

    let header_slice = &bytes[PREFIX_LEN..header_end];
    let header: VaultHeader = serde_json::from_slice(header_slice)
        .map_err(|e| TermessiaError::InvalidFormat(format!("malformed header JSON: {e}")))?;

    Ok(ParsedEnvelope {
        header,
        header_aad: &bytes[..header_end],
        ciphertext: &bytes[header_end..],
    })
}

fn slot_aad(vault_id: Uuid, slot_name: &str) -> Vec<u8> {
    format!("termessia:vault:v{VAULT_FORMAT_VERSION}:{vault_id}:slot:{slot_name}").into_bytes()
}

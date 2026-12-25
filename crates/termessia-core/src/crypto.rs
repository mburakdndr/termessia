use std::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use rand::TryRng as _;
use rand::rngs::SysRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Result, TermessiaError};
use crate::secret::KeyMaterial;

/// Nonce length for XChaCha20-Poly1305 (192 bits / 24 bytes).
pub const XNONCE_LEN: usize = 24;
/// Salt length for Argon2id and HKDF (256 bits / 32 bytes).
pub const SALT_LEN: usize = 32;
/// Key length for XChaCha20-Poly1305 (256 bits / 32 bytes).
pub const KEY_LEN: usize = 32;

const RECOVERY_HKDF_INFO: &[u8] = b"termessia:vault:recovery-kek:v1";
const RECOVERY_PREFIX: &str = "TRMS";
const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Cryptographically secure random bytes from the OS CSPRNG (`getrandom` / `SysRng`).
pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    SysRng
        .try_fill_bytes(&mut buf)
        .map_err(|e| TermessiaError::Crypto(format!("OS CSPRNG failure: {e}")))?;
    Ok(buf)
}

/// Argon2id Key Derivation Function parameters stored in the vault header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory cost in KiB (default: 65_536 KiB = 64 MiB).
    pub m_cost_kib: u32,
    /// Time cost / iterations (default: 3).
    pub t_cost: u32,
    /// Parallelism lanes (default: 1).
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::production()
    }
}

impl KdfParams {
    /// Strong OWASP-recommended Argon2id parameters for interactive desktop vaults:
    /// 64 MiB memory, 3 iterations, 1 lane.
    pub const fn production() -> Self {
        Self {
            m_cost_kib: 65_536,
            t_cost: 3,
            p_cost: 1,
        }
    }

    /// Lightweight Argon2id parameters strictly intended for fast automated tests.
    /// Never use for user vaults.
    pub const fn fast_for_tests() -> Self {
        Self {
            m_cost_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }

    /// Validates parameter bounds to prevent invalid configurations or DoS via
    /// absurdly large memory allocations from corrupted/malicious vault headers.
    pub fn validate(&self) -> Result<Params> {
        const MIN_M_COST_KIB: u32 = 256;
        const MAX_M_COST_KIB: u32 = 2 * 1024 * 1024; // 2 GiB safety ceiling
        const MAX_T_COST: u32 = 100;
        const MAX_P_COST: u32 = 64;

        if self.m_cost_kib < MIN_M_COST_KIB || self.m_cost_kib > MAX_M_COST_KIB {
            return Err(TermessiaError::InvalidKdfParams(format!(
                "m_cost_kib {} out of allowed range [{}, {}]",
                self.m_cost_kib, MIN_M_COST_KIB, MAX_M_COST_KIB
            )));
        }
        if self.t_cost == 0 || self.t_cost > MAX_T_COST {
            return Err(TermessiaError::InvalidKdfParams(format!(
                "t_cost {} out of allowed range [1, {}]",
                self.t_cost, MAX_T_COST
            )));
        }
        if self.p_cost == 0 || self.p_cost > MAX_P_COST {
            return Err(TermessiaError::InvalidKdfParams(format!(
                "p_cost {} out of allowed range [1, {}]",
                self.p_cost, MAX_P_COST
            )));
        }

        Params::new(self.m_cost_kib, self.t_cost, self.p_cost, Some(KEY_LEN))
            .map_err(|e| TermessiaError::InvalidKdfParams(e.to_string()))
    }
}

/// A 256-bit cryptographic recovery key generated at vault setup.
///
/// Encoded for humans using Crockford Base32 (no ambiguous I/L/O/U characters)
/// with a 16-bit SHA-256 checksum, grouped in 4-character blocks with a `TRMS` prefix:
/// `TRMS-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XX`
/// (34 bytes = 272 bits -> 55 Base32 chars -> 13 groups of 4 + 3 chars).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryKey([u8; KEY_LEN]);

impl RecoveryKey {
    /// Generates a brand-new 256-bit recovery key from OS CSPRNG.
    pub fn generate() -> Result<Self> {
        Ok(Self(random_bytes::<KEY_LEN>()?))
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Formats the recovery key for one-time display to the user during vault setup.
    /// Returned in a `Zeroizing<String>` so callers automatically clear it from memory.
    pub fn to_display_string(&self) -> Zeroizing<String> {
        let checksum = recovery_checksum(&self.0);
        let mut payload = Zeroizing::new([0u8; KEY_LEN + 2]);
        payload[..KEY_LEN].copy_from_slice(&self.0);
        payload[KEY_LEN..].copy_from_slice(&checksum);

        let encoded = Zeroizing::new(crockford_encode(payload.as_slice()));
        let mut formatted = String::with_capacity(RECOVERY_PREFIX.len() + encoded.len() + 20);
        formatted.push_str(RECOVERY_PREFIX);
        for chunk in encoded.as_bytes().chunks(4) {
            formatted.push('-');
            formatted.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        }
        Zeroizing::new(formatted)
    }

    /// Parses a user-entered recovery key string (case-insensitive, tolerant of
    /// spaces/hyphens and Crockford ambiguous aliases I/L -> 1, O -> 0) and verifies
    /// its 16-bit SHA-256 checksum.
    pub fn parse(input: &str) -> Result<Self> {
        let cleaned: Zeroizing<String> = Zeroizing::new(
            input
                .trim()
                .chars()
                .filter(|c| !c.is_whitespace() && *c != '-')
                .map(|c| c.to_ascii_uppercase())
                .collect(),
        );

        let body = cleaned
            .strip_prefix(RECOVERY_PREFIX)
            .unwrap_or(cleaned.as_str());

        let decoded = Zeroizing::new(crockford_decode(body)?);
        if decoded.len() != KEY_LEN + 2 {
            return Err(TermessiaError::InvalidRecoveryKey(
                "unexpected recovery key length".into(),
            ));
        }

        let mut key_bytes = Zeroizing::new([0u8; KEY_LEN]);
        key_bytes.copy_from_slice(&decoded[..KEY_LEN]);
        let expected_checksum = recovery_checksum(&key_bytes);
        if decoded[KEY_LEN..] != expected_checksum {
            return Err(TermessiaError::InvalidRecoveryKey(
                "recovery key checksum mismatch (check for typos)".into(),
            ));
        }

        Ok(Self(*key_bytes))
    }
}

impl PartialEq for RecoveryKey {
    fn eq(&self, other: &Self) -> bool {
        let mut diff = 0u8;
        for (a, b) in self.0.iter().zip(other.0.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

impl Eq for RecoveryKey {}

impl fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryKey([REDACTED])")
    }
}

impl fmt::Display for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

fn recovery_checksum(key: &[u8; KEY_LEN]) -> [u8; 2] {
    let mut hasher = Sha256::new();
    hasher.update(b"termessia:recovery-checksum:v1:");
    hasher.update(key);
    let digest = hasher.finalize();
    [digest[0], digest[1]]
}

fn crockford_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buffer: u16 = 0;
    let mut bits_left: u8 = 0;

    for &byte in bytes {
        buffer = (buffer << 8) | u16::from(byte);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1F) as usize;
            out.push(CROCKFORD_ALPHABET[idx] as char);
        }
    }
    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1F) as usize;
        out.push(CROCKFORD_ALPHABET[idx] as char);
    }
    out
}

fn crockford_decode(input: &str) -> Result<Vec<u8>> {
    if input.is_empty() {
        return Err(TermessiaError::InvalidRecoveryKey(
            "recovery key is empty".into(),
        ));
    }

    let mut out = Vec::with_capacity((input.len() * 5) / 8);
    let mut buffer: u16 = 0;
    let mut bits_left: u8 = 0;

    for ch in input.chars() {
        let val: u8 = match ch {
            '0' | 'O' => 0,
            '1' | 'I' | 'L' => 1,
            '2' => 2,
            '3' => 3,
            '4' => 4,
            '5' => 5,
            '6' => 6,
            '7' => 7,
            '8' => 8,
            '9' => 9,
            'A' => 10,
            'B' => 11,
            'C' => 12,
            'D' => 13,
            'E' => 14,
            'F' => 15,
            'G' => 16,
            'H' => 17,
            'J' => 18,
            'K' => 19,
            'M' => 20,
            'N' => 21,
            'P' => 22,
            'Q' => 23,
            'R' => 24,
            'S' => 25,
            'T' => 26,
            'V' => 27,
            'W' => 28,
            'X' => 29,
            'Y' => 30,
            'Z' => 31,
            _ => {
                return Err(TermessiaError::InvalidRecoveryKey(
                    "contains invalid character".into(),
                ));
            }
        };

        buffer = (buffer << 5) | u16::from(val);
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xFF) as u8);
        }
    }

    // Verify trailing padding bits are zero to prevent non-canonical encodings.
    if bits_left > 0 {
        let mask = (1u16 << bits_left) - 1;
        if (buffer & mask) != 0 {
            return Err(TermessiaError::InvalidRecoveryKey(
                "invalid trailing padding bits".into(),
            ));
        }
    }

    Ok(out)
}

/// Derives a 256-bit Key Encryption Key (KEK) from a master password using Argon2id (v0x13).
pub fn derive_password_kek(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    params: &KdfParams,
) -> Result<KeyMaterial> {
    let argon2_params = params.validate()?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params);
    let mut output = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password, salt, &mut *output)
        .map_err(|e| TermessiaError::Crypto(format!("Argon2id derivation failed: {e}")))?;
    Ok(KeyMaterial::from_bytes(*output))
}

/// Derives a 256-bit Key Encryption Key (KEK) from a 256-bit recovery key using HKDF-SHA256.
pub fn derive_recovery_kek(
    recovery_key: &RecoveryKey,
    salt: &[u8; SALT_LEN],
) -> Result<KeyMaterial> {
    let hk = Hkdf::<Sha256>::new(Some(salt), recovery_key.as_bytes());
    let mut output = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(RECOVERY_HKDF_INFO, &mut *output)
        .map_err(|e| TermessiaError::Crypto(format!("HKDF-SHA256 expansion failed: {e}")))?;
    Ok(KeyMaterial::from_bytes(*output))
}

/// Serialized encrypted key slot (either password-derived or recovery-derived).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeySlot {
    /// Base64-encoded 32-byte salt.
    pub salt_b64: String,
    /// Base64-encoded 24-byte XChaCha20-Poly1305 nonce.
    pub nonce_b64: String,
    /// Base64-encoded wrapped 32-byte DEK + 16-byte Poly1305 authentication tag.
    pub wrapped_key_b64: String,
}

impl KeySlot {
    pub fn salt_bytes(&self) -> Result<[u8; SALT_LEN]> {
        decode_fixed_b64::<SALT_LEN>(&self.salt_b64, "key slot salt")
    }

    pub fn nonce_bytes(&self) -> Result<[u8; XNONCE_LEN]> {
        decode_fixed_b64::<XNONCE_LEN>(&self.nonce_b64, "key slot nonce")
    }

    pub fn wrapped_key_bytes(&self) -> Result<Vec<u8>> {
        BASE64
            .decode(&self.wrapped_key_b64)
            .map_err(|_| TermessiaError::InvalidFormat("invalid base64 in wrapped key".into()))
    }
}

/// Wraps a 256-bit DEK under a 256-bit KEK using XChaCha20-Poly1305 with AAD.
pub fn wrap_dek(
    kek: &KeyMaterial,
    dek: &KeyMaterial,
    salt: [u8; SALT_LEN],
    aad: &[u8],
) -> Result<KeySlot> {
    let nonce_bytes = random_bytes::<XNONCE_LEN>()?;
    let cipher = XChaCha20Poly1305::new(kek.expose_bytes().into());
    let nonce = XNonce::from(nonce_bytes);
    let wrapped = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: dek.expose_bytes(),
                aad,
            },
        )
        .map_err(|_| TermessiaError::Crypto("DEK wrapping failed".into()))?;

    Ok(KeySlot {
        salt_b64: BASE64.encode(salt),
        nonce_b64: BASE64.encode(nonce_bytes),
        wrapped_key_b64: BASE64.encode(wrapped),
    })
}

/// Unwraps a 256-bit DEK from a `KeySlot` using a 256-bit KEK and AAD.
pub fn unwrap_dek(kek: &KeyMaterial, slot: &KeySlot, aad: &[u8]) -> Result<KeyMaterial> {
    let nonce_bytes = slot.nonce_bytes()?;
    let wrapped = slot.wrapped_key_bytes()?;
    let cipher = XChaCha20Poly1305::new(kek.expose_bytes().into());
    let nonce = XNonce::from(nonce_bytes);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &wrapped,
                    aad,
                },
            )
            .map_err(|_| TermessiaError::AuthenticationFailed)?,
    );

    KeyMaterial::from_slice(&plaintext).ok_or(TermessiaError::AuthenticationFailed)
}

/// Encrypts vault payload bytes using XChaCha20-Poly1305 with a fresh random 24-byte nonce and AAD.
pub fn encrypt_aead(
    key: &KeyMaterial,
    nonce_bytes: [u8; XNONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.expose_bytes().into());
    let nonce = XNonce::from(nonce_bytes);
    cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| TermessiaError::Crypto("AEAD encryption failed".into()))
}

/// Decrypts vault payload bytes using XChaCha20-Poly1305 and returns a `Zeroizing<Vec<u8>>`.
pub fn decrypt_aead(
    key: &KeyMaterial,
    nonce_bytes: [u8; XNONCE_LEN],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let cipher = XChaCha20Poly1305::new(key.expose_bytes().into());
    let nonce = XNonce::from(nonce_bytes);
    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| TermessiaError::AuthenticationFailed)?;
    Ok(Zeroizing::new(plaintext))
}

pub fn decode_fixed_b64<const N: usize>(input: &str, field_name: &str) -> Result<[u8; N]> {
    let bytes = BASE64
        .decode(input)
        .map_err(|_| TermessiaError::InvalidFormat(format!("invalid base64 in {field_name}")))?;
    bytes.try_into().map_err(|_| {
        TermessiaError::InvalidFormat(format!("{field_name} must be exactly {N} bytes"))
    })
}

pub fn encode_b64(bytes: &[u8]) -> String {
    BASE64.encode(bytes)
}

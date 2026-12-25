use russh::keys::ssh_key::LineEnding;
use russh::keys::{Algorithm, HashAlg, PrivateKey};

use crate::error::{Result, TermessiaError};
use crate::secret::SecretString;

/// Newly generated Ed25519 SSH keypair ready to store in the encrypted vault.
pub struct GeneratedKeypair {
    /// OpenSSH-formatted private key PEM (encrypted if passphrase was provided).
    pub private_key_pem: SecretString,
    /// OpenSSH `authorized_keys`-ready public key line (`ssh-ed25519 AAAA... comment`).
    pub public_key_openssh: String,
    /// SHA-256 fingerprint (`SHA256:...`).
    pub sha256_fingerprint: String,
}

impl std::fmt::Debug for GeneratedKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedKeypair")
            .field("private_key_pem", &"[REDACTED]")
            .field("public_key_openssh", &self.public_key_openssh)
            .field("sha256_fingerprint", &self.sha256_fingerprint)
            .finish()
    }
}

/// Generates a fresh Ed25519 SSH keypair in pure Rust (no external `ssh-keygen` binary).
pub fn generate_ed25519_keypair(
    comment: &str,
    passphrase: Option<&SecretString>,
) -> Result<GeneratedKeypair> {
    let mut key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
        .map_err(|e| TermessiaError::Crypto(format!("Ed25519 key generation failed: {e}")))?;

    let trimmed_comment = comment.trim();
    if !trimmed_comment.is_empty() {
        key.set_comment(trimmed_comment);
    }

    let public_key_openssh = key
        .public_key()
        .to_openssh()
        .map_err(|e| TermessiaError::Crypto(format!("failed to encode OpenSSH public key: {e}")))?;
    let sha256_fingerprint = key.public_key().fingerprint(HashAlg::Sha256).to_string();

    let final_key = if let Some(pass) = passphrase.filter(|p| !p.is_empty()) {
        key.encrypt(&mut rand::rng(), pass.expose_secret())
            .map_err(|e| TermessiaError::Crypto(format!("failed to encrypt private key: {e}")))?
    } else {
        key
    };

    let pem = final_key
        .to_openssh(LineEnding::LF)
        .map_err(|e| TermessiaError::Crypto(format!("failed to encode OpenSSH private key: {e}")))?;

    Ok(GeneratedKeypair {
        private_key_pem: SecretString::new(pem.as_str()),
        public_key_openssh,
        sha256_fingerprint,
    })
}

/// Derives `(public_key_openssh, sha256_fingerprint)` from an existing PEM private key
/// in pure Rust so users can copy or deploy public keys for any vault identity.
pub fn extract_public_key_openssh(
    private_key_pem: &SecretString,
    passphrase: Option<&SecretString>,
) -> Result<(String, String)> {
    let pass = passphrase.map(|p| p.expose_secret());
    let key = russh::keys::decode_secret_key(private_key_pem.expose_secret(), pass)
        .map_err(|e| TermessiaError::Crypto(format!("failed to decode private key: {e}")))?;
    let public_key_openssh = key
        .public_key()
        .to_openssh()
        .map_err(|e| TermessiaError::Crypto(format!("failed to encode OpenSSH public key: {e}")))?;
    let sha256_fingerprint = key.public_key().fingerprint(HashAlg::Sha256).to_string();
    Ok((public_key_openssh, sha256_fingerprint))
}

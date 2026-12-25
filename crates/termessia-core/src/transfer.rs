use std::collections::HashMap;
use std::fs;
use std::io::Write as _;
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{
    KdfParams, SALT_LEN, XNONCE_LEN, decode_fixed_b64, decrypt_aead, derive_password_kek,
    encode_b64, encrypt_aead, random_bytes,
};
use crate::error::{Result, TermessiaError};
use crate::models::{MergeSummary, RecordMeta, VaultData, VaultRecord};
use crate::secret::SecretString;
use crate::vault::Vault;

/// 8-byte file magic identifying an encrypted Termessia export archive.
pub const EXPORT_MAGIC: [u8; 8] = *b"TRMSEXP\0";
/// Current export envelope format version.
pub const EXPORT_FORMAT_VERSION: u32 = 1;
/// Recommended file extension for encrypted Termessia export archives.
pub const EXPORT_EXTENSION: &str = "termessia-export";

const MAX_EXPORT_HEADER_LEN: usize = 512 * 1024;

/// Unencrypted (AEAD-authenticated) header for an encrypted export archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportHeader {
    pub exported_at: DateTime<Utc>,
    pub source_vault_id: Uuid,
    pub kdf_params: KdfParams,
    pub salt_b64: String,
    pub nonce_b64: String,
}

/// Strategy when importing decrypted records into an existing vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportMode {
    /// Merge records by UUID using LWW + tombstone rules (zero data loss, ideal for backups/sync).
    Merge,
    /// Assign brand-new UUIDs to all imported records (remapping internal group/identity/jump links)
    /// so imported items never overwrite existing records with the same IDs.
    ImportAsCopies,
}

/// Summary returned after importing decrypted data into a vault.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ImportReport {
    pub hosts_imported: usize,
    pub identities_imported: usize,
    pub known_hosts_imported: usize,
    pub snippets_imported: usize,
    pub groups_imported: usize,
    pub merge_summary: MergeSummary,
}

/// Serializes and encrypts `vault.data` into a standalone Argon2id + XChaCha20-Poly1305
/// export archive protected by `export_passphrase`.
///
/// The entire header prefix is authenticated via AEAD AAD, and intermediate plaintext
/// JSON bytes are immediately zeroized.
pub fn export_vault_to_bytes(
    vault: &Vault,
    export_passphrase: &SecretString,
    kdf_params: KdfParams,
) -> Result<Vec<u8>> {
    if export_passphrase.is_empty() {
        return Err(TermessiaError::InvalidFormat(
            "export passphrase cannot be empty".into(),
        ));
    }

    let salt = random_bytes::<SALT_LEN>()?;
    let nonce = random_bytes::<XNONCE_LEN>()?;
    let key = derive_password_kek(
        export_passphrase.expose_secret().as_bytes(),
        &salt,
        &kdf_params,
    )?;

    let header = ExportHeader {
        exported_at: Utc::now(),
        source_vault_id: vault.vault_id(),
        kdf_params,
        salt_b64: encode_b64(&salt),
        nonce_b64: encode_b64(&nonce),
    };

    let header_bytes = serde_json::to_vec(&header)
        .map_err(|e| TermessiaError::Serialization(e.to_string()))?;
    if header_bytes.len() > MAX_EXPORT_HEADER_LEN {
        return Err(TermessiaError::InvalidFormat(
            "export header exceeds maximum size".into(),
        ));
    }

    let header_len_u32 = u32::try_from(header_bytes.len())
        .map_err(|_| TermessiaError::InvalidFormat("export header too large".into()))?;

    let mut out = Vec::with_capacity(16 + header_bytes.len() + 256);
    out.extend_from_slice(&EXPORT_MAGIC);
    out.extend_from_slice(&EXPORT_FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&header_len_u32.to_le_bytes());
    out.extend_from_slice(&header_bytes);

    let plaintext = Zeroizing::new(
        serde_json::to_vec(&vault.data)
            .map_err(|e| TermessiaError::Serialization(e.to_string()))?,
    );
    let ciphertext = encrypt_aead(&key, nonce, &plaintext, &out)?;
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Atomically writes an encrypted export archive to `dest_path` with `0o600` permissions on Unix.
pub fn export_vault_to_file(
    vault: &Vault,
    dest_path: &Path,
    export_passphrase: &SecretString,
    kdf_params: KdfParams,
) -> Result<()> {
    let bytes = export_vault_to_bytes(vault, export_passphrase, kdf_params)?;
    let parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let mut tmp = NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(&bytes)?;
    tmp.flush()?;
    tmp.as_file().sync_all()?;
    tmp.persist(dest_path).map_err(|e| e.error)?;
    Ok(())
}

/// Decrypts an encrypted export archive (`TRMSEXP\0`) OR a standard `vault.termessia` (`TRMSVLT\0`)
/// using `passphrase` and returns the decrypted `VaultData`.
pub fn decrypt_import_bytes(bytes: &[u8], passphrase: &SecretString) -> Result<VaultData> {
    if bytes.starts_with(&crate::vault::VAULT_MAGIC) {
        let imported_vault = Vault::from_bytes_with_password(bytes, passphrase)?;
        return Ok(imported_vault.data);
    }

    const PREFIX_LEN: usize = 8 + 4 + 4;
    if bytes.len() < PREFIX_LEN {
        return Err(TermessiaError::InvalidFormat(
            "export archive is truncated".into(),
        ));
    }
    if bytes[..8] != EXPORT_MAGIC {
        return Err(TermessiaError::InvalidFormat(
            "file is not a Termessia encrypted export archive or vault".into(),
        ));
    }

    let version = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    if version != EXPORT_FORMAT_VERSION {
        return Err(TermessiaError::UnsupportedVersion {
            found: version,
            supported: EXPORT_FORMAT_VERSION,
        });
    }

    let header_len = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
    if header_len == 0 || header_len > MAX_EXPORT_HEADER_LEN {
        return Err(TermessiaError::InvalidFormat(format!(
            "invalid export header length: {header_len}"
        )));
    }
    let header_end = PREFIX_LEN
        .checked_add(header_len)
        .ok_or_else(|| TermessiaError::InvalidFormat("export header overflow".into()))?;
    if bytes.len() <= header_end {
        return Err(TermessiaError::InvalidFormat(
            "export archive is missing ciphertext".into(),
        ));
    }

    let header: ExportHeader = serde_json::from_slice(&bytes[PREFIX_LEN..header_end])
        .map_err(|e| TermessiaError::InvalidFormat(format!("malformed export header: {e}")))?;

    let salt = decode_fixed_b64::<SALT_LEN>(&header.salt_b64, "export salt")?;
    let nonce = decode_fixed_b64::<XNONCE_LEN>(&header.nonce_b64, "export nonce")?;
    let key = derive_password_kek(passphrase.expose_secret().as_bytes(), &salt, &header.kdf_params)?;

    let plaintext = decrypt_aead(&key, nonce, &bytes[header_end..], &bytes[..header_end])?;
    let data: VaultData = serde_json::from_slice(&plaintext)
        .map_err(|e| TermessiaError::Serialization(e.to_string()))?;
    Ok(data)
}

/// Imports an encrypted export archive (or another `vault.termessia`) from `src_path`
/// into `target_vault` according to `mode`.
pub fn import_from_file(
    target_vault: &mut Vault,
    src_path: &Path,
    passphrase: &SecretString,
    mode: ImportMode,
) -> Result<ImportReport> {
    let bytes = fs::read(src_path)?;
    import_from_bytes(target_vault, &bytes, passphrase, mode)
}

/// Imports decrypted archive bytes into `target_vault` according to `mode`.
pub fn import_from_bytes(
    target_vault: &mut Vault,
    bytes: &[u8],
    passphrase: &SecretString,
    mode: ImportMode,
) -> Result<ImportReport> {
    let incoming = decrypt_import_bytes(bytes, passphrase)?;
    Ok(apply_import_data(target_vault, incoming, mode))
}

fn apply_import_data(
    target_vault: &mut Vault,
    incoming: VaultData,
    mode: ImportMode,
) -> ImportReport {
    match mode {
        ImportMode::Merge => {
            let hosts_count = incoming.active_hosts().count();
            let idents_count = incoming.active_identities().count();
            let known_count = incoming
                .known_hosts
                .values()
                .filter(|k| !k.is_deleted())
                .count();
            let snippets_count = incoming.active_snippets().count();
            let groups_count = incoming.active_groups().count();

            let merge_summary = target_vault.merge_from(&incoming);
            ImportReport {
                hosts_imported: hosts_count,
                identities_imported: idents_count,
                known_hosts_imported: known_count,
                snippets_imported: snippets_count,
                groups_imported: groups_count,
                merge_summary,
            }
        }
        ImportMode::ImportAsCopies => {
            let now = Utc::now();
            let mut cloned = VaultData::new();
            let mut group_id_map: HashMap<Uuid, Uuid> = HashMap::new();
            let mut ident_id_map: HashMap<Uuid, Uuid> = HashMap::new();
            let mut host_id_map: HashMap<Uuid, Uuid> = HashMap::new();

            // Pre-allocate new UUIDs for active records so cross-references remap cleanly
            for g in incoming.active_groups() {
                group_id_map.insert(g.id(), Uuid::new_v4());
            }
            for i in incoming.active_identities() {
                ident_id_map.insert(i.id(), Uuid::new_v4());
            }
            for h in incoming.active_hosts() {
                host_id_map.insert(h.id(), Uuid::new_v4());
            }

            let mut report = ImportReport::default();

            for g in incoming.active_groups() {
                let mut copy = g.clone();
                copy.meta = RecordMeta::new_at(now);
                copy.meta.id = group_id_map[&g.id()];
                copy.parent_id = copy.parent_id.and_then(|pid| group_id_map.get(&pid).copied());
                cloned.upsert_group(copy);
                report.groups_imported += 1;
            }

            for i in incoming.active_identities() {
                let mut copy = i.clone();
                copy.meta = RecordMeta::new_at(now);
                copy.meta.id = ident_id_map[&i.id()];
                cloned.upsert_identity(copy);
                report.identities_imported += 1;
            }

            for h in incoming.active_hosts() {
                let mut copy = h.clone();
                copy.meta = RecordMeta::new_at(now);
                copy.meta.id = host_id_map[&h.id()];
                copy.group_id = copy.group_id.and_then(|gid| group_id_map.get(&gid).copied());
                copy.jump_host_id = copy
                    .jump_host_id
                    .and_then(|jid| host_id_map.get(&jid).copied());
                if let crate::models::HostAuth::Identity { identity_id } = &mut copy.auth
                    && let Some(mapped) = ident_id_map.get(identity_id)
                {
                    *identity_id = *mapped;
                }
                for pf in &mut copy.port_forwards {
                    pf.id = Uuid::new_v4();
                }
                cloned.upsert_host(copy);
                report.hosts_imported += 1;
            }

            for k in incoming.known_hosts.values().filter(|k| !k.is_deleted()) {
                let mut copy = k.clone();
                copy.meta = RecordMeta::new_at(now);
                cloned.upsert_known_host(copy);
                report.known_hosts_imported += 1;
            }

            for s in incoming.active_snippets() {
                let mut copy = s.clone();
                copy.meta = RecordMeta::new_at(now);
                cloned.upsert_snippet(copy);
                report.snippets_imported += 1;
            }

            report.merge_summary = target_vault.merge_from(&cloned);
            report
        }
    }
}

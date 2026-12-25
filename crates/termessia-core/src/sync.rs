use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use chrono::Utc;
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use uuid::Uuid;

use crate::error::{Result, TermessiaError};
use crate::models::MergeSummary;
use crate::storage::VaultStorage;
use crate::vault::{VAULT_FILENAME, VAULT_MAGIC, Vault};

/// Outcome of a folder synchronization pass (`sync_now` or `save_with_merge`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SyncReport {
    /// True if `vault.termessia` on disk had external changes that were merged.
    pub external_vault_merged: bool,
    /// Conflict copy files discovered, decrypted, merged, archived to local backups, and cleaned up.
    pub resolved_conflict_files: Vec<PathBuf>,
    /// Conflict-like files that could not be decrypted (e.g. still syncing or different key).
    /// These files are NEVER deleted so zero data can be lost.
    pub skipped_conflict_files: Vec<PathBuf>,
    /// Aggregate record-level merge statistics across the disk vault and all conflict copies.
    pub merge_summary: MergeSummary,
    /// True if a merged `vault.termessia` was written back to disk.
    pub wrote_vault: bool,
}

impl SyncReport {
    pub fn has_sync_activity(&self) -> bool {
        self.external_vault_merged
            || !self.resolved_conflict_files.is_empty()
            || self.merge_summary.has_changes()
            || self.wrote_vault
    }
}

/// Folder-based synchronization engine for `vault.termessia`.
///
/// Works seamlessly with Dropbox, iCloud Drive, Google Drive, Syncthing,
/// OneDrive, Nextcloud, or USB drives:
/// - The external sync tool moves bytes; Termessia only reads and writes files.
/// - Detects external edits to `vault.termessia` via SHA-256 content tracking
///   and merges records before saving so concurrent edits never overwrite each other.
/// - Discovers sync conflict copies (Dropbox, Syncthing, iCloud, Google Drive,
///   OneDrive, Nextcloud, etc.), decrypts and merges every record with zero data loss,
///   atomically persists the merged `vault.termessia`, and ONLY THEN archives the
///   conflict copy into local `backup_dir` before removing it from the sync folder.
#[derive(Debug, Clone)]
pub struct VaultSyncEngine {
    storage: VaultStorage,
    last_synced_hash: Option<[u8; 32]>,
}

impl VaultSyncEngine {
    pub fn new(storage: VaultStorage) -> Self {
        Self {
            storage,
            last_synced_hash: None,
        }
    }

    pub fn storage(&self) -> &VaultStorage {
        &self.storage
    }

    pub fn last_synced_hash(&self) -> Option<[u8; 32]> {
        self.last_synced_hash
    }

    /// Records the SHA-256 hash of the currently loaded `vault.termessia` file on disk
    /// (typically called right after unlocking).
    pub fn mark_current_disk_synced(&mut self) -> Result<()> {
        if self.storage.exists() {
            let bytes = self.storage.read_raw()?;
            self.last_synced_hash = Some(sha256_bytes(&bytes));
        }
        Ok(())
    }

    /// Lightweight check whether `vault.termessia` changed externally OR any
    /// conflict copy files are present in `vault_dir`.
    pub fn has_pending_remote_changes(&self, vault_id: Uuid) -> Result<bool> {
        if self.storage.exists() {
            let disk_bytes = self.storage.read_raw()?;
            let disk_hash = sha256_bytes(&disk_bytes);
            if self.last_synced_hash != Some(disk_hash) {
                return Ok(true);
            }
        }
        let conflicts = discover_conflict_files(self.storage.vault_dir(), vault_id)?;
        Ok(!conflicts.is_empty())
    }

    /// Performs a full folder sync without forcing a write if nothing changed:
    /// 1. If `vault.termessia` on disk differs from `last_synced_hash`, decrypts and merges it.
    /// 2. Scans `vault_dir` for conflict copies belonging to `vault.vault_id()`, decrypts and merges them.
    /// 3. If any merge occurred or conflict files were resolved, atomically writes the
    ///    merged `vault.termessia`, updates `last_synced_hash`, and archives+removes resolved conflicts.
    pub fn sync_now(&mut self, vault: &mut Vault) -> Result<SyncReport> {
        self.sync_internal(vault, false)
    }

    /// Merges any external disk changes and conflict copies FIRST, then atomically
    /// writes the merged `vault` to `vault.termessia` and archives resolved conflict copies.
    ///
    /// Always use this when saving local edits so concurrent edits from another device
    /// are never clobbered!
    pub fn save_with_merge(&mut self, vault: &mut Vault) -> Result<SyncReport> {
        self.sync_internal(vault, true)
    }

    /// Switches storage to a new folder (e.g., user selects Dropbox/Syncthing folder
    /// or switches back to local mode) safely:
    /// - If target folder has no `vault.termessia`, writes `vault` there.
    /// - If target folder has a `vault.termessia` with the SAME `vault_id`, merges and saves!
    /// - If target folder has a `vault.termessia` with a DIFFERENT `vault_id`, returns an error
    ///   without overwriting the other vault!
    pub fn switch_storage(
        &mut self,
        new_storage: VaultStorage,
        vault: &mut Vault,
    ) -> Result<SyncReport> {
        if new_storage.exists() {
            let raw = new_storage.read_raw()?;
            let header = Vault::inspect_header(&raw)?;
            if header.vault_id != vault.vault_id() {
                return Err(TermessiaError::InvalidFormat(
                    "selected folder already contains a different Termessia vault; lock and unlock that vault instead of overwriting it".into(),
                ));
            }
        }

        self.storage = new_storage;
        self.last_synced_hash = None;
        self.sync_internal(vault, true)
    }

    fn sync_internal(&mut self, vault: &mut Vault, force_save: bool) -> Result<SyncReport> {
        let mut report = SyncReport::default();
        let vault_id = vault.vault_id();
        let mut need_write = force_save;

        // Step 1: Check if primary `vault.termessia` on disk changed externally.
        if self.storage.exists() {
            let disk_bytes = self.storage.read_raw()?;
            let disk_hash = sha256_bytes(&disk_bytes);

            if self.last_synced_hash != Some(disk_hash) {
                match Vault::from_bytes_with_dek(&disk_bytes, vault.dek().clone()) {
                    Ok(disk_vault) => {
                        if disk_vault.vault_id() == vault_id {
                            let summary = vault.merge_from(&disk_vault.data);
                            accumulate_summary(&mut report.merge_summary, &summary);
                            report.external_vault_merged = true;
                            // If local had changes not present on disk, we must write the merged vault back!
                            if vault.data != disk_vault.data {
                                need_write = true;
                            } else if !force_save {
                                // Disk already equals merged state; no write needed unless conflicts exist.
                                self.last_synced_hash = Some(disk_hash);
                            }
                        } else {
                            return Err(TermessiaError::InvalidFormat(
                                "vault.termessia on disk belongs to a different vault_id".into(),
                            ));
                        }
                    }
                    Err(err) => {
                        // Never silently overwrite an unreadable external vault on disk!
                        return Err(err);
                    }
                }
            }
        } else {
            need_write = true;
        }

        // Step 2: Discover and merge all conflict copies belonging to this vault_id.
        let conflict_candidates = discover_conflict_files(self.storage.vault_dir(), vault_id)?;
        let mut merged_conflicts = Vec::new();

        for path in conflict_candidates {
            match fs::read(&path)
                .map_err(TermessiaError::from)
                .and_then(|bytes| Vault::from_bytes_with_dek(&bytes, vault.dek().clone()))
            {
                Ok(conflict_vault) => {
                    let summary = vault.merge_from(&conflict_vault.data);
                    accumulate_summary(&mut report.merge_summary, &summary);
                    merged_conflicts.push(path);
                    need_write = true;
                }
                Err(_) => {
                    // Could be a partially synced file or encrypted with a different key.
                    // Never delete unreadable conflict files!
                    report.skipped_conflict_files.push(path);
                }
            }
        }

        // Step 3: Atomically persist merged `vault.termessia` BEFORE removing any conflict copies!
        if need_write {
            let bytes = vault.to_bytes()?;
            self.storage.write_atomic(&bytes)?;
            self.last_synced_hash = Some(sha256_bytes(&bytes));
            report.wrote_vault = true;
        }

        // Step 4: Archive each merged conflict copy into local `backup_dir` and remove from sync folder.
        for conflict_path in merged_conflicts {
            if archive_conflict_file(&conflict_path, self.storage.backup_dir()).is_ok() {
                let _ = fs::remove_file(&conflict_path);
                report.resolved_conflict_files.push(conflict_path);
            } else {
                // If archiving failed for any reason, leave original conflict file untouched.
                report.skipped_conflict_files.push(conflict_path);
            }
        }

        Ok(report)
    }
}

/// Discovers conflict copy files in `vault_dir` that match Termessia's magic header
/// and belong to `expected_vault_id`.
///
/// Recognizes conflict naming conventions from Dropbox, Syncthing, iCloud Drive,
/// Google Drive, OneDrive, Nextcloud, and manual copies, e.g.:
/// - `vault (User's conflicted copy 2026-12-23).termessia`
/// - `vault.sync-conflict-20261223-231500-ABCDEFG.termessia`
/// - `vault 2.termessia`, `vault.termessia 2`
/// - `vault (1).termessia`, `vault - Copy.termessia`
/// - `vault-MacBookPro.termessia`
pub fn discover_conflict_files(vault_dir: &Path, expected_vault_id: Uuid) -> Result<Vec<PathBuf>> {
    if !vault_dir.is_dir() {
        return Ok(Vec::new());
    }

    let mut matches = Vec::new();
    for entry in fs::read_dir(vault_dir)? {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };

        if !is_conflict_filename_candidate(name) {
            continue;
        }

        // Verify file starts with Termessia vault magic and has matching vault_id
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        if !bytes.starts_with(&VAULT_MAGIC) {
            continue;
        }
        if let Ok(header) = Vault::inspect_header(&bytes)
            && header.vault_id == expected_vault_id
        {
            matches.push(path);
        }
    }

    matches.sort();
    Ok(matches)
}

/// Checks whether a filename is a plausible sync conflict copy of `vault.termessia`.
pub fn is_conflict_filename_candidate(name: &str) -> bool {
    // Never treat the primary vault file, hidden/temp files, or backups as conflict copies.
    if name == VAULT_FILENAME
        || name.starts_with('.')
        || name.ends_with(".bak")
        || name.ends_with(".tmp")
        || name.ends_with(".part")
    {
        return false;
    }

    let lower = name.to_ascii_lowercase();
    lower.starts_with("vault") && lower.contains("termessia")
}

fn archive_conflict_file(conflict_path: &Path, backup_dir: &Path) -> Result<PathBuf> {
    fs::create_dir_all(backup_dir)?;
    let raw = fs::read(conflict_path)?;
    let orig_name = conflict_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("conflict");
    let sanitized: String = orig_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();

    let timestamp = Utc::now().format("%Y%m%dT%H%M%S%.3fZ");
    let mut seq: u32 = 0;
    let dest = loop {
        let candidate = backup_dir.join(format!("conflict.{timestamp}.{seq:03}.{sanitized}.bak"));
        if !candidate.exists() {
            break candidate;
        }
        seq += 1;
    };

    let mut tmp = NamedTempFile::new_in(backup_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(&raw)?;
    tmp.flush()?;
    tmp.as_file().sync_all()?;
    tmp.persist(&dest).map_err(|e| e.error)?;
    Ok(dest)
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

fn accumulate_summary(total: &mut MergeSummary, delta: &MergeSummary) {
    total.added += delta.added;
    total.updated += delta.updated;
    total.unchanged += delta.unchanged;
    total.tie_broken += delta.tie_broken;
}

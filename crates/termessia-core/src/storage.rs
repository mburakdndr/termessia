use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use chrono::Utc;
use directories::ProjectDirs;
use tempfile::NamedTempFile;

use crate::crypto::RecoveryKey;
use crate::error::{Result, TermessiaError};
use crate::secret::{KeyMaterial, SecretString};
use crate::vault::{VAULT_FILENAME, Vault};

/// Default number of rolling encrypted local backups to keep.
pub const DEFAULT_MAX_BACKUPS: usize = 10;

/// Manages atomic persistence and rolling encrypted local backups for `vault.termessia`.
///
/// `vault_dir` may be either the default local application directory OR any
/// user-selected sync folder (Dropbox, iCloud Drive, Google Drive, Syncthing, USB).
/// `backup_dir` is always kept local so rolling backups do not pollute sync folders.
#[derive(Debug, Clone)]
pub struct VaultStorage {
    vault_dir: PathBuf,
    backup_dir: PathBuf,
    max_backups: usize,
}

impl VaultStorage {
    pub fn new(vault_dir: PathBuf, backup_dir: PathBuf, max_backups: usize) -> Self {
        Self {
            vault_dir,
            backup_dir,
            max_backups,
        }
    }

    /// Resolves the platform-native local directories for Termessia (fully local mode
    /// when no external sync folder is configured).
    pub fn default_local() -> Result<Self> {
        let proj_dirs = ProjectDirs::from("org", "termessia", "Termessia").ok_or_else(|| {
            TermessiaError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "could not resolve OS application data directory",
            ))
        })?;
        let data_dir = proj_dirs.data_local_dir().to_path_buf();
        let backup_dir = data_dir.join("backups");
        Ok(Self::new(data_dir, backup_dir, DEFAULT_MAX_BACKUPS))
    }

    /// Creates a storage instance targeting a user-chosen sync folder while keeping
    /// rolling backups in the local application backup directory.
    pub fn with_sync_folder(sync_dir: PathBuf) -> Result<Self> {
        let local = Self::default_local()?;
        Ok(Self::new(sync_dir, local.backup_dir, DEFAULT_MAX_BACKUPS))
    }

    pub fn vault_dir(&self) -> &Path {
        &self.vault_dir
    }

    pub fn backup_dir(&self) -> &Path {
        &self.backup_dir
    }

    pub fn vault_path(&self) -> PathBuf {
        self.vault_dir.join(VAULT_FILENAME)
    }

    pub fn exists(&self) -> bool {
        self.vault_path().is_file()
    }

    pub fn read_raw(&self) -> Result<Vec<u8>> {
        let path = self.vault_path();
        if !path.is_file() {
            return Err(TermessiaError::VaultNotFound(path.display().to_string()));
        }
        Ok(fs::read(&path)?)
    }

    /// Atomically writes `bytes` to `vault.termessia`:
    /// 1. If an existing `vault.termessia` is present and `max_backups > 0`, saves an
    ///    encrypted rolling backup into `backup_dir` and prunes old backups.
    /// 2. Writes to a temporary file inside `vault_dir` (same filesystem).
    /// 3. Sets owner-only file permissions (`0o600`) on Unix.
    /// 4. Flushes and `fsync`s the temporary file.
    /// 5. Atomically replaces `vault.termessia` via rename (`persist`).
    /// 6. Syncs the parent directory on Unix (best-effort).
    ///
    /// Returns the path of the created backup file, if one was created.
    pub fn write_atomic(&self, bytes: &[u8]) -> Result<Option<PathBuf>> {
        fs::create_dir_all(&self.vault_dir)?;
        let target = self.vault_path();

        let backup_created = if target.is_file() && self.max_backups > 0 {
            Some(self.create_backup_from(&target)?)
        } else {
            None
        };

        let mut tmp = NamedTempFile::new_in(&self.vault_dir)?;
        set_restrictive_permissions(tmp.path())?;
        tmp.write_all(bytes)?;
        tmp.flush()?;
        tmp.as_file().sync_all()?;

        tmp.persist(&target).map_err(|e| e.error)?;
        sync_dir(&self.vault_dir);

        Ok(backup_created)
    }

    /// Encrypts and atomically saves `vault` to disk.
    pub fn save_vault(&self, vault: &mut Vault) -> Result<Option<PathBuf>> {
        let bytes = vault.to_bytes()?;
        self.write_atomic(&bytes)
    }

    /// Loads and unlocks `vault.termessia` with a master password.
    pub fn load_vault_with_password(&self, master_password: &SecretString) -> Result<Vault> {
        let bytes = self.read_raw()?;
        Vault::from_bytes_with_password(&bytes, master_password)
    }

    /// Loads and unlocks `vault.termessia` with a recovery key.
    pub fn load_vault_with_recovery_key(&self, recovery_key: &RecoveryKey) -> Result<Vault> {
        let bytes = self.read_raw()?;
        Vault::from_bytes_with_recovery_key(&bytes, recovery_key)
    }

    /// Loads and unlocks `vault.termessia` with a DEK retrieved from the OS keyring.
    pub fn load_vault_with_dek(&self, dek: KeyMaterial) -> Result<Vault> {
        let bytes = self.read_raw()?;
        Vault::from_bytes_with_dek(&bytes, dek)
    }

    /// Lists encrypted local backups sorted newest-first.
    pub fn list_backups(&self) -> Result<Vec<PathBuf>> {
        if !self.backup_dir.is_dir() {
            return Ok(Vec::new());
        }

        let mut backups: Vec<PathBuf> = fs::read_dir(&self.backup_dir)?
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| {
                path.is_file()
                    && path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("vault.") && n.ends_with(".termessia.bak"))
            })
            .collect();

        // Filenames contain ISO-8601 UTC timestamp + sequence number, so reverse lexical order is newest-first.
        backups.sort();
        backups.reverse();
        Ok(backups)
    }

    /// Atomically restores an encrypted backup file over `vault.termessia`
    /// (first backing up the current vault if present).
    pub fn restore_backup(&self, backup_path: &Path) -> Result<Option<PathBuf>> {
        if !backup_path.is_file() {
            return Err(TermessiaError::VaultNotFound(
                backup_path.display().to_string(),
            ));
        }
        let bytes = fs::read(backup_path)?;
        // Validate that the backup is at least a structurally valid Termessia vault before overwriting.
        let _ = Vault::inspect_header(&bytes)?;
        self.write_atomic(&bytes)
    }

    fn create_backup_from(&self, existing_vault: &Path) -> Result<PathBuf> {
        fs::create_dir_all(&self.backup_dir)?;
        let raw = fs::read(existing_vault)?;
        let timestamp = Utc::now().format("%Y%m%dT%H%M%S%.3fZ");

        let mut seq: u32 = 0;
        let backup_path = loop {
            let candidate = self
                .backup_dir
                .join(format!("vault.{timestamp}.{seq:03}.termessia.bak"));
            if !candidate.exists() {
                break candidate;
            }
            seq += 1;
        };

        let mut tmp = NamedTempFile::new_in(&self.backup_dir)?;
        set_restrictive_permissions(tmp.path())?;
        tmp.write_all(&raw)?;
        tmp.flush()?;
        tmp.as_file().sync_all()?;
        tmp.persist(&backup_path).map_err(|e| e.error)?;

        self.prune_backups()?;
        Ok(backup_path)
    }

    fn prune_backups(&self) -> Result<()> {
        let backups = self.list_backups()?;
        if backups.len() > self.max_backups {
            for stale in &backups[self.max_backups..] {
                let _ = fs::remove_file(stale);
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
fn set_restrictive_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let perms = fs::Permissions::from_mode(0o600);
    fs::set_permissions(path, perms)?;
    Ok(())
}

#[cfg(not(unix))]
fn set_restrictive_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn sync_dir(dir: &Path) {
    if let Ok(file) = fs::File::open(dir) {
        let _ = file.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) {}

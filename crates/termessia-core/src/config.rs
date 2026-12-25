use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::error::{Result, TermessiaError};
use crate::storage::{DEFAULT_MAX_BACKUPS, VaultStorage};
use crate::terminal::TerminalTheme;

const CONFIG_FILENAME: &str = "config.json";

/// Application chrome color mode (separate from the terminal emulator's ANSI color theme).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiTheme {
    /// Crisp light workspace surfaces with dark obsidian top tab bar and Termessia teal accents.
    #[default]
    Light,
    /// Full dark obsidian-graphite surfaces with Termessia seafoam-teal accents.
    Dark,
}

impl UiTheme {
    pub fn label(self) -> &'static str {
        match self {
            Self::Light => "Light Workspace",
            Self::Dark => "Obsidian Dark",
        }
    }
}

/// Local, non-secret application preferences stored in the OS config directory.
///
/// Security invariant: `AppConfig` NEVER stores passwords, private keys,
/// recovery keys, or host credentials. All secrets live exclusively in the
/// encrypted `vault.termessia` file (and optionally the DEK in the OS keyring).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppConfig {
    /// Optional user-selected folder for external sync tools (Dropbox, iCloud Drive,
    /// Google Drive, Syncthing, USB). When `None`, Termessia runs 100% locally.
    #[serde(default)]
    pub sync_folder: Option<PathBuf>,
    /// Whether the user opted into "Remember me" via the OS keyring.
    #[serde(default)]
    pub remember_vault_in_keyring: bool,
    /// Terminal monospace font size in logical pixels.
    #[serde(default = "default_font_size")]
    pub terminal_font_size: f32,
    /// Selected terminal color palette.
    #[serde(default)]
    pub terminal_theme: TerminalTheme,
    /// Application UI light/dark appearance mode.
    #[serde(default)]
    pub ui_theme: UiTheme,
    /// Automatic vault idle lock timeout in minutes (`0` = disabled).
    #[serde(default)]
    pub auto_lock_minutes: u32,
    /// SSH keepalive packet interval in seconds (`0` = disabled, default `30`).
    #[serde(default = "default_keepalive_secs")]
    pub keepalive_interval_secs: u32,
    /// Persisted lock state: when `true`, the vault remains locked across app restarts
    /// even if OS keyring "Remember me" is enabled, until explicitly unlocked again.
    #[serde(default)]
    pub vault_locked: bool,
    /// Optional automatic GitHub Releases update check on launch (can be disabled for
    /// strictly offline / zero-external-traffic operation; manual check remains available).
    #[serde(default = "default_auto_check_updates")]
    pub auto_check_updates: bool,
    /// Number of rolling local encrypted backups to retain.
    #[serde(default = "default_max_backups")]
    pub max_backups: usize,
}

fn default_font_size() -> f32 {
    14.0
}

fn default_keepalive_secs() -> u32 {
    30
}

fn default_auto_check_updates() -> bool {
    true
}

fn default_max_backups() -> usize {
    DEFAULT_MAX_BACKUPS
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            sync_folder: None,
            remember_vault_in_keyring: false,
            terminal_font_size: default_font_size(),
            terminal_theme: TerminalTheme::default(),
            ui_theme: UiTheme::default(),
            auto_lock_minutes: 0,
            keepalive_interval_secs: default_keepalive_secs(),
            vault_locked: false,
            auto_check_updates: default_auto_check_updates(),
            max_backups: default_max_backups(),
        }
    }
}

impl AppConfig {
    /// Resolves the default platform config file path (`config.json`).
    pub fn default_path() -> Result<PathBuf> {
        let proj = ProjectDirs::from("org", "termessia", "Termessia").ok_or_else(|| {
            TermessiaError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "could not resolve OS config directory",
            ))
        })?;
        Ok(proj.config_dir().join(CONFIG_FILENAME))
    }

    /// Loads `AppConfig` from `path`, returning `AppConfig::default()` if the file does not exist.
    pub fn load_from(path: &Path) -> Result<Self> {
        if !path.is_file() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)?;
        serde_json::from_str(&raw).map_err(|e| TermessiaError::Serialization(e.to_string()))
    }

    /// Loads `AppConfig` from the default OS config path.
    pub fn load_default() -> Result<Self> {
        let path = Self::default_path()?;
        Self::load_from(&path)
    }

    /// Atomically saves `AppConfig` to `path`.
    pub fn save_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
            let mut tmp = NamedTempFile::new_in(parent)?;
            let json = serde_json::to_vec_pretty(self)
                .map_err(|e| TermessiaError::Serialization(e.to_string()))?;
            tmp.write_all(&json)?;
            tmp.flush()?;
            tmp.as_file().sync_all()?;
            tmp.persist(path).map_err(|e| e.error)?;
            Ok(())
        } else {
            Err(TermessiaError::InvalidFormat(
                "config path has no parent directory".into(),
            ))
        }
    }

    /// Atomically saves `AppConfig` to the default OS config path.
    pub fn save_default(&self) -> Result<()> {
        let path = Self::default_path()?;
        self.save_to(&path)
    }

    /// Builds the active `VaultStorage` for this configuration:
    /// - If `sync_folder` is set, reads/writes `vault.termessia` in that folder while
    ///   keeping rolling encrypted backups in the local application directory.
    /// - If `sync_folder` is `None`, operates 100% locally.
    pub fn build_storage(&self) -> Result<VaultStorage> {
        let local = VaultStorage::default_local()?;
        let backup_dir = local.backup_dir().to_path_buf();
        let vault_dir = match &self.sync_folder {
            Some(dir) => dir.clone(),
            None => local.vault_dir().to_path_buf(),
        };
        Ok(VaultStorage::new(vault_dir, backup_dir, self.max_backups))
    }
}

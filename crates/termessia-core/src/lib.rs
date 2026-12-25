//! `termessia-core` — Platform-independent core logic for Termessia.
//!
//! Zero GUI dependencies, zero network telemetry, zero developer backend.

pub mod config;
pub mod crypto;
pub mod error;
pub mod keygen;
pub mod keyring;
pub mod models;
pub mod port_forward;
pub mod secret;
pub mod sftp;
pub mod ssh;
pub mod ssh_config;
pub mod storage;
pub mod sync;
pub mod terminal;
pub mod transfer;
pub mod update;
pub mod vault;

pub use config::{AppConfig, UiTheme};
pub use crypto::{KdfParams, RecoveryKey};
pub use error::{Result, TermessiaError};
pub use keygen::{GeneratedKeypair, extract_public_key_openssh, generate_ed25519_keypair};
pub use keyring::{KeyringStore, MemoryKeyring, OsKeyring};
pub use models::{
    GroupEntry, HostAuth, HostEntry, HostKeyVerification, IdentityEntry, IdentityKind,
    KnownHostEntry, MergeSummary, PortForwardKind, PortForwardRule, RecordMeta, SnippetEntry,
    VaultData, VaultRecord,
};
pub use port_forward::PortForwardEvent;
pub use secret::{KeyMaterial, SecretBytes, SecretString};
pub use sftp::{
    RemoteFileEntry, SftpCommand, SftpEvent, TransferDirection, join_remote_path,
    remote_parent_dir,
};
pub use ssh::{
    HostKeyDecision, HostKeyInfo, HostKeyPrompt, HostKeyPromptReason, KeyboardInteractivePrompt,
    KeyboardInteractivePromptItem, SshAuth, SshCommand, SshConnectConfig, SshConnectionState,
    SshEvent, SshSessionHandle, spawn_ssh_session,
};
pub use ssh_config::{
    ParsedSshHost, SshConfigImportOptions, SshConfigImportReport, default_ssh_config_path,
    import_ssh_config_into_vault, parse_ssh_config_file, parse_ssh_config_str,
};
pub use storage::{DEFAULT_MAX_BACKUPS, VaultStorage};
pub use sync::{
    SyncReport, VaultSyncEngine, discover_conflict_files, is_conflict_filename_candidate,
};
pub use terminal::{
    CursorKind, CursorSnapshot, KeyModifiers, RenderedCell, RgbColor, TerminalEmulator,
    TerminalKey, TerminalNotification, TerminalPalette, TerminalSearchMatch, TerminalSize,
    TerminalSnapshot, TerminalTheme,
};
pub use transfer::{
    EXPORT_EXTENSION, EXPORT_FORMAT_VERSION, EXPORT_MAGIC, ExportHeader, ImportMode, ImportReport,
    decrypt_import_bytes, export_vault_to_bytes, export_vault_to_file, import_from_bytes,
    import_from_file,
};
pub use update::{
    GITHUB_LATEST_RELEASE_API, GITHUB_RELEASES_URL, PROJECT_PAGE_URL, ReleaseAssetInfo, UpdateInfo,
    check_latest_release, is_newer_version, parse_semver, select_asset_for_platform,
};
pub use vault::{VAULT_FILENAME, VAULT_FORMAT_VERSION, VAULT_MAGIC, Vault, VaultHeader};

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use chrono::{DateTime, Utc};
use russh::client;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::FileAttributes;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::error::{Result, TermessiaError};
use crate::ssh::{SshEvent, TermessiaSshHandler};

const TRANSFER_CHUNK_BYTES: usize = 64 * 1024;

/// Remote directory entry returned by SFTP `read_dir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteFileEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    pub modified: Option<DateTime<Utc>>,
    pub permissions: Option<u32>,
}

/// Direction of an SFTP file transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferDirection {
    Upload,
    Download,
}

/// SFTP commands sent from UI/caller to the active SSH session.
#[derive(Debug, Clone)]
pub enum SftpCommand {
    /// Lists a remote directory. `None` resolves the remote home directory (`"."`).
    ListDir { path: Option<String> },
    /// Uploads a local file to `remote_path`.
    UploadFile {
        transfer_id: Uuid,
        local_path: PathBuf,
        remote_path: String,
    },
    /// Downloads a remote file to `local_path`.
    DownloadFile {
        transfer_id: Uuid,
        remote_path: String,
        local_path: PathBuf,
    },
    /// Creates a remote directory.
    CreateDir { remote_path: String },
    /// Deletes a remote file or empty directory.
    Delete { remote_path: String, is_dir: bool },
    /// Renames or moves a remote file/directory.
    Rename { old_path: String, new_path: String },
    /// Reads a UTF-8 remote text file (bounded by `max_bytes`) for the built-in config editor.
    ReadTextFile {
        remote_path: String,
        max_bytes: usize,
    },
    /// Writes UTF-8 text content directly back to a remote file.
    WriteTextFile {
        remote_path: String,
        content: String,
    },
    /// Updates POSIX permissions (`chmod`, e.g. `0o644` or `0o755`) on a remote file or directory.
    Chmod { remote_path: String, mode: u32 },
}

/// Asynchronous SFTP events emitted back to the UI/caller.
#[derive(Debug, Clone)]
pub enum SftpEvent {
    DirListed {
        path: String,
        entries: Vec<RemoteFileEntry>,
    },
    TransferProgress {
        transfer_id: Uuid,
        label: String,
        direction: TransferDirection,
        bytes_transferred: u64,
        total_bytes: Option<u64>,
        done: bool,
    },
    OperationDone {
        message: String,
        refresh_dir: Option<String>,
    },
    TextFileLoaded {
        remote_path: String,
        content: String,
    },
    Error(String),
}

/// Lazily opens an SFTP subsystem channel over an existing authenticated SSH handle.
pub(crate) async fn open_sftp_session(
    handle: &client::Handle<TermessiaSshHandler>,
) -> Result<SftpSession> {
    let channel = handle
        .channel_open_session()
        .await
        .map_err(|e| TermessiaError::Ssh(format!("failed to open SFTP channel: {e}")))?;
    channel
        .request_subsystem(true, "sftp")
        .await
        .map_err(|e| TermessiaError::Ssh(format!("SFTP subsystem request failed: {e}")))?;
    let sftp = SftpSession::new(channel.into_stream())
        .await
        .map_err(|e| TermessiaError::Ssh(format!("SFTP handshake failed: {e}")))?;
    Ok(sftp)
}

/// Executes a single `SftpCommand` on `sftp` and emits `SshEvent::Sftp(...)` updates.
pub(crate) async fn execute_sftp_command(
    sftp: Arc<SftpSession>,
    cmd: SftpCommand,
    event_tx: mpsc::UnboundedSender<SshEvent>,
    wake_ui: Arc<dyn Fn() + Send + Sync>,
) {
    let emit = |ev: SftpEvent| {
        let _ = event_tx.send(SshEvent::Sftp(ev));
        wake_ui();
    };

    match cmd {
        SftpCommand::ListDir { path } => match list_dir_impl(&sftp, path).await {
            Ok((resolved_path, entries)) => emit(SftpEvent::DirListed {
                path: resolved_path,
                entries,
            }),
            Err(e) => emit(SftpEvent::Error(e.to_string())),
        },
        SftpCommand::UploadFile {
            transfer_id,
            local_path,
            remote_path,
        } => {
            let label = local_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("upload")
                .to_owned();
            let parent = remote_parent_dir(&remote_path);
            match upload_file_impl(&sftp, &local_path, &remote_path, |done_bytes, total| {
                emit(SftpEvent::TransferProgress {
                    transfer_id,
                    label: label.clone(),
                    direction: TransferDirection::Upload,
                    bytes_transferred: done_bytes,
                    total_bytes: total,
                    done: false,
                });
            })
            .await
            {
                Ok(total) => {
                    emit(SftpEvent::TransferProgress {
                        transfer_id,
                        label: label.clone(),
                        direction: TransferDirection::Upload,
                        bytes_transferred: total,
                        total_bytes: Some(total),
                        done: true,
                    });
                    emit(SftpEvent::OperationDone {
                        message: format!("Uploaded {label} ({} bytes)", total),
                        refresh_dir: Some(parent),
                    });
                }
                Err(e) => emit(SftpEvent::Error(format!("Upload failed: {e}"))),
            }
        }
        SftpCommand::DownloadFile {
            transfer_id,
            remote_path,
            local_path,
        } => {
            let label = remote_path
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or("download")
                .to_owned();
            match download_file_impl(&sftp, &remote_path, &local_path, |done_bytes, total| {
                emit(SftpEvent::TransferProgress {
                    transfer_id,
                    label: label.clone(),
                    direction: TransferDirection::Download,
                    bytes_transferred: done_bytes,
                    total_bytes: total,
                    done: false,
                });
            })
            .await
            {
                Ok(total) => {
                    emit(SftpEvent::TransferProgress {
                        transfer_id,
                        label: label.clone(),
                        direction: TransferDirection::Download,
                        bytes_transferred: total,
                        total_bytes: Some(total),
                        done: true,
                    });
                    emit(SftpEvent::OperationDone {
                        message: format!(
                            "Downloaded {label} ({} bytes) to {}",
                            total,
                            local_path.display()
                        ),
                        refresh_dir: None,
                    });
                }
                Err(e) => emit(SftpEvent::Error(format!("Download failed: {e}"))),
            }
        }
        SftpCommand::CreateDir { remote_path } => {
            let parent = remote_parent_dir(&remote_path);
            match sftp.create_dir(remote_path.clone()).await {
                Ok(()) => emit(SftpEvent::OperationDone {
                    message: format!("Created folder {remote_path}"),
                    refresh_dir: Some(parent),
                }),
                Err(e) => emit(SftpEvent::Error(format!("Create folder failed: {e}"))),
            }
        }
        SftpCommand::Delete {
            remote_path,
            is_dir,
        } => {
            let parent = remote_parent_dir(&remote_path);
            let res = if is_dir {
                sftp.remove_dir(remote_path.clone()).await
            } else {
                sftp.remove_file(remote_path.clone()).await
            };
            match res {
                Ok(()) => emit(SftpEvent::OperationDone {
                    message: format!("Deleted {remote_path}"),
                    refresh_dir: Some(parent),
                }),
                Err(e) => emit(SftpEvent::Error(format!("Delete failed: {e}"))),
            }
        }
        SftpCommand::Rename { old_path, new_path } => {
            let parent = remote_parent_dir(&new_path);
            match sftp.rename(old_path.clone(), new_path.clone()).await {
                Ok(()) => emit(SftpEvent::OperationDone {
                    message: format!("Renamed to {new_path}"),
                    refresh_dir: Some(parent),
                }),
                Err(e) => emit(SftpEvent::Error(format!("Rename failed: {e}"))),
            }
        }
        SftpCommand::ReadTextFile {
            remote_path,
            max_bytes,
        } => match read_text_file_impl(&sftp, &remote_path, max_bytes).await {
            Ok(content) => emit(SftpEvent::TextFileLoaded {
                remote_path,
                content,
            }),
            Err(e) => emit(SftpEvent::Error(format!("Open file failed: {e}"))),
        },
        SftpCommand::WriteTextFile {
            remote_path,
            content,
        } => {
            let parent = remote_parent_dir(&remote_path);
            match write_text_file_impl(&sftp, &remote_path, &content).await {
                Ok(n) => emit(SftpEvent::OperationDone {
                    message: format!("Saved {remote_path} ({n} bytes)"),
                    refresh_dir: Some(parent),
                }),
                Err(e) => emit(SftpEvent::Error(format!("Save file failed: {e}"))),
            }
        }
        SftpCommand::Chmod { remote_path, mode } => {
            let parent = remote_parent_dir(&remote_path);
            let attrs = FileAttributes {
                permissions: Some(mode & 0o7777),
                ..Default::default()
            };
            match sftp.set_metadata(&remote_path, attrs).await {
                Ok(()) => emit(SftpEvent::OperationDone {
                    message: format!("Permissions updated to {:04o} on {remote_path}", mode & 0o7777),
                    refresh_dir: Some(parent),
                }),
                Err(e) => emit(SftpEvent::Error(format!("chmod failed: {e}"))),
            }
        }
    }
}

async fn list_dir_impl(
    sftp: &SftpSession,
    path: Option<String>,
) -> Result<(String, Vec<RemoteFileEntry>)> {
    let target = path.unwrap_or_else(|| ".".into());
    let resolved = sftp
        .canonicalize(target.as_str())
        .await
        .unwrap_or(target);

    let read_dir = sftp
        .read_dir(resolved.as_str())
        .await
        .map_err(|e| TermessiaError::Ssh(format!("failed to read remote directory '{resolved}': {e}")))?;

    let mut entries = Vec::new();
    for entry in read_dir {
        let name = entry.file_name();
        let meta = entry.metadata();
        let ft = meta.file_type();
        let full_path = join_remote_path(&resolved, &name);
        let modified = meta.modified().ok().and_then(|st| {
            let dur = st.duration_since(UNIX_EPOCH).ok()?;
            DateTime::<Utc>::from_timestamp(dur.as_secs() as i64, dur.subsec_nanos())
        });
        let permissions = meta.permissions;

        entries.push(RemoteFileEntry {
            name,
            path: full_path,
            is_dir: ft.is_dir(),
            is_symlink: ft.is_symlink(),
            size: meta.len(),
            modified,
            permissions,
        });
    }

    // Directories first, then case-insensitive alphabetical order.
    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    Ok((resolved, entries))
}

async fn upload_file_impl<F>(
    sftp: &SftpSession,
    local_path: &Path,
    remote_path: &str,
    mut on_progress: F,
) -> Result<u64>
where
    F: FnMut(u64, Option<u64>),
{
    let mut local_file = tokio::fs::File::open(local_path).await?;
    let total = local_file.metadata().await.ok().map(|m| m.len());
    let mut remote_file = sftp
        .create(remote_path)
        .await
        .map_err(|e| TermessiaError::Ssh(format!("failed to create remote file '{remote_path}': {e}")))?;

    let mut buf = vec![0u8; TRANSFER_CHUNK_BYTES];
    let mut transferred: u64 = 0;

    loop {
        let n = local_file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        remote_file.write_all(&buf[..n]).await?;
        transferred += n as u64;
        on_progress(transferred, total);
    }

    remote_file.flush().await?;
    remote_file.shutdown().await?;
    Ok(transferred)
}

async fn download_file_impl<F>(
    sftp: &SftpSession,
    remote_path: &str,
    local_path: &Path,
    mut on_progress: F,
) -> Result<u64>
where
    F: FnMut(u64, Option<u64>),
{
    let total = sftp.metadata(remote_path).await.ok().map(|m| m.len());
    let mut remote_file = sftp
        .open(remote_path)
        .await
        .map_err(|e| TermessiaError::Ssh(format!("failed to open remote file '{remote_path}': {e}")))?;

    if let Some(parent) = local_path.parent()
        && !parent.as_os_str().is_empty()
    {
        tokio::fs::create_dir_all(parent).await?;
    }

    let mut local_file = tokio::fs::File::create(local_path).await?;
    let mut buf = vec![0u8; TRANSFER_CHUNK_BYTES];
    let mut transferred: u64 = 0;

    loop {
        let n = remote_file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        local_file.write_all(&buf[..n]).await?;
        transferred += n as u64;
        on_progress(transferred, total);
    }

    local_file.flush().await?;
    local_file.sync_all().await?;
    Ok(transferred)
}

async fn read_text_file_impl(
    sftp: &SftpSession,
    remote_path: &str,
    max_bytes: usize,
) -> Result<String> {
    if let Ok(meta) = sftp.metadata(remote_path).await
        && meta.len() > max_bytes as u64
    {
        return Err(TermessiaError::Ssh(format!(
            "file is too large to edit inline ({} bytes > limit {} bytes); download it instead",
            meta.len(),
            max_bytes
        )));
    }
    let mut file = sftp
        .open(remote_path)
        .await
        .map_err(|e| TermessiaError::Ssh(format!("failed to open '{remote_path}': {e}")))?;

    let mut out = Vec::new();
    let mut chunk = [0u8; 32 * 1024];
    loop {
        let n = file.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        if out.len() + n > max_bytes {
            return Err(TermessiaError::Ssh(format!(
                "file exceeds inline editor limit ({max_bytes} bytes)"
            )));
        }
        out.extend_from_slice(&chunk[..n]);
    }

    String::from_utf8(out).map_err(|_| {
        TermessiaError::Ssh(
            "file does not appear to be valid UTF-8 text; download it instead".into(),
        )
    })
}

async fn write_text_file_impl(
    sftp: &SftpSession,
    remote_path: &str,
    content: &str,
) -> Result<usize> {
    let mut file = sftp
        .create(remote_path)
        .await
        .map_err(|e| TermessiaError::Ssh(format!("failed to write '{remote_path}': {e}")))?;
    let bytes = content.as_bytes();
    file.write_all(bytes).await?;
    file.flush().await?;
    file.shutdown().await?;
    Ok(bytes.len())
}

/// Joins a POSIX remote directory path and child name cleanly.
pub fn join_remote_path(dir: &str, name: &str) -> String {
    if dir == "/" || dir.is_empty() {
        format!("/{name}")
    } else if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

/// Computes the POSIX parent directory for a remote path.
pub fn remote_parent_dir(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        return "/".into();
    }
    match trimmed.rfind('/') {
        Some(0) => "/".into(),
        Some(idx) => trimmed[..idx].to_owned(),
        None => ".".into(),
    }
}

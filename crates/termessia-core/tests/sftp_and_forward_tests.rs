use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use russh::keys::{Algorithm, PrivateKey};
use russh::server::{self, Auth, ChannelOpenHandle, Config, Msg, Server as _, Session};
use russh::{Channel, ChannelId, Pty};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, Status, StatusCode,
};
use tempfile::TempDir;
use termessia_core::{
    HostKeyDecision, PortForwardEvent, PortForwardKind, PortForwardRule, SecretString, SftpCommand,
    SftpEvent, SshAuth, SshConnectConfig, SshConnectionState, SshEvent, join_remote_path,
    remote_parent_dir, spawn_ssh_session,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

// --- Minimal in-memory/tempdir SFTP server handler for real loopback SFTP tests ---

struct TempDirSftpHandler {
    root: PathBuf,
    next_handle: u64,
    open_files: HashMap<SftpHandle, PathBuf>,
    open_dirs: HashMap<SftpHandle, Vec<File>>,
}

impl TempDirSftpHandler {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            next_handle: 1,
            open_files: HashMap::new(),
            open_dirs: HashMap::new(),
        }
    }

    fn resolve(&self, remote: &str) -> PathBuf {
        let trimmed = remote.trim_start_matches('/').trim_start_matches('.');
        let trimmed = trimmed.trim_start_matches('/');
        if trimmed.is_empty() {
            self.root.clone()
        } else {
            self.root.join(trimmed)
        }
    }

    fn alloc_handle(&mut self) -> SftpHandle {
        let id = self.next_handle;
        self.next_handle += 1;
        format!("h-{id}").into()
    }
}

impl russh_sftp::server::Handler for TempDirSftpHandler {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let normalized = if path.is_empty() || path == "." {
            "/".to_owned()
        } else if path.starts_with('/') {
            path
        } else {
            format!("/{path}")
        };
        Ok(Name {
            id,
            files: vec![File::dummy(normalized)],
        })
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        let local = self.resolve(&path);
        let rd = std::fs::read_dir(&local).map_err(|_| StatusCode::NoSuchFile)?;
        let mut files = Vec::new();
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let meta = entry.metadata().map_err(|_| StatusCode::Failure)?;
            let mut attrs = FileAttributes::empty();
            attrs.size = Some(meta.len());
            attrs.permissions = Some(if meta.is_dir() { 0o040755 } else { 0o100644 });
            files.push(File::new(name, attrs));
        }
        let handle = self.alloc_handle();
        self.open_dirs.insert(handle.clone(), files);
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let files = self
            .open_dirs
            .get_mut(&handle)
            .ok_or(StatusCode::Failure)?;
        if files.is_empty() {
            return Err(StatusCode::Eof);
        }
        let batch = std::mem::take(files);
        Ok(Name { id, files: batch })
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let local = self.resolve(&path);
        let meta = std::fs::metadata(&local).map_err(|_| StatusCode::NoSuchFile)?;
        let mut attrs = FileAttributes::empty();
        attrs.size = Some(meta.len());
        attrs.permissions = Some(if meta.is_dir() { 0o040755 } else { 0o100644 });
        Ok(Attrs { id, attrs })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let local = self.resolve(&filename);
        if pflags.contains(OpenFlags::CREATE) || pflags.contains(OpenFlags::TRUNCATE) {
            if let Some(p) = local.parent() {
                let _ = std::fs::create_dir_all(p);
            }
            std::fs::write(&local, b"").map_err(|_| StatusCode::Failure)?;
        } else if !local.exists() {
            return Err(StatusCode::NoSuchFile);
        }
        let handle = self.alloc_handle();
        self.open_files.insert(handle.clone(), local);
        Ok(Handle { id, handle })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let path = self.open_files.get(&handle).ok_or(StatusCode::Failure)?;
        let mut existing = std::fs::read(path).unwrap_or_default();
        let off = offset as usize;
        if existing.len() < off + data.len() {
            existing.resize(off + data.len(), 0);
        }
        existing[off..off + data.len()].copy_from_slice(&data);
        std::fs::write(path, existing).map_err(|_| StatusCode::Failure)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en".into(),
        })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let path = self.open_files.get(&handle).ok_or(StatusCode::Failure)?;
        let bytes = std::fs::read(path).map_err(|_| StatusCode::Failure)?;
        let off = offset as usize;
        if off >= bytes.len() {
            return Err(StatusCode::Eof);
        }
        let end = (off + len as usize).min(bytes.len());
        Ok(Data {
            id,
            data: bytes[off..end].to_vec(),
        })
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        self.open_files.remove(&handle);
        self.open_dirs.remove(&handle);
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en".into(),
        })
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: String,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        std::fs::create_dir_all(self.resolve(&path)).map_err(|_| StatusCode::Failure)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en".into(),
        })
    }

    async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
        std::fs::remove_file(self.resolve(&filename)).map_err(|_| StatusCode::NoSuchFile)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en".into(),
        })
    }

    async fn rmdir(&mut self, id: u32, path: String) -> Result<Status, Self::Error> {
        std::fs::remove_dir(self.resolve(&path)).map_err(|_| StatusCode::Failure)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en".into(),
        })
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: String,
        newpath: String,
    ) -> Result<Status, Self::Error> {
        std::fs::rename(self.resolve(&oldpath), self.resolve(&newpath))
            .map_err(|_| StatusCode::Failure)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en".into(),
        })
    }
}

// --- Full-featured loopback SSH server supporting PTY, SFTP, direct-tcpip, and tcpip_forward ---

#[derive(Clone)]
struct FullTestSshServer {
    sftp_root: PathBuf,
}

impl server::Server for FullTestSshServer {
    type Handler = FullTestSshHandler;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        FullTestSshHandler {
            sftp_root: self.sftp_root.clone(),
            channels: HashMap::new(),
            remote_listeners: HashMap::new(),
        }
    }
}

struct FullTestSshHandler {
    sftp_root: PathBuf,
    channels: HashMap<ChannelId, Channel<Msg>>,
    remote_listeners: HashMap<(String, u32), tokio::task::JoinHandle<()>>,
}

impl server::Handler for FullTestSshHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == "tester" && password == "phase4-pass" {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        self.channels.insert(channel.id(), channel);
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "sftp"
            && let Some(ch) = self.channels.remove(&channel)
        {
            session.channel_success(channel)?;
            let handler = TempDirSftpHandler::new(self.sftp_root.clone());
            russh_sftp::server::run(ch.into_stream(), handler).await;
            return Ok(());
        }
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let target = format!("{host_to_connect}:{port_to_connect}");
        let Ok(mut upstream) = TcpStream::connect(&target).await else {
            return Ok(()); // dropping reply rejects
        };
        reply.accept().await;
        tokio::spawn(async move {
            let mut ssh_stream = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut upstream, &mut ssh_stream).await;
        });
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let listener = match TcpListener::bind((address, *port as u16)).await {
            Ok(l) => l,
            Err(_) => return Ok(false),
        };
        let bound_port = u32::from(listener.local_addr()?.port());
        *port = bound_port;

        let handle = session.handle();
        let bind_addr = address.to_owned();
        let bind_addr_clone = bind_addr.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut incoming, peer)) = listener.accept().await else {
                    break;
                };
                let h = handle.clone();
                let addr = bind_addr_clone.clone();
                tokio::spawn(async move {
                    if let Ok(ch) = h
                        .channel_open_forwarded_tcpip(
                            addr,
                            bound_port,
                            peer.ip().to_string(),
                            u32::from(peer.port()),
                        )
                        .await
                    {
                        let mut ssh_stream = ch.into_stream();
                        let _ = tokio::io::copy_bidirectional(&mut incoming, &mut ssh_stream).await;
                    }
                });
            }
        });
        self.remote_listeners.insert((bind_addr, bound_port), task);
        Ok(true)
    }

    async fn cancel_tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        if let Some(task) = self.remote_listeners.remove(&(address.to_owned(), port)) {
            task.abort();
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

async fn start_full_ssh_server(sftp_root: PathBuf) -> u16 {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let mut cfg = Config::default();
    cfg.keys.push(host_key);
    let cfg = Arc::new(cfg);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut server = FullTestSshServer { sftp_root };

    tokio::spawn(async move {
        let _ = server.run_on_socket(cfg, &listener).await;
    });
    port
}

async fn start_tcp_echo_server(prefix: &'static [u8]) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let mut out = prefix.to_vec();
                    out.extend_from_slice(&buf[..n]);
                    if sock.write_all(&out).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

async fn connect_test_session(
    port: u16,
) -> (
    termessia_core::SshSessionHandle,
    tokio::sync::mpsc::UnboundedReceiver<SshEvent>,
) {
    let cfg = SshConnectConfig::new(
        "127.0.0.1",
        port,
        "tester",
        SshAuth::Password(SecretString::new("phase4-pass")),
    );
    let (handle, mut events) = spawn_ssh_session(
        &tokio::runtime::Handle::current(),
        cfg,
        Arc::new(|| {}),
    );
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(4), events.recv())
        .await
        .expect("connect timeout")
    {
        match ev {
            SshEvent::HostKeyChallenge(p) => p.respond(HostKeyDecision::TrustOnce),
            SshEvent::StateChanged(SshConnectionState::Connected) => break,
            SshEvent::StateChanged(SshConnectionState::Failed(e)) => {
                panic!("test SSH connect failed: {e}");
            }
            _ => {}
        }
    }
    (handle, events)
}

#[tokio::test]
async fn sftp_list_mkdir_upload_download_rename_and_delete() {
    let remote_dir = TempDir::new().unwrap();
    let local_dir = TempDir::new().unwrap();
    let ssh_port = start_full_ssh_server(remote_dir.path().to_path_buf()).await;
    let (handle, mut events) = connect_test_session(ssh_port).await;

    // 1. Create remote folder
    handle.send_sftp(SftpCommand::CreateDir {
        remote_path: "/releases".into(),
    });
    loop {
        match tokio::time::timeout(Duration::from_secs(3), events.recv())
            .await
            .unwrap()
            .unwrap()
        {
            SshEvent::Sftp(SftpEvent::OperationDone { .. }) => break,
            SshEvent::Sftp(SftpEvent::Error(e)) => panic!("mkdir error: {e}"),
            _ => {}
        }
    }

    // 2. Upload local file (140 KiB -> exercises multi-chunk 64 KiB streaming!)
    let upload_src = local_dir.path().join("payload.bin");
    let payload: Vec<u8> = (0..140_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&upload_src, &payload).unwrap();

    handle.send_sftp(SftpCommand::UploadFile {
        transfer_id: Uuid::new_v4(),
        local_path: upload_src,
        remote_path: "/releases/payload.bin".into(),
    });
    let mut saw_upload_progress = false;
    loop {
        match tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .unwrap()
            .unwrap()
        {
            SshEvent::Sftp(SftpEvent::TransferProgress { done, .. }) => {
                saw_upload_progress = true;
                let _ = done;
            }
            SshEvent::Sftp(SftpEvent::OperationDone { .. }) => break,
            SshEvent::Sftp(SftpEvent::Error(e)) => panic!("upload error: {e}"),
            _ => {}
        }
    }
    assert!(saw_upload_progress);

    // 3. List remote directory and verify uploaded file appears
    handle.send_sftp(SftpCommand::ListDir {
        path: Some("/releases".into()),
    });
    loop {
        match tokio::time::timeout(Duration::from_secs(3), events.recv())
            .await
            .unwrap()
            .unwrap()
        {
            SshEvent::Sftp(SftpEvent::DirListed { path, entries }) => {
                assert_eq!(path, "/releases");
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].name, "payload.bin");
                assert_eq!(entries[0].size, payload.len() as u64);
                break;
            }
            SshEvent::Sftp(SftpEvent::Error(e)) => panic!("list error: {e}"),
            _ => {}
        }
    }

    // 4. Rename remote file
    handle.send_sftp(SftpCommand::Rename {
        old_path: "/releases/payload.bin".into(),
        new_path: "/releases/artifact.bin".into(),
    });
    loop {
        match tokio::time::timeout(Duration::from_secs(3), events.recv())
            .await
            .unwrap()
            .unwrap()
        {
            SshEvent::Sftp(SftpEvent::OperationDone { .. }) => break,
            SshEvent::Sftp(SftpEvent::Error(e)) => panic!("rename error: {e}"),
            _ => {}
        }
    }

    // 5. Download renamed file back and compare byte-for-byte
    let download_dst = local_dir.path().join("downloaded.bin");
    handle.send_sftp(SftpCommand::DownloadFile {
        transfer_id: Uuid::new_v4(),
        remote_path: "/releases/artifact.bin".into(),
        local_path: download_dst.clone(),
    });
    loop {
        match tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .unwrap()
            .unwrap()
        {
            SshEvent::Sftp(SftpEvent::OperationDone { .. }) => break,
            SshEvent::Sftp(SftpEvent::Error(e)) => panic!("download error: {e}"),
            _ => {}
        }
    }
    assert_eq!(std::fs::read(&download_dst).unwrap(), payload);

    // 5b. Inline remote text editor: WriteTextFile + ReadTextFile roundtrip
    handle.send_sftp(SftpCommand::WriteTextFile {
        remote_path: "/releases/app.conf".into(),
        content: "port = 8080\nmode = prod\n".into(),
    });
    loop {
        if let SshEvent::Sftp(SftpEvent::OperationDone { .. }) =
            tokio::time::timeout(Duration::from_secs(3), events.recv())
                .await
                .unwrap()
                .unwrap()
        {
            break;
        }
    }
    handle.send_sftp(SftpCommand::ReadTextFile {
        remote_path: "/releases/app.conf".into(),
        max_bytes: 1024 * 1024,
    });
    loop {
        match tokio::time::timeout(Duration::from_secs(3), events.recv())
            .await
            .unwrap()
            .unwrap()
        {
            SshEvent::Sftp(SftpEvent::TextFileLoaded {
                remote_path,
                content,
            }) => {
                assert_eq!(remote_path, "/releases/app.conf");
                assert_eq!(content, "port = 8080\nmode = prod\n");
                break;
            }
            SshEvent::Sftp(SftpEvent::Error(e)) => panic!("read text error: {e}"),
            _ => {}
        }
    }
    handle.send_sftp(SftpCommand::Delete {
        remote_path: "/releases/app.conf".into(),
        is_dir: false,
    });
    loop {
        if let SshEvent::Sftp(SftpEvent::OperationDone { .. }) =
            tokio::time::timeout(Duration::from_secs(3), events.recv())
                .await
                .unwrap()
                .unwrap()
        {
            break;
        }
    }

    // 6. Delete file and folder
    handle.send_sftp(SftpCommand::Delete {
        remote_path: "/releases/artifact.bin".into(),
        is_dir: false,
    });
    loop {
        if let SshEvent::Sftp(SftpEvent::OperationDone { .. }) =
            tokio::time::timeout(Duration::from_secs(3), events.recv())
                .await
                .unwrap()
                .unwrap()
        {
            break;
        }
    }
    handle.send_sftp(SftpCommand::Delete {
        remote_path: "/releases".into(),
        is_dir: true,
    });
    loop {
        if let SshEvent::Sftp(SftpEvent::OperationDone { .. }) =
            tokio::time::timeout(Duration::from_secs(3), events.recv())
                .await
                .unwrap()
                .unwrap()
        {
            break;
        }
    }
    assert!(!remote_dir.path().join("releases").exists());
    handle.disconnect();
}

#[tokio::test]
async fn local_dynamic_socks5_and_remote_port_forwarding_end_to_end() {
    let remote_dir = TempDir::new().unwrap();
    let ssh_port = start_full_ssh_server(remote_dir.path().to_path_buf()).await;
    let remote_echo_port = start_tcp_echo_server(b"REMOTE:").await;
    let local_echo_port = start_tcp_echo_server(b"LOCAL:").await;

    let (handle, mut events) = connect_test_session(ssh_port).await;

    // 1. Local Forward (-L 127.0.0.1:0 -> 127.0.0.1:remote_echo_port)
    let local_rule = PortForwardRule {
        id: Uuid::new_v4(),
        label: "Local Tunnel".into(),
        kind: PortForwardKind::Local,
        bind_host: "127.0.0.1".into(),
        bind_port: 0,
        target_host: "127.0.0.1".into(),
        target_port: remote_echo_port,
        auto_start: false,
    };
    handle.start_port_forward(local_rule.clone());
    let local_bound_port = loop {
        match tokio::time::timeout(Duration::from_secs(3), events.recv())
            .await
            .unwrap()
            .unwrap()
        {
            SshEvent::PortForward(PortForwardEvent::Started { rule_id, bound_port })
                if rule_id == local_rule.id =>
            {
                break bound_port;
            }
            SshEvent::PortForward(PortForwardEvent::Error { message, .. }) => {
                panic!("local forward error: {message}");
            }
            _ => {}
        }
    };

    let mut client = TcpStream::connect(("127.0.0.1", local_bound_port))
        .await
        .unwrap();
    client.write_all(b"hello-local").await.unwrap();
    let mut buf = [0u8; 64];
    let n = client.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"REMOTE:hello-local");
    drop(client);

    // 2. Dynamic SOCKS5 Proxy (-D 127.0.0.1:0)
    let socks_rule = PortForwardRule {
        id: Uuid::new_v4(),
        label: "SOCKS5 Proxy".into(),
        kind: PortForwardKind::Dynamic,
        bind_host: "127.0.0.1".into(),
        bind_port: 0,
        target_host: String::new(),
        target_port: 0,
        auto_start: false,
    };
    handle.start_port_forward(socks_rule.clone());
    let socks_port = loop {
        match tokio::time::timeout(Duration::from_secs(3), events.recv())
            .await
            .unwrap()
            .unwrap()
        {
            SshEvent::PortForward(PortForwardEvent::Started { rule_id, bound_port })
                if rule_id == socks_rule.id =>
            {
                break bound_port;
            }
            SshEvent::PortForward(PortForwardEvent::Error { message, .. }) => {
                panic!("SOCKS5 forward error: {message}");
            }
            _ => {}
        }
    };

    let mut socks = TcpStream::connect(("127.0.0.1", socks_port)).await.unwrap();
    // SOCKS5 greeting: VER=5, NMETHODS=1, NO AUTH=0
    socks.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greet_reply = [0u8; 2];
    socks.read_exact(&mut greet_reply).await.unwrap();
    assert_eq!(greet_reply, [0x05, 0x00]);
    // SOCKS5 CONNECT to 127.0.0.1:remote_echo_port
    let port_be = remote_echo_port.to_be_bytes();
    socks
        .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, port_be[0], port_be[1]])
        .await
        .unwrap();
    let mut conn_reply = [0u8; 10];
    socks.read_exact(&mut conn_reply).await.unwrap();
    assert_eq!(conn_reply[0], 0x05);
    assert_eq!(conn_reply[1], 0x00); // succeeded
    socks.write_all(b"hello-socks5").await.unwrap();
    let n = socks.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"REMOTE:hello-socks5");
    drop(socks);

    // 3. Remote Forward (-R 127.0.0.1:0 -> 127.0.0.1:local_echo_port)
    let remote_rule = PortForwardRule {
        id: Uuid::new_v4(),
        label: "Remote Tunnel".into(),
        kind: PortForwardKind::Remote,
        bind_host: "127.0.0.1".into(),
        bind_port: 0,
        target_host: "127.0.0.1".into(),
        target_port: local_echo_port,
        auto_start: false,
    };
    handle.start_port_forward(remote_rule.clone());
    let remote_bound_port = loop {
        match tokio::time::timeout(Duration::from_secs(3), events.recv())
            .await
            .unwrap()
            .unwrap()
        {
            SshEvent::PortForward(PortForwardEvent::Started { rule_id, bound_port })
                if rule_id == remote_rule.id =>
            {
                break bound_port;
            }
            SshEvent::PortForward(PortForwardEvent::Error { message, .. }) => {
                panic!("remote forward error: {message}");
            }
            _ => {}
        }
    };

    let mut remote_client = TcpStream::connect(("127.0.0.1", remote_bound_port))
        .await
        .unwrap();
    remote_client.write_all(b"hello-remote").await.unwrap();
    let n = remote_client.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"LOCAL:hello-remote");
    drop(remote_client);

    // Stop all three forwards cleanly
    for rule_id in [local_rule.id, socks_rule.id, remote_rule.id] {
        handle.stop_port_forward(rule_id);
        loop {
            if let SshEvent::PortForward(PortForwardEvent::Stopped { rule_id: stopped }) =
                tokio::time::timeout(Duration::from_secs(3), events.recv())
                    .await
                    .unwrap()
                    .unwrap()
                && stopped == rule_id
            {
                break;
            }
        }
    }

    handle.disconnect();
}

#[test]
fn sftp_path_helpers_handle_root_and_nested_paths() {
    assert_eq!(join_remote_path("/", "etc"), "/etc");
    assert_eq!(join_remote_path("/var/log", "syslog"), "/var/log/syslog");
    assert_eq!(join_remote_path("/var/log/", "syslog"), "/var/log/syslog");
    assert_eq!(remote_parent_dir("/var/log/syslog"), "/var/log");
    assert_eq!(remote_parent_dir("/etc"), "/");
    assert_eq!(remote_parent_dir("/"), "/");
}

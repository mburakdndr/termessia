use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::{Algorithm, HashAlg, PrivateKey, PublicKey};
use russh::server::{self, Auth, ChannelOpenHandle, Config, Msg, Server as _, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, Pty};
use tempfile::TempDir;
use termessia_core::{
    HostKeyDecision, HostKeyPromptReason, KnownHostEntry, SecretString, SshAuth, SshConnectConfig,
    SshConnectionState, SshEvent, TerminalEmulator, spawn_ssh_session,
};
use tokio::net::TcpListener;

#[derive(Clone)]
struct MockSshServer {
    allowed_user: String,
    allowed_password: String,
    allowed_pubkey: Option<PublicKey>,
    recorded_resizes: Arc<Mutex<Vec<(u32, u32)>>>,
}

impl server::Server for MockSshServer {
    type Handler = MockSshHandler;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        MockSshHandler {
            allowed_user: self.allowed_user.clone(),
            allowed_password: self.allowed_password.clone(),
            allowed_pubkey: self.allowed_pubkey.clone(),
            recorded_resizes: Arc::clone(&self.recorded_resizes),
        }
    }
}

struct MockSshHandler {
    allowed_user: String,
    allowed_password: String,
    allowed_pubkey: Option<PublicKey>,
    recorded_resizes: Arc<Mutex<Vec<(u32, u32)>>>,
}

impl server::Handler for MockSshHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == self.allowed_user && password == self.allowed_password {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if user == self.allowed_user
            && let Some(expected) = &self.allowed_pubkey
            && expected.key_data() == key.public_key.key_data()
        {
            return Ok(Auth::Accept);
        }
        Ok(Auth::reject())
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.recorded_resizes
            .lock()
            .unwrap()
            .push((col_width, row_height));
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, b"WELCOME_TERMESSIA\r\n".as_slice())?;
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        _channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.recorded_resizes
            .lock()
            .unwrap()
            .push((col_width, row_height));
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Echo back prefixed so client can verify full round-trip PTY I/O
        let mut resp = b"ECHO:".to_vec();
        resp.extend_from_slice(data);
        session.data(channel, resp)?;
        Ok(())
    }
}

async fn start_mock_server(
    host_key: PrivateKey,
    allowed_pubkey: Option<PublicKey>,
) -> (u16, String, Arc<Mutex<Vec<(u32, u32)>>>) {
    let fingerprint = host_key
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();

    let mut cfg = Config::default();
    cfg.keys.push(host_key);
    cfg.auth_rejection_time = Duration::from_millis(20);
    cfg.auth_rejection_time_initial = Some(Duration::from_millis(0));
    let cfg = Arc::new(cfg);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback");
    let port = listener.local_addr().unwrap().port();
    let resizes = Arc::new(Mutex::new(Vec::new()));

    let mut server = MockSshServer {
        allowed_user: "tester".into(),
        allowed_password: "secret-pass-42".into(),
        allowed_pubkey,
        recorded_resizes: Arc::clone(&resizes),
    };

    tokio::spawn(async move {
        let _ = server.run_on_socket(cfg, &listener).await;
    });

    (port, fingerprint, resizes)
}

fn noop_wake() -> Arc<dyn Fn() + Send + Sync> {
    Arc::new(|| {})
}

#[tokio::test]
async fn ssh_password_auth_host_key_trust_pty_io_and_resize() {
    let server_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let (port, expected_fp, resizes) = start_mock_server(server_key, None).await;

    let cfg = SshConnectConfig::new(
        "127.0.0.1",
        port,
        "tester",
        SshAuth::Password(SecretString::new("secret-pass-42")),
    );

    let (handle, mut events) = spawn_ssh_session(&tokio::runtime::Handle::current(), cfg, noop_wake());
    let mut emulator = TerminalEmulator::new(80, 24);
    let mut trusted_entry: Option<KnownHostEntry> = None;
    let mut connected = false;
    let mut saw_echo = false;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        let ev = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .expect("timed out waiting for SSH event")
            .expect("event channel closed unexpectedly");

        match ev {
            SshEvent::HostKeyChallenge(prompt) => {
                assert_eq!(prompt.reason, HostKeyPromptReason::Unknown);
                assert_eq!(prompt.info.sha256_fingerprint, expected_fp);
                prompt.respond(HostKeyDecision::TrustAndSave);
            }
            SshEvent::HostKeyTrusted(entry) => {
                assert_eq!(entry.sha256_fingerprint, expected_fp);
                trusted_entry = Some(entry);
            }
            SshEvent::StateChanged(SshConnectionState::Connected) => {
                connected = true;
                assert!(handle.resize(120, 40));
                assert!(handle.send_input(b"ping\r".to_vec()));
            }
            SshEvent::Output(bytes) => {
                let _ = emulator.feed_bytes(&bytes);
                let visible = emulator.snapshot().visible_text();
                if visible.contains("WELCOME_TERMESSIA") && visible.contains("ECHO:ping") {
                    saw_echo = true;
                    break;
                }
            }
            SshEvent::StateChanged(SshConnectionState::Failed(err)) => {
                panic!("SSH session failed unexpectedly: {err}");
            }
            _ => {}
        }
    }

    assert!(connected);
    assert!(saw_echo);
    let saved_known_host = trusted_entry.expect("must emit HostKeyTrusted");

    handle.disconnect();

    // Verify PTY initial size and resize reached the server
    tokio::time::sleep(Duration::from_millis(50)).await;
    let recorded = resizes.lock().unwrap().clone();
    assert!(recorded.contains(&(80, 24)));
    assert!(recorded.contains(&(120, 40)));

    // Second connection with saved_known_host MUST auto-trust without prompting!
    let mut cfg2 = SshConnectConfig::new(
        "127.0.0.1",
        port,
        "tester",
        SshAuth::Password(SecretString::new("secret-pass-42")),
    );
    cfg2.known_hosts = vec![saved_known_host];
    let (handle2, mut events2) =
        spawn_ssh_session(&tokio::runtime::Handle::current(), cfg2, noop_wake());

    let mut connected2 = false;
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(3), events2.recv())
        .await
        .expect("timeout")
    {
        match ev {
            SshEvent::HostKeyChallenge(_) => {
                panic!("already trusted host key must not prompt again");
            }
            SshEvent::StateChanged(SshConnectionState::Connected) => {
                connected2 = true;
                break;
            }
            SshEvent::StateChanged(SshConnectionState::Failed(err)) => {
                panic!("second connection failed: {err}");
            }
            _ => {}
        }
    }
    assert!(connected2);
    handle2.disconnect();
}

#[tokio::test]
async fn ssh_detects_changed_host_key_and_rejects_connection() {
    let server_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let (port, presented_fp, _) = start_mock_server(server_key, None).await;

    // Seed an older DIFFERENT known host fingerprint for 127.0.0.1:port
    let stale_known = KnownHostEntry::new(
        "127.0.0.1",
        port,
        "ssh-ed25519",
        "AAAAC3StaleKeyBlob",
        "SHA256:EXPECTED_ORIGINAL_FINGERPRINT",
    );

    let mut cfg = SshConnectConfig::new(
        "127.0.0.1",
        port,
        "tester",
        SshAuth::Password(SecretString::new("secret-pass-42")),
    );
    cfg.known_hosts = vec![stale_known];

    let (_handle, mut events) =
        spawn_ssh_session(&tokio::runtime::Handle::current(), cfg, noop_wake());

    let mut saw_key_changed = false;
    let mut saw_failed = false;

    while let Some(ev) = tokio::time::timeout(Duration::from_secs(3), events.recv())
        .await
        .expect("timeout")
    {
        match ev {
            SshEvent::HostKeyChallenge(prompt) => {
                assert_eq!(
                    prompt.reason,
                    HostKeyPromptReason::KeyChanged {
                        expected_fingerprint: "SHA256:EXPECTED_ORIGINAL_FINGERPRINT".into()
                    }
                );
                assert_eq!(prompt.info.sha256_fingerprint, presented_fp);
                saw_key_changed = true;
                prompt.respond(HostKeyDecision::Reject);
            }
            SshEvent::StateChanged(SshConnectionState::Connected) => {
                panic!("connection MUST NOT succeed when changed host key is rejected");
            }
            SshEvent::StateChanged(SshConnectionState::Failed(_)) => {
                saw_failed = true;
                break;
            }
            _ => {}
        }
    }

    assert!(saw_key_changed);
    assert!(saw_failed);
}

#[tokio::test]
async fn ssh_wrong_password_fails_authentication() {
    let server_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let (port, _, _) = start_mock_server(server_key, None).await;

    let cfg = SshConnectConfig::new(
        "127.0.0.1",
        port,
        "tester",
        SshAuth::Password(SecretString::new("WRONG_PASSWORD")),
    );

    let (_handle, mut events) =
        spawn_ssh_session(&tokio::runtime::Handle::current(), cfg, noop_wake());

    let mut saw_failed = false;
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(3), events.recv())
        .await
        .expect("timeout")
    {
        match ev {
            SshEvent::HostKeyChallenge(prompt) => prompt.respond(HostKeyDecision::TrustOnce),
            SshEvent::StateChanged(SshConnectionState::Connected) => {
                panic!("wrong password must never connect");
            }
            SshEvent::StateChanged(SshConnectionState::Failed(msg)) => {
                assert!(msg.contains("authentication"));
                saw_failed = true;
                break;
            }
            _ => {}
        }
    }
    assert!(saw_failed);
}

#[tokio::test]
async fn ssh_ed25519_private_key_pem_encrypted_and_file_auth() {
    let server_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let client_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let client_pub = client_key.public_key().clone();

    let (port, _, _) = start_mock_server(server_key, Some(client_pub)).await;

    // 1. Encrypted OpenSSH PEM private key with passphrase
    let passphrase = "key-passphrase-999";
    let encrypted_key = client_key
        .encrypt(&mut rand::rng(), passphrase)
        .expect("encrypt private key");
    let encrypted_pem = encrypted_key
        .to_openssh(russh::keys::ssh_key::LineEnding::LF)
        .expect("encode encrypted PEM")
        .to_string();

    let cfg_pem = SshConnectConfig::new(
        "127.0.0.1",
        port,
        "tester",
        SshAuth::PrivateKeyPem {
            pem: SecretString::new(encrypted_pem.clone()),
            passphrase: Some(SecretString::new(passphrase)),
        },
    );

    let (handle, mut events) =
        spawn_ssh_session(&tokio::runtime::Handle::current(), cfg_pem, noop_wake());
    let mut connected_pem = false;
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(3), events.recv())
        .await
        .expect("timeout")
    {
        match ev {
            SshEvent::HostKeyChallenge(p) => p.respond(HostKeyDecision::TrustOnce),
            SshEvent::StateChanged(SshConnectionState::Connected) => {
                connected_pem = true;
                break;
            }
            SshEvent::StateChanged(SshConnectionState::Failed(e)) => {
                panic!("encrypted PEM auth failed: {e}");
            }
            _ => {}
        }
    }
    assert!(connected_pem);
    handle.disconnect();

    // 2. Private key loaded from disk file with passphrase
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("id_ed25519_test");
    std::fs::write(&key_path, &encrypted_pem).unwrap();

    let cfg_file = SshConnectConfig::new(
        "127.0.0.1",
        port,
        "tester",
        SshAuth::PrivateKeyFile {
            path: key_path,
            passphrase: Some(SecretString::new(passphrase)),
        },
    );

    let (handle2, mut events2) =
        spawn_ssh_session(&tokio::runtime::Handle::current(), cfg_file, noop_wake());
    let mut connected_file = false;
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(3), events2.recv())
        .await
        .expect("timeout")
    {
        match ev {
            SshEvent::HostKeyChallenge(p) => p.respond(HostKeyDecision::TrustOnce),
            SshEvent::StateChanged(SshConnectionState::Connected) => {
                connected_file = true;
                break;
            }
            SshEvent::StateChanged(SshConnectionState::Failed(e)) => {
                panic!("key file auth failed: {e}");
            }
            _ => {}
        }
    }
    assert!(connected_file);
    handle2.disconnect();
}

#[test]
fn ssh_auth_debug_output_redacts_all_secrets() {
    let pw_auth = SshAuth::Password(SecretString::new("DO_NOT_LOG_SSH_PW"));
    let pem_auth = SshAuth::PrivateKeyPem {
        pem: SecretString::new("DO_NOT_LOG_PEM"),
        passphrase: Some(SecretString::new("DO_NOT_LOG_PP")),
    };

    let d1 = format!("{pw_auth:?}");
    let d2 = format!("{pem_auth:?}");
    assert!(!d1.contains("DO_NOT_LOG_SSH_PW"));
    assert!(d1.contains("[REDACTED]"));
    assert!(!d2.contains("DO_NOT_LOG_PEM"));
    assert!(!d2.contains("DO_NOT_LOG_PP"));
    assert!(d2.contains("[REDACTED]"));
}

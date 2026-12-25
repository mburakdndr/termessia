use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use russh::keys::{Algorithm, PrivateKey, decode_secret_key};
use russh::server::{self, Auth, ChannelOpenHandle, Config, Msg, Response, Server as _, Session};
use russh::{Channel, ChannelId, Pty};
use termessia_core::{
    HostKeyDecision, SecretString, SshAuth, SshConnectConfig, SshConnectionState, SshEvent,
    TerminalEmulator, TerminalTheme, extract_public_key_openssh, generate_ed25519_keypair,
    spawn_ssh_session,
};
use tokio::net::{TcpListener, TcpStream};

#[test]
fn ed25519_keygen_unencrypted_and_encrypted_roundtrip() {
    let kp = generate_ed25519_keypair("ops@termessia", None).expect("generate unencrypted key");
    assert!(kp.public_key_openssh.starts_with("ssh-ed25519 "));
    assert!(kp.public_key_openssh.contains("ops@termessia"));
    assert!(kp.sha256_fingerprint.starts_with("SHA256:"));

    // Debug output MUST redact private key
    let dbg = format!("{kp:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("BEGIN OPENSSH PRIVATE KEY"));

    // Decodes cleanly via russh
    let decoded = decode_secret_key(kp.private_key_pem.expose_secret(), None).expect("decode key");
    assert_eq!(
        decoded.public_key().fingerprint(russh::keys::HashAlg::Sha256).to_string(),
        kp.sha256_fingerprint
    );

    // Passphrase-encrypted keypair
    let pass = SecretString::new("strong-key-passphrase-2026");
    let enc = generate_ed25519_keypair("encrypted@termessia", Some(&pass))
        .expect("generate encrypted key");
    assert!(decode_secret_key(enc.private_key_pem.expose_secret(), None).is_err());
    let decoded_enc = decode_secret_key(
        enc.private_key_pem.expose_secret(),
        Some(pass.expose_secret()),
    )
    .expect("decode encrypted key with passphrase");
    assert_eq!(
        decoded_enc
            .public_key()
            .fingerprint(russh::keys::HashAlg::Sha256)
            .to_string(),
        enc.sha256_fingerprint
    );

    // Pure-Rust public key extraction works for both unencrypted and encrypted keys
    let (pub_unenc, fp_unenc) =
        extract_public_key_openssh(&kp.private_key_pem, None).expect("extract unencrypted pubkey");
    assert_eq!(pub_unenc, kp.public_key_openssh);
    assert_eq!(fp_unenc, kp.sha256_fingerprint);

    let (pub_enc, fp_enc) = extract_public_key_openssh(&enc.private_key_pem, Some(&pass))
        .expect("extract encrypted pubkey");
    assert_eq!(pub_enc, enc.public_key_openssh);
    assert_eq!(fp_enc, enc.sha256_fingerprint);
}

#[test]
fn terminal_scrollback_search_and_theme_switching() {
    let mut term = TerminalEmulator::new(40, 6);
    for i in 1..=25 {
        let msg = if i == 4 {
            "Line 04: CRITICAL database timeout\r\n".to_owned()
        } else if i == 24 {
            "Line 24: critical disk warning\r\n".to_owned()
        } else {
            format!("Line {i:02}: normal log entry\r\n")
        };
        let _ = term.feed_bytes(msg.as_bytes());
    }

    // Case-insensitive search finds BOTH history match and live screen match
    let hits = term.search("critical", false);
    assert_eq!(hits.len(), 2);
    assert!(hits[0].grid_line < 0, "first match should be in scrollback history");

    // Case-sensitive search finds only exact match
    let exact = term.search("CRITICAL", true);
    assert_eq!(exact.len(), 1);
    assert_eq!(exact[0].grid_line, hits[0].grid_line);

    // Jumping to scrollback hit scrolls viewport so it is visible
    term.scroll_to_grid_line(hits[0].grid_line);
    let snap = term.snapshot();
    assert!(snap.display_offset > 0);
    assert!(snap.visible_text().contains("Line 04: CRITICAL"));

    // All 4 themes switch palettes cleanly
    for theme in TerminalTheme::all() {
        term.set_theme(*theme);
        assert_eq!(term.palette().background, theme.palette().background);
    }

    // Full scrollback + viewport transcript dump preserves history & live lines
    let dump = term.dump_text();
    assert!(dump.contains("Line 04: CRITICAL database timeout"));
    assert!(dump.contains("Line 24: critical disk warning"));
}

// --- Real loopback Jump Host + 2FA Keyboard-Interactive test servers ---

#[derive(Clone)]
struct JumpOr2faServer {
    banner: &'static str,
    require_2fa_code: Option<&'static str>,
}

impl server::Server for JumpOr2faServer {
    type Handler = JumpOr2faHandler;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        JumpOr2faHandler {
            banner: self.banner,
            require_2fa_code: self.require_2fa_code,
            session_channel: None,
        }
    }
}

struct JumpOr2faHandler {
    banner: &'static str,
    require_2fa_code: Option<&'static str>,
    session_channel: Option<ChannelId>,
}

impl server::Handler for JumpOr2faHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if self.require_2fa_code.is_some() {
            return Ok(Auth::Reject {
                proceed_with_methods: Some(russh::MethodSet::from(
                    [russh::MethodKind::KeyboardInteractive].as_slice(),
                )),
                partial_success: false,
            });
        }
        if user == "ops" && password == "hop-pass" {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        let Some(expected_code) = self.require_2fa_code else {
            return Ok(Auth::reject());
        };
        if user != "ops" {
            return Ok(Auth::reject());
        }
        match response {
            None => Ok(Auth::Partial {
                name: Cow::Borrowed("Termessia 2FA"),
                instructions: Cow::Borrowed("Enter your 6-digit TOTP code"),
                prompts: Cow::Owned(vec![(Cow::Borrowed("TOTP Code: "), false)]),
            }),
            Some(mut resp) => {
                let first = resp
                    .next()
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .unwrap_or_default();
                if first == expected_code {
                    Ok(Auth::Accept)
                } else {
                    Ok(Auth::reject())
                }
            }
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.session_channel = Some(channel.id());
        reply.accept().await;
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
        session.data(channel, self.banner.as_bytes())?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.session_channel == Some(channel) {
            let mut resp = b"TARGET_ECHO:".to_vec();
            resp.extend_from_slice(data);
            session.data(channel, resp)?;
        }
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
        let Ok(mut upstream) = TcpStream::connect((host_to_connect, port_to_connect as u16)).await
        else {
            return Ok(());
        };
        reply.accept().await;
        tokio::spawn(async move {
            let mut ssh_stream = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut upstream, &mut ssh_stream).await;
        });
        Ok(())
    }
}

async fn start_server(banner: &'static str, require_2fa_code: Option<&'static str>) -> u16 {
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let mut cfg = Config::default();
    cfg.keys.push(key);
    cfg.auth_rejection_time = Duration::from_millis(10);
    cfg.auth_rejection_time_initial = Some(Duration::from_millis(0));
    let cfg = Arc::new(cfg);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut srv = JumpOr2faServer {
        banner,
        require_2fa_code,
    };
    tokio::spawn(async move {
        let _ = srv.run_on_socket(cfg, &listener).await;
    });
    port
}

#[tokio::test]
async fn jump_host_proxy_jump_tunnels_to_internal_target_with_2fa() {
    // Hop 1: Bastion server (password auth + direct-tcpip forwarding)
    let bastion_port = start_server("BASTION\r\n", None).await;
    // Hop 2: Internal target server requiring 2FA Keyboard-Interactive TOTP!
    let target_port = start_server("INTERNAL_TARGET_OK\r\n", Some("654321")).await;

    let bastion_cfg = SshConnectConfig::new(
        "127.0.0.1",
        bastion_port,
        "ops",
        SshAuth::Password(SecretString::new("hop-pass")),
    );
    let mut target_cfg = SshConnectConfig::new(
        "127.0.0.1",
        target_port,
        "ops",
        SshAuth::KeyboardInteractive,
    );
    target_cfg.jump_host = Some(Box::new(bastion_cfg));
    target_cfg.startup_command = Some("auto-startup-cmd".into());

    let (handle, mut events) = spawn_ssh_session(
        &tokio::runtime::Handle::current(),
        target_cfg,
        Arc::new(|| {}),
    );

    let mut host_key_challenges = 0usize;
    let mut saw_jump_state = false;
    let mut saw_2fa = false;
    let mut emulator = TerminalEmulator::new(80, 24);
    let mut saw_target_echo = false;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    while tokio::time::Instant::now() < deadline {
        let ev = tokio::time::timeout(Duration::from_secs(3), events.recv())
            .await
            .expect("timeout")
            .expect("closed");

        match ev {
            SshEvent::StateChanged(SshConnectionState::ConnectingJumpHost { .. }) => {
                saw_jump_state = true;
            }
            SshEvent::HostKeyChallenge(prompt) => {
                host_key_challenges += 1;
                prompt.respond(HostKeyDecision::TrustOnce);
            }
            SshEvent::KeyboardInteractiveChallenge(kb) => {
                assert_eq!(kb.name, "Termessia 2FA");
                assert_eq!(kb.prompts.len(), 1);
                saw_2fa = true;
                kb.respond(vec![SecretString::new("654321")]);
            }
            SshEvent::StateChanged(SshConnectionState::Connected) => {
                assert!(handle.send_input(b"hello-hop".to_vec()));
            }
            SshEvent::Output(bytes) => {
                let _ = emulator.feed_bytes(&bytes);
                let vis = emulator.snapshot().visible_text();
                if vis.contains("INTERNAL_TARGET_OK")
                    && vis.contains("TARGET_ECHO:auto-startup-cmd")
                    && vis.contains("TARGET_ECHO:hello-hop")
                {
                    saw_target_echo = true;
                    break;
                }
            }
            SshEvent::StateChanged(SshConnectionState::Failed(err)) => {
                panic!("Jump host + 2FA connection failed: {err}");
            }
            _ => {}
        }
    }

    assert!(saw_jump_state, "must emit ConnectingJumpHost state");
    assert_eq!(
        host_key_challenges, 2,
        "mandatory host key verification must run for BOTH bastion and target"
    );
    assert!(saw_2fa, "must emit 2FA KeyboardInteractiveChallenge");
    assert!(saw_target_echo, "must exchange PTY I/O with internal target");
    handle.disconnect();
}

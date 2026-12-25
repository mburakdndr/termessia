use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use russh::client::{self, AuthResult, KeyboardInteractiveAuthResponse};
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key};
use russh::{Channel, ChannelMsg, Disconnect, MethodKind};
use russh_sftp::client::SftpSession;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{Result, TermessiaError};
use crate::models::{HostKeyVerification, KnownHostEntry, PortForwardRule, VaultData};
use crate::port_forward::{PortForwardEvent, PortForwardManager, RemoteForwardRegistry};
use crate::secret::SecretString;
use crate::sftp::{SftpCommand, SftpEvent, execute_sftp_command, open_sftp_session};

const MAX_JUMP_HOPS: usize = 5;

/// SSH authentication credentials (secrets are zeroized on drop and redacted in logs).
#[derive(Clone)]
pub enum SshAuth {
    Password(SecretString),
    PrivateKeyPem {
        pem: SecretString,
        passphrase: Option<SecretString>,
    },
    PrivateKeyFile {
        path: PathBuf,
        passphrase: Option<SecretString>,
    },
    /// Local OS SSH Agent (`$SSH_AUTH_SOCK` on Unix, Pageant on Windows).
    Agent,
    /// Explicit Keyboard-Interactive / PAM / 2FA challenge-response flow.
    KeyboardInteractive,
}

impl fmt::Debug for SshAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password(_) => f.write_str("SshAuth::Password([REDACTED])"),
            Self::PrivateKeyPem { passphrase, .. } => f
                .debug_struct("SshAuth::PrivateKeyPem")
                .field("pem", &"[REDACTED]")
                .field("has_passphrase", &passphrase.is_some())
                .finish(),
            Self::PrivateKeyFile { path, passphrase } => f
                .debug_struct("SshAuth::PrivateKeyFile")
                .field("path", path)
                .field("has_passphrase", &passphrase.is_some())
                .finish(),
            Self::Agent => f.write_str("SshAuth::Agent"),
            Self::KeyboardInteractive => f.write_str("SshAuth::KeyboardInteractive"),
        }
    }
}

/// Configuration for establishing an interactive SSH session.
#[derive(Debug, Clone)]
pub struct SshConnectConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth: SshAuth,
    pub initial_cols: u32,
    pub initial_rows: u32,
    pub term_type: String,
    pub connect_timeout: Duration,
    pub keepalive_interval: Option<Duration>,
    /// Snapshot of currently trusted known hosts used for mandatory host key verification.
    pub known_hosts: Vec<KnownHostEntry>,
    /// Port forward rules with `auto_start == true` will be launched automatically upon connect.
    pub auto_port_forwards: Vec<PortForwardRule>,
    /// Optional bastion / Jump Host (`ProxyJump`) to tunnel through before reaching `host:port`.
    pub jump_host: Option<Box<SshConnectConfig>>,
    /// Optional startup command automatically sent to the remote PTY upon connect.
    pub startup_command: Option<String>,
}

impl SshConnectConfig {
    pub fn new(
        host: impl Into<String>,
        port: u16,
        username: impl Into<String>,
        auth: SshAuth,
    ) -> Self {
        Self {
            host: host.into(),
            port,
            username: username.into(),
            auth,
            initial_cols: 80,
            initial_rows: 24,
            term_type: "xterm-256color".into(),
            connect_timeout: Duration::from_secs(15),
            keepalive_interval: Some(Duration::from_secs(30)),
            known_hosts: Vec::new(),
            auto_port_forwards: Vec::new(),
            jump_host: None,
            startup_command: None,
        }
    }
}

/// Public host key details presented by the remote SSH server during key exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyInfo {
    pub hostname: String,
    pub port: u16,
    pub algorithm: String,
    pub public_key_openssh: String,
    pub sha256_fingerprint: String,
}

impl HostKeyInfo {
    pub fn to_known_host_entry(&self) -> KnownHostEntry {
        let key_b64 = self
            .public_key_openssh
            .split_whitespace()
            .nth(1)
            .unwrap_or(&self.public_key_openssh);
        KnownHostEntry::new(
            self.hostname.clone(),
            self.port,
            self.algorithm.clone(),
            key_b64,
            self.sha256_fingerprint.clone(),
        )
    }
}

/// Reason a host key prompt is being shown to the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyPromptReason {
    /// First time connecting to this host:port.
    Unknown,
    /// CRITICAL: Server host key differs from previously trusted key!
    KeyChanged { expected_fingerprint: String },
}

/// User decision in response to a host key verification prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKeyDecision {
    /// Refuse connection immediately.
    Reject,
    /// Allow this single session without persisting the key.
    TrustOnce,
    /// Allow and persist the trusted host key into known hosts.
    TrustAndSave,
}

/// Interactive challenge sent to the UI/caller when a server host key is unknown or changed.
pub struct HostKeyPrompt {
    pub info: HostKeyInfo,
    pub reason: HostKeyPromptReason,
    responder: oneshot::Sender<HostKeyDecision>,
}

impl fmt::Debug for HostKeyPrompt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostKeyPrompt")
            .field("info", &self.info)
            .field("reason", &self.reason)
            .finish()
    }
}

impl HostKeyPrompt {
    /// Sends the user's trust decision back to the suspended SSH handshake.
    pub fn respond(self, decision: HostKeyDecision) {
        let _ = self.responder.send(decision);
    }
}

/// A single question in an SSH keyboard-interactive / 2FA / PAM challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyboardInteractivePromptItem {
    pub prompt: String,
    pub echo: bool,
}

/// Interactive 2FA / PAM challenge sent to the UI/caller during authentication.
pub struct KeyboardInteractivePrompt {
    pub host: String,
    pub name: String,
    pub instructions: String,
    pub prompts: Vec<KeyboardInteractivePromptItem>,
    responder: oneshot::Sender<Option<Vec<SecretString>>>,
}

impl fmt::Debug for KeyboardInteractivePrompt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyboardInteractivePrompt")
            .field("host", &self.host)
            .field("name", &self.name)
            .field("prompts_len", &self.prompts.len())
            .finish()
    }
}

impl KeyboardInteractivePrompt {
    /// Submits the user's answers (zeroized after transmission) back to the SSH auth flow.
    pub fn respond(self, answers: Vec<SecretString>) {
        let _ = self.responder.send(Some(answers));
    }

    /// Cancels the 2FA / keyboard-interactive authentication attempt.
    pub fn cancel(self) {
        let _ = self.responder.send(None);
    }
}

/// Lifecycle state of an SSH session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshConnectionState {
    Connecting,
    ConnectingJumpHost { jump_host: String },
    VerifyingHostKey,
    Authenticating,
    AwaitingTwoFactor,
    Connected,
    Disconnected { reason: String },
    Failed(String),
}

/// Asynchronous events pushed from the background SSH task to the UI/consumer.
#[derive(Debug)]
pub enum SshEvent {
    StateChanged(SshConnectionState),
    HostKeyChallenge(HostKeyPrompt),
    HostKeyTrusted(KnownHostEntry),
    KeyboardInteractiveChallenge(KeyboardInteractivePrompt),
    Output(Vec<u8>),
    Sftp(SftpEvent),
    PortForward(PortForwardEvent),
    Notice { message: String, is_error: bool },
}

/// Commands sent from the UI/consumer to the background SSH session.
#[derive(Debug)]
pub enum SshCommand {
    Input(Vec<u8>),
    Resize { cols: u32, rows: u32 },
    Sftp(SftpCommand),
    StartPortForward(PortForwardRule),
    StopPortForward(Uuid),
    /// Installs an OpenSSH public key line into `~/.ssh/authorized_keys` (`ssh-copy-id`).
    DeployPublicKey { public_key_openssh: String },
    Disconnect,
}

/// Non-blocking handle used by the UI thread to drive an active SSH session
/// (terminal I/O, multiplexed SFTP, and local/remote/SOCKS5 port forwarding).
#[derive(Clone)]
pub struct SshSessionHandle {
    cmd_tx: mpsc::UnboundedSender<SshCommand>,
}

impl SshSessionHandle {
    pub fn send_input(&self, bytes: Vec<u8>) -> bool {
        self.cmd_tx.send(SshCommand::Input(bytes)).is_ok()
    }

    pub fn resize(&self, cols: u32, rows: u32) -> bool {
        self.cmd_tx.send(SshCommand::Resize { cols, rows }).is_ok()
    }

    pub fn send_sftp(&self, cmd: SftpCommand) -> bool {
        self.cmd_tx.send(SshCommand::Sftp(cmd)).is_ok()
    }

    pub fn start_port_forward(&self, rule: PortForwardRule) -> bool {
        self.cmd_tx.send(SshCommand::StartPortForward(rule)).is_ok()
    }

    pub fn stop_port_forward(&self, rule_id: Uuid) -> bool {
        self.cmd_tx
            .send(SshCommand::StopPortForward(rule_id))
            .is_ok()
    }

    pub fn deploy_public_key(&self, public_key_openssh: String) -> bool {
        self.cmd_tx
            .send(SshCommand::DeployPublicKey { public_key_openssh })
            .is_ok()
    }

    pub fn disconnect(&self) {
        let _ = self.cmd_tx.send(SshCommand::Disconnect);
    }
}

/// Spawns an async SSH client session on the given Tokio runtime handle.
///
/// Supports direct connections, multi-hop Jump Hosts (`ProxyJump`), mandatory host
/// key verification, Password, Private Key, OS SSH Agent, 2FA Keyboard-Interactive,
/// multiplexed SFTP, and Local/Remote/SOCKS5 port forwarding.
pub fn spawn_ssh_session(
    rt: &tokio::runtime::Handle,
    config: SshConnectConfig,
    wake_ui: Arc<dyn Fn() + Send + Sync>,
) -> (SshSessionHandle, mpsc::UnboundedReceiver<SshEvent>) {
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let (event_tx, event_rx) = mpsc::unbounded_channel();

    rt.spawn(async move {
        let emit = |event: SshEvent| {
            let _ = event_tx.send(event);
            wake_ui();
        };

        if let Err(err) = run_ssh_session(config, cmd_rx, &event_tx, &wake_ui).await {
            emit(SshEvent::StateChanged(SshConnectionState::Failed(
                err.to_string(),
            )));
        }
    });

    (SshSessionHandle { cmd_tx }, event_rx)
}

pub(crate) struct TermessiaSshHandler {
    hostname: String,
    port: u16,
    known_hosts: VaultData,
    remote_forwards: RemoteForwardRegistry,
    event_tx: mpsc::UnboundedSender<SshEvent>,
    wake_ui: Arc<dyn Fn() + Send + Sync>,
}

impl TermessiaSshHandler {
    fn emit(&self, event: SshEvent) {
        let _ = self.event_tx.send(event);
        (self.wake_ui)();
    }

    async fn prompt_host_key(
        &self,
        info: HostKeyInfo,
        reason: HostKeyPromptReason,
    ) -> Result<bool> {
        let (tx, rx) = oneshot::channel();
        let entry = info.to_known_host_entry();
        self.emit(SshEvent::HostKeyChallenge(HostKeyPrompt {
            info,
            reason,
            responder: tx,
        }));

        // Fail closed: if UI drops the prompt or rejects, refuse connection!
        match rx.await {
            Ok(HostKeyDecision::TrustAndSave) => {
                self.emit(SshEvent::HostKeyTrusted(entry));
                Ok(true)
            }
            Ok(HostKeyDecision::TrustOnce) => Ok(true),
            Ok(HostKeyDecision::Reject) | Err(_) => Ok(false),
        }
    }
}

impl client::Handler for TermessiaSshHandler {
    type Error = TermessiaError;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool> {
        self.emit(SshEvent::StateChanged(SshConnectionState::VerifyingHostKey));

        let pubkey = server_public_key.public_key();
        let fingerprint = pubkey.fingerprint(HashAlg::Sha256).to_string();
        let algorithm = pubkey.algorithm().as_str().to_owned();
        let public_key_openssh = pubkey
            .to_openssh()
            .map_err(|e| TermessiaError::Ssh(format!("failed to encode server public key: {e}")))?;

        let verification = self
            .known_hosts
            .verify_host_key(&self.hostname, self.port, &fingerprint);

        match verification {
            HostKeyVerification::Trusted { .. } => Ok(true),
            HostKeyVerification::Unknown => {
                let info = HostKeyInfo {
                    hostname: self.hostname.clone(),
                    port: self.port,
                    algorithm,
                    public_key_openssh,
                    sha256_fingerprint: fingerprint,
                };
                self.prompt_host_key(info, HostKeyPromptReason::Unknown)
                    .await
            }
            HostKeyVerification::KeyChanged {
                expected_fingerprint,
                ..
            } => {
                let info = HostKeyInfo {
                    hostname: self.hostname.clone(),
                    port: self.port,
                    algorithm,
                    public_key_openssh,
                    sha256_fingerprint: fingerprint,
                };
                self.prompt_host_key(
                    info,
                    HostKeyPromptReason::KeyChanged {
                        expected_fingerprint,
                    },
                )
                .await
            }
        }
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<client::Msg>,
        connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<()> {
        let Some((target_host, target_port)) =
            self.remote_forwards.lookup(connected_address, connected_port)
        else {
            return Ok(());
        };

        reply.accept().await;
        tokio::spawn(async move {
            if let Ok(mut local_stream) =
                TcpStream::connect((target_host.as_str(), target_port)).await
            {
                let mut ssh_stream = channel.into_stream();
                let _ = tokio::io::copy_bidirectional(&mut local_stream, &mut ssh_stream).await;
            }
        });
        Ok(())
    }
}

type SshClientHandle = Arc<client::Handle<TermessiaSshHandler>>;
type JumpChainHandles = Vec<SshClientHandle>;
type BoxedConnectFuture =
    Pin<Box<dyn Future<Output = Result<(SshClientHandle, JumpChainHandles)>> + Send>>;

fn connect_and_authenticate(
    config: SshConnectConfig,
    remote_forwards: RemoteForwardRegistry,
    event_tx: mpsc::UnboundedSender<SshEvent>,
    wake_ui: Arc<dyn Fn() + Send + Sync>,
    depth: usize,
) -> BoxedConnectFuture {
    Box::pin(async move {
        if depth > MAX_JUMP_HOPS {
            return Err(TermessiaError::Ssh(
                "jump host chain exceeded maximum depth (possible cycle)".into(),
            ));
        }

        let emit = |event: SshEvent| {
            let _ = event_tx.send(event);
            wake_ui();
        };

        // Keep any upstream jump handles alive for the lifetime of this session
        let mut jump_handles = Vec::new();
        let jump_stream = if let Some(jump_cfg) = config.jump_host.clone() {
            let jump_label = format!("{}@{}:{}", jump_cfg.username, jump_cfg.host, jump_cfg.port);
            emit(SshEvent::StateChanged(
                SshConnectionState::ConnectingJumpHost {
                    jump_host: jump_label,
                },
            ));
            let (jump_handle, mut upstream) = connect_and_authenticate(
                *jump_cfg,
                RemoteForwardRegistry::default(),
                event_tx.clone(),
                Arc::clone(&wake_ui),
                depth + 1,
            )
            .await?;

            let direct_ch = jump_handle
                .channel_open_direct_tcpip(
                    config.host.clone(),
                    u32::from(config.port),
                    "127.0.0.1",
                    0,
                )
                .await
                .map_err(|e| {
                    TermessiaError::Ssh(format!(
                        "jump host failed to forward to {}:{}: {e}",
                        config.host, config.port
                    ))
                })?;

            jump_handles.append(&mut upstream);
            jump_handles.push(jump_handle);
            Some(direct_ch.into_stream())
        } else {
            None
        };

        emit(SshEvent::StateChanged(SshConnectionState::Connecting));

        let mut known_hosts_data = VaultData::new();
        for entry in &config.known_hosts {
            known_hosts_data.upsert_known_host(entry.clone());
        }

        let handler = TermessiaSshHandler {
            hostname: config.host.clone(),
            port: config.port,
            known_hosts: known_hosts_data,
            remote_forwards,
            event_tx: event_tx.clone(),
            wake_ui: Arc::clone(&wake_ui),
        };

        let mut russh_config = client::Config::default();
        russh_config.keepalive_interval = config.keepalive_interval;
        russh_config.keepalive_max = 3;
        let russh_config = Arc::new(russh_config);

        let mut handle = if let Some(stream) = jump_stream {
            tokio::time::timeout(
                config.connect_timeout,
                client::connect_stream(russh_config, stream, handler),
            )
            .await
            .map_err(|_| {
                TermessiaError::Ssh(format!(
                    "tunneled SSH handshake timed out after {}s",
                    config.connect_timeout.as_secs()
                ))
            })??
        } else {
            let addr = (config.host.as_str(), config.port);
            tokio::time::timeout(
                config.connect_timeout,
                client::connect(russh_config, addr, handler),
            )
            .await
            .map_err(|_| {
                TermessiaError::Ssh(format!(
                    "connection timed out after {}s",
                    config.connect_timeout.as_secs()
                ))
            })??
        };

        emit(SshEvent::StateChanged(SshConnectionState::Authenticating));

        let auth_ok =
            authenticate_session(&mut handle, &config, &event_tx, &wake_ui).await?;

        if !auth_ok {
            let _ = handle
                .disconnect(Disconnect::ByApplication, "authentication failed", "en")
                .await;
            return Err(TermessiaError::Ssh(format!(
                "authentication rejected by {}:{}",
                config.host, config.port
            )));
        }

        Ok((Arc::new(handle), jump_handles))
    })
}

async fn authenticate_session(
    handle: &mut client::Handle<TermessiaSshHandler>,
    config: &SshConnectConfig,
    event_tx: &mpsc::UnboundedSender<SshEvent>,
    wake_ui: &Arc<dyn Fn() + Send + Sync>,
) -> Result<bool> {
    if matches!(config.auth, SshAuth::KeyboardInteractive) {
        return run_keyboard_interactive(handle, &config.host, &config.username, event_tx, wake_ui)
            .await;
    }

    let first_result = match &config.auth {
        SshAuth::Password(password) => handle
            .authenticate_password(&config.username, password.expose_secret())
            .await
            .map_err(|e| TermessiaError::Ssh(format!("password authentication error: {e}")))?,
        SshAuth::PrivateKeyPem { pem, passphrase } => {
            authenticate_with_pem(handle, &config.username, pem.expose_secret(), passphrase)
                .await?
        }
        SshAuth::PrivateKeyFile { path, passphrase } => {
            let raw_pem = Zeroizing::new(tokio::fs::read_to_string(path).await.map_err(|e| {
                TermessiaError::Ssh(format!(
                    "failed to read private key file '{}': {e}",
                    path.display()
                ))
            })?);
            authenticate_with_pem(handle, &config.username, &raw_pem, passphrase).await?
        }
        SshAuth::Agent => authenticate_with_agent(handle, &config.username).await?,
        SshAuth::KeyboardInteractive => unreachable!(),
    };

    match first_result {
        AuthResult::Success => Ok(true),
        AuthResult::Failure {
            remaining_methods,
            partial_success,
        } => {
            // Support multi-factor SSH (e.g. PublicKey + 2FA Keyboard-Interactive TOTP/PAM)
            if (partial_success || matches!(config.auth, SshAuth::Password(_)))
                && remaining_methods.contains(&MethodKind::KeyboardInteractive)
            {
                run_keyboard_interactive(handle, &config.host, &config.username, event_tx, wake_ui)
                    .await
            } else {
                Ok(false)
            }
        }
    }
}

async fn run_keyboard_interactive(
    handle: &mut client::Handle<TermessiaSshHandler>,
    host: &str,
    username: &str,
    event_tx: &mpsc::UnboundedSender<SshEvent>,
    wake_ui: &Arc<dyn Fn() + Send + Sync>,
) -> Result<bool> {
    let mut response = handle
        .authenticate_keyboard_interactive_start(username, None)
        .await
        .map_err(|e| TermessiaError::Ssh(format!("keyboard-interactive start failed: {e}")))?;

    loop {
        match response {
            KeyboardInteractiveAuthResponse::Success => return Ok(true),
            KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
            KeyboardInteractiveAuthResponse::InfoRequest {
                name,
                instructions,
                prompts,
            } => {
                if prompts.is_empty() {
                    response = handle
                        .authenticate_keyboard_interactive_respond(Vec::new())
                        .await
                        .map_err(|e| {
                            TermessiaError::Ssh(format!("keyboard-interactive reply failed: {e}"))
                        })?;
                    continue;
                }

                let _ = event_tx.send(SshEvent::StateChanged(
                    SshConnectionState::AwaitingTwoFactor,
                ));
                let (tx, rx) = oneshot::channel();
                let items = prompts
                    .into_iter()
                    .map(|p| KeyboardInteractivePromptItem {
                        prompt: p.prompt,
                        echo: p.echo,
                    })
                    .collect();

                let _ = event_tx.send(SshEvent::KeyboardInteractiveChallenge(
                    KeyboardInteractivePrompt {
                        host: host.to_owned(),
                        name,
                        instructions,
                        prompts: items,
                        responder: tx,
                    },
                ));
                wake_ui();

                let answers = match rx.await {
                    Ok(Some(secret_answers)) => secret_answers
                        .into_iter()
                        .map(|s| s.expose_secret().to_owned())
                        .collect::<Vec<_>>(),
                    Ok(None) | Err(_) => {
                        return Err(TermessiaError::Ssh(
                            "2FA / keyboard-interactive authentication cancelled".into(),
                        ));
                    }
                };

                let _ = event_tx.send(SshEvent::StateChanged(SshConnectionState::Authenticating));
                wake_ui();

                response = handle
                    .authenticate_keyboard_interactive_respond(answers)
                    .await
                    .map_err(|e| {
                        TermessiaError::Ssh(format!("keyboard-interactive reply failed: {e}"))
                    })?;
            }
        }
    }
}

async fn authenticate_with_agent(
    handle: &mut client::Handle<TermessiaSshHandler>,
    username: &str,
) -> Result<AuthResult> {
    #[cfg(unix)]
    let mut agent = russh::keys::agent::client::AgentClient::connect_env()
        .await
        .map_err(|e| {
            TermessiaError::Ssh(format!(
                "could not connect to OS SSH agent ($SSH_AUTH_SOCK): {e}"
            ))
        })?;

    #[cfg(windows)]
    let mut agent = russh::keys::agent::client::AgentClient::connect_pageant()
        .await
        .map_err(|e| {
            TermessiaError::Ssh(format!("could not connect to Windows SSH agent (Pageant): {e}"))
        })?;

    #[cfg(not(any(unix, windows)))]
    return Err(TermessiaError::Ssh(
        "SSH agent authentication is not supported on this platform".into(),
    ));

    #[cfg(any(unix, windows))]
    {
        let identities = agent
            .request_identities()
            .await
            .map_err(|e| TermessiaError::Ssh(format!("SSH agent identity query failed: {e}")))?;

        if identities.is_empty() {
            return Err(TermessiaError::Ssh(
                "SSH agent has no loaded keys (run `ssh-add`)".into(),
            ));
        }

        let rsa_hash = handle
            .best_supported_rsa_hash()
            .await
            .ok()
            .flatten()
            .flatten();

        let mut last_failure = AuthResult::Failure {
            remaining_methods: russh::MethodSet::empty(),
            partial_success: false,
        };

        for ident in identities {
            let pubkey = ident.public_key().into_owned();
            let hash = if pubkey.algorithm().is_rsa() {
                rsa_hash
            } else {
                None
            };
            match handle
                .authenticate_publickey_with(username, pubkey, hash, &mut agent)
                .await
            {
                Ok(AuthResult::Success) => return Ok(AuthResult::Success),
                Ok(failure) => last_failure = failure,
                Err(_) => continue,
            }
        }

        Ok(last_failure)
    }
}

async fn run_ssh_session(
    config: SshConnectConfig,
    mut cmd_rx: mpsc::UnboundedReceiver<SshCommand>,
    event_tx: &mpsc::UnboundedSender<SshEvent>,
    wake_ui: &Arc<dyn Fn() + Send + Sync>,
) -> Result<()> {
    let emit = |event: SshEvent| {
        let _ = event_tx.send(event);
        wake_ui();
    };

    let remote_forwards = RemoteForwardRegistry::default();
    let initial_cols = config.initial_cols;
    let initial_rows = config.initial_rows;
    let term_type = config.term_type.clone();
    let auto_port_forwards = config.auto_port_forwards.clone();
    let startup_command = config.startup_command.clone();

    let (handle, jump_handles) = connect_and_authenticate(
        config,
        remote_forwards.clone(),
        event_tx.clone(),
        Arc::clone(wake_ui),
        0,
    )
    .await?;

    let mut channel = handle
        .channel_open_session()
        .await
        .map_err(|e| TermessiaError::Ssh(format!("failed to open SSH session channel: {e}")))?;

    channel
        .request_pty(
            true,
            &term_type,
            initial_cols.max(2),
            initial_rows.max(1),
            0,
            0,
            &[],
        )
        .await
        .map_err(|e| TermessiaError::Ssh(format!("PTY request failed: {e}")))?;

    channel
        .request_shell(true)
        .await
        .map_err(|e| TermessiaError::Ssh(format!("shell request failed: {e}")))?;

    emit(SshEvent::StateChanged(SshConnectionState::Connected));

    if let Some(cmd) = startup_command
        && !cmd.trim().is_empty()
    {
        let mut line = cmd.replace("\r\n", "\n").trim_end().to_owned();
        line.push('\n');
        let _ = channel.data(line.as_bytes()).await;
    }

    let mut sftp_session: Option<Arc<SftpSession>> = None;
    let mut pf_manager = PortForwardManager::new(remote_forwards);

    for rule in auto_port_forwards {
        if rule.auto_start {
            let rule_id = rule.id;
            match pf_manager.start_rule(Arc::clone(&handle), rule).await {
                Ok(bound_port) => {
                    emit(SshEvent::PortForward(PortForwardEvent::Started {
                        rule_id,
                        bound_port,
                    }));
                }
                Err(e) => {
                    emit(SshEvent::PortForward(PortForwardEvent::Error {
                        rule_id,
                        message: e.to_string(),
                    }));
                }
            }
        }
    }

    let mut close_reason = "Remote session closed".to_owned();

    loop {
        tokio::select! {
            maybe_cmd = cmd_rx.recv() => {
                match maybe_cmd {
                    Some(SshCommand::Input(bytes)) => {
                        if !bytes.is_empty()
                            && let Err(e) = channel.data(&bytes[..]).await
                        {
                            close_reason = format!("Write error: {e}");
                            break;
                        }
                    }
                    Some(SshCommand::Resize { cols, rows }) => {
                        let _ = channel
                            .window_change(cols.max(2), rows.max(1), 0, 0)
                            .await;
                    }
                    Some(SshCommand::Sftp(sftp_cmd)) => {
                        if sftp_session.is_none() {
                            match open_sftp_session(&handle).await {
                                Ok(sess) => {
                                    sftp_session = Some(Arc::new(sess));
                                }
                                Err(e) => {
                                    emit(SshEvent::Sftp(SftpEvent::Error(e.to_string())));
                                    continue;
                                }
                            }
                        }
                        if let Some(sftp) = &sftp_session {
                            let sftp_clone = Arc::clone(sftp);
                            let tx = event_tx.clone();
                            let wake = Arc::clone(wake_ui);
                            tokio::spawn(async move {
                                execute_sftp_command(sftp_clone, sftp_cmd, tx, wake).await;
                            });
                        }
                    }
                    Some(SshCommand::StartPortForward(rule)) => {
                        let rule_id = rule.id;
                        match pf_manager.start_rule(Arc::clone(&handle), rule).await {
                            Ok(bound_port) => {
                                emit(SshEvent::PortForward(PortForwardEvent::Started {
                                    rule_id,
                                    bound_port,
                                }));
                            }
                            Err(e) => {
                                emit(SshEvent::PortForward(PortForwardEvent::Error {
                                    rule_id,
                                    message: e.to_string(),
                                }));
                            }
                        }
                    }
                    Some(SshCommand::StopPortForward(rule_id)) => {
                        pf_manager.stop_rule(&handle, rule_id).await;
                        emit(SshEvent::PortForward(PortForwardEvent::Stopped { rule_id }));
                    }
                    Some(SshCommand::DeployPublicKey { public_key_openssh }) => {
                        let handle_clone = Arc::clone(&handle);
                        let tx = event_tx.clone();
                        let wake = Arc::clone(wake_ui);
                        tokio::spawn(async move {
                            match deploy_public_key_exec(&handle_clone, &public_key_openssh).await {
                                Ok(msg) => {
                                    let _ = tx.send(SshEvent::Notice {
                                        message: msg,
                                        is_error: false,
                                    });
                                }
                                Err(e) => {
                                    let _ = tx.send(SshEvent::Notice {
                                        message: format!("Key deploy failed: {e}"),
                                        is_error: true,
                                    });
                                }
                            }
                            wake();
                        });
                    }
                    Some(SshCommand::Disconnect) | None => {
                        close_reason = "Disconnected by user".to_owned();
                        pf_manager.stop_all(&handle).await;
                        if let Some(sftp) = sftp_session.take() {
                            let _ = sftp.close().await;
                        }
                        let _ = channel.eof().await;
                        let _ = handle
                            .disconnect(Disconnect::ByApplication, "user disconnected", "en")
                            .await;
                        break;
                    }
                }
            }
            maybe_msg = channel.wait() => {
                match maybe_msg {
                    Some(ChannelMsg::Data { data }) => {
                        emit(SshEvent::Output(data.to_vec()));
                    }
                    Some(ChannelMsg::ExtendedData { data, .. }) => {
                        emit(SshEvent::Output(data.to_vec()));
                    }
                    Some(ChannelMsg::ExitStatus { exit_status }) => {
                        close_reason = format!("Remote shell exited (status {exit_status})");
                    }
                    Some(ChannelMsg::Eof | ChannelMsg::Close) | None => {
                        pf_manager.stop_all(&handle).await;
                        break;
                    }
                    Some(_) => {}
                }
            }
        }
    }

    // Cleanly disconnect any upstream jump host handles after closing target session
    for jh in jump_handles.into_iter().rev() {
        let _ = jh
            .disconnect(Disconnect::ByApplication, "jump session closed", "en")
            .await;
    }

    emit(SshEvent::StateChanged(SshConnectionState::Disconnected {
        reason: close_reason,
    }));
    Ok(())
}

async fn authenticate_with_pem(
    handle: &mut client::Handle<TermessiaSshHandler>,
    username: &str,
    pem: &str,
    passphrase: &Option<SecretString>,
) -> Result<AuthResult> {
    let pass_ref = passphrase
        .as_ref()
        .filter(|s| !s.is_empty())
        .map(|s| s.expose_secret());
    let key = decode_secret_key(pem, pass_ref)
        .map_err(|e| TermessiaError::Ssh(format!("failed to decode private key: {e}")))?;

    let hash_alg = if key.algorithm().is_rsa() {
        handle
            .best_supported_rsa_hash()
            .await
            .map_err(|e| TermessiaError::Ssh(format!("failed to negotiate RSA hash: {e}")))?
            .flatten()
    } else {
        None
    };

    let key_with_hash = PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg);
    handle
        .authenticate_publickey(username, key_with_hash)
        .await
        .map_err(|e| TermessiaError::Ssh(format!("public key authentication error: {e}")))
}

async fn deploy_public_key_exec(
    handle: &client::Handle<TermessiaSshHandler>,
    public_key_openssh: &str,
) -> Result<String> {
    let trimmed = public_key_openssh.trim();
    if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(TermessiaError::InvalidFormat(
            "public key must be a single non-empty OpenSSH line".into(),
        ));
    }

    // POSIX single-quote escaping: replace `'` with `'\''`
    let escaped = trimmed.replace('\'', "'\\''");
    let script = format!(
        "mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && (grep -qxF '{escaped}' ~/.ssh/authorized_keys || printf '%s\\n' '{escaped}' >> ~/.ssh/authorized_keys)"
    );

    let mut ch = handle
        .channel_open_session()
        .await
        .map_err(|e| TermessiaError::Ssh(format!("failed to open exec channel: {e}")))?;
    ch.exec(true, script.as_bytes())
        .await
        .map_err(|e| TermessiaError::Ssh(format!("exec request failed: {e}")))?;

    let mut exit_code: Option<u32> = None;
    let mut stderr_buf = Vec::new();
    while let Some(msg) = ch.wait().await {
        match msg {
            ChannelMsg::ExitStatus { exit_status } => exit_code = Some(exit_status),
            ChannelMsg::ExtendedData { data, .. } => stderr_buf.extend_from_slice(&data),
            ChannelMsg::Eof | ChannelMsg::Close => break,
            _ => {}
        }
    }

    match exit_code {
        Some(0) | None => Ok("Public key installed into ~/.ssh/authorized_keys.".into()),
        Some(code) => {
            let err_txt = String::from_utf8_lossy(&stderr_buf).trim().to_owned();
            Err(TermessiaError::Ssh(if err_txt.is_empty() {
                format!("remote command exited with status {code}")
            } else {
                format!("remote command exited with status {code}: {err_txt}")
            }))
        }
    }
}

impl From<russh::Error> for TermessiaError {
    fn from(err: russh::Error) -> Self {
        TermessiaError::Ssh(err.to_string())
    }
}

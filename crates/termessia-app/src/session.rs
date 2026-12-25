use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use termessia_core::{
    HostKeyDecision, HostKeyPrompt, KeyboardInteractivePrompt, KnownHostEntry, SecretString,
    SshAuth, SshConnectConfig, SshConnectionState, SshEvent, SshSessionHandle, TerminalEmulator,
    TerminalNotification, TerminalTheme, spawn_ssh_session,
};
use tokio::sync::mpsc;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::port_forward_ui::PortForwardPaneState;
use crate::sftp_ui::SftpPaneState;
use crate::terminal_view::TerminalViewState;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthFormMode {
    Password,
    KeyFile,
    KeyPem,
    Agent,
    TwoFactor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionViewMode {
    Terminal,
    Sftp,
    PortForwards,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitDirection {
    Horizontal,
    Vertical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaneFocus {
    Primary,
    Secondary,
}

/// Interactive form state for establishing a new SSH connection in a tab.
pub struct ConnectFormState {
    pub host: String,
    pub port: String,
    pub username: String,
    pub auth_mode: AuthFormMode,
    pub password: Zeroizing<String>,
    pub key_path: String,
    pub key_pem: Zeroizing<String>,
    pub key_passphrase: Zeroizing<String>,
    pub error: Option<String>,
}

impl Default for ConnectFormState {
    fn default() -> Self {
        let default_user = std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .unwrap_or_default();
        let default_key_path = default_ssh_key_hint();

        Self {
            host: String::new(),
            port: "22".into(),
            username: default_user,
            auth_mode: AuthFormMode::Password,
            password: Zeroizing::new(String::new()),
            key_path: default_key_path,
            key_pem: Zeroizing::new(String::new()),
            key_passphrase: Zeroizing::new(String::new()),
            error: None,
        }
    }
}

impl ConnectFormState {
    pub fn build_config(
        &self,
        known_hosts: Vec<KnownHostEntry>,
    ) -> Result<(SshConnectConfig, &'static str), String> {
        let host = self.host.trim();
        if host.is_empty() {
            return Err("Host address is required.".into());
        }
        let port: u16 = self
            .port
            .trim()
            .parse()
            .map_err(|_| "Port must be a number between 1 and 65535.".to_owned())?;
        if port == 0 {
            return Err("Port must be greater than 0.".into());
        }
        let username = self.username.trim();
        if username.is_empty() {
            return Err("Username is required.".into());
        }

        let (auth, label) = match self.auth_mode {
            AuthFormMode::Password => {
                if self.password.is_empty() {
                    return Err("Password is required.".into());
                }
                (
                    SshAuth::Password(SecretString::new(self.password.as_str())),
                    "Password",
                )
            }
            AuthFormMode::KeyFile => {
                let path = self.key_path.trim();
                if path.is_empty() {
                    return Err("Private key file path is required.".into());
                }
                let expanded = expand_tilde(path);
                let passphrase = if self.key_passphrase.is_empty() {
                    None
                } else {
                    Some(SecretString::new(self.key_passphrase.as_str()))
                };
                (
                    SshAuth::PrivateKeyFile {
                        path: expanded,
                        passphrase,
                    },
                    "SSH Key (File)",
                )
            }
            AuthFormMode::KeyPem => {
                if self.key_pem.trim().is_empty() {
                    return Err("Private key PEM content is required.".into());
                }
                let passphrase = if self.key_passphrase.is_empty() {
                    None
                } else {
                    Some(SecretString::new(self.key_passphrase.as_str()))
                };
                (
                    SshAuth::PrivateKeyPem {
                        pem: SecretString::new(self.key_pem.as_str()),
                        passphrase,
                    },
                    "SSH Key (PEM)",
                )
            }
            AuthFormMode::Agent => (SshAuth::Agent, "SSH Agent"),
            AuthFormMode::TwoFactor => (SshAuth::KeyboardInteractive, "2FA / Interactive"),
        };

        let mut cfg = SshConnectConfig::new(host, port, username, auth);
        cfg.known_hosts = known_hosts;
        Ok((cfg, label))
    }
}

/// Pending 2FA / keyboard-interactive challenge with zeroized answer buffers.
pub struct PendingTwoFactor {
    pub prompt: KeyboardInteractivePrompt,
    pub answers: Vec<Zeroizing<String>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SessionAppearance {
    pub font_size: f32,
    pub theme: TerminalTheme,
    pub color_tag: Option<String>,
}

/// Active SSH + Terminal + SFTP + Port Forwarding session running inside a pane.
pub struct ActiveSession {
    pub host_id: Option<Uuid>,
    pub color_tag: Option<String>,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth_label: &'static str,
    pub state: SshConnectionState,
    pub connected_at: Option<Instant>,
    pub view_mode: SessionViewMode,
    pub emulator: TerminalEmulator,
    pub view_state: TerminalViewState,
    pub sftp: SftpPaneState,
    pub port_forwards: PortForwardPaneState,
    pub handle: SshSessionHandle,
    pub events: mpsc::UnboundedReceiver<SshEvent>,
    pub pending_host_key: Option<HostKeyPrompt>,
    pub pending_2fa: Option<PendingTwoFactor>,
    pub notice_banner: Option<(String, bool, Instant)>,
    pub recording: bool,
    pub recorded_output: Vec<u8>,
    /// Retained config (in-memory only, zeroized on drop) enabling 1-click Reconnect & Split Pane!
    pub reconnect_config: SshConnectConfig,
}

impl ActiveSession {
    pub fn spawn(
        rt: &tokio::runtime::Handle,
        host_id: Option<Uuid>,
        config: SshConnectConfig,
        auth_label: &'static str,
        appearance: SessionAppearance,
        wake_ui: Arc<dyn Fn() + Send + Sync>,
    ) -> Self {
        let host = config.host.clone();
        let port = config.port;
        let username = config.username.clone();
        let cols = config.initial_cols as usize;
        let rows = config.initial_rows as usize;
        let initial_port_forwards = config.auto_port_forwards.clone();
        let reconnect_config = config.clone();

        let (handle, events) = spawn_ssh_session(rt, config, wake_ui);
        let mut emulator = TerminalEmulator::new(cols, rows);
        emulator.set_theme(appearance.theme);

        Self {
            host_id,
            color_tag: appearance.color_tag,
            host,
            port,
            username,
            auth_label,
            state: SshConnectionState::Connecting,
            connected_at: None,
            view_mode: SessionViewMode::Terminal,
            emulator,
            view_state: TerminalViewState::new(appearance.font_size),
            sftp: SftpPaneState::default(),
            port_forwards: PortForwardPaneState::with_rules(initial_port_forwards),
            handle,
            events,
            pending_host_key: None,
            pending_2fa: None,
            notice_banner: None,
            recording: false,
            recorded_output: Vec::new(),
            reconnect_config,
        }
    }

    pub fn reconnect(
        &mut self,
        rt: &tokio::runtime::Handle,
        fresh_known_hosts: Vec<KnownHostEntry>,
        wake_ui: Arc<dyn Fn() + Send + Sync>,
    ) {
        self.disconnect();
        let mut cfg = self.reconnect_config.clone();
        cfg.known_hosts = fresh_known_hosts;
        cfg.auto_port_forwards = self.port_forwards.rules.clone();
        cfg.initial_cols = self.emulator.size().cols as u32;
        cfg.initial_rows = self.emulator.size().rows as u32;

        let (handle, events) = spawn_ssh_session(rt, cfg, wake_ui);
        self.handle = handle;
        self.events = events;
        self.state = SshConnectionState::Connecting;
        self.connected_at = None;
        self.sftp = SftpPaneState::default();
        self.port_forwards.active_ports.clear();
        let _ = self
            .emulator
            .feed_bytes(b"\r\n\x1b[36m[Reconnecting...]\x1b[0m\r\n");
    }

    pub fn is_connected(&self) -> bool {
        matches!(self.state, SshConnectionState::Connected)
    }

    pub fn is_connecting(&self) -> bool {
        matches!(
            self.state,
            SshConnectionState::Connecting
                | SshConnectionState::ConnectingJumpHost { .. }
                | SshConnectionState::VerifyingHostKey
                | SshConnectionState::Authenticating
                | SshConnectionState::AwaitingTwoFactor
        )
    }

    pub fn disconnect(&mut self) {
        if let Some(prompt) = self.pending_host_key.take() {
            prompt.respond(HostKeyDecision::Reject);
        }
        if let Some(twofa) = self.pending_2fa.take() {
            twofa.prompt.cancel();
        }
        self.handle.disconnect();
    }

    /// Drains all pending SSH, SFTP, 2FA, and Port Forward events without blocking the UI thread.
    pub fn poll_events(&mut self) -> Vec<KnownHostEntry> {
        let mut newly_trusted = Vec::new();
        while let Ok(event) = self.events.try_recv() {
            match event {
                SshEvent::StateChanged(next_state) => {
                    match &next_state {
                        SshConnectionState::Connected => {
                            self.connected_at = Some(Instant::now());
                        }
                        SshConnectionState::ConnectingJumpHost { jump_host } => {
                            let msg = format!(
                                "\x1b[36m[Tunneling via jump host {jump_host}...]\x1b[0m\r\n"
                            );
                            let _ = self.emulator.feed_bytes(msg.as_bytes());
                        }
                        SshConnectionState::Failed(msg) => {
                            self.connected_at = None;
                            let banner =
                                format!("\r\n\x1b[31m[Connection failed: {msg}]\x1b[0m\r\n");
                            let _ = self.emulator.feed_bytes(banner.as_bytes());
                        }
                        SshConnectionState::Disconnected { reason } => {
                            self.connected_at = None;
                            let banner = format!("\r\n\x1b[33m[{reason}]\x1b[0m\r\n");
                            let _ = self.emulator.feed_bytes(banner.as_bytes());
                            self.port_forwards.active_ports.clear();
                        }
                        _ => {}
                    }
                    self.state = next_state;
                }
                SshEvent::HostKeyChallenge(prompt) => {
                    self.pending_host_key = Some(prompt);
                }
                SshEvent::HostKeyTrusted(entry) => {
                    newly_trusted.push(entry);
                }
                SshEvent::KeyboardInteractiveChallenge(prompt) => {
                    let answers = prompt
                        .prompts
                        .iter()
                        .map(|_| Zeroizing::new(String::new()))
                        .collect();
                    self.pending_2fa = Some(PendingTwoFactor { prompt, answers });
                }
                SshEvent::Output(bytes) => {
                    if self.recording {
                        self.recorded_output.extend_from_slice(&bytes);
                    }
                    let notifications = self.emulator.feed_bytes(&bytes);
                    for notif in notifications {
                        if let TerminalNotification::PtyWrite(reply) = notif {
                            let _ = self.handle.send_input(reply);
                        }
                    }
                }
                SshEvent::Sftp(sftp_ev) => {
                    self.sftp.handle_event(sftp_ev, &self.handle);
                }
                SshEvent::PortForward(pf_ev) => {
                    self.port_forwards.handle_event(pf_ev);
                }
                SshEvent::Notice { message, is_error } => {
                    self.notice_banner = Some((message, is_error, Instant::now()));
                }
            }
        }
        newly_trusted
    }
}

/// Workspace content inside a connected SSH tab (supports optional split pane + broadcast).
pub struct TabWorkspace {
    pub primary: Box<ActiveSession>,
    pub secondary: Option<Box<ActiveSession>>,
    pub split_dir: SplitDirection,
    pub focus: PaneFocus,
    pub broadcast_input: bool,
}

impl TabWorkspace {
    pub fn focused_session(&self) -> &ActiveSession {
        match self.focus {
            PaneFocus::Primary => &self.primary,
            PaneFocus::Secondary => self.secondary.as_deref().unwrap_or(&self.primary),
        }
    }

    pub fn focused_session_mut(&mut self) -> &mut ActiveSession {
        match self.focus {
            PaneFocus::Primary => &mut self.primary,
            PaneFocus::Secondary => self.secondary.as_deref_mut().unwrap_or(&mut self.primary),
        }
    }

    pub fn poll_events(&mut self) -> Vec<KnownHostEntry> {
        let mut trusted = self.primary.poll_events();
        if let Some(sec) = &mut self.secondary {
            trusted.extend(sec.poll_events());
        }
        trusted
    }

    pub fn disconnect_all(&mut self) {
        self.primary.disconnect();
        if let Some(sec) = &mut self.secondary {
            sec.disconnect();
        }
    }

    pub fn set_font_size(&mut self, size: f32) {
        self.primary.view_state.font_size = size;
        if let Some(sec) = &mut self.secondary {
            sec.view_state.font_size = size;
        }
    }

    pub fn set_theme(&mut self, theme: TerminalTheme) {
        self.primary.emulator.set_theme(theme);
        if let Some(sec) = &mut self.secondary {
            sec.emulator.set_theme(theme);
        }
    }
}

pub enum TabContent {
    ConnectForm(Box<ConnectFormState>),
    Workspace(Box<TabWorkspace>),
}

/// A single tab in the Termessia window.
pub struct TabSession {
    pub id: Uuid,
    pub content: TabContent,
}

impl TabSession {
    pub fn new_connect_tab() -> Self {
        Self {
            id: Uuid::new_v4(),
            content: TabContent::ConnectForm(Box::default()),
        }
    }

    pub fn title(&self) -> String {
        match &self.content {
            TabContent::ConnectForm(form) => {
                if form.host.trim().is_empty() {
                    "New Connection".into()
                } else {
                    format!("Connect: {}", form.host.trim())
                }
            }
            TabContent::Workspace(ws) => {
                let sess = ws.focused_session();
                let base = if let Some(osc_title) = sess.emulator.title()
                    && !osc_title.trim().is_empty()
                {
                    osc_title.trim().to_owned()
                } else if sess.port == 22 {
                    format!("{}@{}", sess.username, sess.host)
                } else {
                    format!("{}@{}:{}", sess.username, sess.host, sess.port)
                };
                if ws.secondary.is_some() {
                    format!("{base} [Split]")
                } else {
                    base
                }
            }
        }
    }

    pub fn start_connection(
        &mut self,
        rt: &tokio::runtime::Handle,
        host_id: Option<Uuid>,
        config: SshConnectConfig,
        auth_label: &'static str,
        appearance: SessionAppearance,
        wake_ui: Arc<dyn Fn() + Send + Sync>,
    ) {
        let primary = ActiveSession::spawn(rt, host_id, config, auth_label, appearance, wake_ui);
        self.content = TabContent::Workspace(Box::new(TabWorkspace {
            primary: Box::new(primary),
            secondary: None,
            split_dir: SplitDirection::Horizontal,
            focus: PaneFocus::Primary,
            broadcast_input: false,
        }));
    }

    pub fn disconnect_if_active(&mut self) {
        if let TabContent::Workspace(ws) = &mut self.content {
            ws.disconnect_all();
        }
    }
}

fn expand_tilde(input: &str) -> PathBuf {
    if let Some(rest) = input.strip_prefix("~/")
        && let Ok(home) = std::env::var("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(input)
}

fn default_ssh_key_hint() -> String {
    if let Ok(home) = std::env::var("HOME") {
        let ed25519 = PathBuf::from(&home).join(".ssh").join("id_ed25519");
        if ed25519.exists() {
            return "~/.ssh/id_ed25519".into();
        }
        let rsa = PathBuf::from(&home).join(".ssh").join("id_rsa");
        if rsa.exists() {
            return "~/.ssh/id_rsa".into();
        }
    }
    "~/.ssh/id_ed25519".into()
}

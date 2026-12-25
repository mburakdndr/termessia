use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use eframe::egui::{self, Color32, CornerRadius, Key, Margin, RichText, Stroke, Vec2};
use termessia_core::{
    AppConfig, GITHUB_RELEASES_URL, GroupEntry, HostAuth, HostEntry, HostKeyDecision,
    HostKeyPromptReason, IdentityKind, KdfParams, KeyringStore, KnownHostEntry, OsKeyring,
    PROJECT_PAGE_URL, PortForwardKind, RecoveryKey, SshAuth, SshConnectConfig, SshConnectionState,
    SyncReport, TerminalTheme, UiTheme, UpdateInfo, Vault, VaultRecord, VaultStorage,
    VaultSyncEngine, check_latest_release, export_vault_to_file, extract_public_key_openssh,
    import_from_file, import_ssh_config_into_vault,
};
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::dashboard_ui::{
    ActivityLogEntry, DashboardAction, DashboardSection, DashboardState, LivePortForwardView,
    show_dashboard_content, show_dashboard_nav_rail,
};
use crate::host_ui::{
    HostEditorModal, HostSidebarState, IdentitiesAction, IdentitiesModal, SidebarAction,
    show_host_editor_modal, show_host_sidebar, show_identities_modal,
};
use crate::icons::{
    Icon, icon_label_button, paint_icon, paint_logo_mark, topbar_icon_button, topbar_pill_button,
};
use crate::palette_ui::{CommandPaletteState, PaletteAction, show_command_palette};
use crate::port_forward_ui::show_port_forward_pane;
use crate::session::{
    ActiveSession, AuthFormMode, ConnectFormState, PaneFocus, PendingTwoFactor, SessionAppearance,
    SessionViewMode, SplitDirection, TabContent, TabSession,
};
use crate::sftp_ui::show_sftp_pane;
use crate::snippets_ui::{SnippetAction, SnippetsDrawerState, show_snippets_drawer};
use crate::terminal_view::{TerminalContextAction, show_terminal_view};
use crate::theme::{
    NativeWindowSpec, TOPBAR_BG, TOPBAR_BORDER, TOPBAR_HOVER, TOPBAR_MUTED, TOPBAR_TAB_ACTIVE,
    TOPBAR_TEXT, apply_theme, centered_card, danger_button, field_label, install_system_fonts,
    is_light_theme, palette, password_input, primary_button, segmented_control,
    show_native_modal_window, text_input,
};
use crate::transfer_ui::{TransferAction, TransferModalState, show_transfer_modal};
use crate::vault_ui::{
    VaultGateAction, VaultGateState, VaultSettingsAction, VaultSettingsModal,
    apply_keyring_preference, create_vault_blocking, show_recovery_backup_screen,
    show_vault_gate, show_vault_settings_modal, unlock_vault_password_blocking,
    unlock_vault_recovery_blocking,
};

const AUTO_SYNC_INTERVAL: Duration = Duration::from_secs(3);

type ResolvedHostConfig = (HostEntry, Option<(SshConnectConfig, &'static str)>);

enum VaultAsyncResult {
    Created(Result<(Vault, RecoveryKey, VaultSyncEngine, bool), String>),
    Unlocked(Result<(Vault, VaultSyncEngine, SyncReport, bool), String>),
}

#[derive(Debug, Clone)]
enum UpdateCheckState {
    Idle,
    Checking,
    UpToDate { latest: String },
    Available(UpdateInfo),
    Error(String),
}

enum AboutWindowAction {
    None,
    CheckUpdatesNow,
    ToggleAutoCheckUpdates(bool),
}

struct UnlockedVaultState {
    vault: Vault,
    sync_engine: VaultSyncEngine,
    last_auto_sync_check: Instant,
    sync_status_short: String,
    sync_banner: Option<(String, Instant)>,
}

impl UnlockedVaultState {
    fn new(vault: Vault, sync_engine: VaultSyncEngine, has_sync_folder: bool) -> Self {
        let label = if has_sync_folder {
            "Sync folder ready".to_owned()
        } else {
            "Local vault".to_owned()
        };
        Self {
            vault,
            sync_engine,
            last_auto_sync_check: Instant::now(),
            sync_status_short: label,
            sync_banner: None,
        }
    }
}

pub struct TermessiaApp {
    rt: tokio::runtime::Runtime,
    config: AppConfig,
    storage: VaultStorage,
    unlocked: Option<UnlockedVaultState>,
    gate: VaultGateState,
    pending_vault_op: Option<oneshot::Receiver<VaultAsyncResult>>,

    // Workspace state (active when vault is unlocked)
    dashboard: DashboardState,
    activity_logs: Vec<ActivityLogEntry>,
    sidebar_visible: bool,
    sidebar_state: HostSidebarState,
    snippets_drawer: SnippetsDrawerState,
    host_editor: HostEditorModal,
    identities_modal: IdentitiesModal,
    transfer_modal: TransferModalState,
    vault_settings: VaultSettingsModal,
    palette: CommandPaletteState,
    about_open: bool,
    update_state: UpdateCheckState,
    pending_update_check: Option<oneshot::Receiver<Result<UpdateInfo, String>>>,
    update_check_was_manual: bool,

    tabs: Vec<TabSession>,
    /// `None` = pinned Vaults Dashboard view; `Some(idx)` = active SSH / Quick Connect tab.
    active_tab: Option<usize>,
    font_size: f32,
    terminal_theme: TerminalTheme,
    last_user_activity: Instant,
}

impl TermessiaApp {
    pub fn new(cc: &eframe::CreationContext<'_>, rt: tokio::runtime::Runtime) -> Self {
        let config = AppConfig::load_default().unwrap_or_default();
        install_system_fonts(&cc.egui_ctx);
        apply_theme(&cc.egui_ctx, config.ui_theme);

        let storage = config
            .build_storage()
            .unwrap_or_else(|_| VaultStorage::default_local().expect("resolve local vault dir"));
        let font_size = config.terminal_font_size.clamp(10.0, 28.0);
        let terminal_theme = config.terminal_theme;
        let gate = VaultGateState::new(config.remember_vault_in_keyring);

        let mut app = Self {
            rt,
            config,
            storage,
            unlocked: None,
            gate,
            pending_vault_op: None,
            dashboard: DashboardState::default(),
            activity_logs: Vec::new(),
            sidebar_visible: false,
            sidebar_state: HostSidebarState::default(),
            snippets_drawer: SnippetsDrawerState::default(),
            host_editor: HostEditorModal::default(),
            identities_modal: IdentitiesModal::default(),
            transfer_modal: TransferModalState::default(),
            vault_settings: VaultSettingsModal::default(),
            palette: CommandPaletteState::default(),
            about_open: false,
            update_state: UpdateCheckState::Idle,
            pending_update_check: None,
            update_check_was_manual: false,
            tabs: Vec::new(),
            active_tab: None,
            font_size,
            terminal_theme,
            last_user_activity: Instant::now(),
        };

        // Attempt silent OS Keyring unlock ONLY if the user opted in AND did not explicitly lock the vault.
        app.try_keyring_auto_unlock();

        // Optional automatic GitHub Releases update check on launch (user-configurable).
        if app.config.auto_check_updates {
            app.trigger_update_check(false);
        }

        app
    }

    fn trigger_update_check(&mut self, manual: bool) {
        if self.pending_update_check.is_some() {
            return;
        }
        self.update_state = UpdateCheckState::Checking;
        self.update_check_was_manual = manual;
        let current = env!("CARGO_PKG_VERSION").to_owned();
        let (tx, rx) = oneshot::channel();
        self.pending_update_check = Some(rx);
        self.rt.spawn_blocking(move || {
            let res = check_latest_release(&current).map_err(|e| e.to_string());
            let _ = tx.send(res);
        });
    }

    fn poll_update_check(&mut self, ctx: &egui::Context) {
        let Some(rx) = &mut self.pending_update_check else {
            return;
        };
        match rx.try_recv() {
            Ok(Ok(info)) => {
                self.pending_update_check = None;
                if info.is_update_available {
                    self.log_activity(
                        "UPDATE",
                        info.tag_name.clone(),
                        format!(
                            "New Termessia release available (v{} -> {})",
                            info.current_version, info.tag_name
                        ),
                        false,
                    );
                    self.update_state = UpdateCheckState::Available(info);
                } else {
                    self.update_state = UpdateCheckState::UpToDate {
                        latest: info.tag_name,
                    };
                }
                ctx.request_repaint();
            }
            Ok(Err(err)) => {
                self.pending_update_check = None;
                // Keep automatic startup checks completely quiet when offline.
                if self.update_check_was_manual {
                    self.update_state = UpdateCheckState::Error(err);
                } else {
                    self.update_state = UpdateCheckState::Idle;
                }
                ctx.request_repaint();
            }
            Err(oneshot::error::TryRecvError::Empty) => {
                ctx.request_repaint_after(Duration::from_millis(250));
            }
            Err(oneshot::error::TryRecvError::Closed) => {
                self.pending_update_check = None;
                self.update_state = UpdateCheckState::Idle;
            }
        }
    }

    fn log_activity(
        &mut self,
        category: &'static str,
        target: impl Into<String>,
        message: impl Into<String>,
        is_error: bool,
    ) {
        self.activity_logs.push(ActivityLogEntry {
            timestamp: Utc::now(),
            category,
            target: target.into(),
            message: message.into(),
            is_error,
        });
        if self.activity_logs.len() > 250 {
            let excess = self.activity_logs.len() - 250;
            self.activity_logs.drain(0..excess);
        }
    }

    fn set_ui_theme(&mut self, theme: UiTheme, ctx: &egui::Context) {
        self.config.ui_theme = theme;
        self.save_config();
        apply_theme(ctx, theme);
    }

    fn try_keyring_auto_unlock(&mut self) {
        if !self.config.remember_vault_in_keyring
            || self.config.vault_locked
            || !self.storage.exists()
            || !OsKeyring::is_available()
        {
            return;
        }
        let Ok(raw) = self.storage.read_raw() else {
            return;
        };
        let Ok(header) = Vault::inspect_header(&raw) else {
            return;
        };
        let keyring = OsKeyring;
        let Ok(Some(dek)) = keyring.load_vault_key(header.vault_id) else {
            return;
        };
        if let Ok(mut vault) = Vault::from_bytes_with_dek(&raw, dek) {
            let mut engine = VaultSyncEngine::new(self.storage.clone());
            let _ = engine.mark_current_disk_synced();
            let report = engine.sync_now(&mut vault).unwrap_or_default();
            let mut state =
                UnlockedVaultState::new(vault, engine, self.config.sync_folder.is_some());
            self.apply_sync_report(&mut state, report);
            self.unlocked = Some(state);
            self.log_activity("VAULT", "OS Keyring", "Vault unlocked automatically", false);
        }
    }

    fn apply_sync_report(&mut self, state: &mut UnlockedVaultState, report: SyncReport) {
        self.vault_settings.record_sync(report.clone());
        if !report.resolved_conflict_files.is_empty() {
            let msg = format!(
                "Merged {} conflict file(s) (+{} added, {} updated)",
                report.resolved_conflict_files.len(),
                report.merge_summary.added,
                report.merge_summary.updated
            );
            state.sync_status_short = msg.clone();
            state.sync_banner = Some((msg, Instant::now()));
        } else if report.external_vault_merged && report.merge_summary.has_changes() {
            let msg = format!(
                "Synced (+{} added, {} updated)",
                report.merge_summary.added, report.merge_summary.updated
            );
            state.sync_status_short = msg.clone();
            state.sync_banner = Some((msg, Instant::now()));
        } else if self.config.sync_folder.is_some() {
            state.sync_status_short = format!("Synced {}", Utc::now().format("%H:%M"));
        } else {
            state.sync_status_short = "Local vault".into();
        }
    }

    fn save_config(&self) {
        let _ = self.config.save_default();
    }

    fn save_vault_with_merge(&mut self) -> Result<(), String> {
        let has_sync_folder = self.config.sync_folder.is_some();
        let report = {
            let Some(state) = &mut self.unlocked else {
                return Err("Vault is locked".into());
            };
            state
                .sync_engine
                .save_with_merge(&mut state.vault)
                .map_err(|e| e.to_string())?
        };
        if let Some(state) = &mut self.unlocked {
            self.vault_settings.record_sync(report.clone());
            if !report.resolved_conflict_files.is_empty() {
                let msg = format!(
                    "Saved & merged {} conflict file(s)",
                    report.resolved_conflict_files.len()
                );
                state.sync_status_short = msg.clone();
                state.sync_banner = Some((msg, Instant::now()));
            } else if has_sync_folder {
                state.sync_status_short = format!("Synced {}", Utc::now().format("%H:%M"));
            } else {
                state.sync_status_short = "Saved locally".into();
            }
        }
        Ok(())
    }

    fn run_manual_sync(&mut self) {
        let result = {
            let Some(state) = &mut self.unlocked else {
                return;
            };
            state.sync_engine.sync_now(&mut state.vault)
        };
        match result {
            Ok(report) => {
                let has_conflicts = !report.resolved_conflict_files.is_empty();
                let skipped = report.skipped_conflict_files.len();
                if let Some(mut state) = self.unlocked.take() {
                    self.apply_sync_report(&mut state, report);
                    self.unlocked = Some(state);
                }
                let msg = if skipped > 0 {
                    format!("Sync complete ({skipped} unreadable conflict file(s) preserved safely).")
                } else if has_conflicts {
                    "Sync complete — conflict copies merged with zero data loss.".into()
                } else {
                    "Vault is up to date.".into()
                };
                self.vault_settings.status_message = Some((msg, false));
            }
            Err(e) => {
                self.vault_settings.status_message = Some((format!("Sync error: {e}"), true));
            }
        }
    }

    fn maybe_auto_sync(&mut self) {
        let should_check = self.unlocked.as_ref().is_some_and(|s| {
            s.last_auto_sync_check.elapsed() >= AUTO_SYNC_INTERVAL
        });
        if !should_check {
            return;
        }

        let report_opt = {
            let Some(state) = &mut self.unlocked else {
                return;
            };
            state.last_auto_sync_check = Instant::now();
            match state
                .sync_engine
                .has_pending_remote_changes(state.vault.vault_id())
            {
                Ok(true) => state.sync_engine.sync_now(&mut state.vault).ok(),
                _ => None,
            }
        };

        if let Some(report) = report_opt
            && report.has_sync_activity()
            && let Some(mut state) = self.unlocked.take()
        {
            self.apply_sync_report(&mut state, report);
            self.unlocked = Some(state);
        }
    }

    fn poll_vault_async_op(&mut self) {
        let Some(rx) = &mut self.pending_vault_op else {
            return;
        };
        match rx.try_recv() {
            Ok(VaultAsyncResult::Created(res)) => {
                self.pending_vault_op = None;
                self.gate.busy = false;
                match res {
                    Ok((vault, recovery_key, engine, remember)) => {
                        self.config.remember_vault_in_keyring = remember;
                        self.config.vault_locked = false;
                        self.save_config();
                        let _ = apply_keyring_preference(&vault, remember);
                        self.gate.clear_secrets();
                        self.gate.pending_recovery_display = Some(recovery_key.to_display_string());
                        self.last_user_activity = Instant::now();
                        self.unlocked = Some(UnlockedVaultState::new(
                            vault,
                            engine,
                            self.config.sync_folder.is_some(),
                        ));
                        self.log_activity("VAULT", "vault.termessia", "New encrypted vault created", false);
                    }
                    Err(err) => {
                        self.gate.error = Some(err);
                    }
                }
            }
            Ok(VaultAsyncResult::Unlocked(res)) => {
                self.pending_vault_op = None;
                self.gate.busy = false;
                match res {
                    Ok((vault, engine, report, remember)) => {
                        self.config.remember_vault_in_keyring = remember;
                        self.config.vault_locked = false;
                        self.save_config();
                        let _ = apply_keyring_preference(&vault, remember);
                        self.gate.clear_secrets();
                        self.last_user_activity = Instant::now();
                        let mut state = UnlockedVaultState::new(
                            vault,
                            engine,
                            self.config.sync_folder.is_some(),
                        );
                        self.apply_sync_report(&mut state, report);
                        self.unlocked = Some(state);
                        self.log_activity("VAULT", "vault.termessia", "Vault unlocked", false);
                    }
                    Err(err) => {
                        self.gate.error = Some(err);
                    }
                }
            }
            Err(oneshot::error::TryRecvError::Empty) => {}
            Err(oneshot::error::TryRecvError::Closed) => {
                self.pending_vault_op = None;
                self.gate.busy = false;
                self.gate.error = Some("Vault task cancelled unexpectedly.".into());
            }
        }
    }

    fn lock_vault(&mut self) {
        // Persist explicit locked state AND evict cached unlock key from OS Keyring so
        // restarting Termessia keeps the vault strictly locked until Master Password is entered.
        self.config.vault_locked = true;
        self.save_config();
        if let Some(state) = &self.unlocked {
            let _ = apply_keyring_preference(&state.vault, false);
        }

        for tab in &mut self.tabs {
            tab.disconnect_if_active();
        }
        self.tabs.clear();
        self.active_tab = None;
        self.activity_logs.clear();
        self.host_editor.open = false;
        self.host_editor.clear_secrets();
        self.identities_modal.open = false;
        self.identities_modal.clear_form();
        self.identities_modal.generated_pubkey = None;
        self.transfer_modal.open = false;
        self.transfer_modal.clear_secrets();
        self.vault_settings.open = false;
        self.vault_settings.clear_sensitive();
        self.palette.open = false;
        // Dropping `UnlockedVaultState` drops `Vault`, which zeroizes DEK & all SecretStrings!
        self.unlocked = None;
        self.gate = VaultGateState::new(self.config.remember_vault_in_keyring);
    }

    /// Returns `true` if the vault was just auto-locked due to inactivity.
    fn check_idle_auto_lock(&mut self, ctx: &egui::Context) -> bool {
        let user_active = ctx.input(|i| {
            !i.events.is_empty() || i.pointer.any_down() || i.pointer.delta() != Vec2::ZERO
        });
        if user_active {
            self.last_user_activity = Instant::now();
        }
        let mins = self.config.auto_lock_minutes;
        if mins == 0 {
            return false;
        }
        let limit = Duration::from_secs(u64::from(mins) * 60);
        let elapsed = self.last_user_activity.elapsed();
        if elapsed >= limit {
            self.lock_vault();
            self.gate.info_notice = Some(format!(
                "Vault was automatically locked after {mins} minutes of inactivity."
            ));
            return true;
        }
        let remaining = limit.saturating_sub(elapsed);
        ctx.request_repaint_after(remaining.min(Duration::from_secs(15)));
        false
    }

    fn new_tab(&mut self) {
        self.tabs.push(TabSession::new_connect_tab());
        self.active_tab = Some(self.tabs.len() - 1);
    }

    fn close_tab(&mut self, index: usize) {
        if index >= self.tabs.len() {
            return;
        }
        self.tabs[index].disconnect_if_active();
        self.tabs.remove(index);
        if self.tabs.is_empty() {
            self.active_tab = None;
        } else if let Some(cur) = self.active_tab {
            if cur == index {
                self.active_tab = Some(index.min(self.tabs.len() - 1));
            } else if cur > index {
                self.active_tab = Some(cur - 1);
            }
        }
    }

    fn current_known_hosts(&self) -> Vec<KnownHostEntry> {
        self.unlocked
            .as_ref()
            .map(|s| {
                s.vault
                    .data
                    .known_hosts
                    .values()
                    .filter(|k| !k.is_deleted())
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    fn record_trusted_host_key(&mut self, entry: KnownHostEntry) {
        let target = format!("{}:{}", entry.hostname, entry.port);
        let fp = entry.sha256_fingerprint.clone();
        let now = Utc::now();
        if let Some(state) = &mut self.unlocked {
            // Tombstone any older key for the exact same host:port so key replacement stays clean
            for existing in state.vault.data.known_hosts.values_mut() {
                if !existing.is_deleted()
                    && existing.hostname == entry.hostname
                    && existing.port == entry.port
                {
                    existing.meta.mark_deleted(now);
                }
            }
            state.vault.data.upsert_known_host(entry);
            let _ = self.save_vault_with_merge();
            self.log_activity("SECURITY", target, format!("Trusted host key {fp}"), false);
        }
    }

    fn build_host_ssh_config(
        &self,
        host_id: Uuid,
        known_hosts: &[KnownHostEntry],
        visited: &mut HashSet<Uuid>,
    ) -> Result<Option<ResolvedHostConfig>, String> {
        if !visited.insert(host_id) {
            return Err("Jump host cycle detected in host configuration.".into());
        }
        let Some(state) = &self.unlocked else {
            return Ok(None);
        };
        let Some(host) = state.vault.data.hosts.get(&host_id).cloned() else {
            return Ok(None);
        };
        if host.is_deleted() {
            return Ok(None);
        }

        let auth_opt = match &host.auth {
            HostAuth::Password { password } => {
                Some((SshAuth::Password(password.clone()), "Password (Vault)"))
            }
            HostAuth::Identity { identity_id } => {
                state.vault.data.identities.get(identity_id).and_then(|ident| {
                    if ident.is_deleted() {
                        return None;
                    }
                    match &ident.kind {
                        IdentityKind::PrivateKey {
                            private_key_pem,
                            passphrase,
                        } => Some((
                            SshAuth::PrivateKeyPem {
                                pem: private_key_pem.clone(),
                                passphrase: passphrase.clone(),
                            },
                            "SSH Key (Vault)",
                        )),
                        IdentityKind::Password { secret } => Some((
                            SshAuth::Password(secret.clone()),
                            "Identity Password",
                        )),
                    }
                })
            }
            HostAuth::Agent => Some((SshAuth::Agent, "SSH Agent")),
            HostAuth::Interactive => None,
        };

        let Some((auth, auth_label)) = auth_opt else {
            return Ok(Some((host, None)));
        };

        let mut cfg = SshConnectConfig::new(
            host.hostname.clone(),
            host.port,
            host.username.clone(),
            auth,
        );
        cfg.known_hosts = known_hosts.to_vec();
        cfg.auto_port_forwards = host.port_forwards.clone();
        cfg.keepalive_interval = keepalive_duration(self.config.keepalive_interval_secs);
        cfg.startup_command = host.startup_command.clone();

        if let Some(jump_id) = host.jump_host_id
            && let Some((_, Some((jump_cfg, _)))) =
                self.build_host_ssh_config(jump_id, known_hosts, visited)?
        {
            cfg.jump_host = Some(Box::new(jump_cfg));
        }

        Ok(Some((host, Some((cfg, auth_label)))))
    }

    fn connect_saved_host_in_mode(
        &mut self,
        host_id: Uuid,
        initial_mode: SessionViewMode,
        ctx: &egui::Context,
    ) {
        let known_hosts = self.current_known_hosts();
        let mut visited = HashSet::new();
        let resolved = match self.build_host_ssh_config(host_id, &known_hosts, &mut visited) {
            Ok(Some(r)) => r,
            Ok(None) => return,
            Err(err) => {
                self.log_activity("SSH", host_id.to_string(), &err, true);
                if let Some(state) = &mut self.unlocked {
                    state.sync_banner = Some((err, Instant::now()));
                }
                return;
            }
        };

        let (host, maybe_cfg) = resolved;

        // Reuse the current tab only if we are on an untouched ConnectForm; otherwise open a new tab.
        let reuse_current = self.active_tab.is_some_and(|idx| {
            matches!(
                self.tabs.get(idx).map(|t| &t.content),
                Some(TabContent::ConnectForm(f)) if f.host.trim().is_empty()
            )
        });
        if !reuse_current {
            self.new_tab();
        }

        let Some(tab_idx) = self.active_tab else {
            return;
        };

        if let Some((cfg, auth_label)) = maybe_cfg {
            let saved_host_id = host.id();
            let color_tag = host.color_tag.clone();
            let target = format!("{}@{}:{}", host.username, host.hostname, host.port);
            let ctx_clone = ctx.clone();
            let wake_ui: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                ctx_clone.request_repaint();
            });
            if let Some(tab) = self.tabs.get_mut(tab_idx) {
                tab.start_connection(
                    self.rt.handle(),
                    Some(saved_host_id),
                    cfg,
                    auth_label,
                    SessionAppearance {
                        font_size: self.font_size,
                        theme: self.terminal_theme,
                        color_tag,
                    },
                    wake_ui,
                );
                if let TabContent::Workspace(ws) = &mut tab.content {
                    ws.primary.view_mode = initial_mode;
                }
            }
            self.log_activity("SSH", target, format!("Connecting ({auth_label})"), false);
        } else {
            // Interactive host: pre-fill ConnectForm so user only types credentials.
            let form = ConnectFormState {
                host: host.hostname,
                port: host.port.to_string(),
                username: host.username,
                ..Default::default()
            };
            if let Some(tab) = self.tabs.get_mut(tab_idx) {
                tab.content = TabContent::ConnectForm(Box::new(form));
            }
        }
    }

    fn connect_saved_host(&mut self, host_id: Uuid, ctx: &egui::Context) {
        self.connect_saved_host_in_mode(host_id, SessionViewMode::Terminal, ctx);
    }

    fn split_active_tab(&mut self, dir: SplitDirection, ctx: &egui::Context) {
        let known_hosts = self.current_known_hosts();
        let Some(tab_idx) = self.active_tab else {
            return;
        };
        let Some(tab) = self.tabs.get_mut(tab_idx) else {
            return;
        };
        let TabContent::Workspace(ws) = &mut tab.content else {
            return;
        };

        if ws.secondary.is_some() {
            ws.split_dir = dir;
            ws.primary.view_mode = SessionViewMode::Terminal;
            return;
        }

        let mut cfg = ws.primary.reconnect_config.clone();
        cfg.known_hosts = known_hosts;
        cfg.auto_port_forwards.clear();
        let ctx_clone = ctx.clone();
        let wake_ui: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            ctx_clone.request_repaint();
        });
        let sec = ActiveSession::spawn(
            self.rt.handle(),
            ws.primary.host_id,
            cfg,
            ws.primary.auth_label,
            SessionAppearance {
                font_size: self.font_size,
                theme: self.terminal_theme,
                color_tag: ws.primary.color_tag.clone(),
            },
            wake_ui,
        );
        ws.primary.view_mode = SessionViewMode::Terminal;
        ws.secondary = Some(Box::new(sec));
        ws.split_dir = dir;
        ws.focus = PaneFocus::Secondary;
    }

    fn duplicate_active_tab(&mut self, ctx: &egui::Context) {
        let known_hosts = self.current_known_hosts();
        let cloned_params = self.active_tab.and_then(|idx| {
            let tab = self.tabs.get(idx)?;
            let TabContent::Workspace(ws) = &tab.content else {
                return None;
            };
            let sess = ws.focused_session();
            let mut cfg = sess.reconnect_config.clone();
            cfg.known_hosts = known_hosts;
            cfg.auto_port_forwards.clear();
            Some((sess.host_id, sess.color_tag.clone(), cfg, sess.auth_label))
        });

        let Some((host_id, color_tag, cfg, auth_label)) = cloned_params else {
            return;
        };

        self.new_tab();
        let Some(new_idx) = self.active_tab else {
            return;
        };
        let ctx_clone = ctx.clone();
        let wake_ui: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            ctx_clone.request_repaint();
        });
        if let Some(tab) = self.tabs.get_mut(new_idx) {
            tab.start_connection(
                self.rt.handle(),
                host_id,
                cfg,
                auth_label,
                SessionAppearance {
                    font_size: self.font_size,
                    theme: self.terminal_theme,
                    color_tag,
                },
                wake_ui,
            );
        }
    }

    fn poll_all_sessions(&mut self) {
        let mut newly_trusted = Vec::new();
        let mut state_logs: Vec<(String, String, bool)> = Vec::new();
        for tab in &mut self.tabs {
            if let TabContent::Workspace(ws) = &mut tab.content {
                let prev_primary = ws.primary.state.clone();
                let prev_sec = ws.secondary.as_ref().map(|s| s.state.clone());
                newly_trusted.extend(ws.poll_events());

                if ws.primary.state != prev_primary {
                    let tgt = format!(
                        "{}@{}:{}",
                        ws.primary.username, ws.primary.host, ws.primary.port
                    );
                    match &ws.primary.state {
                        SshConnectionState::Connected => {
                            state_logs.push((tgt, "Connected".into(), false));
                        }
                        SshConnectionState::Disconnected { reason } => {
                            state_logs.push((tgt, reason.clone(), false));
                        }
                        SshConnectionState::Failed(msg) => {
                            state_logs.push((tgt, msg.clone(), true));
                        }
                        _ => {}
                    }
                }
                if let (Some(sec), Some(prev)) = (&ws.secondary, prev_sec)
                    && sec.state != prev
                {
                    let tgt = format!("{}@{}:{} (split)", sec.username, sec.host, sec.port);
                    match &sec.state {
                        SshConnectionState::Connected => {
                            state_logs.push((tgt, "Connected".into(), false));
                        }
                        SshConnectionState::Failed(msg) => {
                            state_logs.push((tgt, msg.clone(), true));
                        }
                        _ => {}
                    }
                }
            }
        }
        for (tgt, msg, is_err) in state_logs {
            self.log_activity("SSH", tgt, msg, is_err);
        }
        for entry in newly_trusted {
            self.record_trusted_host_key(entry);
        }
    }

    fn handle_global_shortcuts(&mut self, ctx: &egui::Context) {
        if self.unlocked.is_none() || self.gate.pending_recovery_display.is_some() {
            return;
        }
        let (
            open_palette,
            open_find,
            new_tab,
            close_tab,
            duplicate_tab,
            split_horizontal,
            zoom_in,
            zoom_out,
            toggle_sidebar,
            toggle_snippets,
            jump_vault,
            jump_tab_idx,
        ) = ctx.input(|i| {
            let cmd = i.modifiers.command;
            let num_keys = [
                Key::Num1,
                Key::Num2,
                Key::Num3,
                Key::Num4,
                Key::Num5,
                Key::Num6,
                Key::Num7,
                Key::Num8,
                Key::Num9,
            ];
            let jump_num = if cmd {
                num_keys.iter().position(|k| i.key_pressed(*k))
            } else {
                None
            };
            (
                cmd && i.key_pressed(Key::K),
                cmd && i.key_pressed(Key::F),
                cmd && i.key_pressed(Key::T),
                cmd && i.key_pressed(Key::W),
                cmd && !i.modifiers.shift && i.key_pressed(Key::D),
                cmd && i.modifiers.shift && i.key_pressed(Key::D),
                cmd && (i.key_pressed(Key::Plus) || i.key_pressed(Key::Equals)),
                cmd && i.key_pressed(Key::Minus),
                cmd && i.key_pressed(Key::B),
                cmd && i.modifiers.shift && i.key_pressed(Key::S),
                cmd && i.key_pressed(Key::Num0),
                jump_num,
            )
        });

        if open_palette {
            self.palette.open_fresh();
        }
        if open_find
            && let Some(idx) = self.active_tab
            && let Some(tab) = self.tabs.get_mut(idx)
            && let TabContent::Workspace(ws) = &mut tab.content
        {
            ws.primary.view_mode = SessionViewMode::Terminal;
            ws.focused_session_mut().view_state.search.open_find();
        }
        if new_tab {
            self.new_tab();
        }
        if close_tab && let Some(idx) = self.active_tab {
            self.close_tab(idx);
        }
        if duplicate_tab {
            self.duplicate_active_tab(ctx);
        }
        if split_horizontal {
            self.split_active_tab(SplitDirection::Horizontal, ctx);
        }
        if jump_vault {
            self.active_tab = None;
        }
        if let Some(idx) = jump_tab_idx
            && idx < self.tabs.len()
        {
            self.active_tab = Some(idx);
        }
        if zoom_in {
            self.adjust_font_size(1.0);
        }
        if zoom_out {
            self.adjust_font_size(-1.0);
        }
        if toggle_sidebar && self.active_tab.is_some() {
            self.sidebar_visible = !self.sidebar_visible;
        }
        if toggle_snippets {
            self.snippets_drawer.open = !self.snippets_drawer.open;
        }
    }

    fn adjust_font_size(&mut self, delta: f32) {
        self.font_size = (self.font_size + delta).clamp(10.0, 28.0);
        self.config.terminal_font_size = self.font_size;
        self.save_config();
        for tab in &mut self.tabs {
            if let TabContent::Workspace(ws) = &mut tab.content {
                ws.set_font_size(self.font_size);
            }
        }
    }

    fn set_terminal_theme(&mut self, theme: TerminalTheme) {
        self.terminal_theme = theme;
        self.config.terminal_theme = theme;
        self.save_config();
        for tab in &mut self.tabs {
            if let TabContent::Workspace(ws) = &mut tab.content {
                ws.set_theme(theme);
            }
        }
    }

    fn handle_vault_gate_action(&mut self, action: VaultGateAction, ctx: &egui::Context) {
        match action {
            VaultGateAction::None => {}
            VaultGateAction::PickSyncFolder => {
                if let Some(folder) = rfd::FileDialog::new().pick_folder() {
                    self.config.sync_folder = Some(folder);
                    self.save_config();
                    if let Ok(storage) = self.config.build_storage() {
                        self.storage = storage;
                    }
                    self.gate.error = None;
                }
            }
            VaultGateAction::UseLocalOnly => {
                self.config.sync_folder = None;
                self.save_config();
                if let Ok(storage) = self.config.build_storage() {
                    self.storage = storage;
                }
                self.gate.error = None;
            }
            VaultGateAction::CreateVault { password, remember } => {
                self.gate.busy = true;
                let storage = self.storage.clone();
                let (tx, rx) = oneshot::channel();
                let ctx_clone = ctx.clone();
                self.pending_vault_op = Some(rx);
                self.rt.spawn_blocking(move || {
                    let res = create_vault_blocking(storage, password)
                        .map(|(v, rk, eng)| (v, rk, eng, remember));
                    let _ = tx.send(VaultAsyncResult::Created(res));
                    ctx_clone.request_repaint();
                });
            }
            VaultGateAction::UnlockWithPassword { password, remember } => {
                self.gate.busy = true;
                let storage = self.storage.clone();
                let (tx, rx) = oneshot::channel();
                let ctx_clone = ctx.clone();
                self.pending_vault_op = Some(rx);
                self.rt.spawn_blocking(move || {
                    let res = unlock_vault_password_blocking(storage, password)
                        .map(|(v, eng, rep)| (v, eng, rep, remember));
                    let _ = tx.send(VaultAsyncResult::Unlocked(res));
                    ctx_clone.request_repaint();
                });
            }
            VaultGateAction::UnlockWithRecovery {
                recovery_key,
                new_password,
                remember,
            } => {
                self.gate.busy = true;
                let storage = self.storage.clone();
                let (tx, rx) = oneshot::channel();
                let ctx_clone = ctx.clone();
                self.pending_vault_op = Some(rx);
                self.rt.spawn_blocking(move || {
                    let res = unlock_vault_recovery_blocking(storage, recovery_key, new_password)
                        .map(|(v, eng, rep)| (v, eng, rep, remember));
                    let _ = tx.send(VaultAsyncResult::Unlocked(res));
                    ctx_clone.request_repaint();
                });
            }
            VaultGateAction::FinishRecoveryBackup => {
                self.gate.clear_secrets();
            }
        }
    }

    fn handle_sidebar_action(&mut self, action: SidebarAction, ctx: &egui::Context) {
        match action {
            SidebarAction::None => {}
            SidebarAction::ConnectHost(id) => self.connect_saved_host(id, ctx),
            SidebarAction::AddHost => self.host_editor.open_new(self.sidebar_state.selected_group),
            SidebarAction::EditHost(id) => {
                if let Some(host) = self
                    .unlocked
                    .as_ref()
                    .and_then(|s| s.vault.data.hosts.get(&id))
                    .cloned()
                {
                    self.host_editor.open_edit(&host);
                }
            }
            SidebarAction::DeleteHost(id) => {
                if let Some(state) = &mut self.unlocked {
                    state.vault.data.delete_host(id, Utc::now());
                    let _ = self.save_vault_with_merge();
                }
            }
            SidebarAction::CreateGroup(name) => {
                if let Some(state) = &mut self.unlocked {
                    state.vault.data.upsert_group(GroupEntry::new(name));
                    let _ = self.save_vault_with_merge();
                }
            }
            SidebarAction::DeleteGroup(gid) => {
                if let Some(state) = &mut self.unlocked {
                    let now = Utc::now();
                    if let Some(g) = state.vault.data.groups.get_mut(&gid) {
                        g.meta.mark_deleted(now);
                    }
                    // Unassign hosts from the deleted group without deleting the hosts!
                    for h in state.vault.data.hosts.values_mut() {
                        if h.group_id == Some(gid) {
                            h.group_id = None;
                            h.meta.touch(now);
                        }
                    }
                    let _ = self.save_vault_with_merge();
                }
            }
            SidebarAction::OpenIdentities => {
                self.identities_modal.open = true;
            }
            SidebarAction::OpenTransfer => {
                self.transfer_modal.open = true;
                self.transfer_modal.status = None;
            }
            SidebarAction::OpenVaultSettings => {
                self.vault_settings.open = true;
                self.vault_settings.status_message = None;
            }
            SidebarAction::SyncNow => {
                self.run_manual_sync();
            }
            SidebarAction::LockVault => {
                self.lock_vault();
            }
        }
    }

    fn handle_vault_settings_action(
        &mut self,
        action: VaultSettingsAction,
        ctx: &egui::Context,
    ) {
        match action {
            VaultSettingsAction::None => {}
            VaultSettingsAction::SyncNow => self.run_manual_sync(),
            VaultSettingsAction::ChooseSyncFolder => {
                if let Some(folder) = rfd::FileDialog::new().pick_folder() {
                    let mut next_cfg = self.config.clone();
                    next_cfg.sync_folder = Some(folder);
                    match next_cfg.build_storage() {
                        Ok(new_storage) => {
                            let switch_res = self.unlocked.as_mut().map(|s| {
                                s.sync_engine
                                    .switch_storage(new_storage.clone(), &mut s.vault)
                            });
                            match switch_res {
                                Some(Ok(report)) => {
                                    self.config = next_cfg;
                                    self.storage = new_storage;
                                    self.save_config();
                                    if let Some(mut state) = self.unlocked.take() {
                                        self.apply_sync_report(&mut state, report);
                                        self.unlocked = Some(state);
                                    }
                                    self.vault_settings.status_message =
                                        Some(("Sync folder enabled and vault synced.".into(), false));
                                }
                                Some(Err(e)) => {
                                    self.vault_settings.status_message = Some((e.to_string(), true));
                                }
                                None => {}
                            }
                        }
                        Err(e) => {
                            self.vault_settings.status_message = Some((e.to_string(), true));
                        }
                    }
                }
            }
            VaultSettingsAction::SwitchToLocalOnly => {
                let mut next_cfg = self.config.clone();
                next_cfg.sync_folder = None;
                if let Ok(new_storage) = next_cfg.build_storage() {
                    let switch_res = self.unlocked.as_mut().map(|s| {
                        s.sync_engine
                            .switch_storage(new_storage.clone(), &mut s.vault)
                    });
                    match switch_res {
                        Some(Ok(report)) => {
                            self.config = next_cfg;
                            self.storage = new_storage;
                            self.save_config();
                            if let Some(mut state) = self.unlocked.take() {
                                self.apply_sync_report(&mut state, report);
                                self.unlocked = Some(state);
                            }
                            self.vault_settings.status_message =
                                Some(("Switched to local-only vault storage.".into(), false));
                        }
                        Some(Err(e)) => {
                            self.vault_settings.status_message = Some((e.to_string(), true));
                        }
                        None => {}
                    }
                }
            }
            VaultSettingsAction::ToggleKeyring(remember) => {
                if let Some(state) = &self.unlocked {
                    match apply_keyring_preference(&state.vault, remember) {
                        Ok(()) => {
                            self.config.remember_vault_in_keyring = remember;
                            self.save_config();
                            self.vault_settings.status_message = Some((
                                if remember {
                                    "Vault unlock key stored in OS Keyring.".into()
                                } else {
                                    "Vault unlock key removed from OS Keyring.".into()
                                },
                                false,
                            ));
                        }
                        Err(e) => {
                            self.vault_settings.status_message =
                                Some((format!("Keyring error: {e}"), true));
                        }
                    }
                }
            }
            VaultSettingsAction::SetUiTheme(theme) => {
                self.set_ui_theme(theme, ctx);
                self.vault_settings.status_message = Some((
                    format!("Workspace appearance switched to {}.", theme.label()),
                    false,
                ));
            }
            VaultSettingsAction::SetTerminalTheme(theme) => {
                self.set_terminal_theme(theme);
                self.vault_settings.status_message = Some((
                    format!("Terminal theme switched to {}.", theme.label()),
                    false,
                ));
            }
            VaultSettingsAction::SetAutoLockMinutes(mins) => {
                self.config.auto_lock_minutes = mins;
                self.save_config();
                self.last_user_activity = Instant::now();
                let msg = if mins == 0 {
                    "Idle auto-lock disabled.".into()
                } else {
                    format!("Vault will auto-lock after {mins} minutes of inactivity.")
                };
                self.vault_settings.status_message = Some((msg, false));
            }
            VaultSettingsAction::SetKeepaliveSecs(secs) => {
                self.config.keepalive_interval_secs = secs;
                self.save_config();
                let msg = if secs == 0 {
                    "SSH keepalive disabled for new sessions.".into()
                } else {
                    format!("SSH keepalive set to every {secs} seconds for new sessions.")
                };
                self.vault_settings.status_message = Some((msg, false));
            }
            VaultSettingsAction::ToggleAutoCheckUpdates(enabled) => {
                self.config.auto_check_updates = enabled;
                self.save_config();
                self.vault_settings.status_message = Some((
                    if enabled {
                        "Automatic GitHub Releases update check enabled.".into()
                    } else {
                        "Automatic update check disabled (manual check still available).".into()
                    },
                    false,
                ));
            }
            VaultSettingsAction::CheckUpdatesNow => {
                self.about_open = true;
                self.trigger_update_check(true);
            }
            VaultSettingsAction::ChangeMasterPassword(new_pw) => {
                let res = self.unlocked.as_mut().map(|s| {
                    s.vault
                        .change_master_password(&new_pw, KdfParams::production())
                });
                match res {
                    Some(Ok(())) => {
                        if let Err(e) = self.save_vault_with_merge() {
                            self.vault_settings.status_message = Some((e, true));
                        } else {
                            self.vault_settings.status_message =
                                Some(("Master password updated (recovery key still valid).".into(), false));
                        }
                    }
                    Some(Err(e)) => {
                        self.vault_settings.status_message = Some((e.to_string(), true));
                    }
                    None => {}
                }
            }
            VaultSettingsAction::RotateRecoveryKey => {
                let res = self
                    .unlocked
                    .as_mut()
                    .map(|s| s.vault.rotate_recovery_key());
                match res {
                    Some(Ok(new_rk)) => {
                        if let Err(e) = self.save_vault_with_merge() {
                            self.vault_settings.status_message = Some((e, true));
                        } else {
                            self.vault_settings.rotated_recovery_display =
                                Some(new_rk.to_display_string());
                            self.vault_settings.status_message =
                                Some(("Recovery key rotated and saved.".into(), false));
                        }
                    }
                    Some(Err(e)) => {
                        self.vault_settings.status_message = Some((e.to_string(), true));
                    }
                    None => {}
                }
            }
            VaultSettingsAction::RevokeKnownHost(id) => {
                if let Some(state) = &mut self.unlocked {
                    if let Some(kh) = state.vault.data.known_hosts.get_mut(&id) {
                        kh.meta.mark_deleted(Utc::now());
                    }
                    let _ = self.save_vault_with_merge();
                    self.vault_settings.status_message =
                        Some(("Host key revoked (soft-deleted for sync).".into(), false));
                }
            }
            VaultSettingsAction::RestoreBackup(path) => {
                let res = self.unlocked.as_mut().map(|s| {
                    let dek = s.vault.dek().clone();
                    match s.sync_engine.storage().restore_backup(&path) {
                        Ok(_) => match s.sync_engine.storage().load_vault_with_dek(dek) {
                            Ok(restored) => {
                                s.vault = restored;
                                let _ = s.sync_engine.mark_current_disk_synced();
                                Ok(())
                            }
                            Err(e) => Err(e.to_string()),
                        },
                        Err(e) => Err(e.to_string()),
                    }
                });
                match res {
                    Some(Ok(())) => {
                        self.vault_settings.status_message =
                            Some(("Backup restored atomically.".into(), false));
                    }
                    Some(Err(e)) => {
                        self.vault_settings.status_message =
                            Some((format!("Restore failed: {e}"), true));
                    }
                    None => {}
                }
            }
        }
    }

    fn handle_dashboard_action(&mut self, action: DashboardAction, ctx: &egui::Context) {
        match action {
            DashboardAction::None => {}
            DashboardAction::ConnectHost(id) => self.connect_saved_host(id, ctx),
            DashboardAction::ConnectHostSftp(id) => {
                self.connect_saved_host_in_mode(id, SessionViewMode::Sftp, ctx);
            }
            DashboardAction::QuickConnectAddress {
                host,
                port,
                username,
            } => {
                let form = ConnectFormState {
                    host,
                    port: port.to_string(),
                    username,
                    ..Default::default()
                };
                self.tabs.push(TabSession {
                    id: Uuid::new_v4(),
                    content: TabContent::ConnectForm(Box::new(form)),
                });
                self.active_tab = Some(self.tabs.len() - 1);
            }
            DashboardAction::NewQuickTab => self.new_tab(),
            DashboardAction::AddHost => self.host_editor.open_new(self.dashboard.selected_group),
            DashboardAction::EditHost(id) => {
                if let Some(host) = self
                    .unlocked
                    .as_ref()
                    .and_then(|s| s.vault.data.hosts.get(&id))
                    .cloned()
                {
                    self.host_editor.open_edit(&host);
                }
            }
            DashboardAction::TogglePinHost(id) => {
                if let Some(state) = &mut self.unlocked {
                    if let Some(host) = state.vault.data.hosts.get_mut(&id) {
                        host.pinned = !host.pinned;
                        host.meta.touch(Utc::now());
                    }
                    let _ = self.save_vault_with_merge();
                }
            }
            DashboardAction::StopLiveForward { tab_index, rule_id } => {
                if let Some(tab) = self.tabs.get_mut(tab_index)
                    && let TabContent::Workspace(ws) = &mut tab.content
                {
                    ws.primary.handle.stop_port_forward(rule_id);
                }
            }
            DashboardAction::DeleteHost(id) => {
                if let Some(state) = &mut self.unlocked {
                    state.vault.data.delete_host(id, Utc::now());
                    let _ = self.save_vault_with_merge();
                }
            }
            DashboardAction::CreateGroup(name) => {
                if let Some(state) = &mut self.unlocked {
                    state.vault.data.upsert_group(GroupEntry::new(name));
                    let _ = self.save_vault_with_merge();
                }
            }
            DashboardAction::DeleteGroup(gid) => {
                if let Some(state) = &mut self.unlocked {
                    let now = Utc::now();
                    if let Some(g) = state.vault.data.groups.get_mut(&gid) {
                        g.meta.mark_deleted(now);
                    }
                    for h in state.vault.data.hosts.values_mut() {
                        if h.group_id == Some(gid) {
                            h.group_id = None;
                            h.meta.touch(now);
                        }
                    }
                    let _ = self.save_vault_with_merge();
                }
            }
            DashboardAction::Identity(ident_act) => match ident_act {
                IdentitiesAction::None => {}
                IdentitiesAction::AddIdentity(ident) => {
                    let name = ident.name.clone();
                    if let Some(state) = &mut self.unlocked {
                        state.vault.data.upsert_identity(ident);
                        let _ = self.save_vault_with_merge();
                    }
                    self.log_activity("VAULT", name, "Identity saved to vault", false);
                }
                IdentitiesAction::DeleteIdentity(id) => {
                    if let Some(state) = &mut self.unlocked {
                        if let Some(i) = state.vault.data.identities.get_mut(&id) {
                            i.meta.mark_deleted(Utc::now());
                        }
                        let _ = self.save_vault_with_merge();
                    }
                }
            },
            DashboardAction::RunSnippet { command, execute } => {
                // Switch to first connected tab if currently on dashboard
                if self.active_tab.is_none()
                    && let Some(idx) = self.tabs.iter().position(|t| {
                        matches!(&t.content, TabContent::Workspace(ws) if ws.focused_session().is_connected())
                    })
                {
                    self.active_tab = Some(idx);
                }
                self.send_snippet_to_active_tab(&command, execute);
            }
            DashboardAction::SaveSnippet(snippet) => {
                if let Some(state) = &mut self.unlocked {
                    state.vault.data.upsert_snippet(snippet);
                    let _ = self.save_vault_with_merge();
                }
            }
            DashboardAction::DeleteSnippet(id) => {
                if let Some(state) = &mut self.unlocked {
                    if let Some(s) = state.vault.data.snippets.get_mut(&id) {
                        s.meta.mark_deleted(Utc::now());
                    }
                    let _ = self.save_vault_with_merge();
                }
            }
            DashboardAction::RevokeKnownHost(id) => {
                if let Some(state) = &mut self.unlocked {
                    if let Some(kh) = state.vault.data.known_hosts.get_mut(&id) {
                        kh.meta.mark_deleted(Utc::now());
                    }
                    let _ = self.save_vault_with_merge();
                }
                self.log_activity("SECURITY", "Known Hosts", "Host key revoked", false);
            }
            DashboardAction::ClearLogs => {
                self.activity_logs.clear();
            }
            DashboardAction::OpenTransfer => {
                self.transfer_modal.open = true;
                self.transfer_modal.status = None;
            }
            DashboardAction::OpenVaultSettings => {
                self.vault_settings.open = true;
                self.vault_settings.status_message = None;
            }
            DashboardAction::SyncNow => self.run_manual_sync(),
            DashboardAction::LockVault => self.lock_vault(),
        }
    }

    fn show_tab_bar(&mut self, ui: &mut egui::Ui) {
        let bar_h = 44.0;
        let full_w = ui.available_width();
        let (bar_rect, bar_resp) =
            ui.allocate_exact_size(Vec2::new(full_w, bar_h), egui::Sense::click_and_drag());

        let painter = ui.painter();
        painter.rect_filled(bar_rect, 0.0, TOPBAR_BG);
        painter.line_segment(
            [
                egui::Pos2::new(bar_rect.left(), bar_rect.bottom() - 0.5),
                egui::Pos2::new(bar_rect.right(), bar_rect.bottom() - 0.5),
            ],
            Stroke::new(1.0, TOPBAR_BORDER),
        );

        if bar_resp.drag_started_by(egui::PointerButton::Primary) {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::StartDrag);
        }

        let mac_traffic_pad = if cfg!(target_os = "macos") { 76.0 } else { 12.0 };
        let inner_rect = egui::Rect::from_min_max(
            egui::Pos2::new(bar_rect.left() + mac_traffic_pad, bar_rect.top()),
            egui::Pos2::new(bar_rect.right() - 12.0, bar_rect.bottom()),
        );

        let mut child_ui = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(inner_rect)
                .layout(egui::Layout::left_to_right(egui::Align::Center)),
        );

        child_ui.horizontal_centered(|ui| {
            ui.spacing_mut().item_spacing.x = 7.0;

            let logo_resp = paint_logo_mark(ui, 22.0);
            if logo_resp.on_hover_text("About Termessia").clicked() {
                self.about_open = true;
            }

            // Pinned "Vaults" Home Dashboard tab (always accessible, keeps SSH sessions alive!)
            let on_vault = self.active_tab.is_none();
            if topbar_pill_button(ui, Icon::Server, "Vaults", on_vault, 84.0)
                .on_hover_text("Hosts, Keychain, Port Forwarding, Snippets & Known Hosts")
                .clicked()
            {
                self.active_tab = None;
            }

            if self.active_tab.is_some()
                && topbar_icon_button(
                    ui,
                    Icon::Sidebar,
                    26.0,
                    self.sidebar_visible,
                    "Toggle Quick Hosts Sidebar (Cmd/Ctrl+B)",
                )
                .clicked()
            {
                self.sidebar_visible = !self.sidebar_visible;
            }

            let (sep_rect, _) = ui.allocate_exact_size(Vec2::new(1.0, 18.0), egui::Sense::hover());
            ui.painter().line_segment(
                [sep_rect.center_top(), sep_rect.center_bottom()],
                Stroke::new(1.0, TOPBAR_BORDER),
            );

            let mut switch_to: Option<usize> = None;
            let mut close_idx: Option<usize> = None;

            let right_controls_w = 310.0;
            let tabs_max_w = (ui.available_width() - right_controls_w).max(120.0);

            ui.allocate_ui_with_layout(
                Vec2::new(tabs_max_w, 32.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    egui::ScrollArea::horizontal()
                        .id_salt("tab_bar_scroll")
                        .max_width(tabs_max_w)
                        .show(ui, |ui| {
                            ui.horizontal_centered(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                for (idx, tab) in self.tabs.iter().enumerate() {
                                    ui.push_id(tab.id, |ui| {
                                        let selected = self.active_tab == Some(idx);
                                        let bg = if selected {
                                            TOPBAR_TAB_ACTIVE
                                        } else {
                                            Color32::TRANSPARENT
                                        };

                                        let frame_resp = egui::Frame::new()
                                            .fill(bg)
                                            .corner_radius(CornerRadius::same(8))
                                            .inner_margin(Margin::symmetric(10, 5))
                                            .show(ui, |ui| {
                                                ui.horizontal(|ui| {
                                                    ui.spacing_mut().item_spacing.x = 7.0;
                                                    let dot_color = tab_status_color(tab);
                                                    let (dot_rect, _) = ui.allocate_exact_size(
                                                        Vec2::splat(7.0),
                                                        egui::Sense::hover(),
                                                    );
                                                    ui.painter().circle_filled(
                                                        dot_rect.center(),
                                                        3.2,
                                                        dot_color,
                                                    );

                                                    let title_btn = ui.add(
                                                        egui::Button::new(
                                                            RichText::new(tab.title())
                                                                .size(12.5)
                                                                .color(if selected {
                                                                    TOPBAR_TEXT
                                                                } else {
                                                                    TOPBAR_MUTED
                                                                }),
                                                        )
                                                        .frame(false),
                                                    );
                                                    if title_btn.clicked() {
                                                        switch_to = Some(idx);
                                                    }

                                                    let (x_rect, x_resp) = ui.allocate_exact_size(
                                                        Vec2::splat(16.0),
                                                        egui::Sense::click(),
                                                    );
                                                    let x_color = if x_resp.hovered() {
                                                        TOPBAR_TEXT
                                                    } else {
                                                        TOPBAR_MUTED
                                                    };
                                                    if x_resp.hovered() {
                                                        ui.painter().rect_filled(
                                                            x_rect,
                                                            CornerRadius::same(4),
                                                            TOPBAR_HOVER,
                                                        );
                                                    }
                                                    paint_icon(
                                                        ui.painter(),
                                                        x_rect.shrink(4.0),
                                                        Icon::Close,
                                                        x_color,
                                                    );
                                                    if x_resp.clicked() {
                                                        close_idx = Some(idx);
                                                    }
                                                });
                                            });
                                        if frame_resp.response.hovered() && !selected {
                                            ui.painter().rect_filled(
                                                frame_resp.response.rect,
                                                CornerRadius::same(8),
                                                Color32::from_rgba_unmultiplied(255, 255, 255, 10),
                                            );
                                        }
                                    });
                                }

                                if topbar_icon_button(
                                    ui,
                                    Icon::Plus,
                                    26.0,
                                    false,
                                    "New Quick Connect Tab (Cmd/Ctrl+T)",
                                )
                                .clicked()
                                {
                                    self.new_tab();
                                }
                            });
                        });
                },
            );

            if let Some(idx) = switch_to {
                self.active_tab = Some(idx);
            }
            if let Some(idx) = close_idx {
                self.close_tab(idx);
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                // Light / Dark workspace toggle
                let is_light = is_light_theme();
                if topbar_icon_button(
                    ui,
                    if is_light { Icon::Moon } else { Icon::Sun },
                    28.0,
                    false,
                    if is_light {
                        "Switch to Obsidian Dark Mode"
                    } else {
                        "Switch to Light Workspace Mode"
                    },
                )
                .clicked()
                {
                    let next = if is_light {
                        UiTheme::Dark
                    } else {
                        UiTheme::Light
                    };
                    self.set_ui_theme(next, ui.ctx());
                }

                if topbar_pill_button(
                    ui,
                    Icon::Snippets,
                    "Snippets",
                    self.snippets_drawer.open,
                    86.0,
                )
                .on_hover_text("Toggle Snippets Drawer (Cmd/Ctrl+Shift+S)")
                .clicked()
                {
                    self.snippets_drawer.open = !self.snippets_drawer.open;
                }

                let palette_label = if cfg!(target_os = "macos") {
                    "⌘K"
                } else {
                    "Ctrl+K"
                };
                if topbar_pill_button(ui, Icon::Search, palette_label, self.palette.open, 54.0)
                    .on_hover_text("Command Palette (Cmd/Ctrl+K)")
                    .clicked()
                {
                    self.palette.open_fresh();
                }

                if let UpdateCheckState::Available(info) = &self.update_state {
                    let badge = format!("Update {}", info.tag_name);
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new(badge)
                                    .size(11.5)
                                    .strong()
                                    .color(Color32::from_rgb(13, 25, 24)),
                            )
                            .fill(Color32::from_rgb(94, 212, 192))
                            .stroke(Stroke::NONE)
                            .corner_radius(CornerRadius::same(7))
                            .min_size(Vec2::new(88.0, 26.0)),
                        )
                        .on_hover_text("A newer Termessia release is available on GitHub")
                        .clicked()
                    {
                        self.about_open = true;
                    }
                }

                egui::Frame::new()
                    .fill(Color32::TRANSPARENT)
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(6, 3))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new("−").size(13.0).color(TOPBAR_MUTED),
                                    )
                                    .frame(false),
                                )
                                .on_hover_text("Decrease terminal font")
                                .clicked()
                            {
                                self.adjust_font_size(-1.0);
                            }
                            ui.label(
                                RichText::new(format!("{:.0}px", self.font_size))
                                    .size(11.5)
                                    .monospace()
                                    .color(TOPBAR_MUTED),
                            );
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new("+").size(13.0).color(TOPBAR_MUTED),
                                    )
                                    .frame(false),
                                )
                                .on_hover_text("Increase terminal font")
                                .clicked()
                            {
                                self.adjust_font_size(1.0);
                            }
                        });
                    });
            });
        });
    }

    fn show_status_bar(&mut self, ui: &mut egui::Ui) {
        let pal = palette();
        let mut disconnect_clicked = false;
        let mut reconnect_clicked = false;
        let mut back_to_form_clicked = false;
        let mut copy_clicked = false;

        let sync_banner = self.unlocked.as_ref().and_then(|s| {
            s.sync_banner
                .as_ref()
                .filter(|(_, ts)| ts.elapsed() < Duration::from_secs(8))
                .map(|(msg, _)| msg.clone())
        });

        egui::Frame::new()
            .fill(pal.bg_surface)
            .inner_margin(Margin::symmetric(14, 5))
            .show(ui, |ui| {
                let rect = ui.max_rect();
                ui.painter().line_segment(
                    [
                        egui::Pos2::new(rect.left() - 14.0, rect.top() - 5.0),
                        egui::Pos2::new(rect.right() + 14.0, rect.top() - 5.0),
                    ],
                    Stroke::new(1.0, pal.border_hairline),
                );
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    let active_tab_ref = self.active_tab.and_then(|idx| self.tabs.get(idx));
                    match active_tab_ref.map(|t| &t.content) {
                        None | Some(TabContent::ConnectForm(_)) => {
                            ui.label(
                                RichText::new(
                                    "Vault Unlocked • Direct SSH/SFTP • Zero telemetry • Zero backend",
                                )
                                .size(11.5)
                                .color(pal.text_muted),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    let (about_label, about_color) = match &self.update_state {
                                        UpdateCheckState::Available(info) => (
                                            format!(
                                                "Update Available: {} • About",
                                                info.tag_name
                                            ),
                                            pal.accent_teal,
                                        ),
                                        UpdateCheckState::Checking => (
                                            format!(
                                                "Termessia v{} • Checking updates…",
                                                env!("CARGO_PKG_VERSION")
                                            ),
                                            pal.text_muted,
                                        ),
                                        _ => (
                                            format!(
                                                "Termessia v{} • Updates & About",
                                                env!("CARGO_PKG_VERSION")
                                            ),
                                            pal.text_muted,
                                        ),
                                    };
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new(about_label)
                                                    .size(11.5)
                                                    .color(about_color),
                                            )
                                            .frame(false),
                                        )
                                        .on_hover_text(
                                            "Open About Termessia & Check for Updates (GitHub Releases)",
                                        )
                                        .clicked()
                                    {
                                        self.about_open = true;
                                    }
                                },
                            );
                        }
                        Some(TabContent::Workspace(ws)) => {
                            let sess = ws.focused_session();
                            let (label, color) = match &sess.state {
                                SshConnectionState::Connecting => {
                                    ("Connecting…".to_owned(), pal.status_warn)
                                }
                                SshConnectionState::ConnectingJumpHost { jump_host } => {
                                    (format!("Via {jump_host}…"), pal.status_warn)
                                }
                                SshConnectionState::VerifyingHostKey => {
                                    ("Verifying host key…".to_owned(), pal.status_warn)
                                }
                                SshConnectionState::Authenticating => {
                                    ("Authenticating…".to_owned(), pal.status_warn)
                                }
                                SshConnectionState::AwaitingTwoFactor => {
                                    ("Awaiting 2FA…".to_owned(), pal.status_warn)
                                }
                                SshConnectionState::Connected => {
                                    let lbl = if let Some(since) = sess.connected_at {
                                        ui.ctx().request_repaint_after(Duration::from_secs(1));
                                        format!("Connected · {}", format_uptime(since.elapsed()))
                                    } else {
                                        "Connected".to_owned()
                                    };
                                    (lbl, pal.status_ok)
                                }
                                SshConnectionState::Disconnected { .. } => {
                                    ("Disconnected".to_owned(), pal.text_muted)
                                }
                                SshConnectionState::Failed(_) => {
                                    ("Failed".to_owned(), pal.status_danger)
                                }
                            };

                            ui.label(RichText::new(label).size(11.5).strong().color(color));
                            ui.separator();
                            ui.label(
                                RichText::new(format!(
                                    "{}@{}:{} ({})",
                                    sess.username, sess.host, sess.port, sess.auth_label
                                ))
                                .size(11.5)
                                .color(pal.text_primary),
                            );
                            if ws.secondary.is_some() {
                                ui.separator();
                                let pane_lbl = match ws.focus {
                                    PaneFocus::Primary => "Pane 1/2",
                                    PaneFocus::Secondary => "Pane 2/2",
                                };
                                ui.label(
                                    RichText::new(if ws.broadcast_input {
                                        format!("{pane_lbl} • Broadcast ON")
                                    } else {
                                        pane_lbl.to_owned()
                                    })
                                    .size(11.5)
                                    .color(if ws.broadcast_input {
                                        pal.status_warn
                                    } else {
                                        pal.accent_teal
                                    }),
                                );
                            }
                            ui.separator();
                            let sz = sess.emulator.size();
                            ui.label(
                                RichText::new(format!("{}×{}", sz.cols, sz.rows))
                                    .size(11.5)
                                    .color(pal.text_muted),
                            );
                            if let Some((msg, is_err, ts)) = &sess.notice_banner
                                && ts.elapsed() < Duration::from_secs(8)
                            {
                                ui.separator();
                                ui.label(RichText::new(msg).size(11.5).color(if *is_err {
                                    pal.status_danger
                                } else {
                                    pal.accent_teal
                                }));
                            }

                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if sess.is_connected() || sess.is_connecting() {
                                        if ui.small_button("Disconnect").clicked() {
                                            disconnect_clicked = true;
                                        }
                                    } else {
                                        if ui.small_button("Quick Connect").clicked() {
                                            back_to_form_clicked = true;
                                        }
                                        if ui
                                            .add(
                                                primary_button("Reconnect")
                                                    .min_size(Vec2::new(80.0, 22.0)),
                                            )
                                            .on_hover_text("Reconnect this SSH session immediately")
                                            .clicked()
                                        {
                                            reconnect_clicked = true;
                                        }
                                    }

                                    if sess.view_state.selection_range().is_some()
                                        && ui.small_button("Copy").clicked()
                                    {
                                        copy_clicked = true;
                                    }
                                },
                            );
                        }
                    }
                    if let Some(banner) = sync_banner {
                        ui.separator();
                        ui.label(RichText::new(banner).size(11.5).color(pal.accent_teal));
                    }
                });
            });

        if disconnect_clicked
            && let Some(idx) = self.active_tab
            && let Some(tab) = self.tabs.get_mut(idx)
            && let TabContent::Workspace(ws) = &mut tab.content
        {
            ws.focused_session_mut().disconnect();
        }
        if reconnect_clicked {
            let known_hosts = self.current_known_hosts();
            let ctx = ui.ctx().clone();
            let wake_ui: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                ctx.request_repaint();
            });
            if let Some(idx) = self.active_tab
                && let Some(tab) = self.tabs.get_mut(idx)
                && let TabContent::Workspace(ws) = &mut tab.content
            {
                ws.focused_session_mut()
                    .reconnect(self.rt.handle(), known_hosts, wake_ui);
            }
        }
        if back_to_form_clicked
            && let Some(idx) = self.active_tab
            && let Some(tab) = self.tabs.get_mut(idx)
        {
            tab.disconnect_if_active();
            tab.content = TabContent::ConnectForm(Box::default());
        }
        if copy_clicked
            && let Some(idx) = self.active_tab
            && let Some(tab) = self.tabs.get_mut(idx)
            && let TabContent::Workspace(ws) = &mut tab.content
        {
            let sess = ws.focused_session();
            if let Some((start, end)) = sess.view_state.selection_range() {
                let text = sess.emulator.snapshot().text_in_range(start, end);
                if !text.is_empty() {
                    ui.ctx().copy_text(text);
                }
            }
        }
    }

    fn show_active_tab_body(&mut self, ui: &mut egui::Ui) {
        let pal = palette();
        let mut connect_request = None;
        let mut updated_host_forwards: Option<(Uuid, Vec<termessia_core::PortForwardRule>)> = None;
        let mut requested_split: Option<SplitDirection> = None;
        let mut close_split = false;
        let mut reconnect_pane: Option<PaneFocus> = None;
        let mut export_pane: Option<PaneFocus> = None;
        let mut toggle_rec_pane: Option<PaneFocus> = None;

        // Snapshot Vault private key identities for 1-click "Deploy Key" (ssh-copy-id)
        let deployable_keys: Vec<(
            String,
            termessia_core::SecretString,
            Option<termessia_core::SecretString>,
        )> = self
            .unlocked
            .as_ref()
            .map(|s| {
                let mut list: Vec<_> = s
                    .vault
                    .data
                    .active_identities()
                    .filter_map(|i| match &i.kind {
                        IdentityKind::PrivateKey {
                            private_key_pem,
                            passphrase,
                        } => Some((i.name.clone(), private_key_pem.clone(), passphrase.clone())),
                        IdentityKind::Password { .. } => None,
                    })
                    .collect();
                list.sort_by_key(|a| a.0.to_lowercase());
                list
            })
            .unwrap_or_default();

        let known_hosts = self.current_known_hosts();
        let any_modal_open = self.host_editor.open
            || self.identities_modal.open
            || self.transfer_modal.open
            || self.vault_settings.open
            || self.palette.open
            || self.about_open;

        if let Some(tab_idx) = self.active_tab
            && let Some(tab) = self.tabs.get_mut(tab_idx)
        {
            match &mut tab.content {
                TabContent::ConnectForm(form) => {
                    if show_connect_form(ui, form) {
                        match form.build_config(known_hosts.clone()) {
                            Ok((cfg, auth_label)) => {
                                form.error = None;
                                connect_request = Some((cfg, auth_label));
                            }
                            Err(msg) => {
                                form.error = Some(msg);
                            }
                        }
                    }
                }
                TabContent::Workspace(ws) => {
                    let has_split = ws.secondary.is_some();
                    let active_mode = ws.primary.view_mode;

                    // Compact per-session mode switcher bar: Terminal | SFTP | Port Forwards + Split / Find tools
                    egui::Frame::new()
                        .fill(pal.bg_surface)
                        .inner_margin(Margin::symmetric(12, 6))
                        .show(ui, |ui| {
                            let rect = ui.max_rect();
                            ui.painter().line_segment(
                                [
                                    egui::Pos2::new(rect.left() - 12.0, rect.bottom() + 5.5),
                                    egui::Pos2::new(rect.right() + 12.0, rect.bottom() + 5.5),
                                ],
                                Stroke::new(1.0, pal.border_hairline),
                            );
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                let pf_count = ws.primary.port_forwards.active_count();
                                let pf_label = if pf_count > 0 {
                                    format!("Port Forwards ({pf_count})")
                                } else {
                                    "Port Forwards".to_owned()
                                };
                                if icon_label_button(
                                    ui,
                                    Icon::Terminal,
                                    "Terminal",
                                    active_mode == SessionViewMode::Terminal,
                                    90.0,
                                )
                                .clicked()
                                {
                                    ws.primary.view_mode = SessionViewMode::Terminal;
                                }
                                if icon_label_button(
                                    ui,
                                    Icon::Folder,
                                    "SFTP Files",
                                    active_mode == SessionViewMode::Sftp,
                                    96.0,
                                )
                                .clicked()
                                {
                                    ws.primary.view_mode = SessionViewMode::Sftp;
                                }
                                if icon_label_button(
                                    ui,
                                    Icon::Tunnel,
                                    &pf_label,
                                    active_mode == SessionViewMode::PortForwards,
                                    118.0,
                                )
                                .clicked()
                                {
                                    ws.primary.view_mode = SessionViewMode::PortForwards;
                                }

                                if active_mode == SessionViewMode::Terminal {
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            ui.spacing_mut().item_spacing.x = 6.0;
                                            if has_split {
                                                if ui
                                                    .small_button("Close Split")
                                                    .on_hover_text("Close the secondary split pane")
                                                    .clicked()
                                                {
                                                    close_split = true;
                                                }
                                                let bc_btn = egui::Button::new(
                                                    RichText::new(if ws.broadcast_input {
                                                        "Broadcast: ON"
                                                    } else {
                                                        "Broadcast"
                                                    })
                                                    .size(11.5)
                                                    .color(if ws.broadcast_input {
                                                        pal.status_warn
                                                    } else {
                                                        pal.text_muted
                                                    }),
                                                );
                                                if ui
                                                    .add(bc_btn)
                                                    .on_hover_text(
                                                        "Send keystrokes simultaneously to both split panes",
                                                    )
                                                    .clicked()
                                                {
                                                    ws.broadcast_input = !ws.broadcast_input;
                                                }
                                            }
                                            if ui
                                                .small_button("Split V")
                                                .on_hover_text("Split terminal top-bottom")
                                                .clicked()
                                            {
                                                requested_split = Some(SplitDirection::Vertical);
                                            }
                                            if ui
                                                .small_button("Split H")
                                                .on_hover_text("Split terminal side-by-side")
                                                .clicked()
                                            {
                                                requested_split = Some(SplitDirection::Horizontal);
                                            }
                                            if ui
                                                .small_button("Find")
                                                .on_hover_text(
                                                    "Find in terminal scrollback (Cmd/Ctrl+F)",
                                                )
                                                .clicked()
                                            {
                                                ws.focused_session_mut()
                                                    .view_state
                                                    .search
                                                    .open_find();
                                            }
                                            if ui
                                                .small_button("Save Log")
                                                .on_hover_text(
                                                    "Export full terminal scrollback to a text log file",
                                                )
                                                .clicked()
                                            {
                                                export_pane = Some(ws.focus);
                                            }
                                            let is_rec = ws.focused_session().recording;
                                            if ui
                                                .add(egui::Button::new(
                                                    RichText::new(if is_rec {
                                                        "● REC"
                                                    } else {
                                                        "Rec"
                                                    })
                                                    .size(11.5)
                                                    .color(if is_rec {
                                                        pal.status_danger
                                                    } else {
                                                        pal.text_muted
                                                    }),
                                                ))
                                                .on_hover_text(
                                                    "Record live terminal output and save when stopped",
                                                )
                                                .clicked()
                                            {
                                                toggle_rec_pane = Some(ws.focus);
                                            }
                                            if !deployable_keys.is_empty()
                                                && ws.focused_session().is_connected()
                                            {
                                                ui.menu_button("Deploy Key", |ui| {
                                                    ui.set_min_width(180.0);
                                                    ui.label(
                                                        RichText::new(
                                                            "Install public key to ~/.ssh/authorized_keys",
                                                        )
                                                        .size(11.0)
                                                        .color(pal.text_muted),
                                                    );
                                                    ui.separator();
                                                    for (kname, pem, pp) in &deployable_keys {
                                                        if ui.button(kname).clicked() {
                                                            match extract_public_key_openssh(
                                                                pem,
                                                                pp.as_ref(),
                                                            ) {
                                                                Ok((pub_key, _)) => {
                                                                    let sess =
                                                                        ws.focused_session_mut();
                                                                    sess.handle
                                                                        .deploy_public_key(pub_key);
                                                                    sess.notice_banner = Some((
                                                                        format!(
                                                                            "Deploying key '{kname}'…"
                                                                        ),
                                                                        false,
                                                                        Instant::now(),
                                                                    ));
                                                                }
                                                                Err(e) => {
                                                                    ws.focused_session_mut()
                                                                        .notice_banner = Some((
                                                                        e.to_string(),
                                                                        true,
                                                                        Instant::now(),
                                                                    ));
                                                                }
                                                            }
                                                            ui.close();
                                                        }
                                                    }
                                                });
                                            }
                                        },
                                    );
                                }
                            });
                        });

                    match ws.primary.view_mode {
                        SessionViewMode::Terminal => {
                            let modal_blocked = any_modal_open
                                || self.snippets_drawer.show_editor
                                || ws.primary.pending_host_key.is_some()
                                || ws.primary.pending_2fa.is_some()
                                || ws.secondary.as_ref().is_some_and(|s| {
                                    s.pending_host_key.is_some() || s.pending_2fa.is_some()
                                });

                            if ws.secondary.is_some() {
                                let avail_rect = ui.available_rect_before_wrap();
                                let gap = 2.0;
                                let (r1, r2, divider) = match ws.split_dir {
                                    SplitDirection::Horizontal => {
                                        let mid_x = avail_rect.center().x;
                                        (
                                            egui::Rect::from_min_max(
                                                avail_rect.min,
                                                egui::Pos2::new(mid_x - gap * 0.5, avail_rect.max.y),
                                            ),
                                            egui::Rect::from_min_max(
                                                egui::Pos2::new(mid_x + gap * 0.5, avail_rect.min.y),
                                                avail_rect.max,
                                            ),
                                            [
                                                egui::Pos2::new(mid_x, avail_rect.top()),
                                                egui::Pos2::new(mid_x, avail_rect.bottom()),
                                            ],
                                        )
                                    }
                                    SplitDirection::Vertical => {
                                        let mid_y = avail_rect.center().y;
                                        (
                                            egui::Rect::from_min_max(
                                                avail_rect.min,
                                                egui::Pos2::new(avail_rect.max.x, mid_y - gap * 0.5),
                                            ),
                                            egui::Rect::from_min_max(
                                                egui::Pos2::new(avail_rect.min.x, mid_y + gap * 0.5),
                                                avail_rect.max,
                                            ),
                                            [
                                                egui::Pos2::new(avail_rect.left(), mid_y),
                                                egui::Pos2::new(avail_rect.right(), mid_y),
                                            ],
                                        )
                                    }
                                };

                                ui.painter().line_segment(
                                    divider,
                                    Stroke::new(1.5, pal.border_subtle),
                                );

                                // Render primary pane
                                let primary_focused = ws.focus == PaneFocus::Primary;
                                let mut ui1 = ui.new_child(egui::UiBuilder::new().max_rect(r1));
                                let p1_connected = ws.primary.is_connected();
                                let out1 = show_terminal_view(
                                    &mut ui1,
                                    &mut ws.primary.emulator,
                                    &mut ws.primary.view_state,
                                    p1_connected && primary_focused && !modal_blocked,
                                    p1_connected,
                                );
                                if primary_focused {
                                    ui.painter().line_segment(
                                        [r1.left_top(), r1.right_top()],
                                        Stroke::new(2.0, pal.accent_teal),
                                    );
                                }

                                // Render secondary pane
                                let sec_focused = ws.focus == PaneFocus::Secondary;
                                let mut ui2 = ui.new_child(egui::UiBuilder::new().max_rect(r2));
                                let out2 = if let Some(sec) = &mut ws.secondary {
                                    let p2_connected = sec.is_connected();
                                    let out = show_terminal_view(
                                        &mut ui2,
                                        &mut sec.emulator,
                                        &mut sec.view_state,
                                        p2_connected && sec_focused && !modal_blocked,
                                        p2_connected,
                                    );
                                    if sec_focused {
                                        ui.painter().line_segment(
                                            [r2.left_top(), r2.right_top()],
                                            Stroke::new(2.0, pal.accent_teal),
                                        );
                                    }
                                    Some(out)
                                } else {
                                    None
                                };

                                // Focus updates
                                if out1.clicked {
                                    ws.focus = PaneFocus::Primary;
                                }
                                if out2.as_ref().is_some_and(|o| o.clicked) {
                                    ws.focus = PaneFocus::Secondary;
                                }

                                // Resize, input (with optional broadcast), clipboard & context actions
                                if let Some((c, r)) = out1.resized_to {
                                    let _ = ws.primary.handle.resize(c as u32, r as u32);
                                }
                                if !out1.input_bytes.is_empty() {
                                    if ws.broadcast_input
                                        && let Some(sec) = &ws.secondary
                                    {
                                        let _ = sec.handle.send_input(out1.input_bytes.clone());
                                    }
                                    let _ = ws.primary.handle.send_input(out1.input_bytes);
                                }
                                if let Some(text) = out1.copy_text {
                                    ui.ctx().copy_text(text);
                                }
                                match out1.context_action {
                                    TerminalContextAction::None => {}
                                    TerminalContextAction::OpenFind => {
                                        ws.primary.view_state.search.open_find();
                                    }
                                    TerminalContextAction::ClearScrollback => {
                                        ws.primary.emulator.clear_scrollback();
                                    }
                                    TerminalContextAction::ExportTranscript => {
                                        export_pane = Some(PaneFocus::Primary);
                                    }
                                    TerminalContextAction::ToggleRecording => {
                                        toggle_rec_pane = Some(PaneFocus::Primary);
                                    }
                                    TerminalContextAction::SplitHorizontal => {
                                        requested_split = Some(SplitDirection::Horizontal);
                                    }
                                    TerminalContextAction::SplitVertical => {
                                        requested_split = Some(SplitDirection::Vertical);
                                    }
                                    TerminalContextAction::Reconnect => {
                                        reconnect_pane = Some(PaneFocus::Primary);
                                    }
                                    TerminalContextAction::Disconnect => {
                                        ws.primary.disconnect();
                                    }
                                }

                                if let (Some(sec), Some(out2)) = (&mut ws.secondary, out2) {
                                    if let Some((c, r)) = out2.resized_to {
                                        let _ = sec.handle.resize(c as u32, r as u32);
                                    }
                                    if !out2.input_bytes.is_empty() {
                                        if ws.broadcast_input {
                                            let _ = ws
                                                .primary
                                                .handle
                                                .send_input(out2.input_bytes.clone());
                                        }
                                        let _ = sec.handle.send_input(out2.input_bytes);
                                    }
                                    if let Some(text) = out2.copy_text {
                                        ui.ctx().copy_text(text);
                                    }
                                    match out2.context_action {
                                        TerminalContextAction::None => {}
                                        TerminalContextAction::OpenFind => {
                                            sec.view_state.search.open_find();
                                        }
                                        TerminalContextAction::ClearScrollback => {
                                            sec.emulator.clear_scrollback();
                                        }
                                        TerminalContextAction::ExportTranscript => {
                                            export_pane = Some(PaneFocus::Secondary);
                                        }
                                        TerminalContextAction::ToggleRecording => {
                                            toggle_rec_pane = Some(PaneFocus::Secondary);
                                        }
                                        TerminalContextAction::SplitHorizontal => {
                                            requested_split = Some(SplitDirection::Horizontal);
                                        }
                                        TerminalContextAction::SplitVertical => {
                                            requested_split = Some(SplitDirection::Vertical);
                                        }
                                        TerminalContextAction::Reconnect => {
                                            reconnect_pane = Some(PaneFocus::Secondary);
                                        }
                                        TerminalContextAction::Disconnect => {
                                            sec.disconnect();
                                        }
                                    }
                                }
                            } else {
                                let connected = ws.primary.is_connected();
                                let out = show_terminal_view(
                                    ui,
                                    &mut ws.primary.emulator,
                                    &mut ws.primary.view_state,
                                    connected && !modal_blocked,
                                    connected,
                                );
                                if let Some((cols, rows)) = out.resized_to {
                                    let _ = ws.primary.handle.resize(cols as u32, rows as u32);
                                }
                                if !out.input_bytes.is_empty() {
                                    let _ = ws.primary.handle.send_input(out.input_bytes);
                                }
                                if let Some(text) = out.copy_text {
                                    ui.ctx().copy_text(text);
                                }
                                match out.context_action {
                                    TerminalContextAction::None => {}
                                    TerminalContextAction::OpenFind => {
                                        ws.primary.view_state.search.open_find();
                                    }
                                    TerminalContextAction::ClearScrollback => {
                                        ws.primary.emulator.clear_scrollback();
                                    }
                                    TerminalContextAction::ExportTranscript => {
                                        export_pane = Some(PaneFocus::Primary);
                                    }
                                    TerminalContextAction::ToggleRecording => {
                                        toggle_rec_pane = Some(PaneFocus::Primary);
                                    }
                                    TerminalContextAction::SplitHorizontal => {
                                        requested_split = Some(SplitDirection::Horizontal);
                                    }
                                    TerminalContextAction::SplitVertical => {
                                        requested_split = Some(SplitDirection::Vertical);
                                    }
                                    TerminalContextAction::Reconnect => {
                                        reconnect_pane = Some(PaneFocus::Primary);
                                    }
                                    TerminalContextAction::Disconnect => {
                                        ws.primary.disconnect();
                                    }
                                }
                            }
                        }
                        SessionViewMode::Sftp => {
                            let connected = ws.primary.is_connected();
                            show_sftp_pane(
                                ui,
                                &mut ws.primary.sftp,
                                &ws.primary.handle,
                                connected,
                            );
                        }
                        SessionViewMode::PortForwards => {
                            let connected = ws.primary.is_connected();
                            let is_saved = ws.primary.host_id.is_some();
                            let changed = show_port_forward_pane(
                                ui,
                                &mut ws.primary.port_forwards,
                                &ws.primary.handle,
                                connected,
                                is_saved,
                            );
                            if changed && let Some(hid) = ws.primary.host_id {
                                updated_host_forwards =
                                    Some((hid, ws.primary.port_forwards.rules.clone()));
                            }
                        }
                    }

                    // Mandatory Host Key & 2FA/Keyboard-Interactive modals for both panes
                    if ws.primary.pending_host_key.is_some() {
                        show_host_key_modal(ui.ctx(), &mut ws.primary.pending_host_key);
                    }
                    if ws.primary.pending_2fa.is_some() {
                        show_two_factor_modal(ui.ctx(), &mut ws.primary.pending_2fa);
                    }
                    if let Some(sec) = &mut ws.secondary {
                        if sec.pending_host_key.is_some() {
                            show_host_key_modal(ui.ctx(), &mut sec.pending_host_key);
                        }
                        if sec.pending_2fa.is_some() {
                            show_two_factor_modal(ui.ctx(), &mut sec.pending_2fa);
                        }
                    }
                }
            }
        }

        if close_split
            && let Some(idx) = self.active_tab
            && let Some(tab) = self.tabs.get_mut(idx)
            && let TabContent::Workspace(ws) = &mut tab.content
        {
            if let Some(mut sec) = ws.secondary.take() {
                sec.disconnect();
            }
            ws.focus = PaneFocus::Primary;
            ws.broadcast_input = false;
        }

        if let Some(dir) = requested_split {
            self.split_active_tab(dir, ui.ctx());
        }

        if let Some(pane) = reconnect_pane {
            let ctx = ui.ctx().clone();
            let wake_ui: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                ctx.request_repaint();
            });
            if let Some(idx) = self.active_tab
                && let Some(tab) = self.tabs.get_mut(idx)
                && let TabContent::Workspace(ws) = &mut tab.content
            {
                match pane {
                    PaneFocus::Primary => {
                        ws.primary
                            .reconnect(self.rt.handle(), known_hosts.clone(), wake_ui);
                    }
                    PaneFocus::Secondary => {
                        if let Some(sec) = &mut ws.secondary {
                            sec.reconnect(self.rt.handle(), known_hosts.clone(), wake_ui);
                        }
                    }
                }
            }
        }

        if let Some((host_id, rules)) = updated_host_forwards
            && let Some(state) = &mut self.unlocked
        {
            if let Some(host) = state.vault.data.hosts.get_mut(&host_id) {
                host.port_forwards = rules;
                host.meta.touch(Utc::now());
            }
            let _ = self.save_vault_with_merge();
        }

        if let Some(pane) = export_pane
            && let Some(idx) = self.active_tab
            && let Some(tab) = self.tabs.get_mut(idx)
            && let TabContent::Workspace(ws) = &mut tab.content
        {
            let sess = match pane {
                PaneFocus::Primary => &mut *ws.primary,
                PaneFocus::Secondary => ws.secondary.as_deref_mut().unwrap_or(&mut ws.primary),
            };
            let suggested = format!("termessia-{}.log", sess.host.replace(['/', ':'], "_"));
            if let Some(path) = rfd::FileDialog::new()
                .set_file_name(&suggested)
                .save_file()
            {
                let text = sess.emulator.dump_text();
                match std::fs::write(&path, text) {
                    Ok(()) => {
                        sess.notice_banner = Some((
                            format!("Saved terminal log to {}", path.display()),
                            false,
                            Instant::now(),
                        ));
                    }
                    Err(e) => {
                        sess.notice_banner =
                            Some((format!("Log export failed: {e}"), true, Instant::now()));
                    }
                }
            }
        }

        if let Some(pane) = toggle_rec_pane
            && let Some(idx) = self.active_tab
            && let Some(tab) = self.tabs.get_mut(idx)
            && let TabContent::Workspace(ws) = &mut tab.content
        {
            let sess = match pane {
                PaneFocus::Primary => &mut *ws.primary,
                PaneFocus::Secondary => ws.secondary.as_deref_mut().unwrap_or(&mut ws.primary),
            };
            if sess.recording {
                sess.recording = false;
                let captured = std::mem::take(&mut sess.recorded_output);
                let suggested = format!(
                    "termessia-recording-{}.log",
                    sess.host.replace(['/', ':'], "_")
                );
                if let Some(path) = rfd::FileDialog::new()
                    .set_file_name(&suggested)
                    .save_file()
                {
                    match std::fs::write(&path, &captured) {
                        Ok(()) => {
                            sess.notice_banner = Some((
                                format!(
                                    "Saved recording ({} bytes) to {}",
                                    captured.len(),
                                    path.display()
                                ),
                                false,
                                Instant::now(),
                            ));
                        }
                        Err(e) => {
                            sess.notice_banner = Some((
                                format!("Failed to save recording: {e}"),
                                true,
                                Instant::now(),
                            ));
                        }
                    }
                } else {
                    sess.notice_banner = Some(("Recording stopped.".into(), false, Instant::now()));
                }
            } else {
                sess.recorded_output.clear();
                sess.recording = true;
                sess.notice_banner =
                    Some(("Recording terminal output…".into(), false, Instant::now()));
            }
        }

        if let Some((mut cfg, auth_label)) = connect_request
            && let Some(idx) = self.active_tab
            && let Some(tab) = self.tabs.get_mut(idx)
        {
            cfg.keepalive_interval = keepalive_duration(self.config.keepalive_interval_secs);
            let target = format!("{}@{}:{}", cfg.username, cfg.host, cfg.port);
            let ctx = ui.ctx().clone();
            let wake_ui: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                ctx.request_repaint();
            });
            tab.start_connection(
                self.rt.handle(),
                None,
                cfg,
                auth_label,
                SessionAppearance {
                    font_size: self.font_size,
                    theme: self.terminal_theme,
                    color_tag: None,
                },
                wake_ui,
            );
            self.log_activity("SSH", target, format!("Connecting ({auth_label})"), false);
        }
    }

    fn handle_palette_action(&mut self, action: PaletteAction, ctx: &egui::Context) {
        match action {
            PaletteAction::None => {}
            PaletteAction::ConnectHost(id) => self.connect_saved_host(id, ctx),
            PaletteAction::RunSnippet(command) => {
                self.send_snippet_to_active_tab(&command, true);
            }
            PaletteAction::SwitchTab(idx) => {
                if idx < self.tabs.len() {
                    self.active_tab = Some(idx);
                }
            }
            PaletteAction::NewTab => self.new_tab(),
            PaletteAction::FindInTerminal => {
                if let Some(idx) = self.active_tab
                    && let Some(tab) = self.tabs.get_mut(idx)
                    && let TabContent::Workspace(ws) = &mut tab.content
                {
                    ws.primary.view_mode = SessionViewMode::Terminal;
                    ws.focused_session_mut().view_state.search.open_find();
                }
            }
            PaletteAction::SplitHorizontal => {
                self.split_active_tab(SplitDirection::Horizontal, ctx);
            }
            PaletteAction::SplitVertical => {
                self.split_active_tab(SplitDirection::Vertical, ctx);
            }
            PaletteAction::OpenSftp => {
                if let Some(idx) = self.active_tab
                    && let Some(tab) = self.tabs.get_mut(idx)
                    && let TabContent::Workspace(ws) = &mut tab.content
                {
                    ws.primary.view_mode = SessionViewMode::Sftp;
                }
            }
            PaletteAction::OpenPortForwards => {
                if let Some(idx) = self.active_tab
                    && let Some(tab) = self.tabs.get_mut(idx)
                    && let TabContent::Workspace(ws) = &mut tab.content
                {
                    ws.primary.view_mode = SessionViewMode::PortForwards;
                }
            }
            PaletteAction::ToggleSnippets => {
                self.snippets_drawer.open = !self.snippets_drawer.open;
            }
            PaletteAction::OpenKeys => {
                self.active_tab = None;
                self.dashboard.section = DashboardSection::Keychain;
            }
            PaletteAction::OpenTransfer => {
                self.transfer_modal.open = true;
                self.transfer_modal.status = None;
            }
            PaletteAction::OpenVaultSettings => {
                self.vault_settings.open = true;
                self.vault_settings.status_message = None;
            }
            PaletteAction::SyncVault => self.run_manual_sync(),
            PaletteAction::LockVault => self.lock_vault(),
            PaletteAction::SetTheme(theme) => self.set_terminal_theme(theme),
        }
    }

    fn send_snippet_to_active_tab(&mut self, command: &str, execute: bool) {
        if let Some(idx) = self.active_tab
            && let Some(tab) = self.tabs.get_mut(idx)
            && let TabContent::Workspace(ws) = &mut tab.content
        {
            ws.primary.view_mode = SessionViewMode::Terminal;
            let mut bytes = command
                .replace("\r\n", "\r")
                .replace('\n', "\r")
                .into_bytes();
            if execute {
                bytes.push(b'\r');
            }
            if ws.broadcast_input {
                if ws.primary.is_connected() {
                    let _ = ws.primary.handle.send_input(bytes.clone());
                }
                if let Some(sec) = &ws.secondary
                    && sec.is_connected()
                {
                    let _ = sec.handle.send_input(bytes);
                }
            } else {
                let sess = ws.focused_session();
                if sess.is_connected() {
                    let _ = sess.handle.send_input(bytes);
                }
            }
        }
    }
}

impl eframe::App for TermessiaApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let pal = palette();
        self.poll_vault_async_op();
        self.poll_update_check(ui.ctx());

        // 1. Recovery key one-time backup screen right after vault creation
        if self.gate.pending_recovery_display.is_some() {
            show_locked_titlebar(ui);
            egui::CentralPanel::default()
                .frame(egui::Frame::new().fill(pal.bg_root))
                .show(ui, |ui| {
                    let act = show_recovery_backup_screen(ui, &mut self.gate);
                    self.handle_vault_gate_action(act, ui.ctx());
                });
            return;
        }

        // 2. Vault setup / unlock gate when locked
        if self.unlocked.is_none() {
            let vault_path_display = self.storage.vault_path().display().to_string();
            let vault_exists = self.storage.exists();
            show_locked_titlebar(ui);
            egui::CentralPanel::default()
                .frame(egui::Frame::new().fill(pal.bg_root))
                .show(ui, |ui| {
                    let act = show_vault_gate(
                        ui,
                        &mut self.gate,
                        &self.config,
                        &vault_path_display,
                        vault_exists,
                    );
                    self.handle_vault_gate_action(act, ui.ctx());
                });
            return;
        }

        // 3. Unlocked main workspace
        if self.check_idle_auto_lock(ui.ctx()) {
            return;
        }
        self.poll_all_sessions();
        self.maybe_auto_sync();
        self.handle_global_shortcuts(ui.ctx());

        // Schedule lightweight periodic repaint when a sync folder is configured so remote changes merge promptly.
        if self.config.sync_folder.is_some() {
            ui.ctx().request_repaint_after(AUTO_SYNC_INTERVAL);
        }

        egui::Panel::top("termessia_tab_bar")
            .frame(egui::Frame::NONE)
            .show(ui, |ui| {
                self.show_tab_bar(ui);
            });

        egui::Panel::bottom("termessia_status_bar")
            .frame(egui::Frame::NONE)
            .show(ui, |ui| {
                self.show_status_bar(ui);
            });

        // Left panel: Dashboard Navigation Rail when on pinned Vaults tab; optional quick Hosts sidebar inside SSH tabs.
        if self.active_tab.is_none() {
            let mut dash_rail_action = DashboardAction::None;
            let has_sync = self.config.sync_folder.is_some();
            let log_count = self.activity_logs.len();
            egui::Panel::left("termessia_dashboard_nav")
                .default_size(216.0)
                .size_range(184.0..=260.0)
                .frame(egui::Frame::new().fill(pal.bg_sidebar))
                .show(ui, |ui| {
                    let rect = ui.max_rect();
                    ui.painter().line_segment(
                        [
                            egui::Pos2::new(rect.right() - 0.5, rect.top()),
                            egui::Pos2::new(rect.right() - 0.5, rect.bottom()),
                        ],
                        Stroke::new(1.0, pal.border_hairline),
                    );
                    if let Some(state) = &self.unlocked {
                        dash_rail_action = show_dashboard_nav_rail(
                            ui,
                            &mut self.dashboard,
                            &state.vault.data,
                            log_count,
                            has_sync,
                            &state.sync_status_short,
                        );
                    }
                });
            self.handle_dashboard_action(dash_rail_action, ui.ctx());
        } else if self.sidebar_visible {
            let mut sidebar_action = SidebarAction::None;
            let has_sync = self.config.sync_folder.is_some();
            egui::Panel::left("termessia_host_sidebar")
                .default_size(274.0)
                .size_range(220.0..=400.0)
                .frame(egui::Frame::new().fill(pal.bg_sidebar))
                .show(ui, |ui| {
                    let rect = ui.max_rect();
                    ui.painter().line_segment(
                        [
                            egui::Pos2::new(rect.right() - 0.5, rect.top()),
                            egui::Pos2::new(rect.right() - 0.5, rect.bottom()),
                        ],
                        Stroke::new(1.0, pal.border_hairline),
                    );
                    if let Some(state) = &self.unlocked {
                        sidebar_action = show_host_sidebar(
                            ui,
                            &mut self.sidebar_state,
                            &state.vault.data,
                            has_sync,
                            &state.sync_status_short,
                        );
                    }
                });
            self.handle_sidebar_action(sidebar_action, ui.ctx());
        }

        let any_connected_tab = self.tabs.iter().any(|t| {
            matches!(&t.content, TabContent::Workspace(ws) if ws.focused_session().is_connected())
        });
        let active_tab_connected = self.active_tab.is_some_and(|idx| {
            matches!(
                self.tabs.get(idx).map(|t| &t.content),
                Some(TabContent::Workspace(ws)) if ws.focused_session().is_connected()
            )
        });

        if self.snippets_drawer.open {
            let mut snippet_action = SnippetAction::None;
            egui::Panel::right("termessia_snippets_panel")
                .default_size(290.0)
                .size_range(220.0..=440.0)
                .frame(egui::Frame::NONE.stroke(Stroke::new(1.0, pal.border_subtle)))
                .show(ui, |ui| {
                    if let Some(state) = &self.unlocked {
                        snippet_action = show_snippets_drawer(
                            ui,
                            &mut self.snippets_drawer,
                            &state.vault.data,
                            active_tab_connected,
                        );
                    }
                });
            match snippet_action {
                SnippetAction::None => {}
                SnippetAction::RunCommand { command, execute } => {
                    self.send_snippet_to_active_tab(&command, execute);
                }
                SnippetAction::SaveSnippet(snippet) => {
                    if let Some(state) = &mut self.unlocked {
                        state.vault.data.upsert_snippet(snippet);
                        let _ = self.save_vault_with_merge();
                    }
                }
                SnippetAction::DeleteSnippet(id) => {
                    if let Some(state) = &mut self.unlocked {
                        if let Some(s) = state.vault.data.snippets.get_mut(&id) {
                            s.meta.mark_deleted(Utc::now());
                        }
                        let _ = self.save_vault_with_merge();
                    }
                }
            }
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(pal.bg_root))
            .show(ui, |ui| {
                if self.active_tab.is_none() {
                    let live_forwards: Vec<LivePortForwardView> = self
                        .tabs
                        .iter()
                        .enumerate()
                        .flat_map(|(tab_index, tab)| {
                            let mut items = Vec::new();
                            if let TabContent::Workspace(ws) = &tab.content {
                                let host_label =
                                    format!("{}@{}", ws.primary.username, ws.primary.host);
                                for rule in &ws.primary.port_forwards.rules {
                                    if let Some(&bound_port) =
                                        ws.primary.port_forwards.active_ports.get(&rule.id)
                                    {
                                        let kind_tag = match rule.kind {
                                            PortForwardKind::Local => "-L Local",
                                            PortForwardKind::Remote => "-R Remote",
                                            PortForwardKind::Dynamic => "-D SOCKS5",
                                        };
                                        let route = match rule.kind {
                                            PortForwardKind::Dynamic => {
                                                format!("{}:{}", rule.bind_host, rule.bind_port)
                                            }
                                            _ => format!(
                                                "{}:{} → {}:{}",
                                                rule.bind_host,
                                                rule.bind_port,
                                                rule.target_host,
                                                rule.target_port
                                            ),
                                        };
                                        items.push(LivePortForwardView {
                                            tab_index,
                                            host_label: host_label.clone(),
                                            rule_id: rule.id,
                                            kind_tag,
                                            label: rule.label.clone(),
                                            route,
                                            bound_port,
                                        });
                                    }
                                }
                            }
                            items
                        })
                        .collect();

                    let dash_action = self
                        .unlocked
                        .as_ref()
                        .map(|s| {
                            show_dashboard_content(
                                ui,
                                &mut self.dashboard,
                                &s.vault.data,
                                &mut self.identities_modal,
                                &self.activity_logs,
                                &live_forwards,
                                any_connected_tab,
                            )
                        })
                        .unwrap_or(DashboardAction::None);
                    self.handle_dashboard_action(dash_action, ui.ctx());
                } else {
                    self.show_active_tab_body(ui);
                }
            });

        // Modals (Host Editor, Identities, Vault & Sync Settings)
        let saved_host = self
            .unlocked
            .as_ref()
            .and_then(|s| show_host_editor_modal(ui.ctx(), &mut self.host_editor, &s.vault.data));
        if let Some(host) = saved_host
            && let Some(state) = &mut self.unlocked
        {
            state.vault.data.upsert_host(host);
            let _ = self.save_vault_with_merge();
        }

        let ident_action = self
            .unlocked
            .as_ref()
            .map(|s| show_identities_modal(ui.ctx(), &mut self.identities_modal, &s.vault.data))
            .unwrap_or(IdentitiesAction::None);
        match ident_action {
            IdentitiesAction::None => {}
            IdentitiesAction::AddIdentity(ident) => {
                if let Some(state) = &mut self.unlocked {
                    state.vault.data.upsert_identity(ident);
                    let _ = self.save_vault_with_merge();
                }
            }
            IdentitiesAction::DeleteIdentity(id) => {
                if let Some(state) = &mut self.unlocked {
                    if let Some(i) = state.vault.data.identities.get_mut(&id) {
                        i.meta.mark_deleted(Utc::now());
                    }
                    let _ = self.save_vault_with_merge();
                }
            }
        }

        let settings_action = self
            .unlocked
            .as_ref()
            .map(|s| {
                show_vault_settings_modal(
                    ui.ctx(),
                    &mut self.vault_settings,
                    &self.config,
                    &s.vault,
                    &s.sync_engine,
                )
            })
            .unwrap_or(VaultSettingsAction::None);
        self.handle_vault_settings_action(settings_action, ui.ctx());

        let transfer_action = show_transfer_modal(ui.ctx(), &mut self.transfer_modal);
        self.handle_transfer_action(transfer_action);

        let palette_action = self
            .unlocked
            .as_ref()
            .map(|s| {
                show_command_palette(
                    ui.ctx(),
                    &mut self.palette,
                    &s.vault.data,
                    &self.tabs,
                    active_tab_connected,
                )
            })
            .unwrap_or(PaletteAction::None);
        self.handle_palette_action(palette_action, ui.ctx());

        match show_about_modal(
            ui.ctx(),
            &mut self.about_open,
            &self.update_state,
            self.config.auto_check_updates,
        ) {
            AboutWindowAction::None => {}
            AboutWindowAction::CheckUpdatesNow => self.trigger_update_check(true),
            AboutWindowAction::ToggleAutoCheckUpdates(enabled) => {
                self.config.auto_check_updates = enabled;
                self.save_config();
            }
        }
    }
}

impl TermessiaApp {
    fn handle_transfer_action(&mut self, action: TransferAction) {
        match action {
            TransferAction::None => {}
            TransferAction::ExportEncrypted {
                dest_path,
                passphrase,
            } => {
                let res = self.unlocked.as_ref().map(|s| {
                    export_vault_to_file(&s.vault, &dest_path, &passphrase, KdfParams::production())
                });
                match res {
                    Some(Ok(())) => {
                        self.transfer_modal.status = Some((
                            format!("Encrypted archive saved to {}", dest_path.display()),
                            false,
                        ));
                    }
                    Some(Err(e)) => {
                        self.transfer_modal.status = Some((format!("Export failed: {e}"), true));
                    }
                    None => {}
                }
            }
            TransferAction::ImportEncrypted {
                src_path,
                passphrase,
                mode,
            } => {
                let res = self.unlocked.as_mut().map(|s| {
                    import_from_file(&mut s.vault, &src_path, &passphrase, mode)
                });
                match res {
                    Some(Ok(report)) => {
                        let _ = self.save_vault_with_merge();
                        self.transfer_modal.status = Some((
                            format!(
                                "Imported {} host(s), {} key(s), {} snippet(s), {} group(s).",
                                report.hosts_imported,
                                report.identities_imported,
                                report.snippets_imported,
                                report.groups_imported
                            ),
                            false,
                        ));
                    }
                    Some(Err(e)) => {
                        self.transfer_modal.status = Some((format!("Import failed: {e}"), true));
                    }
                    None => {}
                }
            }
            TransferAction::ImportSshConfig {
                config_path,
                options,
            } => {
                let res = self.unlocked.as_mut().map(|s| {
                    import_ssh_config_into_vault(&mut s.vault, &config_path, &options)
                });
                match res {
                    Some(Ok(report)) => {
                        if report.imported_hosts > 0 {
                            let _ = self.save_vault_with_merge();
                        }
                        self.transfer_modal.status = Some((
                            format!(
                                "SSH config imported: {} host(s), {} key(s), {} forward(s), {} duplicate(s) skipped.",
                                report.imported_hosts,
                                report.imported_identities,
                                report.imported_forwards,
                                report.skipped_duplicates
                            ),
                            false,
                        ));
                    }
                    Some(Err(e)) => {
                        self.transfer_modal.status =
                            Some((format!("SSH config import failed: {e}"), true));
                    }
                    None => {}
                }
            }
        }
    }
}

impl Drop for TermessiaApp {
    fn drop(&mut self) {
        for tab in &mut self.tabs {
            tab.disconnect_if_active();
        }
    }
}

fn show_about_modal(
    ctx: &egui::Context,
    open_flag: &mut bool,
    update_state: &UpdateCheckState,
    auto_check_updates: bool,
) -> AboutWindowAction {
    if !*open_flag {
        return AboutWindowAction::None;
    }

    let pal = palette();
    let mut open = *open_flag;
    let mut close_now = false;
    let mut action = AboutWindowAction::None;

    show_native_modal_window(
        ctx,
        NativeWindowSpec {
            id: "termessia_about",
            title: "About Termessia & Updates",
            inner_size: [520.0, 560.0],
            min_size: [460.0, 440.0],
            resizable: true,
        },
        &mut open,
        |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                let full_w = ui.available_width().max(380.0);
                ui.set_width(full_w);

                ui.horizontal(|ui| {
                    paint_logo_mark(ui, 42.0);
                    ui.add_space(10.0);
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new(format!("Termessia v{}", env!("CARGO_PKG_VERSION")))
                                .size(19.0)
                                .strong()
                                .color(pal.text_primary),
                        );
                        ui.label(
                            RichText::new("Self-contained native Rust SSH & SFTP client")
                                .size(12.5)
                                .color(pal.text_muted),
                        );
                    });
                });

                ui.add_space(12.0);
                egui::Frame::new()
                    .fill(pal.bg_elevated)
                    .stroke(Stroke::new(1.0, pal.border_subtle))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_width((full_w - 24.0).max(280.0));
                        egui::Grid::new("about_author_grid")
                            .num_columns(2)
                            .spacing([14.0, 8.0])
                            .show(ui, |ui| {
                                ui.label(RichText::new("Creator").color(pal.text_muted));
                                ui.label(
                                    RichText::new("M. Burak Dündar")
                                        .strong()
                                        .color(pal.text_primary),
                                );
                                ui.end_row();

                                ui.label(RichText::new("Contact").color(pal.text_muted));
                                ui.label(
                                    RichText::new("hello@burakdundar.com.tr")
                                        .monospace()
                                        .color(pal.accent_teal),
                                );
                                ui.end_row();

                                ui.label(RichText::new("Repository").color(pal.text_muted));
                                ui.label(
                                    RichText::new("github.com/mburakdndr/termessia")
                                        .monospace()
                                        .color(pal.text_primary),
                                );
                                ui.end_row();

                                ui.label(RichText::new("Website").color(pal.text_muted));
                                ui.label(
                                    RichText::new("burakdundar.com.tr/labs/termessia")
                                        .monospace()
                                        .color(pal.text_primary),
                                );
                                ui.end_row();

                                ui.label(RichText::new("License").color(pal.text_muted));
                                ui.label(
                                    RichText::new("PolyForm Shield License 1.0.0")
                                        .color(pal.text_primary),
                                );
                                ui.end_row();

                                ui.label(RichText::new("Stack").color(pal.text_muted));
                                ui.label(
                                    RichText::new(
                                        "Rust • egui • alacritty_terminal • russh • Argon2id",
                                    )
                                    .size(12.0)
                                    .color(pal.text_muted),
                                );
                                ui.end_row();
                            });
                    });

                ui.add_space(12.0);
                // --- Software Updates (GitHub Releases) ---
                egui::Frame::new()
                    .fill(pal.bg_elevated)
                    .stroke(Stroke::new(1.0, pal.border_subtle))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_width((full_w - 24.0).max(280.0));
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Software Updates (GitHub Releases)")
                                    .size(13.5)
                                    .strong()
                                    .color(pal.accent_teal),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    let is_checking =
                                        matches!(update_state, UpdateCheckState::Checking);
                                    if ui
                                        .add_enabled(
                                            !is_checking,
                                            primary_button(if is_checking {
                                                "Checking…"
                                            } else {
                                                "Check for Updates"
                                            }),
                                        )
                                        .clicked()
                                    {
                                        action = AboutWindowAction::CheckUpdatesNow;
                                    }
                                },
                            );
                        });

                        ui.add_space(6.0);
                        match update_state {
                            UpdateCheckState::Idle => {
                                ui.label(
                                    RichText::new(
                                        "Click 'Check for Updates' to query the latest public GitHub release.",
                                    )
                                    .size(12.0)
                                    .color(pal.text_muted),
                                );
                            }
                            UpdateCheckState::Checking => {
                                ui.horizontal(|ui| {
                                    ui.spinner();
                                    ui.label(
                                        RichText::new("Checking GitHub Releases…")
                                            .size(12.0)
                                            .color(pal.text_muted),
                                    );
                                });
                            }
                            UpdateCheckState::UpToDate { latest } => {
                                ui.label(
                                    RichText::new(format!(
                                        "You are running the latest version ({latest})."
                                    ))
                                    .size(12.5)
                                    .strong()
                                    .color(pal.status_ok),
                                );
                            }
                            UpdateCheckState::Available(info) => {
                                ui.label(
                                    RichText::new(format!(
                                        "New version available: {} (installed: v{})",
                                        info.tag_name, info.current_version
                                    ))
                                    .size(13.0)
                                    .strong()
                                    .color(pal.accent_teal),
                                );
                                if !info.notes.trim().is_empty() {
                                    let preview: String = info
                                        .notes
                                        .lines()
                                        .filter(|l| !l.trim().is_empty())
                                        .take(4)
                                        .collect::<Vec<_>>()
                                        .join("\n");
                                    ui.add_space(4.0);
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(preview)
                                                .size(11.5)
                                                .color(pal.text_secondary),
                                        )
                                        .wrap(),
                                    );
                                }
                                ui.add_space(8.0);
                                ui.horizontal_wrapped(|ui| {
                                    if let Some(asset) = &info.recommended_asset
                                        && ui
                                            .add(primary_button(&format!(
                                                "Download {}",
                                                asset.name
                                            )))
                                            .clicked()
                                    {
                                        ui.ctx().open_url(egui::OpenUrl::new_tab(
                                            &asset.download_url,
                                        ));
                                    }
                                    if ui.button("Open Release Page").clicked() {
                                        ui.ctx()
                                            .open_url(egui::OpenUrl::new_tab(&info.release_url));
                                    }
                                });
                            }
                            UpdateCheckState::Error(err) => {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(format!("Could not check updates: {err}"))
                                            .size(11.5)
                                            .color(pal.status_warn),
                                    )
                                    .wrap(),
                                );
                            }
                        }

                        ui.add_space(8.0);
                        let mut auto_chk = auto_check_updates;
                        if ui
                            .checkbox(
                                &mut auto_chk,
                                "Automatically check GitHub Releases on launch",
                            )
                            .changed()
                        {
                            action = AboutWindowAction::ToggleAutoCheckUpdates(auto_chk);
                        }
                    });

                if cfg!(target_os = "macos") {
                    ui.add_space(10.0);
                    egui::Frame::new()
                        .fill(pal.bg_elevated)
                        .stroke(Stroke::new(1.0, pal.border_subtle))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_width((full_w - 24.0).max(280.0));
                            ui.label(
                                RichText::new("macOS Gatekeeper Note")
                                    .size(12.0)
                                    .strong()
                                    .color(pal.status_warn),
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new(
                                        "Open-source macOS builds are ad-hoc signed (not Apple-notarized). After installing a new .dmg, clear the browser quarantine flag once:",
                                    )
                                    .size(11.5)
                                    .color(pal.text_muted),
                                )
                                .wrap(),
                            );
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("xattr -cr /Applications/Termessia.app")
                                        .size(11.5)
                                        .monospace()
                                        .color(pal.text_primary),
                                );
                                if ui.small_button("Copy").clicked() {
                                    ui.ctx().copy_text(
                                        "xattr -cr /Applications/Termessia.app".to_owned(),
                                    );
                                }
                            });
                        });
                }

                ui.add_space(10.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Zero backend, zero accounts, zero telemetry, zero forced updates. \
                             Built to work independently forever.",
                        )
                        .size(11.5)
                        .color(pal.text_muted),
                    )
                    .wrap(),
                );

                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if ui.button("GitHub Releases").clicked() {
                        ui.ctx()
                            .open_url(egui::OpenUrl::new_tab(GITHUB_RELEASES_URL));
                    }
                    if ui.button("Project Page").clicked() {
                        ui.ctx().open_url(egui::OpenUrl::new_tab(PROJECT_PAGE_URL));
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add(primary_button("Close")).clicked() {
                            close_now = true;
                        }
                    });
                });
            });
        },
    );

    *open_flag = open && !close_now;
    action
}

fn show_locked_titlebar(ui: &mut egui::Ui) {
    if !cfg!(target_os = "macos") {
        return;
    }
    let pal = palette();
    egui::Panel::top("termessia_locked_drag_bar")
        .frame(egui::Frame::new().fill(pal.bg_root))
        .show(ui, |ui| {
            let (_, resp) = ui.allocate_exact_size(
                Vec2::new(ui.available_width(), 32.0),
                egui::Sense::click_and_drag(),
            );
            if resp.drag_started_by(egui::PointerButton::Primary) {
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::StartDrag);
            }
        });
}

fn keepalive_duration(secs: u32) -> Option<Duration> {
    if secs == 0 {
        None
    } else {
        Some(Duration::from_secs(u64::from(secs)))
    }
}

fn format_uptime(dur: Duration) -> String {
    let total = dur.as_secs();
    let hours = total / 3600;
    let mins = (total % 3600) / 60;
    let secs = total % 60;
    if hours > 0 {
        format!("{hours}h {mins:02}m {secs:02}s")
    } else if mins > 0 {
        format!("{mins}m {secs:02}s")
    } else {
        format!("{secs}s")
    }
}

fn tab_status_color(tab: &TabSession) -> Color32 {
    match &tab.content {
        TabContent::ConnectForm(_) => TOPBAR_MUTED,
        TabContent::Workspace(ws) => {
            let sess = ws.focused_session();
            match &sess.state {
                SshConnectionState::Connected => match sess.color_tag.as_deref() {
                    Some("prod") => Color32::from_rgb(240, 114, 120),
                    Some("staging") => Color32::from_rgb(240, 186, 92),
                    Some("infra") => Color32::from_rgb(138, 152, 240),
                    Some("personal") => Color32::from_rgb(206, 146, 232),
                    _ => Color32::from_rgb(76, 198, 136),
                },
                SshConnectionState::Connecting
                | SshConnectionState::ConnectingJumpHost { .. }
                | SshConnectionState::VerifyingHostKey
                | SshConnectionState::Authenticating
                | SshConnectionState::AwaitingTwoFactor => Color32::from_rgb(232, 188, 92),
                SshConnectionState::Failed(_) => Color32::from_rgb(232, 102, 108),
                SshConnectionState::Disconnected { .. } => TOPBAR_MUTED,
            }
        }
    }
}

/// Renders the Quick Connect / New SSH Connection panel. Returns `true` if user submitted.
fn show_connect_form(ui: &mut egui::Ui, form: &mut ConnectFormState) -> bool {
    let pal = palette();
    let mut submitted = false;

    egui::ScrollArea::vertical().show(ui, |ui| {
        let top_pad = ((ui.available_height() - 480.0) * 0.35).clamp(24.0, 88.0);
        ui.add_space(top_pad);

        centered_card(ui, 520.0, pal.border_subtle, |ui| {
            let full_w = ui.available_width();

            ui.label(
                RichText::new("Quick SSH Connection")
                    .size(20.0)
                    .strong()
                    .color(pal.text_primary),
            );
            ui.label(
                RichText::new("Connect directly or pick a saved host from Vaults.")
                    .size(12.5)
                    .color(pal.text_muted),
            );
            ui.add_space(10.0);

            let port_w = 88.0;
            let gap = 10.0;
            let host_w = (full_w - port_w - gap).max(160.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                ui.vertical(|ui| {
                    field_label(ui, "Host");
                    let resp = ui.add(
                        text_input(&mut form.host, "192.168.1.10 or server.example.com")
                            .desired_width(host_w),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                        submitted = true;
                    }
                });
                ui.vertical(|ui| {
                    field_label(ui, "Port");
                    ui.add(text_input(&mut form.port, "22").desired_width(port_w));
                });
            });

            field_label(ui, "Username");
            let user_resp = ui.add(
                text_input(&mut form.username, "ubuntu / root / deploy").desired_width(full_w),
            );
            if user_resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                submitted = true;
            }

            ui.add_space(4.0);
            field_label(ui, "Authentication Method");
            segmented_control(
                ui,
                &mut form.auth_mode,
                &[
                    (AuthFormMode::Password, "Password"),
                    (AuthFormMode::KeyFile, "Key File"),
                    (AuthFormMode::KeyPem, "Key PEM"),
                    (AuthFormMode::Agent, "Agent"),
                    (AuthFormMode::TwoFactor, "2FA"),
                ],
            );

            match form.auth_mode {
                AuthFormMode::Password => {
                    field_label(ui, "Password");
                    let pw_resp = ui.add(
                        password_input(&mut form.password, "Enter SSH password")
                            .desired_width(full_w),
                    );
                    if pw_resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                        submitted = true;
                    }
                }
                AuthFormMode::KeyFile => {
                    field_label(ui, "Private Key File Path");
                    ui.horizontal(|ui| {
                        let path_w = (full_w - 86.0).max(160.0);
                        ui.add(
                            text_input(&mut form.key_path, "~/.ssh/id_ed25519")
                                .desired_width(path_w),
                        );
                        if ui
                            .add(egui::Button::new("Browse…").min_size(Vec2::new(78.0, 28.0)))
                            .clicked()
                            && let Some(path) = rfd::FileDialog::new().pick_file()
                        {
                            form.key_path = path.display().to_string();
                        }
                    });
                    field_label(ui, "Key Passphrase (optional)");
                    let pp_resp = ui.add(
                        password_input(
                            &mut form.key_passphrase,
                            "Leave blank if key is unencrypted",
                        )
                        .desired_width(full_w),
                    );
                    if pp_resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                        submitted = true;
                    }
                }
                AuthFormMode::KeyPem => {
                    field_label(ui, "OpenSSH / PKCS#8 Private Key PEM");
                    ui.add(
                        egui::TextEdit::multiline(&mut *form.key_pem)
                            .margin(Margin::symmetric(10, 7))
                            .desired_width(full_w)
                            .desired_rows(5)
                            .font(egui::TextStyle::Monospace)
                            .hint_text("-----BEGIN OPENSSH PRIVATE KEY-----"),
                    );
                    field_label(ui, "Key Passphrase (optional)");
                    ui.add(
                        password_input(
                            &mut form.key_passphrase,
                            "Leave blank if key is unencrypted",
                        )
                        .desired_width(full_w),
                    );
                }
                AuthFormMode::Agent => {
                    ui.add_space(4.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(
                                "Uses your running OS SSH Agent (SSH_AUTH_SOCK on macOS/Linux, Pageant on Windows).",
                            )
                            .size(12.0)
                            .color(pal.text_muted),
                        )
                        .wrap(),
                    );
                }
                AuthFormMode::TwoFactor => {
                    ui.add_space(4.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(
                                "Uses SSH keyboard-interactive authentication (PAM, Google Authenticator TOTP, Duo, hardware OTP). A secure prompt dialog will open when the server challenges you.",
                            )
                            .size(12.0)
                            .color(pal.text_muted),
                        )
                        .wrap(),
                    );
                }
            }

            if let Some(err) = &form.error {
                ui.add(egui::Label::new(RichText::new(err).color(pal.status_danger)).wrap());
            }

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui
                    .add(primary_button("Connect").min_size(Vec2::new(132.0, 36.0)))
                    .clicked()
                {
                    submitted = true;
                }
                ui.add_space(8.0);
                ui.label(
                    RichText::new("Trusted host keys are saved encrypted in your vault.")
                        .size(11.5)
                        .color(pal.text_muted),
                );
            });
        });

        ui.add_space(32.0);
    });

    submitted
}

/// Renders the mandatory SSH host key verification dialog (Unknown vs KeyChanged warning).
fn show_host_key_modal(ctx: &egui::Context, pending: &mut Option<termessia_core::HostKeyPrompt>) {
    let Some(prompt) = pending.as_ref() else {
        return;
    };

    let pal = palette();
    let is_changed = matches!(prompt.reason, HostKeyPromptReason::KeyChanged { .. });
    let title = if is_changed {
        "SECURITY WARNING: Host Key Changed!"
    } else {
        "Verify SSH Server Host Key"
    };

    let mut decision: Option<HostKeyDecision> = None;
    let mut open = true;

    show_native_modal_window(
        ctx,
        NativeWindowSpec {
            id: "termessia_host_key_prompt",
            title,
            inner_size: [560.0, 320.0],
            min_size: [480.0, 260.0],
            resizable: false,
        },
        &mut open,
        |ui| {
            if is_changed {
                egui::Frame::new()
                    .fill(pal.status_danger_bg)
                    .stroke(Stroke::new(1.5, pal.status_danger))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(
                                "The remote host key does NOT match the previously trusted key. \
                                 This could indicate a man-in-the-middle attack or a server reinstall.",
                            )
                            .color(pal.status_danger_text)
                            .strong(),
                        );
                    });
                ui.add_space(10.0);
            } else {
                ui.label(
                    RichText::new(
                        "First time connecting to this server. Verify the fingerprint below before trusting:",
                    )
                    .color(pal.text_primary),
                );
                ui.add_space(8.0);
            }

            egui::Grid::new("host_key_details_grid")
                .num_columns(2)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Server:").color(pal.text_muted));
                    ui.label(
                        RichText::new(format!("{}:{}", prompt.info.hostname, prompt.info.port))
                            .strong()
                            .monospace(),
                    );
                    ui.end_row();

                    ui.label(RichText::new("Algorithm:").color(pal.text_muted));
                    ui.label(RichText::new(&prompt.info.algorithm).monospace());
                    ui.end_row();

                    if let HostKeyPromptReason::KeyChanged {
                        expected_fingerprint,
                    } = &prompt.reason
                    {
                        ui.label(RichText::new("Expected:").color(pal.status_ok));
                        ui.label(
                            RichText::new(expected_fingerprint)
                                .monospace()
                                .color(pal.status_ok),
                        );
                        ui.end_row();

                        ui.label(RichText::new("Presented:").color(pal.status_danger));
                        ui.label(
                            RichText::new(&prompt.info.sha256_fingerprint)
                                .monospace()
                                .color(pal.status_danger),
                        );
                        ui.end_row();
                    } else {
                        ui.label(RichText::new("SHA-256:").color(pal.text_muted));
                        ui.label(
                            RichText::new(&prompt.info.sha256_fingerprint)
                                .monospace()
                                .color(pal.accent_teal),
                        );
                        ui.end_row();
                    }
                });

            ui.add_space(16.0);
            ui.horizontal(|ui| {
                let reject_label = if is_changed {
                    "Disconnect (Recommended)"
                } else {
                    "Reject"
                };
                if ui
                    .add(if is_changed {
                        danger_button(reject_label)
                    } else {
                        egui::Button::new(RichText::new(reject_label).strong())
                    })
                    .clicked()
                {
                    decision = Some(HostKeyDecision::Reject);
                }

                ui.add_space(8.0);
                if ui.button("Trust Once").clicked() {
                    decision = Some(HostKeyDecision::TrustOnce);
                }

                ui.add_space(8.0);
                let save_label = if is_changed {
                    "Replace Trusted Key"
                } else {
                    "Trust & Save"
                };
                if ui
                    .add(if is_changed {
                        egui::Button::new(
                            RichText::new(save_label).strong().color(pal.text_primary),
                        )
                        .fill(pal.bg_elevated)
                        .stroke(Stroke::new(1.0, pal.status_warn))
                    } else {
                        primary_button(save_label)
                    })
                    .clicked()
                {
                    decision = Some(HostKeyDecision::TrustAndSave);
                }
            });
        },
    );

    if !open && decision.is_none() {
        decision = Some(HostKeyDecision::Reject);
    }

    if let Some(d) = decision
        && let Some(p) = pending.take()
    {
        p.respond(d);
    }
}

/// Renders the 2FA / SSH Keyboard-Interactive challenge dialog (TOTP, PAM, Duo, OTP).
fn show_two_factor_modal(ctx: &egui::Context, pending: &mut Option<PendingTwoFactor>) {
    let Some(twofa) = pending.as_mut() else {
        return;
    };

    let pal = palette();
    let title = if twofa.prompt.name.trim().is_empty() {
        "Two-Factor / Interactive Authentication".to_owned()
    } else {
        twofa.prompt.name.clone()
    };

    let mut submit = false;
    let mut cancel = false;
    let mut open = true;

    show_native_modal_window(
        ctx,
        NativeWindowSpec {
            id: "termessia_two_factor",
            title: &title,
            inner_size: [460.0, 300.0],
            min_size: [400.0, 240.0],
            resizable: false,
        },
        &mut open,
        |ui| {
            let full_w = ui.available_width().max(320.0);
            ui.set_width(full_w);

            if !twofa.prompt.instructions.trim().is_empty() {
                ui.add(
                    egui::Label::new(
                        RichText::new(&twofa.prompt.instructions)
                            .size(12.5)
                            .color(pal.text_muted),
                    )
                    .wrap(),
                );
                ui.add_space(8.0);
            }

            let count = twofa.prompt.prompts.len();
            for (idx, item) in twofa.prompt.prompts.iter().enumerate() {
                field_label(ui, item.prompt.trim());
                if let Some(ans) = twofa.answers.get_mut(idx) {
                    let resp = if item.echo {
                        ui.add(text_input(ans, "Enter response").desired_width(full_w))
                    } else {
                        ui.add(password_input(ans, "Enter code or password").desired_width(full_w))
                    };
                    if idx + 1 == count
                        && resp.lost_focus()
                        && ui.input(|i| i.key_pressed(Key::Enter))
                    {
                        submit = true;
                    }
                }
                ui.add_space(6.0);
            }

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui
                    .add(primary_button("Submit").min_size(Vec2::new(105.0, 32.0)))
                    .clicked()
                {
                    submit = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        },
    );

    if !open && !submit {
        cancel = true;
    }

    if submit
        && let Some(done) = pending.take()
    {
        let responses: Vec<termessia_core::SecretString> = done
            .answers
            .iter()
            .map(|a| termessia_core::SecretString::new(a.as_str()))
            .collect();
        done.prompt.respond(responses);
    } else if cancel
        && let Some(done) = pending.take()
    {
        done.prompt.cancel();
    }
}

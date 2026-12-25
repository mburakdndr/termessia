use std::path::PathBuf;

use chrono::{DateTime, Utc};
use eframe::egui::{self, CornerRadius, Key, Margin, RichText, Stroke, Vec2};
use termessia_core::{
    AppConfig, KdfParams, KeyringStore, OsKeyring, RecoveryKey, SecretString, SyncReport,
    TerminalTheme, UiTheme, VAULT_FILENAME, Vault, VaultStorage, VaultSyncEngine,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::icons::paint_logo_mark;
use crate::theme::{
    NativeWindowSpec, centered_card, field_label, palette, password_input, primary_button,
    segmented_control, show_native_modal_window, text_input,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockMode {
    MasterPassword,
    RecoveryKey,
}

/// Form state for initial vault creation or unlocking an existing vault.
pub struct VaultGateState {
    pub unlock_mode: UnlockMode,
    pub password: Zeroizing<String>,
    pub confirm_password: Zeroizing<String>,
    pub recovery_input: Zeroizing<String>,
    pub remember_in_keyring: bool,
    pub busy: bool,
    pub error: Option<String>,
    /// Calm notice banner (e.g., after automatic idle lock).
    pub info_notice: Option<String>,
    /// Populated once right after vault creation so the user can write down their recovery key.
    pub pending_recovery_display: Option<Zeroizing<String>>,
    pub recovery_acknowledged: bool,
}

impl VaultGateState {
    pub fn new(remember_default: bool) -> Self {
        Self {
            unlock_mode: UnlockMode::MasterPassword,
            password: Zeroizing::new(String::new()),
            confirm_password: Zeroizing::new(String::new()),
            recovery_input: Zeroizing::new(String::new()),
            remember_in_keyring: remember_default,
            busy: false,
            error: None,
            info_notice: None,
            pending_recovery_display: None,
            recovery_acknowledged: false,
        }
    }

    pub fn clear_secrets(&mut self) {
        self.password = Zeroizing::new(String::new());
        self.confirm_password = Zeroizing::new(String::new());
        self.recovery_input = Zeroizing::new(String::new());
        self.pending_recovery_display = None;
        self.recovery_acknowledged = false;
    }
}

/// Actions emitted by the vault setup / unlock gate screen.
pub enum VaultGateAction {
    None,
    PickSyncFolder,
    UseLocalOnly,
    CreateVault {
        password: SecretString,
        remember: bool,
    },
    UnlockWithPassword {
        password: SecretString,
        remember: bool,
    },
    UnlockWithRecovery {
        recovery_key: RecoveryKey,
        new_password: SecretString,
        remember: bool,
    },
    FinishRecoveryBackup,
}

/// Renders the one-time Recovery Key backup confirmation screen after vault creation.
pub fn show_recovery_backup_screen(
    ui: &mut egui::Ui,
    gate: &mut VaultGateState,
) -> VaultGateAction {
    let pal = palette();
    let mut action = VaultGateAction::None;

    egui::ScrollArea::vertical().show(ui, |ui| {
        ui.add_space(48.0);
        centered_card(ui, 560.0, pal.accent_teal, |ui| {
            let full_w = ui.available_width();

            ui.label(
                RichText::new("Save Your Recovery Key")
                    .size(22.0)
                    .strong()
                    .color(pal.accent_teal),
            );
            ui.add_space(4.0);
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "Termessia has no backend or account recovery service. If you forget your \
                         master password, this 256-bit recovery key is the only way to unlock your vault.",
                    )
                    .color(pal.text_secondary),
                )
                .wrap(),
            );
            ui.add_space(16.0);

            if let Some(key_str) = &gate.pending_recovery_display {
                egui::Frame::new()
                    .fill(pal.bg_elevated)
                    .stroke(Stroke::new(1.0, pal.border_subtle))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(14))
                    .show(ui, |ui| {
                        ui.set_width(full_w - 28.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(key_str.as_str())
                                    .monospace()
                                    .size(13.5)
                                    .color(pal.accent_teal),
                            )
                            .wrap(),
                        );
                    });
                ui.add_space(10.0);
                if ui.button("Copy Recovery Key").clicked() {
                    ui.ctx().copy_text(key_str.as_str().to_owned());
                }
            }

            ui.add_space(12.0);
            ui.checkbox(
                &mut gate.recovery_acknowledged,
                "I have stored this recovery key in a safe offline location.",
            );

            ui.add_space(14.0);
            ui.add_enabled_ui(gate.recovery_acknowledged, |ui| {
                if ui
                    .add(primary_button("Continue to Termessia").min_size(Vec2::new(full_w, 38.0)))
                    .clicked()
                {
                    action = VaultGateAction::FinishRecoveryBackup;
                }
            });
        });
        ui.add_space(32.0);
    });

    action
}

/// Renders either the First-Time Vault Setup or Vault Unlock screen depending on `vault_exists`.
pub fn show_vault_gate(
    ui: &mut egui::Ui,
    gate: &mut VaultGateState,
    config: &AppConfig,
    vault_path_display: &str,
    vault_exists: bool,
) -> VaultGateAction {
    let pal = palette();
    let mut action = VaultGateAction::None;

    egui::ScrollArea::vertical().show(ui, |ui| {
        let top_pad = ((ui.available_height() - 520.0) * 0.35).clamp(24.0, 96.0);
        ui.add_space(top_pad);

        // Centered brand header above the card
        ui.vertical_centered(|ui| {
            ui.horizontal(|ui| {
                let row_w = 190.0;
                let pad = ((ui.available_width() - row_w) * 0.5).max(0.0);
                ui.add_space(pad);
                paint_logo_mark(ui, 30.0);
                ui.add_space(6.0);
                ui.label(
                    RichText::new("Termessia")
                        .size(26.0)
                        .strong()
                        .color(pal.text_primary),
                );
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new("Self-contained encrypted SSH client • Zero backend • Zero telemetry")
                    .size(12.5)
                    .color(pal.text_muted),
            );
        });
        ui.add_space(20.0);

        centered_card(ui, 500.0, pal.border_subtle, |ui| {
            let full_w = ui.available_width();

            ui.label(
                RichText::new(if vault_exists {
                    "Unlock Encrypted Vault"
                } else {
                    "Create Encrypted Vault"
                })
                .size(18.0)
                .strong()
                .color(pal.text_primary),
            );
            if let Some(notice) = &gate.info_notice {
                ui.add_space(6.0);
                egui::Frame::new()
                    .fill(pal.bg_elevated)
                    .stroke(Stroke::new(1.0, pal.status_warn))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.set_width(full_w - 20.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(notice).size(12.0).color(pal.status_warn),
                            )
                            .wrap(),
                        );
                    });
            }
            ui.add_space(10.0);

            // Storage path box — wraps long paths cleanly inside card width
            egui::Frame::new()
                .fill(pal.bg_elevated)
                .stroke(Stroke::new(1.0, pal.border_subtle))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::same(12))
                .show(ui, |ui| {
                    ui.set_width(full_w - 24.0);
                    ui.label(
                        RichText::new(if config.sync_folder.is_some() {
                            "Sync Folder"
                        } else {
                            "Local Storage"
                        })
                        .size(11.5)
                        .strong()
                        .color(pal.accent_teal),
                    );
                    ui.add_space(2.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(vault_path_display)
                                .size(11.5)
                                .monospace()
                                .color(pal.text_muted),
                        )
                        .wrap(),
                    );
                    ui.add_space(8.0);
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .button("Choose Sync Folder…")
                            .on_hover_text(
                                "Select a Dropbox, iCloud Drive, Google Drive, Syncthing, or USB folder",
                            )
                            .clicked()
                        {
                            action = VaultGateAction::PickSyncFolder;
                        }
                        if config.sync_folder.is_some()
                            && ui.button("Use Local Only").clicked()
                        {
                            action = VaultGateAction::UseLocalOnly;
                        }
                    });
                });

            ui.add_space(14.0);

            if vault_exists {
                segmented_control(
                    ui,
                    &mut gate.unlock_mode,
                    &[
                        (UnlockMode::MasterPassword, "Master Password"),
                        (UnlockMode::RecoveryKey, "Recovery Key"),
                    ],
                );
                ui.add_space(10.0);
            }

            let mut submit_pressed = false;
            ui.add_enabled_ui(!gate.busy, |ui| {
                if !vault_exists {
                    field_label(ui, "Master Password");
                    ui.add(
                        password_input(&mut gate.password, "Choose a strong passphrase (min. 8 chars)")
                            .desired_width(full_w),
                    );
                    ui.add_space(6.0);
                    field_label(ui, "Confirm Master Password");
                    let confirm = ui.add(
                        password_input(&mut gate.confirm_password, "Repeat master password")
                            .desired_width(full_w),
                    );
                    if confirm.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                        submit_pressed = true;
                    }
                } else {
                    match gate.unlock_mode {
                        UnlockMode::MasterPassword => {
                            field_label(ui, "Master Password");
                            let pw_edit = ui.add(
                                password_input(&mut gate.password, "Enter master password")
                                    .desired_width(full_w),
                            );
                            if pw_edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                                submit_pressed = true;
                            }
                        }
                        UnlockMode::RecoveryKey => {
                            field_label(ui, "Recovery Key (TRMS-...)");
                            ui.add(
                                text_input(&mut gate.recovery_input, "TRMS-XXXX-XXXX-...")
                                    .font(egui::TextStyle::Monospace)
                                    .desired_width(full_w),
                            );
                            ui.add_space(6.0);
                            field_label(ui, "New Master Password");
                            ui.add(
                                password_input(&mut gate.password, "Set a new master password")
                                    .desired_width(full_w),
                            );
                            ui.add_space(6.0);
                            field_label(ui, "Confirm New Master Password");
                            let confirm = ui.add(
                                password_input(
                                    &mut gate.confirm_password,
                                    "Repeat new master password",
                                )
                                .desired_width(full_w),
                            );
                            if confirm.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                                submit_pressed = true;
                            }
                        }
                    }
                }

                ui.add_space(8.0);
                if OsKeyring::is_available() {
                    ui.checkbox(
                        &mut gate.remember_in_keyring,
                        "Remember me on this device (OS Keyring)",
                    );
                }

                if let Some(err) = &gate.error {
                    ui.add_space(6.0);
                    ui.add(egui::Label::new(RichText::new(err).color(pal.status_danger)).wrap());
                }

                ui.add_space(12.0);
                let btn_label = if gate.busy {
                    "Deriving Argon2id key…"
                } else if !vault_exists {
                    "Create Encrypted Vault"
                } else if gate.unlock_mode == UnlockMode::RecoveryKey {
                    "Recover & Set New Password"
                } else {
                    "Unlock Vault"
                };

                if ui
                    .add(primary_button(btn_label).min_size(Vec2::new(full_w, 38.0)))
                    .clicked()
                {
                    submit_pressed = true;
                }
            });

            if submit_pressed && !gate.busy {
                if !vault_exists {
                    if gate.password.len() < 8 {
                        gate.error =
                            Some("Master password must be at least 8 characters.".into());
                    } else if *gate.password != *gate.confirm_password {
                        gate.error = Some("Passwords do not match.".into());
                    } else {
                        gate.error = None;
                        action = VaultGateAction::CreateVault {
                            password: SecretString::new(gate.password.as_str()),
                            remember: gate.remember_in_keyring,
                        };
                    }
                } else {
                    match gate.unlock_mode {
                        UnlockMode::MasterPassword => {
                            if gate.password.is_empty() {
                                gate.error = Some("Enter your master password.".into());
                            } else {
                                gate.error = None;
                                action = VaultGateAction::UnlockWithPassword {
                                    password: SecretString::new(gate.password.as_str()),
                                    remember: gate.remember_in_keyring,
                                };
                            }
                        }
                        UnlockMode::RecoveryKey => match RecoveryKey::parse(&gate.recovery_input) {
                            Ok(rk) => {
                                if gate.password.len() < 8 {
                                    gate.error = Some(
                                        "New master password must be at least 8 characters.".into(),
                                    );
                                } else if *gate.password != *gate.confirm_password {
                                    gate.error = Some("New passwords do not match.".into());
                                } else {
                                    gate.error = None;
                                    action = VaultGateAction::UnlockWithRecovery {
                                        recovery_key: rk,
                                        new_password: SecretString::new(gate.password.as_str()),
                                        remember: gate.remember_in_keyring,
                                    };
                                }
                            }
                            Err(e) => {
                                gate.error = Some(e.to_string());
                            }
                        },
                    }
                }
            }

            ui.add_space(10.0);
            ui.add(
                egui::Label::new(
                    RichText::new(format!(
                        "Argon2id (64 MiB) + XChaCha20-Poly1305 • {VAULT_FILENAME}\nCreated by M. Burak Dündar (hello@burakdundar.com.tr) • PolyForm Shield 1.0.0"
                    ))
                    .size(11.0)
                    .color(pal.text_muted),
                )
                .wrap(),
            );
        });
        ui.add_space(32.0);
    });

    action
}

/// State for the Vault & Sync Settings modal window.
pub struct VaultSettingsModal {
    pub open: bool,
    pub new_password: Zeroizing<String>,
    pub confirm_new_password: Zeroizing<String>,
    pub rotated_recovery_display: Option<Zeroizing<String>>,
    pub status_message: Option<(String, bool)>,
    pub last_sync_time: Option<DateTime<Utc>>,
    pub last_sync_report: Option<SyncReport>,
}

impl Default for VaultSettingsModal {
    fn default() -> Self {
        Self {
            open: false,
            new_password: Zeroizing::new(String::new()),
            confirm_new_password: Zeroizing::new(String::new()),
            rotated_recovery_display: None,
            status_message: None,
            last_sync_time: None,
            last_sync_report: None,
        }
    }
}

impl VaultSettingsModal {
    pub fn record_sync(&mut self, report: SyncReport) {
        self.last_sync_time = Some(Utc::now());
        self.last_sync_report = Some(report);
    }

    pub fn clear_sensitive(&mut self) {
        self.new_password = Zeroizing::new(String::new());
        self.confirm_new_password = Zeroizing::new(String::new());
        self.rotated_recovery_display = None;
    }
}

/// Actions requested from the Vault & Sync Settings modal.
pub enum VaultSettingsAction {
    None,
    SyncNow,
    ChooseSyncFolder,
    SwitchToLocalOnly,
    ToggleKeyring(bool),
    SetUiTheme(UiTheme),
    SetTerminalTheme(TerminalTheme),
    SetAutoLockMinutes(u32),
    SetKeepaliveSecs(u32),
    ToggleAutoCheckUpdates(bool),
    CheckUpdatesNow,
    ChangeMasterPassword(SecretString),
    RotateRecoveryKey,
    RevokeKnownHost(Uuid),
    RestoreBackup(PathBuf),
}

pub fn show_vault_settings_modal(
    ctx: &egui::Context,
    modal: &mut VaultSettingsModal,
    config: &AppConfig,
    vault: &Vault,
    sync_engine: &VaultSyncEngine,
) -> VaultSettingsAction {
    if !modal.open {
        return VaultSettingsAction::None;
    }

    let pal = palette();
    let mut action = VaultSettingsAction::None;
    let mut open = modal.open;

    show_native_modal_window(
        ctx,
        NativeWindowSpec {
            id: "termessia_vault_settings",
            title: "Vault & Sync Settings — Termessia",
            inner_size: [660.0, 620.0],
            min_size: [520.0, 480.0],
            resizable: true,
        },
        &mut open,
        |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                let avail_w = ui.available_width();

                // --- Section 1: Folder Sync ---
                ui.label(
                    RichText::new("Folder Synchronization")
                        .size(15.0)
                        .strong()
                        .color(pal.accent_teal),
                );
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Pick any folder synced by Dropbox, iCloud Drive, Google Drive, Syncthing, \
                             or a USB drive. Termessia reads/writes encrypted vault.termessia and merges \
                             conflict copies automatically at the record level.",
                        )
                        .size(12.0)
                        .color(pal.text_muted),
                    )
                    .wrap(),
                );
                ui.add_space(6.0);

                egui::Frame::new()
                    .fill(pal.bg_elevated)
                    .stroke(Stroke::new(1.0, pal.border_subtle))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_width((avail_w - 24.0).max(200.0));
                        ui.label(
                            RichText::new(format!(
                                "Mode: {}",
                                if config.sync_folder.is_some() {
                                    "External Sync Folder"
                                } else {
                                    "Local Only"
                                }
                            ))
                            .strong(),
                        );
                        ui.add(
                            egui::Label::new(
                                RichText::new(
                                    sync_engine.storage().vault_path().display().to_string(),
                                )
                                .monospace()
                                .size(11.5)
                                .color(pal.text_muted),
                            )
                            .wrap(),
                        );
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            if ui.add(primary_button("Sync Now")).clicked() {
                                action = VaultSettingsAction::SyncNow;
                            }
                            if ui.button("Choose Sync Folder…").clicked() {
                                action = VaultSettingsAction::ChooseSyncFolder;
                            }
                            if config.sync_folder.is_some()
                                && ui.button("Switch to Local Only").clicked()
                            {
                                action = VaultSettingsAction::SwitchToLocalOnly;
                            }
                        });

                        if let Some(ts) = modal.last_sync_time {
                            ui.add_space(4.0);
                            let summary_text = if let Some(rep) = &modal.last_sync_report {
                                format!(
                                    "Last sync: {} • +{} added, {} updated, {} conflict file(s) merged",
                                    ts.format("%H:%M:%S UTC"),
                                    rep.merge_summary.added,
                                    rep.merge_summary.updated,
                                    rep.resolved_conflict_files.len()
                                )
                            } else {
                                format!("Last sync: {}", ts.format("%H:%M:%S UTC"))
                            };
                            ui.label(RichText::new(summary_text).size(11.5).color(pal.status_ok));
                        }
                    });

                ui.add_space(12.0);
                ui.separator();
                ui.add_space(8.0);

                // --- Section 2: Security & OS Keyring ---
                ui.label(
                    RichText::new("Vault Security & Keyring")
                        .size(15.0)
                        .strong()
                        .color(pal.accent_teal),
                );
                ui.label(
                    RichText::new(format!("Vault ID: {}", vault.vault_id()))
                        .monospace()
                        .size(11.5)
                        .color(pal.text_muted),
                );

                if OsKeyring::is_available() {
                    let mut remember = config.remember_vault_in_keyring;
                    if ui
                        .checkbox(&mut remember, "Remember vault unlock key in OS Keyring")
                        .changed()
                    {
                        action = VaultSettingsAction::ToggleKeyring(remember);
                    }
                }

                ui.add_space(8.0);
                ui.label(
                    RichText::new("Appearance & Idle Auto-Lock")
                        .size(13.5)
                        .strong()
                        .color(pal.text_primary),
                );
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Workspace Mode:").size(12.0).color(pal.text_muted));
                    let mut selected_ui = config.ui_theme;
                    egui::ComboBox::from_id_salt("settings_ui_theme_combo")
                        .selected_text(selected_ui.label())
                        .show_ui(ui, |ui| {
                            for mode in [UiTheme::Light, UiTheme::Dark] {
                                if ui
                                    .selectable_value(&mut selected_ui, mode, mode.label())
                                    .changed()
                                {
                                    action = VaultSettingsAction::SetUiTheme(mode);
                                }
                            }
                        });
                });
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Terminal Theme:").size(12.0).color(pal.text_muted));
                    let mut selected_theme = config.terminal_theme;
                    egui::ComboBox::from_id_salt("settings_terminal_theme_combo")
                        .selected_text(selected_theme.label())
                        .show_ui(ui, |ui| {
                            for theme in TerminalTheme::all() {
                                if ui
                                    .selectable_value(&mut selected_theme, *theme, theme.label())
                                    .changed()
                                {
                                    action = VaultSettingsAction::SetTerminalTheme(*theme);
                                }
                            }
                        });
                });
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Idle Auto-Lock:").size(12.0).color(pal.text_muted));
                    let mut selected_mins = config.auto_lock_minutes;
                    let current_lock_label = match selected_mins {
                        0 => "Off".to_owned(),
                        m => format!("After {m} minutes"),
                    };
                    egui::ComboBox::from_id_salt("settings_auto_lock_combo")
                        .selected_text(current_lock_label)
                        .show_ui(ui, |ui| {
                            for (mins, label) in [
                                (0u32, "Off"),
                                (5, "After 5 minutes"),
                                (15, "After 15 minutes"),
                                (30, "After 30 minutes"),
                                (60, "After 60 minutes"),
                            ] {
                                if ui
                                    .selectable_value(&mut selected_mins, mins, label)
                                    .changed()
                                {
                                    action = VaultSettingsAction::SetAutoLockMinutes(mins);
                                }
                            }
                        });
                });
                ui.horizontal(|ui| {
                    ui.label(RichText::new("SSH Keepalive:").size(12.0).color(pal.text_muted));
                    let mut selected_ka = config.keepalive_interval_secs;
                    let current_ka_label = match selected_ka {
                        0 => "Off".to_owned(),
                        s => format!("Every {s} seconds"),
                    };
                    egui::ComboBox::from_id_salt("settings_keepalive_combo")
                        .selected_text(current_ka_label)
                        .show_ui(ui, |ui| {
                            for (secs, label) in [
                                (0u32, "Off"),
                                (15, "Every 15 seconds"),
                                (30, "Every 30 seconds (Recommended)"),
                                (60, "Every 60 seconds"),
                                (120, "Every 120 seconds"),
                            ] {
                                if ui
                                    .selectable_value(&mut selected_ka, secs, label)
                                    .changed()
                                {
                                    action = VaultSettingsAction::SetKeepaliveSecs(secs);
                                }
                            }
                        });
                });

                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    let mut auto_updates = config.auto_check_updates;
                    if ui
                        .checkbox(
                            &mut auto_updates,
                            "Automatically check GitHub Releases for updates on launch",
                        )
                        .changed()
                    {
                        action = VaultSettingsAction::ToggleAutoCheckUpdates(auto_updates);
                    }
                    if ui.small_button("Check Now").clicked() {
                        action = VaultSettingsAction::CheckUpdatesNow;
                    }
                });

                ui.add_space(6.0);
                ui.label(RichText::new("Change Master Password").strong());
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        password_input(&mut modal.new_password, "New password (min 8)")
                            .desired_width(185.0),
                    );
                    ui.add(
                        password_input(&mut modal.confirm_new_password, "Confirm password")
                            .desired_width(185.0),
                    );
                    if ui.button("Update Password").clicked() {
                        if modal.new_password.len() < 8 {
                            modal.status_message =
                                Some(("Password must be at least 8 characters.".into(), true));
                        } else if *modal.new_password != *modal.confirm_new_password {
                            modal.status_message = Some(("Passwords do not match.".into(), true));
                        } else {
                            action = VaultSettingsAction::ChangeMasterPassword(SecretString::new(
                                modal.new_password.as_str(),
                            ));
                            modal.new_password = Zeroizing::new(String::new());
                            modal.confirm_new_password = Zeroizing::new(String::new());
                        }
                    }
                });

                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Rotate Recovery Key").clicked() {
                        action = VaultSettingsAction::RotateRecoveryKey;
                    }
                    ui.label(
                        RichText::new("Invalidates the previous recovery key immediately.")
                            .size(11.5)
                            .color(pal.text_muted),
                    );
                });

                if let Some(rk) = &modal.rotated_recovery_display {
                    ui.add_space(4.0);
                    egui::Frame::new()
                        .fill(pal.bg_elevated)
                        .stroke(Stroke::new(1.0, pal.status_warn))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new("New Recovery Key (save offline now):")
                                    .strong()
                                    .color(pal.status_warn),
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new(rk.as_str()).monospace().color(pal.accent_teal),
                                )
                                .wrap(),
                            );
                            if ui.small_button("Copy").clicked() {
                                ui.ctx().copy_text(rk.as_str().to_owned());
                            }
                        });
                }

                if let Some((msg, is_err)) = &modal.status_message {
                    ui.add_space(6.0);
                    ui.add(
                        egui::Label::new(RichText::new(msg).color(if *is_err {
                            pal.status_danger
                        } else {
                            pal.status_ok
                        }))
                        .wrap(),
                    );
                }

                ui.add_space(12.0);
                ui.separator();
                ui.add_space(8.0);

                // --- Section 3: Trusted Known Hosts ---
                let active_known: Vec<_> = vault
                    .data
                    .known_hosts
                    .values()
                    .filter(|k| !k.meta.deleted)
                    .collect();
                ui.label(
                    RichText::new(format!("Trusted SSH Host Keys ({})", active_known.len()))
                        .size(15.0)
                        .strong()
                        .color(pal.accent_teal),
                );
                if active_known.is_empty() {
                    ui.label(
                        RichText::new("No trusted host keys saved yet.")
                            .size(12.0)
                            .color(pal.text_muted),
                    );
                } else {
                    for kh in active_known {
                        egui::Frame::new()
                            .fill(pal.bg_elevated)
                            .stroke(Stroke::new(1.0, pal.border_subtle))
                            .corner_radius(CornerRadius::same(6))
                            .inner_margin(Margin::symmetric(10, 6))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format!("{}:{}", kh.hostname, kh.port))
                                            .monospace()
                                            .strong(),
                                    );
                                    ui.label(
                                        RichText::new(&kh.algorithm)
                                            .size(11.5)
                                            .color(pal.text_muted),
                                    );
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui.small_button("Revoke").clicked() {
                                                action =
                                                    VaultSettingsAction::RevokeKnownHost(kh.meta.id);
                                            }
                                        },
                                    );
                                });
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&kh.sha256_fingerprint)
                                            .monospace()
                                            .size(11.0)
                                            .color(pal.text_muted),
                                    )
                                    .wrap(),
                                );
                            });
                    }
                }

                ui.add_space(12.0);
                ui.separator();
                ui.add_space(8.0);

                // --- Section 4: Local Rolling Encrypted Backups ---
                let backups = sync_engine.storage().list_backups().unwrap_or_default();
                ui.label(
                    RichText::new(format!("Local Encrypted Backups ({})", backups.len()))
                        .size(15.0)
                        .strong()
                        .color(pal.accent_teal),
                );
                ui.add(
                    egui::Label::new(
                        RichText::new(format!(
                            "Directory: {}",
                            sync_engine.storage().backup_dir().display()
                        ))
                        .size(11.0)
                        .monospace()
                        .color(pal.text_muted),
                    )
                    .wrap(),
                );
                if backups.is_empty() {
                    ui.label(
                        RichText::new("Rolling backups appear automatically on every save.")
                            .size(12.0)
                            .color(pal.text_muted),
                    );
                } else {
                    for bpath in backups.iter().take(10) {
                        let name = bpath
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("backup");
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(name).monospace().size(11.5));
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui
                                        .small_button("Restore")
                                        .on_hover_text("Atomically restore this encrypted backup")
                                        .clicked()
                                    {
                                        action = VaultSettingsAction::RestoreBackup(bpath.clone());
                                    }
                                },
                            );
                        });
                    }
                }
            });
        });

    modal.open = open;
    if !modal.open {
        modal.clear_sensitive();
    }
    action
}

/// Synchronizes a vault key with the OS keyring according to `remember`.
pub fn apply_keyring_preference(vault: &Vault, remember: bool) -> Result<(), String> {
    if !OsKeyring::is_available() {
        return Ok(());
    }
    let keyring = OsKeyring;
    if remember {
        keyring
            .store_vault_key(vault.vault_id(), vault.dek())
            .map_err(|e| e.to_string())
    } else {
        keyring
            .delete_vault_key(vault.vault_id())
            .map_err(|e| e.to_string())
    }
}

/// Creates a production-grade vault with `KdfParams::production()` (64 MiB Argon2id).
pub fn create_vault_blocking(
    storage: VaultStorage,
    password: SecretString,
) -> Result<(Vault, RecoveryKey, VaultSyncEngine), String> {
    let (mut vault, recovery_key) =
        Vault::create(&password, KdfParams::production()).map_err(|e| e.to_string())?;
    let mut engine = VaultSyncEngine::new(storage);
    engine.save_with_merge(&mut vault).map_err(|e| e.to_string())?;
    Ok((vault, recovery_key, engine))
}

/// Unlocks an existing vault with master password on a blocking worker thread.
pub fn unlock_vault_password_blocking(
    storage: VaultStorage,
    password: SecretString,
) -> Result<(Vault, VaultSyncEngine, SyncReport), String> {
    let mut vault = storage
        .load_vault_with_password(&password)
        .map_err(|e| e.to_string())?;
    let mut engine = VaultSyncEngine::new(storage);
    engine
        .mark_current_disk_synced()
        .map_err(|e| e.to_string())?;
    let report = engine.sync_now(&mut vault).map_err(|e| e.to_string())?;
    Ok((vault, engine, report))
}

/// Unlocks an existing vault with a recovery key, rotates the master password, and saves atomically.
pub fn unlock_vault_recovery_blocking(
    storage: VaultStorage,
    recovery_key: RecoveryKey,
    new_password: SecretString,
) -> Result<(Vault, VaultSyncEngine, SyncReport), String> {
    let mut vault = storage
        .load_vault_with_recovery_key(&recovery_key)
        .map_err(|e| e.to_string())?;
    vault
        .change_master_password(&new_password, KdfParams::production())
        .map_err(|e| e.to_string())?;
    let mut engine = VaultSyncEngine::new(storage);
    engine
        .mark_current_disk_synced()
        .map_err(|e| e.to_string())?;
    let report = engine.save_with_merge(&mut vault).map_err(|e| e.to_string())?;
    Ok((vault, engine, report))
}

use std::path::PathBuf;

use eframe::egui::{self, CornerRadius, Margin, RichText, Stroke};
use termessia_core::{
    EXPORT_EXTENSION, ImportMode, ParsedSshHost, SecretString, SshConfigImportOptions,
    default_ssh_config_path, parse_ssh_config_file,
};
use zeroize::Zeroizing;

use crate::theme::{
    NativeWindowSpec, palette, password_input, primary_button, show_native_modal_window, text_input,
};

/// Modal state for Encrypted Vault Export/Import and `~/.ssh/config` Import.
pub struct TransferModalState {
    pub open: bool,

    // Encrypted Export
    pub export_passphrase: Zeroizing<String>,
    pub export_confirm: Zeroizing<String>,

    // Encrypted Import
    pub import_file_path: String,
    pub import_passphrase: Zeroizing<String>,
    pub import_mode: ImportMode,

    // ~/.ssh/config Import
    pub ssh_config_path: String,
    pub ssh_import_keys: bool,
    pub ssh_skip_duplicates: bool,
    pub ssh_target_group: String,
    pub ssh_preview: Option<Vec<ParsedSshHost>>,

    pub status: Option<(String, bool)>,
}

impl Default for TransferModalState {
    fn default() -> Self {
        let default_ssh = default_ssh_config_path()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "~/.ssh/config".into());

        Self {
            open: false,
            export_passphrase: Zeroizing::new(String::new()),
            export_confirm: Zeroizing::new(String::new()),
            import_file_path: String::new(),
            import_passphrase: Zeroizing::new(String::new()),
            import_mode: ImportMode::Merge,
            ssh_config_path: default_ssh,
            ssh_import_keys: true,
            ssh_skip_duplicates: true,
            ssh_target_group: "Imported from SSH Config".into(),
            ssh_preview: None,
            status: None,
        }
    }
}

impl TransferModalState {
    pub fn clear_secrets(&mut self) {
        self.export_passphrase = Zeroizing::new(String::new());
        self.export_confirm = Zeroizing::new(String::new());
        self.import_passphrase = Zeroizing::new(String::new());
    }
}

pub enum TransferAction {
    None,
    ExportEncrypted {
        dest_path: PathBuf,
        passphrase: SecretString,
    },
    ImportEncrypted {
        src_path: PathBuf,
        passphrase: SecretString,
        mode: ImportMode,
    },
    ImportSshConfig {
        config_path: PathBuf,
        options: SshConfigImportOptions,
    },
}

pub fn show_transfer_modal(
    ctx: &egui::Context,
    state: &mut TransferModalState,
) -> TransferAction {
    if !state.open {
        return TransferAction::None;
    }

    let pal = palette();
    let mut action = TransferAction::None;
    let mut open = state.open;

    show_native_modal_window(
        ctx,
        NativeWindowSpec {
            id: "termessia_transfer",
            title: "Import & Export — Termessia",
            inner_size: [640.0, 600.0],
            min_size: [520.0, 460.0],
            resizable: true,
        },
        &mut open,
        |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                let avail_w = ui.available_width();
                // --- Section 1: Encrypted Export ---
                ui.label(
                    RichText::new("Encrypted Vault Export")
                        .size(15.0)
                        .strong()
                        .color(pal.accent_teal),
                );
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Exports all hosts, SSH keys, known hosts, groups, and snippets into a standalone \
                             Argon2id + XChaCha20-Poly1305 encrypted file. Plaintext export is never written to disk.",
                        )
                        .size(12.0)
                        .color(pal.text_muted),
                    )
                    .wrap(),
                );
                ui.add_space(4.0);
                egui::Frame::new()
                    .fill(pal.bg_elevated)
                    .stroke(Stroke::new(1.0, pal.border_subtle))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_width((avail_w - 24.0).max(200.0));
                        ui.horizontal_wrapped(|ui| {
                            ui.add(
                                password_input(&mut state.export_passphrase, "Export passphrase (min 8)")
                                    .desired_width(185.0),
                            );
                            ui.add(
                                password_input(&mut state.export_confirm, "Confirm passphrase")
                                    .desired_width(185.0),
                            );
                            if ui.add(primary_button("Export…")).clicked() {
                                if state.export_passphrase.len() < 8 {
                                    state.status = Some((
                                        "Export passphrase must be at least 8 characters.".into(),
                                        true,
                                    ));
                                } else if *state.export_passphrase != *state.export_confirm {
                                    state.status =
                                        Some(("Export passphrases do not match.".into(), true));
                                } else if let Some(dest_path) = rfd::FileDialog::new()
                                    .set_file_name(format!("termessia-backup.{EXPORT_EXTENSION}"))
                                    .save_file()
                                {
                                    action = TransferAction::ExportEncrypted {
                                        dest_path,
                                        passphrase: SecretString::new(
                                            state.export_passphrase.as_str(),
                                        ),
                                    };
                                    state.export_passphrase = Zeroizing::new(String::new());
                                    state.export_confirm = Zeroizing::new(String::new());
                                }
                            }
                        });
                    });

                ui.add_space(16.0);
                ui.separator();
                ui.add_space(10.0);

                // --- Section 2: Encrypted Import ---
                ui.label(
                    RichText::new("Encrypted Archive / Vault Import")
                        .size(15.0)
                        .strong()
                        .color(pal.accent_teal),
                );
                ui.label(
                    RichText::new(
                        "Import from a `.termessia-export` archive or another `vault.termessia` file.",
                    )
                    .size(12.0)
                    .color(pal.text_muted),
                );
                ui.add_space(6.0);
                egui::Frame::new()
                    .fill(pal.bg_elevated)
                    .stroke(Stroke::new(1.0, pal.border_subtle))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let path_w = (ui.available_width() - 90.0).max(160.0);
                            ui.add(
                                text_input(
                                    &mut state.import_file_path,
                                    "Select .termessia-export or vault.termessia…",
                                )
                                .desired_width(path_w),
                            );
                            if ui.button("Browse…").clicked()
                                && let Some(path) = rfd::FileDialog::new().pick_file()
                            {
                                state.import_file_path = path.display().to_string();
                            }
                        });
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            ui.selectable_value(
                                &mut state.import_mode,
                                ImportMode::Merge,
                                "Merge by ID (Recommended)",
                            );
                            ui.selectable_value(
                                &mut state.import_mode,
                                ImportMode::ImportAsCopies,
                                "Import as New Copies",
                            );
                        });
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut *state.import_passphrase)
                                    .password(true)
                                    .desired_width(240.0)
                                    .hint_text("Archive / vault passphrase"),
                            );
                            if ui.button("Import").clicked() {
                                let p = state.import_file_path.trim();
                                if p.is_empty() {
                                    state.status =
                                        Some(("Choose an encrypted archive file first.".into(), true));
                                } else if state.import_passphrase.is_empty() {
                                    state.status =
                                        Some(("Enter the archive passphrase.".into(), true));
                                } else {
                                    action = TransferAction::ImportEncrypted {
                                        src_path: PathBuf::from(p),
                                        passphrase: SecretString::new(
                                            state.import_passphrase.as_str(),
                                        ),
                                        mode: state.import_mode,
                                    };
                                    state.import_passphrase = Zeroizing::new(String::new());
                                }
                            }
                        });
                    });

                ui.add_space(16.0);
                ui.separator();
                ui.add_space(10.0);

                // --- Section 3: ~/.ssh/config Importer ---
                ui.label(
                    RichText::new("Import from ~/.ssh/config")
                        .size(15.0)
                        .strong()
                        .color(pal.accent_teal),
                );
                ui.label(
                    RichText::new(
                        "Parses Host blocks, Include directives, HostName, Port, User, IdentityFile, \
                         ProxyJump, and Local/Remote/Dynamic port forwards.",
                    )
                    .size(12.0)
                    .color(pal.text_muted),
                );
                ui.add_space(6.0);
                egui::Frame::new()
                    .fill(pal.bg_elevated)
                    .stroke(Stroke::new(1.0, pal.border_subtle))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let path_w = (ui.available_width() - 90.0).max(160.0);
                            ui.add(text_input(&mut state.ssh_config_path, "~/.ssh/config").desired_width(path_w));
                            if ui.button("Browse…").clicked()
                                && let Some(path) = rfd::FileDialog::new().pick_file()
                            {
                                state.ssh_config_path = path.display().to_string();
                                state.ssh_preview = None;
                            }
                        });
                        ui.add_space(6.0);
                        ui.checkbox(
                            &mut state.ssh_import_keys,
                            "Import referenced IdentityFile private keys into encrypted vault",
                        );
                        ui.checkbox(
                            &mut state.ssh_skip_duplicates,
                            "Skip hosts already present in vault",
                        );
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Target Group:").size(12.0).color(pal.text_muted));
                            ui.add(
                                egui::TextEdit::singleline(&mut state.ssh_target_group)
                                    .desired_width(260.0),
                            );
                        });
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if ui.button("Preview Hosts").clicked() {
                                let p = PathBuf::from(state.ssh_config_path.trim());
                                match parse_ssh_config_file(&p) {
                                    Ok((hosts, warnings)) => {
                                        let count = hosts.len();
                                        state.ssh_preview = Some(hosts);
                                        let msg = if warnings.is_empty() {
                                            format!("Found {count} host(s) ready to import.")
                                        } else {
                                            format!(
                                                "Found {count} host(s) ({} warning(s)).",
                                                warnings.len()
                                            )
                                        };
                                        state.status = Some((msg, false));
                                    }
                                    Err(e) => {
                                        state.ssh_preview = None;
                                        state.status =
                                            Some((format!("Failed to read SSH config: {e}"), true));
                                    }
                                }
                            }
                            if ui.add(primary_button("Import SSH Config")).clicked() {
                                let path = PathBuf::from(state.ssh_config_path.trim());
                                let target_group = state.ssh_target_group.trim();
                                action = TransferAction::ImportSshConfig {
                                    config_path: path,
                                    options: SshConfigImportOptions {
                                        import_private_keys: state.ssh_import_keys,
                                        skip_duplicates: state.ssh_skip_duplicates,
                                        target_group_name: if target_group.is_empty() {
                                            None
                                        } else {
                                            Some(target_group.to_owned())
                                        },
                                    },
                                };
                            }
                        });

                        if let Some(preview) = &state.ssh_preview {
                            ui.add_space(8.0);
                            if preview.is_empty() {
                                ui.label(
                                    RichText::new("No concrete Host entries found in this file.")
                                        .color(pal.text_muted),
                                );
                            } else {
                                for h in preview.iter().take(12) {
                                    ui.label(
                                        RichText::new(format!(
                                            "• {}  ({}@{}:{}){}{}",
                                            h.alias,
                                            h.username,
                                            h.hostname,
                                            h.port,
                                            if h.identity_files.is_empty() {
                                                ""
                                            } else {
                                                " [key]"
                                            },
                                            if h.port_forwards.is_empty() {
                                                String::new()
                                            } else {
                                                format!(" [{} fwd]", h.port_forwards.len())
                                            }
                                        ))
                                        .monospace()
                                        .size(11.5)
                                        .color(pal.text_primary),
                                    );
                                }
                                if preview.len() > 12 {
                                    ui.label(
                                        RichText::new(format!(
                                            "… and {} more",
                                            preview.len() - 12
                                        ))
                                        .size(11.0)
                                        .color(pal.text_muted),
                                    );
                                }
                            }
                        }
                    });

                if let Some((msg, is_err)) = &state.status {
                    ui.add_space(12.0);
                    ui.label(RichText::new(msg).color(if *is_err {
                        pal.status_danger
                    } else {
                        pal.status_ok
                    }));
                }
            });
        });

    state.open = open;
    if !state.open {
        state.clear_secrets();
    }
    action
}

use chrono::Utc;
use eframe::egui::{self, CornerRadius, Margin, RichText, Stroke, Vec2};
use termessia_core::{
    GroupEntry, HostAuth, HostEntry, IdentityEntry, IdentityKind, RecordMeta, SecretString,
    VaultData, VaultRecord, generate_ed25519_keypair,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::icons::{Icon, icon_button, icon_label_button, paint_icon};
use crate::theme::{
    NativeWindowSpec, field_label, filter_chip, hairline, palette, password_input, primary_button,
    segmented_control, show_native_modal_window, text_input,
};

/// Sidebar filter & selection state.
#[derive(Debug, Default)]
pub struct HostSidebarState {
    pub search_query: String,
    pub selected_group: Option<Uuid>,
    pub new_group_name: String,
    pub show_new_group_input: bool,
}

/// Actions emitted by the Host Management sidebar.
pub enum SidebarAction {
    None,
    ConnectHost(Uuid),
    AddHost,
    EditHost(Uuid),
    DeleteHost(Uuid),
    CreateGroup(String),
    DeleteGroup(Uuid),
    OpenIdentities,
    OpenTransfer,
    OpenVaultSettings,
    SyncNow,
    LockVault,
}

pub fn show_host_sidebar(
    ui: &mut egui::Ui,
    state: &mut HostSidebarState,
    data: &VaultData,
    has_sync_folder: bool,
    sync_status_short: &str,
) -> SidebarAction {
    let pal = palette();
    let mut action = SidebarAction::None;

    egui::Frame::new()
        .fill(pal.bg_sidebar)
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            // Fill the full sidebar height so the footer always docks cleanly at the bottom.
            ui.set_min_height(ui.available_height());

            // Header
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Hosts")
                        .size(15.0)
                        .strong()
                        .color(pal.text_primary),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add(primary_button("+ Host").min_size(Vec2::new(66.0, 28.0)))
                        .clicked()
                    {
                        action = SidebarAction::AddHost;
                    }
                    if icon_label_button(ui, Icon::Key, "Keys", false, 64.0)
                        .on_hover_text("Manage SSH Identities")
                        .clicked()
                    {
                        action = SidebarAction::OpenIdentities;
                    }
                });
            });

            ui.add_space(4.0);
            // Modern sunken search input with embedded vector magnifier icon
            egui::Frame::new()
                .fill(pal.bg_input)
                .stroke(Stroke::new(1.0, pal.border_subtle))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(9, 6))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let (icon_r, _) =
                            ui.allocate_exact_size(Vec2::splat(14.0), egui::Sense::hover());
                        paint_icon(ui.painter(), icon_r, Icon::Search, pal.text_muted);
                        ui.add(
                            egui::TextEdit::singleline(&mut state.search_query)
                                .frame(egui::Frame::NONE)
                                .desired_width(ui.available_width())
                                .hint_text(
                                    RichText::new("Search hosts, tags…").color(pal.text_muted),
                                ),
                        );
                    });
                });

            ui.add_space(6.0);
            // Groups row
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("GROUPS")
                        .size(10.5)
                        .strong()
                        .color(pal.text_muted),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if icon_button(ui, Icon::Plus, 22.0, state.show_new_group_input, "Add Group")
                        .clicked()
                    {
                        state.show_new_group_input = !state.show_new_group_input;
                    }
                });
            });

            if state.show_new_group_input {
                ui.horizontal(|ui| {
                    let w = (ui.available_width() - 56.0).max(80.0);
                    ui.add(text_input(&mut state.new_group_name, "Group name").desired_width(w));
                    if ui.button("Add").clicked() {
                        let name = state.new_group_name.trim().to_owned();
                        if !name.is_empty() {
                            action = SidebarAction::CreateGroup(name);
                            state.new_group_name.clear();
                            state.show_new_group_input = false;
                        }
                    }
                });
            }

            let mut groups: Vec<&GroupEntry> = data.active_groups().collect();
            groups.sort_by_key(|a| a.name.to_lowercase());

            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(6.0, 5.0);
                let all_selected = state.selected_group.is_none();
                if filter_chip(ui, all_selected, "All").clicked() {
                    state.selected_group = None;
                }
                for group in &groups {
                    let selected = state.selected_group == Some(group.id());
                    let resp = filter_chip(ui, selected, &group.name);
                    if resp.clicked() {
                        state.selected_group = Some(group.id());
                    }
                    resp.context_menu(|ui| {
                        if ui.button("Delete Group").clicked() {
                            action = SidebarAction::DeleteGroup(group.id());
                            if state.selected_group == Some(group.id()) {
                                state.selected_group = None;
                            }
                            ui.close();
                        }
                    });
                }
            });

            ui.add_space(4.0);
            hairline(ui);

            // Filtered hosts list (reserves exact room for the 2-row bottom footer)
            let query = state.search_query.trim().to_lowercase();
            let mut hosts: Vec<&HostEntry> = data
                .active_hosts()
                .filter(|h| {
                    if let Some(gid) = state.selected_group
                        && h.group_id != Some(gid)
                    {
                        return false;
                    }
                    if query.is_empty() {
                        return true;
                    }
                    h.name.to_lowercase().contains(&query)
                        || h.hostname.to_lowercase().contains(&query)
                        || h.username.to_lowercase().contains(&query)
                        || h.tags.iter().any(|t| t.to_lowercase().contains(&query))
                })
                .collect();
            hosts.sort_by_key(|a| a.name.to_lowercase());

            let footer_reserve = 82.0;
            let list_height = (ui.available_height() - footer_reserve).max(60.0);

            egui::ScrollArea::vertical()
                .id_salt("hosts_list_scroll")
                .min_scrolled_height(list_height)
                .max_height(list_height)
                .show(ui, |ui| {
                    if hosts.is_empty() {
                        ui.add_space(16.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(if data.active_hosts().next().is_none() {
                                    "No saved hosts yet.\nClick '+ Host' to add a server or 'Import' to load ~/.ssh/config."
                                } else {
                                    "No hosts match your filter."
                                })
                                .size(12.0)
                                .color(pal.text_muted),
                            )
                            .wrap(),
                        );
                    } else {
                        let card_inner_w = (ui.available_width() - 20.0).max(140.0);
                        for host in hosts {
                            ui.push_id(host.id(), |ui| {
                                egui::Frame::new()
                                    .fill(pal.bg_surface)
                                    .stroke(Stroke::new(1.0, pal.border_hairline))
                                    .corner_radius(CornerRadius::same(8))
                                    .inner_margin(Margin::same(10))
                                    .show(ui, |ui| {
                                        ui.set_width(card_inner_w);
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                RichText::new(&host.name)
                                                    .size(13.5)
                                                    .strong()
                                                    .color(pal.text_primary),
                                            );
                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    if ui
                                                        .add(
                                                            primary_button("Connect")
                                                                .min_size(Vec2::new(62.0, 24.0)),
                                                        )
                                                        .on_hover_text("Open SSH session in new tab")
                                                        .clicked()
                                                    {
                                                        action =
                                                            SidebarAction::ConnectHost(host.id());
                                                    }
                                                },
                                            );
                                        });
                                        ui.label(
                                            RichText::new(format!(
                                                "{}@{}:{}",
                                                host.username, host.hostname, host.port
                                            ))
                                            .monospace()
                                            .size(11.5)
                                            .color(pal.text_muted),
                                        );

                                        ui.horizontal(|ui| {
                                            let auth_badge = match &host.auth {
                                                HostAuth::Password { .. } => "Password",
                                                HostAuth::Identity { identity_id } => data
                                                    .identities
                                                    .get(identity_id)
                                                    .filter(|i| !i.is_deleted())
                                                    .map(|i| i.name.as_str())
                                                    .unwrap_or("Identity"),
                                                HostAuth::Agent => "SSH Agent",
                                                HostAuth::Interactive => "Ask on Connect",
                                            };
                                            ui.label(
                                                RichText::new(auth_badge)
                                                    .size(11.0)
                                                    .color(pal.accent_teal),
                                            );
                                            if let Some(jump_id) = host.jump_host_id
                                                && let Some(jh) = data
                                                    .hosts
                                                    .get(&jump_id)
                                                    .filter(|h| !h.is_deleted())
                                            {
                                                ui.label(
                                                    RichText::new(format!("via {}", jh.name))
                                                        .size(10.5)
                                                        .color(pal.text_muted),
                                                );
                                            }
                                            for tag in host.tags.iter().take(2) {
                                                ui.label(
                                                    RichText::new(format!("#{tag}"))
                                                        .size(10.5)
                                                        .color(pal.text_muted),
                                                );
                                            }
                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    if ui
                                                        .add(
                                                            egui::Button::new(
                                                                RichText::new("Del")
                                                                    .size(11.0)
                                                                    .color(pal.status_danger),
                                                            )
                                                            .frame(false),
                                                        )
                                                        .clicked()
                                                    {
                                                        action =
                                                            SidebarAction::DeleteHost(host.id());
                                                    }
                                                    if ui
                                                        .add(
                                                            egui::Button::new(
                                                                RichText::new("Edit")
                                                                    .size(11.0)
                                                                    .color(pal.text_muted),
                                                            )
                                                            .frame(false),
                                                        )
                                                        .clicked()
                                                    {
                                                        action =
                                                            SidebarAction::EditHost(host.id());
                                                    }
                                                },
                                            );
                                        });
                                    });
                                ui.add_space(6.0);
                            });
                        }
                    }
                });

            // Clean docked 2-row footer with crisp vector icons
            ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                let btn_w = ((ui.available_width() - 12.0) / 3.0).max(64.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if icon_label_button(ui, Icon::Import, "Import", false, btn_w)
                        .on_hover_text("Encrypted Export/Import & ~/.ssh/config")
                        .clicked()
                    {
                        action = SidebarAction::OpenTransfer;
                    }
                    if icon_label_button(ui, Icon::Vault, "Vault", false, btn_w)
                        .on_hover_text("Vault & Folder Sync Settings")
                        .clicked()
                    {
                        action = SidebarAction::OpenVaultSettings;
                    }
                    if icon_label_button(ui, Icon::Lock, "Lock", false, btn_w)
                        .on_hover_text("Zeroize keys in memory and lock vault")
                        .clicked()
                    {
                        action = SidebarAction::LockVault;
                    }
                });

                ui.add_space(2.0);
                ui.horizontal(|ui| {
                    let dot_color = if has_sync_folder {
                        pal.status_ok
                    } else {
                        pal.text_muted
                    };
                    let (dot_rect, _) =
                        ui.allocate_exact_size(Vec2::splat(8.0), egui::Sense::hover());
                    ui.painter().circle_filled(dot_rect.center(), 3.2, dot_color);
                    ui.label(
                        RichText::new(sync_status_short)
                            .size(11.5)
                            .color(if has_sync_folder {
                                pal.accent_teal
                            } else {
                                pal.text_muted
                            }),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if icon_button(
                            ui,
                            Icon::Sync,
                            24.0,
                            false,
                            "Check & merge folder changes now",
                        )
                        .clicked()
                        {
                            action = SidebarAction::SyncNow;
                        }
                    });
                });

                hairline(ui);
            });
        });

    action
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostAuthEditorMode {
    Password,
    Identity,
    Agent,
    Interactive,
}

/// Modal state for creating or editing a `HostEntry`.
pub struct HostEditorModal {
    pub open: bool,
    pub editing_id: Option<Uuid>,
    pub name: String,
    pub hostname: String,
    pub port: String,
    pub username: String,
    pub group_id: Option<Uuid>,
    pub jump_host_id: Option<Uuid>,
    pub tags_csv: String,
    pub startup_command: String,
    pub color_tag: Option<String>,
    pub pinned: bool,
    pub notes: String,
    pub auth_mode: HostAuthEditorMode,
    pub password: Zeroizing<String>,
    pub identity_id: Option<Uuid>,
    pub error: Option<String>,
}

impl Default for HostEditorModal {
    fn default() -> Self {
        Self {
            open: false,
            editing_id: None,
            name: String::new(),
            hostname: String::new(),
            port: "22".into(),
            username: String::new(),
            group_id: None,
            jump_host_id: None,
            tags_csv: String::new(),
            startup_command: String::new(),
            color_tag: None,
            pinned: false,
            notes: String::new(),
            auth_mode: HostAuthEditorMode::Password,
            password: Zeroizing::new(String::new()),
            identity_id: None,
            error: None,
        }
    }
}

impl HostEditorModal {
    pub fn open_new(&mut self, default_group: Option<Uuid>) {
        *self = Self {
            open: true,
            group_id: default_group,
            ..Self::default()
        };
    }

    pub fn open_edit(&mut self, host: &HostEntry) {
        let (auth_mode, password, identity_id) = match &host.auth {
            HostAuth::Password { password } => (
                HostAuthEditorMode::Password,
                Zeroizing::new(password.expose_secret().to_owned()),
                None,
            ),
            HostAuth::Identity { identity_id } => (
                HostAuthEditorMode::Identity,
                Zeroizing::new(String::new()),
                Some(*identity_id),
            ),
            HostAuth::Agent => (
                HostAuthEditorMode::Agent,
                Zeroizing::new(String::new()),
                None,
            ),
            HostAuth::Interactive => (
                HostAuthEditorMode::Interactive,
                Zeroizing::new(String::new()),
                None,
            ),
        };

        *self = Self {
            open: true,
            editing_id: Some(host.id()),
            name: host.name.clone(),
            hostname: host.hostname.clone(),
            port: host.port.to_string(),
            username: host.username.clone(),
            group_id: host.group_id,
            jump_host_id: host.jump_host_id,
            tags_csv: host.tags.join(", "),
            startup_command: host.startup_command.clone().unwrap_or_default(),
            color_tag: host.color_tag.clone(),
            pinned: host.pinned,
            notes: host.notes.clone(),
            auth_mode,
            password,
            identity_id,
            error: None,
        };
    }

    pub fn clear_secrets(&mut self) {
        self.password = Zeroizing::new(String::new());
    }
}

/// Renders the Add / Edit Host modal. Returns `Some(HostEntry)` when user saves.
pub fn show_host_editor_modal(
    ctx: &egui::Context,
    modal: &mut HostEditorModal,
    data: &VaultData,
) -> Option<HostEntry> {
    if !modal.open {
        return None;
    }

    let pal = palette();
    let mut saved: Option<HostEntry> = None;
    let mut open = modal.open;
    let mut close_now = false;
    let title = if modal.editing_id.is_some() {
        "Edit Host"
    } else {
        "Add Host"
    };

    let mut groups: Vec<&GroupEntry> = data.active_groups().collect();
    groups.sort_by_key(|a| a.name.to_lowercase());

    let mut identities: Vec<&IdentityEntry> = data.active_identities().collect();
    identities.sort_by_key(|a| a.name.to_lowercase());

    let mut jump_candidates: Vec<&HostEntry> = data
        .active_hosts()
        .filter(|h| Some(h.id()) != modal.editing_id)
        .collect();
    jump_candidates.sort_by_key(|a| a.name.to_lowercase());

    show_native_modal_window(
        ctx,
        NativeWindowSpec {
            id: "termessia_host_editor",
            title,
            inner_size: [510.0, 680.0],
            min_size: [460.0, 500.0],
            resizable: true,
        },
        &mut open,
        |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
            let full_w = ui.available_width().max(360.0);
            ui.set_width(full_w);

            field_label(ui, "Display Name");
            ui.add(text_input(&mut modal.name, "e.g. Production Web 01").desired_width(full_w));

            let port_w = 88.0;
            let gap = 10.0;
            let host_w = full_w - port_w - gap;
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                ui.vertical(|ui| {
                    field_label(ui, "Hostname / IP");
                    ui.add(
                        text_input(&mut modal.hostname, "10.0.0.15 or web01.example.com")
                            .desired_width(host_w),
                    );
                });
                ui.vertical(|ui| {
                    field_label(ui, "Port");
                    ui.add(text_input(&mut modal.port, "22").desired_width(port_w));
                });
            });

            field_label(ui, "Username");
            ui.add(text_input(&mut modal.username, "ubuntu / root / deploy").desired_width(full_w));

            ui.horizontal(|ui| {
                ui.label(RichText::new("Group:").size(12.0).color(pal.text_muted));
                let current_group_label = modal
                    .group_id
                    .and_then(|gid| data.groups.get(&gid))
                    .filter(|g| !g.is_deleted())
                    .map(|g| g.name.as_str())
                    .unwrap_or("None");

                egui::ComboBox::from_id_salt("host_group_combo")
                    .selected_text(current_group_label)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut modal.group_id, None, "None");
                        for g in &groups {
                            ui.selectable_value(&mut modal.group_id, Some(g.id()), &g.name);
                        }
                    });
            });

            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Jump Host (ProxyJump):")
                        .size(12.0)
                        .color(pal.text_muted),
                );
                let current_jump_label = modal
                    .jump_host_id
                    .and_then(|jid| data.hosts.get(&jid))
                    .filter(|h| !h.is_deleted())
                    .map(|h| h.name.as_str())
                    .unwrap_or("None (Direct)");

                egui::ComboBox::from_id_salt("host_jump_combo")
                    .selected_text(current_jump_label)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut modal.jump_host_id, None, "None (Direct)");
                        for jh in &jump_candidates {
                            ui.selectable_value(
                                &mut modal.jump_host_id,
                                Some(jh.id()),
                                format!("{} ({}@{})", jh.name, jh.username, jh.hostname),
                            );
                        }
                    });
            });

            field_label(ui, "Tags (comma separated)");
            ui.add(text_input(&mut modal.tags_csv, "prod, eu-west, nginx").desired_width(full_w));

            ui.horizontal(|ui| {
                ui.label(RichText::new("Environment / Color:").size(12.0).color(pal.text_muted));
                let tag_label = match modal.color_tag.as_deref() {
                    Some("prod") => "Production (Coral)",
                    Some("staging") => "Staging (Amber)",
                    Some("dev") => "Development (Teal)",
                    Some("infra") => "Infrastructure (Indigo)",
                    Some("personal") => "Personal (Plum)",
                    _ => "Default",
                };
                egui::ComboBox::from_id_salt("host_color_tag_combo")
                    .selected_text(tag_label)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut modal.color_tag, None, "Default");
                        ui.selectable_value(
                            &mut modal.color_tag,
                            Some("prod".into()),
                            "Production (Coral)",
                        );
                        ui.selectable_value(
                            &mut modal.color_tag,
                            Some("staging".into()),
                            "Staging (Amber)",
                        );
                        ui.selectable_value(
                            &mut modal.color_tag,
                            Some("dev".into()),
                            "Development (Teal)",
                        );
                        ui.selectable_value(
                            &mut modal.color_tag,
                            Some("infra".into()),
                            "Infrastructure (Indigo)",
                        );
                        ui.selectable_value(
                            &mut modal.color_tag,
                            Some("personal".into()),
                            "Personal (Plum)",
                        );
                    });
                ui.add_space(10.0);
                ui.checkbox(&mut modal.pinned, "Pin to top");
            });

            field_label(ui, "Startup Command (optional — runs automatically on connect)");
            ui.add(
                text_input(&mut modal.startup_command, "e.g. tmux attach || tmux new")
                    .font(egui::TextStyle::Monospace)
                    .desired_width(full_w),
            );

            field_label(ui, "Authentication");
            segmented_control(
                ui,
                &mut modal.auth_mode,
                &[
                    (HostAuthEditorMode::Password, "Password"),
                    (HostAuthEditorMode::Identity, "Identity"),
                    (HostAuthEditorMode::Agent, "SSH Agent"),
                    (HostAuthEditorMode::Interactive, "Ask"),
                ],
            );

            match modal.auth_mode {
                HostAuthEditorMode::Password => {
                    ui.add(
                        password_input(&mut modal.password, "Stored encrypted inside vault.termessia")
                            .desired_width(full_w),
                    );
                }
                HostAuthEditorMode::Identity => {
                    if identities.is_empty() {
                        ui.add(
                            egui::Label::new(
                                RichText::new(
                                    "No saved identities yet. Open 'Keychain' to add or generate an SSH key.",
                                )
                                .size(12.0)
                                .color(pal.status_danger),
                            )
                            .wrap(),
                        );
                    } else {
                        let sel_label = modal
                            .identity_id
                            .and_then(|id| data.identities.get(&id))
                            .filter(|i| !i.is_deleted())
                            .map(|i| i.name.as_str())
                            .unwrap_or("Select an identity…");
                        egui::ComboBox::from_id_salt("host_identity_combo")
                            .width(full_w)
                            .selected_text(sel_label)
                            .show_ui(ui, |ui| {
                                for ident in &identities {
                                    ui.selectable_value(
                                        &mut modal.identity_id,
                                        Some(ident.id()),
                                        &ident.name,
                                    );
                                }
                            });
                    }
                }
                HostAuthEditorMode::Agent => {
                    ui.add(
                        egui::Label::new(
                            RichText::new(
                                "Authenticates using keys loaded in your OS SSH Agent (SSH_AUTH_SOCK on macOS/Linux, Pageant on Windows).",
                            )
                            .size(11.5)
                            .color(pal.text_muted),
                        )
                        .wrap(),
                    );
                }
                HostAuthEditorMode::Interactive => {
                    ui.add(
                        egui::Label::new(
                            RichText::new(
                                "You will enter credentials in a quick-connect form when connecting.",
                            )
                            .size(11.5)
                            .color(pal.text_muted),
                        )
                        .wrap(),
                    );
                }
            }

            field_label(ui, "Notes");
            ui.add(
                egui::TextEdit::multiline(&mut modal.notes)
                    .margin(Margin::symmetric(10, 7))
                    .desired_width(full_w)
                    .desired_rows(2),
            );

            if let Some(err) = &modal.error {
                ui.label(RichText::new(err).color(pal.status_danger));
            }

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui
                    .add(primary_button("Save Host").min_size(Vec2::new(115.0, 32.0)))
                    .clicked()
                {
                    let name = modal.name.trim();
                    let hostname = modal.hostname.trim();
                    let username = modal.username.trim();
                    let port: Result<u16, _> = modal.port.trim().parse();

                    if name.is_empty() || hostname.is_empty() || username.is_empty() {
                        modal.error = Some("Name, hostname, and username are required.".into());
                    } else if !matches!(port, Ok(p) if p > 0) {
                        modal.error = Some("Port must be between 1 and 65535.".into());
                    } else {
                        let auth_res = match modal.auth_mode {
                            HostAuthEditorMode::Password => {
                                if modal.password.is_empty() {
                                    Err("Password is required (or choose 'Ask on Connect').")
                                } else {
                                    Ok(HostAuth::Password {
                                        password: SecretString::new(modal.password.as_str()),
                                    })
                                }
                            }
                            HostAuthEditorMode::Identity => match modal.identity_id {
                                Some(id) => Ok(HostAuth::Identity { identity_id: id }),
                                None => Err("Please select a saved identity."),
                            },
                            HostAuthEditorMode::Agent => Ok(HostAuth::Agent),
                            HostAuthEditorMode::Interactive => Ok(HostAuth::Interactive),
                        };

                        match auth_res {
                            Ok(auth) => {
                                let now = Utc::now();
                                let existing =
                                    modal.editing_id.and_then(|id| data.hosts.get(&id));
                                let meta = if let Some(prev) = existing {
                                    let mut m = prev.meta.clone();
                                    m.restore(now);
                                    m
                                } else {
                                    RecordMeta::new_at(now)
                                };
                                let tags: Vec<String> = modal
                                    .tags_csv
                                    .split(',')
                                    .map(|s| s.trim().to_owned())
                                    .filter(|s| !s.is_empty())
                                    .collect();

                                let startup_command = {
                                    let s = modal.startup_command.trim();
                                    if s.is_empty() {
                                        None
                                    } else {
                                        Some(s.to_owned())
                                    }
                                };

                                saved = Some(HostEntry {
                                    meta,
                                    name: name.to_owned(),
                                    hostname: hostname.to_owned(),
                                    port: port.unwrap(),
                                    username: username.to_owned(),
                                    auth,
                                    group_id: modal.group_id,
                                    tags,
                                    jump_host_id: modal.jump_host_id,
                                    port_forwards: existing
                                        .map(|h| h.port_forwards.clone())
                                        .unwrap_or_default(),
                                    notes: modal.notes.clone(),
                                    startup_command,
                                    color_tag: modal.color_tag.clone(),
                                    pinned: modal.pinned,
                                });
                                close_now = true;
                            }
                            Err(msg) => modal.error = Some(msg.into()),
                        }
                    }
                }
                if ui.button("Cancel").clicked() {
                    close_now = true;
                }
            });
            });
        },
    );

    modal.open = open && !close_now;
    if !modal.open {
        modal.clear_secrets();
    }
    saved
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityFormKind {
    PrivateKey,
    GenerateEd25519,
    Password,
}

/// Modal state for managing reusable encrypted SSH identities (keys & passwords).
pub struct IdentitiesModal {
    pub open: bool,
    pub name: String,
    pub kind: IdentityFormKind,
    pub pem: Zeroizing<String>,
    pub keygen_comment: String,
    pub passphrase: Zeroizing<String>,
    pub password: Zeroizing<String>,
    /// Newly generated `(public_key_openssh, sha256_fingerprint)` shown for copying to remote servers.
    pub generated_pubkey: Option<(String, String)>,
    pub error: Option<String>,
}

impl Default for IdentitiesModal {
    fn default() -> Self {
        Self {
            open: false,
            name: String::new(),
            kind: IdentityFormKind::PrivateKey,
            pem: Zeroizing::new(String::new()),
            keygen_comment: String::new(),
            passphrase: Zeroizing::new(String::new()),
            password: Zeroizing::new(String::new()),
            generated_pubkey: None,
            error: None,
        }
    }
}

impl IdentitiesModal {
    pub fn clear_form(&mut self) {
        self.name.clear();
        self.pem = Zeroizing::new(String::new());
        self.keygen_comment.clear();
        self.passphrase = Zeroizing::new(String::new());
        self.password = Zeroizing::new(String::new());
        self.error = None;
    }
}

pub enum IdentitiesAction {
    None,
    AddIdentity(IdentityEntry),
    DeleteIdentity(Uuid),
}

pub fn show_identities_modal(
    ctx: &egui::Context,
    modal: &mut IdentitiesModal,
    data: &VaultData,
) -> IdentitiesAction {
    if !modal.open {
        return IdentitiesAction::None;
    }

    let pal = palette();
    let mut action = IdentitiesAction::None;
    let mut open = modal.open;

    show_native_modal_window(
        ctx,
        NativeWindowSpec {
            id: "termessia_identities",
            title: "SSH Identities (Encrypted in Vault) — Termessia",
            inner_size: [580.0, 560.0],
            min_size: [480.0, 420.0],
            resizable: true,
        },
        &mut open,
        |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                let full_w = ui.available_width();
                let mut identities: Vec<&IdentityEntry> = data.active_identities().collect();
                identities.sort_by_key(|a| a.name.to_lowercase());

                ui.label(
                    RichText::new(format!("Saved Identities ({})", identities.len()))
                        .size(14.0)
                        .strong()
                        .color(pal.accent_teal),
                );

                if identities.is_empty() {
                    ui.label(
                        RichText::new("No saved SSH keys or shared credentials yet.")
                            .size(12.0)
                            .color(pal.text_muted),
                    );
                } else {
                    for ident in identities {
                        egui::Frame::new()
                            .fill(pal.bg_elevated)
                            .stroke(Stroke::new(1.0, pal.border_subtle))
                            .corner_radius(CornerRadius::same(6))
                            .inner_margin(Margin::symmetric(10, 7))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(&ident.name).strong());
                                    let kind_str = match &ident.kind {
                                        IdentityKind::PrivateKey { passphrase, .. } => {
                                            if passphrase.is_some() {
                                                "Private Key (encrypted)"
                                            } else {
                                                "Private Key"
                                            }
                                        }
                                        IdentityKind::Password { .. } => "Password",
                                    };
                                    ui.label(
                                        RichText::new(kind_str).size(11.5).color(pal.accent_teal),
                                    );
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui
                                                .small_button("Delete")
                                                .on_hover_text("Soft-delete identity")
                                                .clicked()
                                            {
                                                action =
                                                    IdentitiesAction::DeleteIdentity(ident.id());
                                            }
                                        },
                                    );
                                });
                                if let Some(fp) = &ident.fingerprint {
                                    ui.label(
                                        RichText::new(fp)
                                            .monospace()
                                            .size(10.5)
                                            .color(pal.text_muted),
                                    );
                                }
                            });
                    }
                }

                if let Some((pub_key, fp)) = modal.generated_pubkey.clone() {
                    ui.add_space(6.0);
                    egui::Frame::new()
                        .fill(pal.bg_elevated)
                        .stroke(Stroke::new(1.0, pal.accent_teal))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new("Ed25519 Keypair Generated & Saved to Vault!")
                                    .strong()
                                    .color(pal.status_ok),
                            );
                            ui.label(
                                RichText::new(format!("Fingerprint: {fp}"))
                                    .monospace()
                                    .size(11.0)
                                    .color(pal.text_muted),
                            );
                            ui.add_space(4.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&pub_key)
                                        .monospace()
                                        .size(11.0)
                                        .color(pal.accent_teal),
                                )
                                .wrap(),
                            );
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                if ui.add(primary_button("Copy Public Key")).clicked() {
                                    ui.ctx().copy_text(pub_key);
                                }
                                if ui.button("Dismiss").clicked() {
                                    modal.generated_pubkey = None;
                                }
                            });
                        });
                }

                ui.separator();

                ui.label(
                    RichText::new("Add or Generate Identity")
                        .size(14.0)
                        .strong()
                        .color(pal.text_primary),
                );

                field_label(ui, "Label");
                ui.add(text_input(&mut modal.name, "e.g. Ops Ed25519 Key").desired_width(full_w));

                segmented_control(
                    ui,
                    &mut modal.kind,
                    &[
                        (IdentityFormKind::PrivateKey, "Import Private Key"),
                        (IdentityFormKind::GenerateEd25519, "Generate Ed25519"),
                        (IdentityFormKind::Password, "Shared Password"),
                    ],
                );

                match modal.kind {
                    IdentityFormKind::PrivateKey => {
                        ui.horizontal(|ui| {
                            field_label(ui, "Private Key PEM");
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui
                                        .small_button("Import Key File…")
                                        .on_hover_text(
                                            "Read a local private key file into the encrypted vault",
                                        )
                                        .clicked()
                                        && let Some(path) = rfd::FileDialog::new().pick_file()
                                    {
                                        match std::fs::read_to_string(&path) {
                                            Ok(content) => {
                                                modal.pem = Zeroizing::new(content);
                                                if modal.name.trim().is_empty()
                                                    && let Some(fname) =
                                                        path.file_name().and_then(|n| n.to_str())
                                                {
                                                    modal.name = fname.to_owned();
                                                }
                                                modal.error = None;
                                            }
                                            Err(e) => {
                                                modal.error =
                                                    Some(format!("Failed to read key file: {e}"));
                                            }
                                        }
                                    }
                                },
                            );
                        });
                        ui.add(
                            egui::TextEdit::multiline(&mut *modal.pem)
                                .margin(Margin::symmetric(10, 7))
                                .desired_width(full_w)
                                .desired_rows(5)
                                .font(egui::TextStyle::Monospace)
                                .hint_text("-----BEGIN OPENSSH PRIVATE KEY-----"),
                        );
                        field_label(ui, "Key Passphrase (optional)");
                        ui.add(
                            password_input(&mut modal.passphrase, "Leave blank if unencrypted")
                                .desired_width(full_w),
                        );
                    }
                    IdentityFormKind::GenerateEd25519 => {
                        ui.add(
                            egui::Label::new(
                                RichText::new(
                                    "Generates a fresh Ed25519 keypair in pure Rust and stores the private key encrypted inside vault.termessia.",
                                )
                                .size(11.5)
                                .color(pal.text_muted),
                            )
                            .wrap(),
                        );
                        field_label(ui, "Key Comment (optional)");
                        ui.add(
                            text_input(&mut modal.keygen_comment, "e.g. user@workstation")
                                .desired_width(full_w),
                        );
                        field_label(ui, "Key Passphrase (optional)");
                        ui.add(
                            password_input(
                                &mut modal.passphrase,
                                "Optional extra passphrase on private key",
                            )
                            .desired_width(full_w),
                        );
                    }
                    IdentityFormKind::Password => {
                        field_label(ui, "Password");
                        ui.add(
                            password_input(&mut modal.password, "Shared SSH password")
                                .desired_width(full_w),
                        );
                    }
                }

                if let Some(err) = &modal.error {
                    ui.label(RichText::new(err).color(pal.status_danger));
                }

                ui.add_space(4.0);
                let save_label = match modal.kind {
                    IdentityFormKind::GenerateEd25519 => "Generate & Save Ed25519 Key",
                    _ => "Save Identity to Vault",
                };
                if ui
                    .add(primary_button(save_label).min_size(Vec2::new(205.0, 32.0)))
                    .clicked()
                {
                    let label = modal.name.trim();
                    if label.is_empty() {
                        modal.error = Some("Label is required.".into());
                    } else {
                        match modal.kind {
                            IdentityFormKind::PrivateKey => {
                                if modal.pem.trim().is_empty() {
                                    modal.error =
                                        Some("Private key PEM content is required.".into());
                                } else {
                                    let pp = if modal.passphrase.is_empty() {
                                        None
                                    } else {
                                        Some(SecretString::new(modal.passphrase.as_str()))
                                    };
                                    action = IdentitiesAction::AddIdentity(
                                        IdentityEntry::new_private_key(
                                            label,
                                            SecretString::new(modal.pem.as_str()),
                                            pp,
                                            None,
                                        ),
                                    );
                                    modal.clear_form();
                                }
                            }
                            IdentityFormKind::GenerateEd25519 => {
                                let pp = if modal.passphrase.is_empty() {
                                    None
                                } else {
                                    Some(SecretString::new(modal.passphrase.as_str()))
                                };
                                let comment = if modal.keygen_comment.trim().is_empty() {
                                    label
                                } else {
                                    modal.keygen_comment.trim()
                                };
                                match generate_ed25519_keypair(comment, pp.as_ref()) {
                                    Ok(kp) => {
                                        modal.generated_pubkey = Some((
                                            kp.public_key_openssh,
                                            kp.sha256_fingerprint.clone(),
                                        ));
                                        action = IdentitiesAction::AddIdentity(
                                            IdentityEntry::new_private_key(
                                                label,
                                                kp.private_key_pem,
                                                pp,
                                                Some(kp.sha256_fingerprint),
                                            ),
                                        );
                                        modal.clear_form();
                                    }
                                    Err(e) => {
                                        modal.error = Some(e.to_string());
                                    }
                                }
                            }
                            IdentityFormKind::Password => {
                                if modal.password.is_empty() {
                                    modal.error = Some("Password is required.".into());
                                } else {
                                    action = IdentitiesAction::AddIdentity(
                                        IdentityEntry::new_password(
                                            label,
                                            SecretString::new(modal.password.as_str()),
                                        ),
                                    );
                                    modal.clear_form();
                                }
                            }
                        }
                    }
                }
            });
        });

    modal.open = open;
    if !modal.open {
        modal.clear_form();
        modal.generated_pubkey = None;
    }
    action
}

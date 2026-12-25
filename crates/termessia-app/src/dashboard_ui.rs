use chrono::{DateTime, Utc};
use eframe::egui::{self, Color32, CornerRadius, Key, Margin, Pos2, Rect, RichText, Sense, Stroke, Vec2};
use termessia_core::{
    GroupEntry, HostAuth, HostEntry, IdentityEntry, IdentityKind, PortForwardKind, SecretString,
    SnippetEntry, VaultData, VaultRecord, extract_public_key_openssh, generate_ed25519_keypair,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::host_ui::{IdentitiesAction, IdentitiesModal, IdentityFormKind};
use crate::icons::{Icon, icon_button, icon_label_button, paint_icon};
use crate::theme::{
    field_label, filter_chip, hairline, is_light_theme, palette, password_input, primary_button,
    segmented_control, text_input,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DashboardSection {
    #[default]
    Hosts,
    Keychain,
    PortForwarding,
    Snippets,
    KnownHosts,
    Logs,
}

#[derive(Debug, Clone)]
pub struct ActivityLogEntry {
    pub timestamp: DateTime<Utc>,
    pub category: &'static str,
    pub target: String,
    pub message: String,
    pub is_error: bool,
}

#[derive(Debug, Clone)]
pub struct LivePortForwardView {
    pub tab_index: usize,
    pub host_label: String,
    pub rule_id: Uuid,
    pub kind_tag: &'static str,
    pub label: String,
    pub route: String,
    pub bound_port: u16,
}

/// Persistent UI state for the Vault Dashboard views.
#[derive(Debug, Default)]
pub struct DashboardState {
    pub section: DashboardSection,
    pub host_query: String,
    pub selected_group: Option<Uuid>,
    pub show_new_group_input: bool,
    pub new_group_name: String,
    pub known_host_query: String,
    pub snippet_query: String,
    pub show_snippet_form: bool,
    pub editing_snippet_id: Option<Uuid>,
    pub snippet_name: String,
    pub snippet_command: String,
    pub snippet_tags: String,
    pub snippet_error: Option<String>,
    pub log_query: String,
}

/// Actions emitted by the Dashboard nav rail and content pages.
pub enum DashboardAction {
    None,
    ConnectHost(Uuid),
    ConnectHostSftp(Uuid),
    QuickConnectAddress {
        host: String,
        port: u16,
        username: String,
    },
    NewQuickTab,
    AddHost,
    EditHost(Uuid),
    TogglePinHost(Uuid),
    DeleteHost(Uuid),
    StopLiveForward {
        tab_index: usize,
        rule_id: Uuid,
    },
    CreateGroup(String),
    DeleteGroup(Uuid),
    Identity(IdentitiesAction),
    RunSnippet {
        command: String,
        execute: bool,
    },
    SaveSnippet(SnippetEntry),
    DeleteSnippet(Uuid),
    RevokeKnownHost(Uuid),
    ClearLogs,
    OpenTransfer,
    OpenVaultSettings,
    SyncNow,
    LockVault,
}

/// Renders the clean left navigation rail (Hosts, Keychain, Port Forwarding, Snippets, Known Hosts, Logs).
pub fn show_dashboard_nav_rail(
    ui: &mut egui::Ui,
    state: &mut DashboardState,
    data: &VaultData,
    log_count: usize,
    has_sync_folder: bool,
    sync_status_short: &str,
) -> DashboardAction {
    let pal = palette();
    let mut action = DashboardAction::None;

    let host_count = data.active_hosts().count();
    let key_count = data.active_identities().count();
    let pf_count: usize = data.active_hosts().map(|h| h.port_forwards.len()).sum();
    let snippet_count = data.active_snippets().count();
    let kh_count = data
        .known_hosts
        .values()
        .filter(|k| !k.is_deleted())
        .count();

    egui::Frame::new()
        .fill(pal.bg_sidebar)
        .inner_margin(Margin::symmetric(12, 16))
        .show(ui, |ui| {
            ui.set_min_height(ui.available_height());

            let nav_items = [
                (DashboardSection::Hosts, Icon::Server, "Hosts", host_count),
                (DashboardSection::Keychain, Icon::Key, "Keychain", key_count),
                (
                    DashboardSection::PortForwarding,
                    Icon::Tunnel,
                    "Port Forwarding",
                    pf_count,
                ),
                (
                    DashboardSection::Snippets,
                    Icon::Snippets,
                    "Snippets",
                    snippet_count,
                ),
                (
                    DashboardSection::KnownHosts,
                    Icon::Shield,
                    "Known Hosts",
                    kh_count,
                ),
                (DashboardSection::Logs, Icon::History, "Logs", log_count),
            ];

            ui.spacing_mut().item_spacing.y = 3.0;
            for (sec, icon, label, count) in nav_items {
                if nav_rail_item(ui, icon, label, count, state.section == sec).clicked() {
                    state.section = sec;
                }
            }

            // Docked bottom vault & sync utility rows (soft borderless ghost items matching nav rail)
            ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                ui.spacing_mut().item_spacing.y = 3.0;

                if nav_rail_item(ui, Icon::Lock, "Lock vault", 0, false)
                    .on_hover_text("Lock vault and zeroize keys in memory")
                    .clicked()
                {
                    action = DashboardAction::LockVault;
                }
                if nav_rail_item(ui, Icon::Vault, "Vault settings", 0, false)
                    .on_hover_text("Folder sync, appearance, auto-lock & backups")
                    .clicked()
                {
                    action = DashboardAction::OpenVaultSettings;
                }
                if nav_rail_item(ui, Icon::Import, "Import & export", 0, false)
                    .on_hover_text("Encrypted archives & ~/.ssh/config")
                    .clicked()
                {
                    action = DashboardAction::OpenTransfer;
                }

                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.add_space(8.0);
                    let dot_color = if has_sync_folder {
                        pal.status_ok
                    } else {
                        pal.text_muted
                    };
                    let (dot_rect, _) =
                        ui.allocate_exact_size(Vec2::splat(8.0), egui::Sense::hover());
                    ui.painter().circle_filled(dot_rect.center(), 3.0, dot_color);
                    ui.label(
                        RichText::new(sync_status_short)
                            .size(11.5)
                            .color(pal.text_muted),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if icon_button(
                            ui,
                            Icon::Sync,
                            24.0,
                            false,
                            "Check & merge sync folder now",
                        )
                        .clicked()
                        {
                            action = DashboardAction::SyncNow;
                        }
                    });
                });

                ui.add_space(4.0);
                hairline(ui);
            });
        });

    action
}

fn nav_rail_item(
    ui: &mut egui::Ui,
    icon: Icon,
    label: &str,
    count: usize,
    active: bool,
) -> egui::Response {
    let pal = palette();
    let w = ui.available_width();
    let h = 36.0;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, h), Sense::click());
    let p = ui.painter();

    let fill = if active {
        pal.accent_teal_subtle
    } else if resp.hovered() {
        pal.bg_elevated
    } else {
        Color32::TRANSPARENT
    };
    if fill != Color32::TRANSPARENT {
        p.rect_filled(rect, CornerRadius::same(9), fill);
    }

    let fg = if active {
        pal.accent_teal
    } else if resp.hovered() {
        pal.text_primary
    } else {
        pal.text_secondary
    };

    let icon_rect = Rect::from_center_size(
        Pos2::new(rect.left() + 18.0, rect.center().y),
        Vec2::splat(15.0),
    );
    paint_icon(p, icon_rect, icon, fg);

    let font = egui::FontId::proportional(13.0);
    let galley = ui.fonts_mut(|f| f.layout_no_wrap(label.to_owned(), font, fg));
    p.galley(
        Pos2::new(rect.left() + 34.0, rect.center().y - galley.size().y * 0.5),
        galley,
        fg,
    );

    if count > 0 {
        let count_str = count.to_string();
        let cfont = egui::FontId::proportional(11.0);
        let ccolor = if active { pal.accent_teal } else { pal.text_muted };
        let cgalley = ui.fonts_mut(|f| f.layout_no_wrap(count_str, cfont, ccolor));
        p.galley(
            Pos2::new(
                rect.right() - cgalley.size().x - 10.0,
                rect.center().y - cgalley.size().y * 0.5,
            ),
            cgalley,
            ccolor,
        );
    }

    resp
}

/// Renders the main Dashboard page for the selected `DashboardSection`.
#[allow(clippy::too_many_arguments)]
pub fn show_dashboard_content(
    ui: &mut egui::Ui,
    state: &mut DashboardState,
    data: &VaultData,
    identities_form: &mut IdentitiesModal,
    logs: &[ActivityLogEntry],
    live_forwards: &[LivePortForwardView],
    has_connected_terminal: bool,
) -> DashboardAction {
    match state.section {
        DashboardSection::Hosts => show_hosts_grid_page(ui, state, data),
        DashboardSection::Keychain => show_keychain_page(ui, identities_form, data),
        DashboardSection::PortForwarding => show_port_forwarding_page(ui, data, live_forwards),
        DashboardSection::Snippets => show_snippets_page(ui, state, data, has_connected_terminal),
        DashboardSection::KnownHosts => show_known_hosts_page(ui, state, data),
        DashboardSection::Logs => show_logs_page(ui, state, logs),
    }
}

fn show_hosts_grid_page(
    ui: &mut egui::Ui,
    state: &mut DashboardState,
    data: &VaultData,
) -> DashboardAction {
    let pal = palette();
    let mut action = DashboardAction::None;

    // Filter & sort hosts
    let query = state.host_query.trim().to_lowercase();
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

    // One unified airy canvas — no nested header boxes or harsh divider bands.
    egui::ScrollArea::vertical()
        .id_salt("dashboard_hosts_grid_scroll")
        .show(ui, |ui| {
            egui::Frame::new()
                .fill(Color32::TRANSPARENT)
                .inner_margin(Margin::symmetric(28, 22))
                .show(ui, |ui| {
                    // 1. Soft elevated search & quick ssh omnibar
                    egui::Frame::new()
                        .fill(pal.bg_surface)
                        .stroke(Stroke::new(1.0, pal.border_hairline))
                        .corner_radius(CornerRadius::same(11))
                        .shadow(egui::epaint::Shadow {
                            offset: [0, 2],
                            blur: 12,
                            spread: 0,
                            color: pal.card_shadow,
                        })
                        .inner_margin(Margin::symmetric(14, 10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                let (icon_r, _) =
                                    ui.allocate_exact_size(Vec2::splat(15.0), Sense::hover());
                                paint_icon(ui.painter(), icon_r, Icon::Search, pal.text_muted);
                                ui.add_space(4.0);
                                let resp = ui.add(
                                    egui::TextEdit::singleline(&mut state.host_query)
                                        .frame(egui::Frame::NONE)
                                        .desired_width((ui.available_width() - 28.0).max(160.0))
                                        .hint_text(
                                            RichText::new(
                                                "Search hosts or type ssh user@hostname[:port]",
                                            )
                                            .color(pal.text_muted),
                                        ),
                                );
                                if !state.host_query.is_empty()
                                    && icon_button(ui, Icon::Close, 20.0, false, "Clear search")
                                        .clicked()
                                {
                                    state.host_query.clear();
                                }
                                if resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                                    if let Some((user, host, port)) =
                                        parse_quick_ssh_query(&state.host_query)
                                    {
                                        action = DashboardAction::QuickConnectAddress {
                                            host,
                                            port,
                                            username: user,
                                        };
                                        state.host_query.clear();
                                    } else if hosts.len() == 1 {
                                        action = DashboardAction::ConnectHost(hosts[0].id());
                                    }
                                }
                            });
                        });

                    ui.add_space(16.0);

                    // 2. Quiet sentence-case action strip & soft group pills
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                        if ui
                            .add(primary_button("+ New host").min_size(Vec2::new(100.0, 32.0)))
                            .clicked()
                        {
                            action = DashboardAction::AddHost;
                        }
                        if icon_label_button(ui, Icon::Terminal, "Quick terminal", false, 118.0)
                            .on_hover_text("Open a Quick Connect tab (Cmd/Ctrl+T)")
                            .clicked()
                        {
                            action = DashboardAction::NewQuickTab;
                        }
                        if icon_label_button(ui, Icon::Import, "Import SSH config", false, 134.0)
                            .on_hover_text("Import ~/.ssh/config or encrypted archive")
                            .clicked()
                        {
                            action = DashboardAction::OpenTransfer;
                        }

                        ui.add_space(10.0);
                        let mut groups: Vec<&GroupEntry> = data.active_groups().collect();
                        groups.sort_by_key(|a| a.name.to_lowercase());

                        if filter_chip(ui, state.selected_group.is_none(), "All").clicked() {
                            state.selected_group = None;
                        }
                        for group in &groups {
                            let selected = state.selected_group == Some(group.id());
                            let resp = filter_chip(ui, selected, &group.name);
                            if resp.clicked() {
                                state.selected_group = Some(group.id());
                            }
                            resp.context_menu(|ui| {
                                if ui.button("Delete group").clicked() {
                                    action = DashboardAction::DeleteGroup(group.id());
                                    if state.selected_group == Some(group.id()) {
                                        state.selected_group = None;
                                    }
                                    ui.close();
                                }
                            });
                        }

                        if icon_button(
                            ui,
                            Icon::Plus,
                            28.0,
                            state.show_new_group_input,
                            "Create host group",
                        )
                        .clicked()
                        {
                            state.show_new_group_input = !state.show_new_group_input;
                        }
                    });

                    if state.show_new_group_input {
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            ui.add(
                                text_input(&mut state.new_group_name, "Group name (e.g. Production)")
                                    .desired_width(240.0),
                            );
                            if ui.add(primary_button("Create")).clicked() {
                                let name = state.new_group_name.trim().to_owned();
                                if !name.is_empty() {
                                    action = DashboardAction::CreateGroup(name);
                                    state.new_group_name.clear();
                                    state.show_new_group_input = false;
                                }
                            }
                            if ui.button("Cancel").clicked() {
                                state.show_new_group_input = false;
                            }
                        });
                    }

                    ui.add_space(20.0);

                    // 3. Hosts Grid Header
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("Hosts")
                                .size(14.0)
                                .color(pal.text_secondary),
                        );
                        ui.label(
                            RichText::new(format!("{}", hosts.len()))
                                .size(12.5)
                                .color(pal.text_muted),
                        );
                    });
                    ui.add_space(10.0);

                    if hosts.is_empty() {
                        egui::Frame::new()
                            .fill(pal.bg_surface)
                            .stroke(Stroke::new(1.0, pal.border_hairline))
                            .corner_radius(CornerRadius::same(14))
                            .shadow(egui::epaint::Shadow {
                                offset: [0, 2],
                                blur: 12,
                                spread: 0,
                                color: pal.card_shadow,
                            })
                            .inner_margin(Margin::same(32))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.vertical_centered(|ui| {
                                    ui.label(
                                        RichText::new(if data.active_hosts().next().is_none() {
                                            "No saved hosts yet"
                                        } else {
                                            "No matching hosts"
                                        })
                                        .size(16.0)
                                        .color(pal.text_primary),
                                    );
                                    ui.add_space(4.0);
                                    ui.label(
                                        RichText::new(
                                            "Add a server, import ~/.ssh/config, or type ssh user@host in the bar above",
                                        )
                                        .size(12.5)
                                        .color(pal.text_muted),
                                    );
                                    ui.add_space(16.0);
                                    ui.horizontal(|ui| {
                                        let row_w = 250.0;
                                        let pad = ((ui.available_width() - row_w) * 0.5).max(0.0);
                                        ui.add_space(pad);
                                        if ui
                                            .add(
                                                primary_button("+ Add host")
                                                    .min_size(Vec2::new(108.0, 34.0)),
                                            )
                                            .clicked()
                                        {
                                            action = DashboardAction::AddHost;
                                        }
                                        if ui
                                            .add(
                                                egui::Button::new("Import ~/.ssh/config")
                                                    .min_size(Vec2::new(134.0, 34.0)),
                                            )
                                            .clicked()
                                        {
                                            action = DashboardAction::OpenTransfer;
                                        }
                                    });
                                });
                            });
                    } else {
                        let avail_w = ui.available_width();
                        let gap = 14.0;
                        let min_card_w = 240.0;
                        let cols = ((avail_w + gap) / (min_card_w + gap))
                            .floor()
                            .clamp(1.0, 5.0) as usize;
                        let card_w =
                            ((avail_w - gap * (cols as f32 - 1.0)) / cols as f32).max(180.0);

                        let (pinned_hosts, other_hosts): (Vec<&HostEntry>, Vec<&HostEntry>) =
                            hosts.into_iter().partition(|h| h.pinned);

                        if !pinned_hosts.is_empty() {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("Pinned")
                                        .size(13.0)
                                        .strong()
                                        .color(pal.accent_teal),
                                );
                                ui.label(
                                    RichText::new(format!("{}", pinned_hosts.len()))
                                        .size(12.0)
                                        .color(pal.text_muted),
                                );
                            });
                            ui.add_space(8.0);
                            for chunk in pinned_hosts.chunks(cols) {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = gap;
                                    for host in chunk {
                                        let card_act =
                                            show_host_grid_card(ui, host, data, card_w);
                                        if !matches!(card_act, DashboardAction::None) {
                                            action = card_act;
                                        }
                                    }
                                });
                                ui.add_space(gap);
                            }
                            if !other_hosts.is_empty() {
                                ui.add_space(6.0);
                                ui.label(
                                    RichText::new("All hosts")
                                        .size(13.0)
                                        .color(pal.text_secondary),
                                );
                                ui.add_space(8.0);
                            }
                        }

                        for chunk in other_hosts.chunks(cols) {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = gap;
                                for host in chunk {
                                    let card_act = show_host_grid_card(ui, host, data, card_w);
                                    if !matches!(card_act, DashboardAction::None) {
                                        action = card_act;
                                    }
                                }
                            });
                            ui.add_space(gap);
                        }
                    }
                });
        });

    action
}

fn show_host_grid_card(
    ui: &mut egui::Ui,
    host: &HostEntry,
    data: &VaultData,
    width: f32,
) -> DashboardAction {
    let pal = palette();
    let is_light = is_light_theme();
    let mut action = DashboardAction::None;

    let badge_icon = if host.jump_host_id.is_some() {
        Icon::Tunnel
    } else {
        match &host.auth {
            HostAuth::Identity { .. } => Icon::Server,
            HostAuth::Agent => Icon::Key,
            HostAuth::Password { .. } | HostAuth::Interactive => Icon::Terminal,
        }
    };

    // Honor semantic `color_tag` first (prod/staging/dev/infra/personal), else derive softly from auth type.
    let (badge_bg, badge_fg) = match host.color_tag.as_deref() {
        Some("prod") => {
            if is_light {
                (Color32::from_rgb(253, 236, 236), Color32::from_rgb(186, 56, 62))
            } else {
                (Color32::from_rgb(66, 32, 36), Color32::from_rgb(240, 128, 134))
            }
        }
        Some("staging") => {
            if is_light {
                (Color32::from_rgb(252, 242, 226), Color32::from_rgb(176, 108, 28))
            } else {
                (Color32::from_rgb(62, 46, 26), Color32::from_rgb(236, 184, 98))
            }
        }
        Some("dev") => {
            if is_light {
                (Color32::from_rgb(230, 245, 242), Color32::from_rgb(27, 128, 118))
            } else {
                (Color32::from_rgb(25, 56, 54), Color32::from_rgb(92, 206, 188))
            }
        }
        Some("infra") => {
            if is_light {
                (Color32::from_rgb(234, 238, 252), Color32::from_rgb(72, 82, 166))
            } else {
                (Color32::from_rgb(36, 40, 68), Color32::from_rgb(152, 162, 236))
            }
        }
        Some("personal") => {
            if is_light {
                (Color32::from_rgb(245, 236, 249), Color32::from_rgb(134, 72, 158))
            } else {
                (Color32::from_rgb(56, 36, 66), Color32::from_rgb(206, 148, 228))
            }
        }
        _ if host.jump_host_id.is_some() => {
            if is_light {
                (Color32::from_rgb(233, 241, 250), Color32::from_rgb(47, 94, 146))
            } else {
                (Color32::from_rgb(29, 44, 66), Color32::from_rgb(130, 178, 232))
            }
        }
        _ => match &host.auth {
            HostAuth::Identity { .. } => {
                if is_light {
                    (Color32::from_rgb(230, 245, 242), Color32::from_rgb(27, 128, 118))
                } else {
                    (Color32::from_rgb(25, 56, 54), Color32::from_rgb(92, 206, 188))
                }
            }
            HostAuth::Agent => {
                if is_light {
                    (Color32::from_rgb(238, 239, 250), Color32::from_rgb(82, 86, 168))
                } else {
                    (Color32::from_rgb(38, 40, 68), Color32::from_rgb(154, 160, 238))
                }
            }
            HostAuth::Password { .. } => {
                if is_light {
                    (Color32::from_rgb(250, 239, 230), Color32::from_rgb(168, 96, 50))
                } else {
                    (Color32::from_rgb(60, 42, 32), Color32::from_rgb(230, 160, 112))
                }
            }
            HostAuth::Interactive => (pal.bg_elevated, pal.text_secondary),
        },
    };

    let sub_raw = if let Some(jid) = host.jump_host_id
        && let Some(jh) = data.hosts.get(&jid).filter(|h| !h.is_deleted())
    {
        format!("via {} · {}", jh.name, host.username)
    } else if host.port == 22 {
        format!("ssh · {}@{}", host.username, host.hostname)
    } else {
        format!("ssh · {}@{}:{}", host.username, host.hostname, host.port)
    };

    // Real Gaussian-shadowed card frame (no harsh unblurred fake shadow rect!)
    let card_frame = egui::Frame::new()
        .fill(pal.bg_surface)
        .stroke(Stroke::new(1.0, pal.border_hairline))
        .corner_radius(CornerRadius::same(12))
        .shadow(egui::epaint::Shadow {
            offset: [0, 2],
            blur: 10,
            spread: 0,
            color: pal.card_shadow,
        })
        .inner_margin(Margin::symmetric(12, 12));

    let frame_out = card_frame.show(ui, |ui| {
        let inner_w = (width - 24.0).max(140.0);
        ui.set_width(inner_w);
        ui.set_height(42.0);

        ui.horizontal_centered(|ui| {
            ui.spacing_mut().item_spacing.x = 12.0;

            let (badge_rect, _) = ui.allocate_exact_size(Vec2::splat(38.0), Sense::hover());
            ui.painter()
                .rect_filled(badge_rect, CornerRadius::same(10), badge_bg);
            paint_icon(ui.painter(), badge_rect.shrink(10.0), badge_icon, badge_fg);

            let text_max_w = (inner_w - 50.0).max(80.0);
            let title_str = truncate_label(&host.name, (text_max_w / 7.2) as usize);
            let sub_str = truncate_label(&sub_raw, (text_max_w / 6.3) as usize);

            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.add_space(2.0);
                ui.label(RichText::new(title_str).size(13.5).color(pal.text_primary));
                ui.label(RichText::new(sub_str).size(11.5).color(pal.text_muted));
            });
        });
    });

    let resp = frame_out.response.interact(Sense::click());
    if resp.hovered() {
        ui.painter().rect_stroke(
            frame_out.response.rect,
            CornerRadius::same(12),
            Stroke::new(1.0, pal.accent_teal),
            egui::StrokeKind::Inside,
        );
    }

    if resp.clicked() {
        action = DashboardAction::ConnectHost(host.id());
    }

    let hover_tip = format!(
        "{}\n{}@{}:{}\nClick to connect · Right-click for SFTP, Edit, Delete",
        host.name, host.username, host.hostname, host.port
    );
    let resp = resp.on_hover_text(hover_tip);

    resp.context_menu(|ui| {
        ui.set_min_width(164.0);
        if ui.button("Connect (Terminal)").clicked() {
            action = DashboardAction::ConnectHost(host.id());
            ui.close();
        }
        if ui.button("Open SFTP Browser").clicked() {
            action = DashboardAction::ConnectHostSftp(host.id());
            ui.close();
        }
        ui.separator();
        let pin_label = if host.pinned {
            "Unpin from top"
        } else {
            "Pin to top"
        };
        if ui.button(pin_label).clicked() {
            action = DashboardAction::TogglePinHost(host.id());
            ui.close();
        }
        if ui.button("Edit host…").clicked() {
            action = DashboardAction::EditHost(host.id());
            ui.close();
        }
        if ui
            .button(RichText::new("Delete host").color(pal.status_danger))
            .clicked()
        {
            action = DashboardAction::DeleteHost(host.id());
            ui.close();
        }
    });

    action
}

fn show_keychain_page(
    ui: &mut egui::Ui,
    modal: &mut IdentitiesModal,
    data: &VaultData,
) -> DashboardAction {
    let pal = palette();
    let mut ident_action = IdentitiesAction::None;

    egui::ScrollArea::vertical()
        .id_salt("dashboard_keychain_scroll")
        .show(ui, |ui| {
            egui::Frame::new()
                .fill(Color32::TRANSPARENT)
                .inner_margin(Margin::symmetric(24, 20))
                .show(ui, |ui| {
                    let max_w = ui.available_width().min(860.0);
                    ui.set_max_width(max_w);

                    ui.label(
                        RichText::new("Keychain & SSH Identities")
                            .size(19.0)
                            .strong()
                            .color(pal.text_primary),
                    );
                    ui.label(
                        RichText::new(
                            "All private keys and shared credentials are stored end-to-end encrypted inside vault.termessia.",
                        )
                        .size(12.5)
                        .color(pal.text_muted),
                    );
                    ui.add_space(12.0);

                    let mut identities: Vec<&IdentityEntry> = data.active_identities().collect();
                    identities.sort_by_key(|a| a.name.to_lowercase());

                    if identities.is_empty() {
                        ui.label(
                            RichText::new("No saved SSH keys or shared credentials yet.")
                                .size(12.5)
                                .color(pal.text_muted),
                        );
                    } else {
                        for ident in identities {
                            egui::Frame::new()
                                .fill(pal.bg_surface)
                                .stroke(Stroke::new(1.0, pal.border_hairline))
                                .corner_radius(CornerRadius::same(10))
                                .inner_margin(Margin::symmetric(14, 10))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        let kind_str = match &ident.kind {
                                            IdentityKind::PrivateKey { passphrase, .. } => {
                                                if passphrase.is_some() {
                                                    "Private Key (passphrase protected)"
                                                } else {
                                                    "Private Key"
                                                }
                                            }
                                            IdentityKind::Password { .. } => "Shared Password",
                                        };
                                        ui.label(
                                            RichText::new(&ident.name)
                                                .strong()
                                                .color(pal.text_primary),
                                        );
                                        ui.label(
                                            RichText::new(kind_str)
                                                .size(11.5)
                                                .color(pal.accent_teal),
                                        );
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                if ui.small_button("Delete").clicked() {
                                                    ident_action =
                                                        IdentitiesAction::DeleteIdentity(ident.id());
                                                }
                                                if let IdentityKind::PrivateKey {
                                                    private_key_pem,
                                                    passphrase,
                                                } = &ident.kind
                                                    && ui
                                                        .small_button("Copy Public Key")
                                                        .on_hover_text(
                                                            "Extract & copy authorized_keys public key line",
                                                        )
                                                        .clicked()
                                                {
                                                    match extract_public_key_openssh(
                                                        private_key_pem,
                                                        passphrase.as_ref(),
                                                    ) {
                                                        Ok((pub_key, fp)) => {
                                                            ui.ctx().copy_text(pub_key.clone());
                                                            modal.generated_pubkey =
                                                                Some((pub_key, fp));
                                                            modal.error = None;
                                                        }
                                                        Err(e) => {
                                                            modal.error = Some(e.to_string());
                                                        }
                                                    }
                                                }
                                            },
                                        );
                                    });
                                    if let Some(fp) = &ident.fingerprint {
                                        ui.label(
                                            RichText::new(fp)
                                                .monospace()
                                                .size(11.0)
                                                .color(pal.text_muted),
                                        );
                                    }
                                });
                            ui.add_space(6.0);
                        }
                    }

                    if let Some((pub_key, fp)) = modal.generated_pubkey.clone() {
                        ui.add_space(8.0);
                        egui::Frame::new()
                            .fill(pal.bg_surface)
                            .stroke(Stroke::new(1.2, pal.accent_teal))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::same(14))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    RichText::new("Ed25519 Keypair Generated & Saved to Vault!")
                                        .strong()
                                        .color(pal.status_ok),
                                );
                                ui.label(
                                    RichText::new(format!("Fingerprint: {fp}"))
                                        .monospace()
                                        .size(11.5)
                                        .color(pal.text_muted),
                                );
                                ui.add_space(4.0);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&pub_key)
                                            .monospace()
                                            .size(11.5)
                                            .color(pal.accent_teal),
                                    )
                                    .wrap(),
                                );
                                ui.add_space(8.0);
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

                    ui.add_space(14.0);
                    egui::Frame::new()
                        .fill(pal.bg_surface)
                        .stroke(Stroke::new(1.0, pal.border_hairline))
                        .corner_radius(CornerRadius::same(12))
                        .inner_margin(Margin::same(18))
                        .show(ui, |ui| {
                            let full_w = ui.available_width();
                            ui.label(
                                RichText::new("Add or Generate SSH Identity")
                                    .size(15.0)
                                    .strong()
                                    .color(pal.text_primary),
                            );
                            ui.add_space(6.0);

                            field_label(ui, "Label");
                            ui.add(
                                text_input(&mut modal.name, "e.g. Production Ed25519 Key")
                                    .desired_width(full_w),
                            );
                            ui.add_space(4.0);

                            segmented_control(
                                ui,
                                &mut modal.kind,
                                &[
                                    (IdentityFormKind::GenerateEd25519, "Generate Ed25519"),
                                    (IdentityFormKind::PrivateKey, "Import Private Key"),
                                    (IdentityFormKind::Password, "Shared Password"),
                                ],
                            );
                            ui.add_space(4.0);

                            match modal.kind {
                                IdentityFormKind::GenerateEd25519 => {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(
                                                "Generates a fresh Ed25519 keypair in pure Rust and saves the private key encrypted in vault.termessia.",
                                            )
                                            .size(12.0)
                                            .color(pal.text_muted),
                                        )
                                        .wrap(),
                                    );
                                    field_label(ui, "Key Comment (optional)");
                                    ui.add(
                                        text_input(
                                            &mut modal.keygen_comment,
                                            "e.g. user@workstation",
                                        )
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
                                IdentityFormKind::PrivateKey => {
                                    ui.horizontal(|ui| {
                                        field_label(ui, "Private Key PEM");
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                if ui.small_button("Import Key File…").clicked()
                                                    && let Some(path) =
                                                        rfd::FileDialog::new().pick_file()
                                                {
                                                    match std::fs::read_to_string(&path) {
                                                        Ok(content) => {
                                                            modal.pem = Zeroizing::new(content);
                                                            if modal.name.trim().is_empty()
                                                                && let Some(fname) = path
                                                                    .file_name()
                                                                    .and_then(|n| n.to_str())
                                                            {
                                                                modal.name = fname.to_owned();
                                                            }
                                                            modal.error = None;
                                                        }
                                                        Err(e) => {
                                                            modal.error = Some(format!(
                                                                "Failed to read key file: {e}"
                                                            ));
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
                                        password_input(
                                            &mut modal.passphrase,
                                            "Leave blank if unencrypted",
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

                            ui.add_space(6.0);
                            let btn_lbl = match modal.kind {
                                IdentityFormKind::GenerateEd25519 => "Generate & Save Ed25519 Key",
                                _ => "Save Identity to Vault",
                            };
                            if ui
                                .add(primary_button(btn_lbl).min_size(Vec2::new(205.0, 34.0)))
                                .clicked()
                            {
                                let label = modal.name.trim();
                                if label.is_empty() {
                                    modal.error = Some("Label is required.".into());
                                } else {
                                    match modal.kind {
                                        IdentityFormKind::GenerateEd25519 => {
                                            let pp = if modal.passphrase.is_empty() {
                                                None
                                            } else {
                                                Some(SecretString::new(modal.passphrase.as_str()))
                                            };
                                            let comment = if modal.keygen_comment.trim().is_empty()
                                            {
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
                                                    ident_action = IdentitiesAction::AddIdentity(
                                                        IdentityEntry::new_private_key(
                                                            label,
                                                            kp.private_key_pem,
                                                            pp,
                                                            Some(kp.sha256_fingerprint),
                                                        ),
                                                    );
                                                    modal.clear_form();
                                                }
                                                Err(e) => modal.error = Some(e.to_string()),
                                            }
                                        }
                                        IdentityFormKind::PrivateKey => {
                                            if modal.pem.trim().is_empty() {
                                                modal.error = Some(
                                                    "Private key PEM content is required.".into(),
                                                );
                                            } else {
                                                let pp = if modal.passphrase.is_empty() {
                                                    None
                                                } else {
                                                    Some(SecretString::new(
                                                        modal.passphrase.as_str(),
                                                    ))
                                                };
                                                ident_action = IdentitiesAction::AddIdentity(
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
                                        IdentityFormKind::Password => {
                                            if modal.password.is_empty() {
                                                modal.error = Some("Password is required.".into());
                                            } else {
                                                ident_action = IdentitiesAction::AddIdentity(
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
        });

    if matches!(ident_action, IdentitiesAction::None) {
        DashboardAction::None
    } else {
        DashboardAction::Identity(ident_action)
    }
}

fn show_port_forwarding_page(
    ui: &mut egui::Ui,
    data: &VaultData,
    live_forwards: &[LivePortForwardView],
) -> DashboardAction {
    let pal = palette();
    let mut action = DashboardAction::None;

    let mut hosts_with_pf: Vec<&HostEntry> = data
        .active_hosts()
        .filter(|h| !h.port_forwards.is_empty())
        .collect();
    hosts_with_pf.sort_by_key(|a| a.name.to_lowercase());

    egui::ScrollArea::vertical()
        .id_salt("dashboard_port_forwards_scroll")
        .show(ui, |ui| {
            egui::Frame::new()
                .fill(Color32::TRANSPARENT)
                .inner_margin(Margin::symmetric(24, 20))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new("Port Forwarding")
                            .size(19.0)
                            .strong()
                            .color(pal.text_primary),
                    );
                    ui.label(
                        RichText::new(
                            "Live active tunnels across open sessions and saved Local (-L), Remote (-R), and SOCKS5 (-D) rules.",
                        )
                        .size(12.5)
                        .color(pal.text_muted),
                    );
                    ui.add_space(14.0);

                    if !live_forwards.is_empty() {
                        ui.label(
                            RichText::new(format!("Active Tunnels ({})", live_forwards.len()))
                                .size(14.0)
                                .strong()
                                .color(pal.status_ok),
                        );
                        ui.add_space(6.0);
                        for live in live_forwards {
                            egui::Frame::new()
                                .fill(pal.bg_surface)
                                .stroke(Stroke::new(1.0, pal.accent_teal))
                                .corner_radius(CornerRadius::same(10))
                                .inner_margin(Margin::symmetric(14, 10))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(live.kind_tag)
                                                .monospace()
                                                .strong()
                                                .size(11.5)
                                                .color(pal.accent_teal),
                                        );
                                        ui.label(
                                            RichText::new(&live.host_label)
                                                .strong()
                                                .color(pal.text_primary),
                                        );
                                        if !live.label.is_empty() {
                                            ui.label(
                                                RichText::new(&live.label)
                                                    .color(pal.text_secondary),
                                            );
                                        }
                                        ui.label(
                                            RichText::new(format!(
                                                "{} (listening :{})",
                                                live.route, live.bound_port
                                            ))
                                            .monospace()
                                            .size(11.5)
                                            .color(pal.text_muted),
                                        );
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                if ui.small_button("Stop").clicked() {
                                                    action = DashboardAction::StopLiveForward {
                                                        tab_index: live.tab_index,
                                                        rule_id: live.rule_id,
                                                    };
                                                }
                                            },
                                        );
                                    });
                                });
                            ui.add_space(6.0);
                        }
                        ui.add_space(12.0);
                    }

                    ui.label(
                        RichText::new("Saved Host Rules")
                            .size(14.0)
                            .strong()
                            .color(pal.text_primary),
                    );
                    ui.add_space(6.0);

                    if hosts_with_pf.is_empty() {
                        egui::Frame::new()
                            .fill(pal.bg_surface)
                            .stroke(Stroke::new(1.0, pal.border_hairline))
                            .corner_radius(CornerRadius::same(12))
                            .inner_margin(Margin::same(24))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    RichText::new("No saved port forwarding rules yet.")
                                        .strong()
                                        .color(pal.text_primary),
                                );
                                ui.label(
                                    RichText::new(
                                        "Connect to any saved host and open its 'Port Forwards' tab to create and save -L, -R, or -D SOCKS5 tunnels.",
                                    )
                                    .size(12.5)
                                    .color(pal.text_muted),
                                );
                            });
                    } else {
                        for host in hosts_with_pf {
                            egui::Frame::new()
                                .fill(pal.bg_surface)
                                .stroke(Stroke::new(1.0, pal.border_hairline))
                                .corner_radius(CornerRadius::same(10))
                                .inner_margin(Margin::same(14))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(&host.name)
                                                .size(14.0)
                                                .strong()
                                                .color(pal.text_primary),
                                        );
                                        ui.label(
                                            RichText::new(format!(
                                                "{}@{}:{}",
                                                host.username, host.hostname, host.port
                                            ))
                                            .monospace()
                                            .size(11.5)
                                            .color(pal.text_muted),
                                        );
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                if ui
                                                    .add(primary_button("Connect & Start"))
                                                    .clicked()
                                                {
                                                    action = DashboardAction::ConnectHost(host.id());
                                                }
                                            },
                                        );
                                    });
                                    ui.add_space(6.0);
                                    for rule in &host.port_forwards {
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
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                RichText::new(kind_tag)
                                                    .monospace()
                                                    .strong()
                                                    .size(11.5)
                                                    .color(pal.accent_teal),
                                            );
                                            ui.label(
                                                RichText::new(&rule.label)
                                                    .color(pal.text_primary),
                                            );
                                            ui.label(
                                                RichText::new(route)
                                                    .monospace()
                                                    .size(11.5)
                                                    .color(pal.text_muted),
                                            );
                                            if rule.auto_start {
                                                ui.label(
                                                    RichText::new("Auto-Start")
                                                        .size(11.0)
                                                        .color(pal.status_ok),
                                                );
                                            }
                                        });
                                    }
                                });
                            ui.add_space(8.0);
                        }
                    }
                });
        });

    action
}

fn show_snippets_page(
    ui: &mut egui::Ui,
    state: &mut DashboardState,
    data: &VaultData,
    has_connected_terminal: bool,
) -> DashboardAction {
    let pal = palette();
    let mut action = DashboardAction::None;

    egui::ScrollArea::vertical()
        .id_salt("dashboard_snippets_scroll")
        .show(ui, |ui| {
            egui::Frame::new()
                .fill(Color32::TRANSPARENT)
                .inner_margin(Margin::symmetric(24, 20))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("Command Snippets")
                                .size(19.0)
                                .strong()
                                .color(pal.text_primary),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.add(primary_button("+ New Snippet")).clicked() {
                                state.show_snippet_form = !state.show_snippet_form;
                                state.editing_snippet_id = None;
                                state.snippet_name.clear();
                                state.snippet_command.clear();
                                state.snippet_tags.clear();
                                state.snippet_error = None;
                            }
                        });
                    });
                    ui.add_space(8.0);
                    ui.add(
                        text_input(&mut state.snippet_query, "Search snippets or commands…")
                            .desired_width(360.0),
                    );

                    if state.show_snippet_form {
                        ui.add_space(10.0);
                        egui::Frame::new()
                            .fill(pal.bg_surface)
                            .stroke(Stroke::new(1.0, pal.border_subtle))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::same(14))
                            .show(ui, |ui| {
                                let w = ui.available_width().min(640.0);
                                field_label(ui, "Snippet Name");
                                ui.add(
                                    text_input(&mut state.snippet_name, "e.g. Tail Nginx Errors")
                                        .desired_width(w),
                                );
                                field_label(ui, "Command");
                                ui.add(
                                    egui::TextEdit::multiline(&mut state.snippet_command)
                                        .desired_width(w)
                                        .desired_rows(3)
                                        .font(egui::TextStyle::Monospace),
                                );
                                field_label(ui, "Tags (comma separated)");
                                ui.add(
                                    text_input(&mut state.snippet_tags, "nginx, logs")
                                        .desired_width(w),
                                );
                                if let Some(err) = &state.snippet_error {
                                    ui.label(RichText::new(err).color(pal.status_danger));
                                }
                                ui.add_space(6.0);
                                ui.horizontal(|ui| {
                                    if ui.add(primary_button("Save Snippet")).clicked() {
                                        let name = state.snippet_name.trim();
                                        let cmd = state.snippet_command.trim();
                                        if name.is_empty() || cmd.is_empty() {
                                            state.snippet_error =
                                                Some("Name and command are required.".into());
                                        } else {
                                            let tags: Vec<String> = state
                                                .snippet_tags
                                                .split(',')
                                                .map(|s| s.trim().to_owned())
                                                .filter(|s| !s.is_empty())
                                                .collect();
                                            let mut entry = SnippetEntry::new(name, cmd);
                                            entry.tags = tags;
                                            if let Some(eid) = state.editing_snippet_id
                                                && let Some(prev) = data.snippets.get(&eid)
                                            {
                                                entry.meta = prev.meta.clone();
                                                entry.meta.restore(Utc::now());
                                            }
                                            action = DashboardAction::SaveSnippet(entry);
                                            state.show_snippet_form = false;
                                        }
                                    }
                                    if ui.button("Cancel").clicked() {
                                        state.show_snippet_form = false;
                                    }
                                });
                            });
                    }

                    ui.add_space(12.0);
                    let q = state.snippet_query.trim().to_lowercase();
                    let mut snippets: Vec<&SnippetEntry> = data
                        .active_snippets()
                        .filter(|s| {
                            if q.is_empty() {
                                return true;
                            }
                            s.name.to_lowercase().contains(&q)
                                || s.command.to_lowercase().contains(&q)
                                || s.tags.iter().any(|t| t.to_lowercase().contains(&q))
                        })
                        .collect();
                    snippets.sort_by_key(|a| a.name.to_lowercase());

                    if snippets.is_empty() {
                        ui.label(
                            RichText::new("No saved snippets yet. Click '+ New Snippet' to add reusable commands.")
                                .color(pal.text_muted),
                        );
                    } else {
                        for s in snippets {
                            egui::Frame::new()
                                .fill(pal.bg_surface)
                                .stroke(Stroke::new(1.0, pal.border_hairline))
                                .corner_radius(CornerRadius::same(10))
                                .inner_margin(Margin::same(12))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(&s.name).strong().color(pal.text_primary),
                                        );
                                        for tag in &s.tags {
                                            ui.label(
                                                RichText::new(format!("#{tag}"))
                                                    .size(11.0)
                                                    .color(pal.accent_teal),
                                            );
                                        }
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                if ui.small_button("Delete").clicked() {
                                                    action = DashboardAction::DeleteSnippet(s.id());
                                                }
                                                if ui.small_button("Edit").clicked() {
                                                    state.show_snippet_form = true;
                                                    state.editing_snippet_id = Some(s.id());
                                                    state.snippet_name = s.name.clone();
                                                    state.snippet_command = s.command.clone();
                                                    state.snippet_tags = s.tags.join(", ");
                                                    state.snippet_error = None;
                                                }
                                                if ui.small_button("Copy").clicked() {
                                                    ui.ctx().copy_text(s.command.clone());
                                                }
                                                if has_connected_terminal
                                                    && ui.add(primary_button("Run ▶")).clicked()
                                                {
                                                    action = DashboardAction::RunSnippet {
                                                        command: s.command.clone(),
                                                        execute: true,
                                                    };
                                                }
                                            },
                                        );
                                    });
                                    ui.add_space(4.0);
                                    ui.label(
                                        RichText::new(&s.command)
                                            .monospace()
                                            .size(12.0)
                                            .color(pal.text_secondary),
                                    );
                                });
                            ui.add_space(6.0);
                        }
                    }
                });
        });

    action
}

fn show_known_hosts_page(
    ui: &mut egui::Ui,
    state: &mut DashboardState,
    data: &VaultData,
) -> DashboardAction {
    let pal = palette();
    let mut action = DashboardAction::None;

    let q = state.known_host_query.trim().to_lowercase();
    let mut known: Vec<_> = data
        .known_hosts
        .values()
        .filter(|k| {
            !k.is_deleted()
                && (q.is_empty()
                    || k.hostname.to_lowercase().contains(&q)
                    || k.algorithm.to_lowercase().contains(&q)
                    || k.sha256_fingerprint.to_lowercase().contains(&q))
        })
        .collect();
    known.sort_by_key(|a| a.hostname.to_lowercase());

    egui::ScrollArea::vertical()
        .id_salt("dashboard_known_hosts_scroll")
        .show(ui, |ui| {
            egui::Frame::new()
                .fill(Color32::TRANSPARENT)
                .inner_margin(Margin::symmetric(24, 20))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(format!("Known Hosts ({})", known.len()))
                            .size(19.0)
                            .strong()
                            .color(pal.text_primary),
                    );
                    ui.label(
                        RichText::new(
                            "Trusted SSH server fingerprints stored encrypted in your vault. Any unexpected host key change will trigger a security alert.",
                        )
                        .size(12.5)
                        .color(pal.text_muted),
                    );
                    ui.add_space(8.0);
                    ui.add(
                        text_input(&mut state.known_host_query, "Filter hostname or fingerprint…")
                            .desired_width(360.0),
                    );
                    ui.add_space(12.0);

                    if known.is_empty() {
                        ui.label(
                            RichText::new("No trusted host keys recorded yet.")
                                .color(pal.text_muted),
                        );
                    } else {
                        for kh in known {
                            egui::Frame::new()
                                .fill(pal.bg_surface)
                                .stroke(Stroke::new(1.0, pal.border_hairline))
                                .corner_radius(CornerRadius::same(10))
                                .inner_margin(Margin::symmetric(14, 10))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(format!("{}:{}", kh.hostname, kh.port))
                                                .monospace()
                                                .strong()
                                                .color(pal.text_primary),
                                        );
                                        ui.label(
                                            RichText::new(&kh.algorithm)
                                                .size(11.5)
                                                .color(pal.accent_teal),
                                        );
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                if ui.small_button("Revoke").clicked() {
                                                    action =
                                                        DashboardAction::RevokeKnownHost(kh.meta.id);
                                                }
                                                if ui.small_button("Copy").clicked() {
                                                    ui.ctx()
                                                        .copy_text(kh.sha256_fingerprint.clone());
                                                }
                                            },
                                        );
                                    });
                                    ui.label(
                                        RichText::new(&kh.sha256_fingerprint)
                                            .monospace()
                                            .size(11.5)
                                            .color(pal.text_muted),
                                    );
                                });
                            ui.add_space(6.0);
                        }
                    }
                });
        });

    action
}

fn show_logs_page(
    ui: &mut egui::Ui,
    state: &mut DashboardState,
    logs: &[ActivityLogEntry],
) -> DashboardAction {
    let pal = palette();
    let mut action = DashboardAction::None;

    let q = state.log_query.trim().to_lowercase();

    egui::ScrollArea::vertical()
        .id_salt("dashboard_logs_scroll")
        .show(ui, |ui| {
            egui::Frame::new()
                .fill(Color32::TRANSPARENT)
                .inner_margin(Margin::symmetric(24, 20))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("Session Activity Logs ({})", logs.len()))
                                .size(19.0)
                                .strong()
                                .color(pal.text_primary),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if !logs.is_empty() && ui.button("Clear Logs").clicked() {
                                action = DashboardAction::ClearLogs;
                            }
                        });
                    });
                    ui.label(
                        RichText::new(
                            "Local in-memory connection and vault event log. Passwords and private keys are never recorded.",
                        )
                        .size(12.5)
                        .color(pal.text_muted),
                    );
                    ui.add_space(8.0);
                    ui.add(
                        text_input(&mut state.log_query, "Filter logs by host or message…")
                            .desired_width(360.0),
                    );
                    ui.add_space(12.0);

                    let filtered: Vec<&ActivityLogEntry> = logs
                        .iter()
                        .rev()
                        .filter(|e| {
                            q.is_empty()
                                || e.category.to_lowercase().contains(&q)
                                || e.target.to_lowercase().contains(&q)
                                || e.message.to_lowercase().contains(&q)
                        })
                        .collect();

                    if filtered.is_empty() {
                        ui.label(
                            RichText::new("No activity events recorded in this session yet.")
                                .color(pal.text_muted),
                        );
                    } else {
                        for entry in filtered {
                            egui::Frame::new()
                                .fill(pal.bg_surface)
                                .stroke(Stroke::new(1.0, pal.border_hairline))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::symmetric(12, 8))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(
                                                entry.timestamp.format("%H:%M:%S").to_string(),
                                            )
                                            .monospace()
                                            .size(11.5)
                                            .color(pal.text_muted),
                                        );
                                        ui.label(
                                            RichText::new(entry.category)
                                                .monospace()
                                                .strong()
                                                .size(11.0)
                                                .color(if entry.is_error {
                                                    pal.status_danger
                                                } else {
                                                    pal.accent_teal
                                                }),
                                        );
                                        if !entry.target.is_empty() {
                                            ui.label(
                                                RichText::new(&entry.target)
                                                    .monospace()
                                                    .strong()
                                                    .size(12.0)
                                                    .color(pal.text_primary),
                                            );
                                        }
                                        ui.label(
                                            RichText::new(&entry.message).size(12.0).color(
                                                if entry.is_error {
                                                    pal.status_danger
                                                } else {
                                                    pal.text_secondary
                                                },
                                            ),
                                        );
                                    });
                                });
                            ui.add_space(4.0);
                        }
                    }
                });
        });

    action
}

/// Parses quick-connect expressions like `ssh ubuntu@10.0.0.5 -p 2222` or `root@mybox:2200`.
fn parse_quick_ssh_query(raw: &str) -> Option<(String, String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let stripped = trimmed.strip_prefix("ssh ").unwrap_or(trimmed).trim();
    if !stripped.contains('@') && !trimmed.starts_with("ssh ") {
        return None;
    }

    let mut port: u16 = 22;
    let mut target: Option<&str> = None;
    let mut parts = stripped.split_whitespace();
    while let Some(tok) = parts.next() {
        if tok == "-p" {
            if let Some(p_str) = parts.next()
                && let Ok(p) = p_str.parse::<u16>()
                && p > 0
            {
                port = p;
            }
        } else if !tok.starts_with('-') && target.is_none() {
            target = Some(tok);
        }
    }

    let target = target?;
    let (user, host_part) = if let Some((u, h)) = target.split_once('@') {
        (u.to_owned(), h)
    } else {
        let default_user = std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .unwrap_or_else(|_| "root".into());
        (default_user, target)
    };

    let (host, parsed_port) = if let Some((h, p_str)) = host_part.rsplit_once(':')
        && let Ok(p) = p_str.parse::<u16>()
        && p > 0
    {
        (h.to_owned(), p)
    } else {
        (host_part.to_owned(), port)
    };

    if host.is_empty() || user.is_empty() {
        return None;
    }
    Some((user, host, parsed_port))
}

fn truncate_label(s: &str, max_chars: usize) -> String {
    let limit = max_chars.max(8);
    if s.chars().count() <= limit {
        s.to_owned()
    } else {
        let cut: String = s.chars().take(limit.saturating_sub(1)).collect();
        format!("{cut}…")
    }
}

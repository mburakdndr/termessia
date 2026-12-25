use eframe::egui::{self, Color32, CornerRadius, Key, Margin, RichText, Stroke, Vec2};
use termessia_core::{TerminalTheme, VaultData, VaultRecord};
use uuid::Uuid;

use crate::icons::{Icon, paint_icon};
use crate::session::TabSession;
use crate::theme::{NativeWindowSpec, palette, show_native_modal_window};

#[derive(Debug, Default)]
pub struct CommandPaletteState {
    pub open: bool,
    pub query: String,
    pub selected_idx: usize,
    pub just_opened: bool,
}

impl CommandPaletteState {
    pub fn open_fresh(&mut self) {
        self.open = true;
        self.query.clear();
        self.selected_idx = 0;
        self.just_opened = true;
    }
}

#[derive(Debug, Clone)]
pub enum PaletteAction {
    None,
    ConnectHost(Uuid),
    RunSnippet(String),
    SwitchTab(usize),
    NewTab,
    FindInTerminal,
    SplitHorizontal,
    SplitVertical,
    OpenSftp,
    OpenPortForwards,
    ToggleSnippets,
    OpenKeys,
    OpenTransfer,
    OpenVaultSettings,
    SyncVault,
    LockVault,
    SetTheme(TerminalTheme),
}

struct PaletteItem {
    category: &'static str,
    title: String,
    subtitle: String,
    action: PaletteAction,
}

pub fn show_command_palette(
    ctx: &egui::Context,
    state: &mut CommandPaletteState,
    data: &VaultData,
    tabs: &[TabSession],
    has_connected_tab: bool,
) -> PaletteAction {
    if !state.open {
        return PaletteAction::None;
    }

    // Close on Escape
    if ctx.input(|i| i.key_pressed(Key::Escape)) {
        state.open = false;
        return PaletteAction::None;
    }

    // Build candidate list
    let mut all_items: Vec<PaletteItem> = Vec::new();

    // 1. Saved Hosts
    let mut hosts: Vec<_> = data.active_hosts().collect();
    hosts.sort_by_key(|a| a.name.to_lowercase());
    for h in hosts {
        all_items.push(PaletteItem {
            category: "HOST",
            title: h.name.clone(),
            subtitle: format!("{}@{}:{}", h.username, h.hostname, h.port),
            action: PaletteAction::ConnectHost(h.id()),
        });
    }

    // 2. Open Tabs
    for (idx, tab) in tabs.iter().enumerate() {
        all_items.push(PaletteItem {
            category: "TAB",
            title: tab.title(),
            subtitle: format!("Switch to tab #{}", idx + 1),
            action: PaletteAction::SwitchTab(idx),
        });
    }

    // 3. Snippets
    if has_connected_tab {
        let mut snippets: Vec<_> = data.active_snippets().collect();
        snippets.sort_by_key(|a| a.name.to_lowercase());
        for s in snippets {
            all_items.push(PaletteItem {
                category: "SNIPPET",
                title: s.name.clone(),
                subtitle: s.command.clone(),
                action: PaletteAction::RunSnippet(s.command.clone()),
            });
        }
    }

    // 4. Built-in Commands
    let mut cmds = vec![
        PaletteItem {
            category: "ACTION",
            title: "New Quick Connect Tab".into(),
            subtitle: "Cmd/Ctrl+T".into(),
            action: PaletteAction::NewTab,
        },
        PaletteItem {
            category: "ACTION",
            title: "Toggle Snippets Drawer".into(),
            subtitle: "Cmd/Ctrl+Shift+S".into(),
            action: PaletteAction::ToggleSnippets,
        },
        PaletteItem {
            category: "ACTION",
            title: "Manage SSH Keys & Generate Ed25519 Keypair".into(),
            subtitle: "Open Identities modal".into(),
            action: PaletteAction::OpenKeys,
        },
        PaletteItem {
            category: "ACTION",
            title: "Import / Export & ~/.ssh/config".into(),
            subtitle: "Encrypted archives or OpenSSH config".into(),
            action: PaletteAction::OpenTransfer,
        },
        PaletteItem {
            category: "ACTION",
            title: "Sync Encrypted Vault Now".into(),
            subtitle: "Merge external & conflict files".into(),
            action: PaletteAction::SyncVault,
        },
        PaletteItem {
            category: "ACTION",
            title: "Vault, Sync & Auto-Lock Settings".into(),
            subtitle: "Configure folder sync, keyring, backups".into(),
            action: PaletteAction::OpenVaultSettings,
        },
        PaletteItem {
            category: "ACTION",
            title: "Lock Vault".into(),
            subtitle: "Zeroize keys in memory".into(),
            action: PaletteAction::LockVault,
        },
    ];

    if has_connected_tab {
        cmds.insert(
            0,
            PaletteItem {
                category: "TERMINAL",
                title: "Find in Terminal Scrollback".into(),
                subtitle: "Cmd/Ctrl+F".into(),
                action: PaletteAction::FindInTerminal,
            },
        );
        cmds.insert(
            1,
            PaletteItem {
                category: "TERMINAL",
                title: "Split Pane Side-by-Side".into(),
                subtitle: "Open second terminal beside current".into(),
                action: PaletteAction::SplitHorizontal,
            },
        );
        cmds.insert(
            2,
            PaletteItem {
                category: "TERMINAL",
                title: "Split Pane Top-Bottom".into(),
                subtitle: "Open second terminal below current".into(),
                action: PaletteAction::SplitVertical,
            },
        );
        cmds.insert(
            3,
            PaletteItem {
                category: "SESSION",
                title: "Open SFTP File Browser".into(),
                subtitle: "Browse, drag-drop upload & edit remote files".into(),
                action: PaletteAction::OpenSftp,
            },
        );
        cmds.insert(
            4,
            PaletteItem {
                category: "SESSION",
                title: "Open Port Forwards".into(),
                subtitle: "Manage -L, -R, and -D SOCKS5 tunnels".into(),
                action: PaletteAction::OpenPortForwards,
            },
        );
    }
    all_items.extend(cmds);

    // 5. Terminal Color Themes
    for theme in TerminalTheme::all() {
        all_items.push(PaletteItem {
            category: "THEME",
            title: format!("Terminal Theme: {}", theme.label()),
            subtitle: "Apply color palette immediately".into(),
            action: PaletteAction::SetTheme(*theme),
        });
    }

    // Filter items
    let q = state.query.trim().to_lowercase();
    let filtered: Vec<&PaletteItem> = all_items
        .iter()
        .filter(|item| {
            if q.is_empty() {
                return true;
            }
            let hay = format!(
                "{} {} {}",
                item.category.to_lowercase(),
                item.title.to_lowercase(),
                item.subtitle.to_lowercase()
            );
            q.split_whitespace().all(|tok| hay.contains(tok))
        })
        .take(18)
        .collect();

    if filtered.is_empty() {
        state.selected_idx = 0;
    } else if state.selected_idx >= filtered.len() {
        state.selected_idx = filtered.len() - 1;
    }

    let mut chosen = PaletteAction::None;
    let mut open = state.open;
    let pal = palette();

    show_native_modal_window(
        ctx,
        NativeWindowSpec {
            id: "termessia_command_palette",
            title: "Command Palette — Termessia",
            inner_size: [580.0, 440.0],
            min_size: [460.0, 340.0],
            resizable: true,
        },
        &mut open,
        |ui| {
            // Keyboard navigation inside the native Command Palette window
            let (move_down, move_up, confirm) = ui.ctx().input(|i| {
                (
                    i.key_pressed(Key::ArrowDown),
                    i.key_pressed(Key::ArrowUp),
                    i.key_pressed(Key::Enter),
                )
            });
            if move_down && !filtered.is_empty() {
                state.selected_idx = (state.selected_idx + 1) % filtered.len();
            }
            if move_up && !filtered.is_empty() {
                state.selected_idx = if state.selected_idx == 0 {
                    filtered.len() - 1
                } else {
                    state.selected_idx - 1
                };
            }
            if confirm && let Some(item) = filtered.get(state.selected_idx) {
                chosen = item.action.clone();
                state.open = false;
            }

            // Search box
            egui::Frame::new()
                .fill(pal.bg_input)
                .stroke(Stroke::new(1.0, pal.border_subtle))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(10, 8))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let (icon_r, _) =
                            ui.allocate_exact_size(Vec2::splat(15.0), egui::Sense::hover());
                        paint_icon(ui.painter(), icon_r, Icon::Search, pal.accent_teal);
                        let resp = ui.add(
                            egui::TextEdit::singleline(&mut state.query)
                                .frame(egui::Frame::NONE)
                                .desired_width(ui.available_width())
                                .hint_text(
                                    RichText::new(
                                        "Jump to host, run snippet, switch theme or action…",
                                    )
                                    .color(pal.text_muted),
                                ),
                        );
                        if state.just_opened {
                            resp.request_focus();
                            state.just_opened = false;
                        }
                    });
                });

            ui.add_space(8.0);

            egui::ScrollArea::vertical()
                .id_salt("palette_results_scroll")
                .show(ui, |ui| {
                    if filtered.is_empty() {
                        ui.add_space(20.0);
                        ui.vertical_centered(|ui| {
                            ui.label(
                                RichText::new("No matching hosts, snippets, or commands.")
                                    .color(pal.text_muted),
                            );
                        });
                    } else {
                        for (idx, item) in filtered.iter().enumerate() {
                            let selected = idx == state.selected_idx;
                            let fill = if selected {
                                pal.accent_teal_subtle
                            } else {
                                Color32::TRANSPARENT
                            };
                            let border = if selected {
                                Stroke::new(1.0, pal.accent_teal)
                            } else {
                                Stroke::NONE
                            };

                            let resp = egui::Frame::new()
                                .fill(fill)
                                .stroke(border)
                                .corner_radius(CornerRadius::same(7))
                                .inner_margin(Margin::symmetric(10, 7))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        egui::Frame::new()
                                            .fill(pal.bg_elevated)
                                            .stroke(Stroke::new(1.0, pal.border_hairline))
                                            .corner_radius(CornerRadius::same(4))
                                            .inner_margin(Margin::symmetric(6, 2))
                                            .show(ui, |ui| {
                                                ui.label(
                                                    RichText::new(item.category)
                                                        .size(10.0)
                                                        .strong()
                                                        .monospace()
                                                        .color(if selected {
                                                            pal.accent_teal
                                                        } else {
                                                            pal.text_muted
                                                        }),
                                                );
                                            });
                                        ui.add_space(4.0);
                                        ui.label(
                                            RichText::new(&item.title)
                                                .strong()
                                                .color(pal.text_primary),
                                        );
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                ui.label(
                                                    RichText::new(&item.subtitle)
                                                        .size(11.5)
                                                        .monospace()
                                                        .color(pal.text_muted),
                                                );
                                            },
                                        );
                                    });
                                })
                                .response
                                .interact(egui::Sense::click());

                            if resp.hovered() {
                                state.selected_idx = idx;
                            }
                            if resp.clicked() {
                                chosen = item.action.clone();
                                state.open = false;
                            }
                        }
                    }
                });
        },
    );

    if !open {
        state.open = false;
    }
    chosen
}

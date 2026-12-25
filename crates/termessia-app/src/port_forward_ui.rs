use std::collections::HashMap;

use eframe::egui::{self, CornerRadius, Margin, RichText, Stroke};
use termessia_core::{PortForwardEvent, PortForwardKind, PortForwardRule, SshSessionHandle};
use uuid::Uuid;

use crate::theme::{palette, primary_button};

/// State for managing port forwarding tunnels within an active SSH tab.
pub struct PortForwardPaneState {
    pub rules: Vec<PortForwardRule>,
    pub active_ports: HashMap<Uuid, u16>,
    pub rule_errors: HashMap<Uuid, String>,

    // New tunnel form fields
    pub form_label: String,
    pub form_kind: PortForwardKind,
    pub form_bind_host: String,
    pub form_bind_port: String,
    pub form_target_host: String,
    pub form_target_port: String,
    pub form_auto_start: bool,
    pub form_error: Option<String>,
}

impl PortForwardPaneState {
    pub fn with_rules(rules: Vec<PortForwardRule>) -> Self {
        Self {
            rules,
            active_ports: HashMap::new(),
            rule_errors: HashMap::new(),
            form_label: String::new(),
            form_kind: PortForwardKind::Local,
            form_bind_host: "127.0.0.1".into(),
            form_bind_port: "8080".into(),
            form_target_host: "127.0.0.1".into(),
            form_target_port: "80".into(),
            form_auto_start: false,
            form_error: None,
        }
    }

    pub fn active_count(&self) -> usize {
        self.active_ports.len()
    }

    pub fn handle_event(&mut self, event: PortForwardEvent) {
        match event {
            PortForwardEvent::Started {
                rule_id,
                bound_port,
            } => {
                self.rule_errors.remove(&rule_id);
                self.active_ports.insert(rule_id, bound_port);
            }
            PortForwardEvent::Stopped { rule_id } => {
                self.active_ports.remove(&rule_id);
            }
            PortForwardEvent::Error { rule_id, message } => {
                self.active_ports.remove(&rule_id);
                self.rule_errors.insert(rule_id, message);
            }
        }
    }
}

/// Renders the Port Forwarding management pane.
/// Returns `true` if `state.rules` changed (so caller can persist into the saved `HostEntry`).
pub fn show_port_forward_pane(
    ui: &mut egui::Ui,
    state: &mut PortForwardPaneState,
    handle: &SshSessionHandle,
    connected: bool,
    is_saved_host: bool,
) -> bool {
    let pal = palette();
    let mut rules_changed = false;

    egui::Frame::new()
        .fill(pal.bg_root)
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.label(
                    RichText::new("SSH Port Forwarding")
                        .size(16.0)
                        .strong()
                        .color(pal.text_primary),
                );
                ui.label(
                    RichText::new(if is_saved_host {
                        "Local (-L), Remote (-R), and Dynamic SOCKS5 (-D) tunnels. Rules are saved encrypted with this host."
                    } else {
                        "Local (-L), Remote (-R), and Dynamic SOCKS5 (-D) tunnels for this session."
                    })
                    .size(12.0)
                    .color(pal.text_muted),
                );
                ui.add_space(12.0);

                // --- Existing rules ---
                let mut remove_idx: Option<usize> = None;
                if state.rules.is_empty() {
                    ui.label(
                        RichText::new("No port forwarding rules configured yet.")
                            .color(pal.text_muted),
                    );
                } else {
                    for (idx, rule) in state.rules.iter().enumerate() {
                        let bound_port = state.active_ports.get(&rule.id).copied();
                        let err_msg = state.rule_errors.get(&rule.id).cloned();

                        egui::Frame::new()
                            .fill(pal.bg_surface)
                            .stroke(Stroke::new(
                                1.0,
                                if bound_port.is_some() {
                                    pal.accent_teal
                                } else {
                                    pal.border_subtle
                                },
                            ))
                            .corner_radius(CornerRadius::same(6))
                            .inner_margin(Margin::same(10))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    let kind_badge = match rule.kind {
                                        PortForwardKind::Local => "-L Local",
                                        PortForwardKind::Remote => "-R Remote",
                                        PortForwardKind::Dynamic => "-D SOCKS5",
                                    };
                                    ui.label(
                                        RichText::new(kind_badge)
                                            .monospace()
                                            .strong()
                                            .color(pal.accent_teal),
                                    );
                                    if !rule.label.is_empty() {
                                        ui.label(RichText::new(&rule.label).strong());
                                    }
                                    if rule.auto_start {
                                        ui.label(
                                            RichText::new("[Auto]")
                                                .size(11.0)
                                                .color(pal.text_muted),
                                        );
                                    }

                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui.small_button("Remove").clicked() {
                                                if bound_port.is_some() {
                                                    handle.stop_port_forward(rule.id);
                                                }
                                                remove_idx = Some(idx);
                                            }

                                            if let Some(port) = bound_port {
                                                if ui.small_button("Stop").clicked() {
                                                    handle.stop_port_forward(rule.id);
                                                }
                                                ui.label(
                                                    RichText::new(format!("Active (:{port})"))
                                                        .size(11.5)
                                                        .strong()
                                                        .color(pal.status_ok),
                                                );
                                            } else {
                                                ui.add_enabled_ui(connected, |ui| {
                                                    if ui.small_button("Start").clicked() {
                                                        handle.start_port_forward(rule.clone());
                                                    }
                                                });
                                                ui.label(
                                                    RichText::new("Stopped")
                                                        .size(11.5)
                                                        .color(pal.text_muted),
                                                );
                                            }
                                        },
                                    );
                                });

                                let spec = match rule.kind {
                                    PortForwardKind::Dynamic => {
                                        format!("SOCKS5 proxy on {}:{}", rule.bind_host, rule.bind_port)
                                    }
                                    PortForwardKind::Local => format!(
                                        "Local {}:{}  →  Remote {}:{}",
                                        rule.bind_host,
                                        rule.bind_port,
                                        rule.target_host,
                                        rule.target_port
                                    ),
                                    PortForwardKind::Remote => format!(
                                        "Remote {}:{}  →  Local {}:{}",
                                        rule.bind_host,
                                        rule.bind_port,
                                        rule.target_host,
                                        rule.target_port
                                    ),
                                };
                                ui.label(
                                    RichText::new(spec)
                                        .monospace()
                                        .size(12.0)
                                        .color(pal.text_primary),
                                );

                                if let Some(err) = err_msg {
                                    ui.label(
                                        RichText::new(err).size(11.5).color(pal.status_danger),
                                    );
                                }
                            });
                        ui.add_space(6.0);
                    }
                }

                if let Some(idx) = remove_idx {
                    state.rules.remove(idx);
                    rules_changed = true;
                }

                ui.add_space(14.0);
                ui.separator();
                ui.add_space(10.0);

                // --- Add new rule form ---
                egui::Frame::new()
                    .fill(pal.bg_surface)
                    .stroke(Stroke::new(1.0, pal.border_subtle))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(14))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new("Add Port Forward Rule")
                                .size(14.0)
                                .strong()
                                .color(pal.text_primary),
                        );
                        ui.add_space(8.0);

                        ui.horizontal(|ui| {
                            ui.selectable_value(
                                &mut state.form_kind,
                                PortForwardKind::Local,
                                "Local (-L)",
                            );
                            ui.selectable_value(
                                &mut state.form_kind,
                                PortForwardKind::Remote,
                                "Remote (-R)",
                            );
                            ui.selectable_value(
                                &mut state.form_kind,
                                PortForwardKind::Dynamic,
                                "Dynamic SOCKS5 (-D)",
                            );
                        });
                        ui.add_space(8.0);

                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Label:").size(12.0).color(pal.text_muted));
                            ui.add(
                                egui::TextEdit::singleline(&mut state.form_label)
                                    .desired_width(240.0)
                                    .hint_text("e.g. Postgres / Web UI / Proxy"),
                            );
                            if is_saved_host {
                                ui.checkbox(&mut state.form_auto_start, "Auto-start on connect");
                            }
                        });
                        ui.add_space(8.0);

                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Bind:").size(12.0).color(pal.text_muted));
                            ui.add(
                                egui::TextEdit::singleline(&mut state.form_bind_host)
                                    .desired_width(120.0),
                            );
                            ui.label(":");
                            ui.add(
                                egui::TextEdit::singleline(&mut state.form_bind_port)
                                    .desired_width(70.0),
                            );

                            if state.form_kind != PortForwardKind::Dynamic {
                                ui.label("  →  ");
                                ui.label(
                                    RichText::new("Target:").size(12.0).color(pal.text_muted),
                                );
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.form_target_host)
                                        .desired_width(140.0),
                                );
                                ui.label(":");
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.form_target_port)
                                        .desired_width(70.0),
                                );
                            }
                        });

                        if let Some(err) = &state.form_error {
                            ui.add_space(6.0);
                            ui.label(RichText::new(err).color(pal.status_danger));
                        }

                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui.add(primary_button("Add & Start")).clicked() {
                                match build_rule(state) {
                                    Ok(rule) => {
                                        state.form_error = None;
                                        if connected {
                                            handle.start_port_forward(rule.clone());
                                        }
                                        state.rules.push(rule);
                                        state.form_label.clear();
                                        rules_changed = true;
                                    }
                                    Err(msg) => state.form_error = Some(msg),
                                }
                            }
                            if ui.button("Add Only").clicked() {
                                match build_rule(state) {
                                    Ok(rule) => {
                                        state.form_error = None;
                                        state.rules.push(rule);
                                        state.form_label.clear();
                                        rules_changed = true;
                                    }
                                    Err(msg) => state.form_error = Some(msg),
                                }
                            }
                        });
                    });
            });
        });

    rules_changed
}

fn build_rule(state: &PortForwardPaneState) -> Result<PortForwardRule, String> {
    let bind_host = state.form_bind_host.trim();
    if bind_host.is_empty() {
        return Err("Bind host is required (e.g. 127.0.0.1).".into());
    }
    let bind_port: u16 = state
        .form_bind_port
        .trim()
        .parse()
        .map_err(|_| "Bind port must be 0..=65535.".to_owned())?;

    let (target_host, target_port) = if state.form_kind == PortForwardKind::Dynamic {
        (String::new(), 0)
    } else {
        let th = state.form_target_host.trim();
        if th.is_empty() {
            return Err("Target host is required.".into());
        }
        let tp: u16 = state
            .form_target_port
            .trim()
            .parse()
            .map_err(|_| "Target port must be 1..=65535.".to_owned())?;
        if tp == 0 {
            return Err("Target port must be greater than 0.".into());
        }
        (th.to_owned(), tp)
    };

    Ok(PortForwardRule {
        id: Uuid::new_v4(),
        label: state.form_label.trim().to_owned(),
        kind: state.form_kind.clone(),
        bind_host: bind_host.to_owned(),
        bind_port,
        target_host,
        target_port,
        auto_start: state.form_auto_start,
    })
}

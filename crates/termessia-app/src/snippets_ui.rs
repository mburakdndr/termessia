use chrono::Utc;
use eframe::egui::{self, CornerRadius, Margin, RichText, Stroke};
use termessia_core::{RecordMeta, SnippetEntry, VaultData, VaultRecord};
use uuid::Uuid;

use crate::theme::{palette, primary_button};

#[derive(Debug, Default)]
pub struct SnippetsDrawerState {
    pub open: bool,
    pub search_query: String,
    pub editing_id: Option<Uuid>,
    pub show_editor: bool,
    pub form_name: String,
    pub form_command: String,
    pub form_description: String,
    pub form_tags_csv: String,
    pub form_error: Option<String>,
}

impl SnippetsDrawerState {
    pub fn open_new(&mut self) {
        self.editing_id = None;
        self.form_name.clear();
        self.form_command.clear();
        self.form_description.clear();
        self.form_tags_csv.clear();
        self.form_error = None;
        self.show_editor = true;
    }

    pub fn open_edit(&mut self, snippet: &SnippetEntry) {
        self.editing_id = Some(snippet.id());
        self.form_name = snippet.name.clone();
        self.form_command = snippet.command.clone();
        self.form_description = snippet.description.clone();
        self.form_tags_csv = snippet.tags.join(", ");
        self.form_error = None;
        self.show_editor = true;
    }
}

pub enum SnippetAction {
    None,
    RunCommand { command: String, execute: bool },
    SaveSnippet(SnippetEntry),
    DeleteSnippet(Uuid),
}

pub fn show_snippets_drawer(
    ui: &mut egui::Ui,
    state: &mut SnippetsDrawerState,
    data: &VaultData,
    has_active_terminal: bool,
) -> SnippetAction {
    let pal = palette();
    let mut action = SnippetAction::None;

    egui::Frame::new()
        .fill(pal.bg_surface)
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.set_min_height(ui.available_height());
            // Header
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Snippets")
                        .size(15.0)
                        .strong()
                        .color(pal.text_primary),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("×").clicked() {
                        state.open = false;
                    }
                    if ui.add(primary_button("+ Snippet")).clicked() {
                        state.open_new();
                    }
                });
            });

            ui.add_space(6.0);
            ui.add(
                egui::TextEdit::singleline(&mut state.search_query)
                    .desired_width(ui.available_width())
                    .hint_text("Filter snippets…"),
            );
            ui.add_space(8.0);

            // Inline editor when adding or editing
            if state.show_editor {
                egui::Frame::new()
                    .fill(pal.bg_elevated)
                    .stroke(Stroke::new(1.0, pal.accent_teal))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(if state.editing_id.is_some() {
                                "Edit Snippet"
                            } else {
                                "New Snippet"
                            })
                            .strong()
                            .color(pal.accent_teal),
                        );
                        ui.add_space(6.0);
                        ui.label(RichText::new("Name").size(11.5).color(pal.text_muted));
                        ui.add(
                            egui::TextEdit::singleline(&mut state.form_name)
                                .desired_width(ui.available_width())
                                .hint_text("e.g. Tail Nginx Logs"),
                        );
                        ui.add_space(4.0);
                        ui.label(RichText::new("Command").size(11.5).color(pal.text_muted));
                        ui.add(
                            egui::TextEdit::multiline(&mut state.form_command)
                                .desired_width(ui.available_width())
                                .desired_rows(3)
                                .font(egui::TextStyle::Monospace)
                                .hint_text("sudo tail -f /var/log/nginx/error.log"),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new("Description (optional)")
                                .size(11.5)
                                .color(pal.text_muted),
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut state.form_description)
                                .desired_width(ui.available_width()),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new("Tags (comma separated)")
                                .size(11.5)
                                .color(pal.text_muted),
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut state.form_tags_csv)
                                .desired_width(ui.available_width())
                                .hint_text("ops, logs"),
                        );

                        if let Some(err) = &state.form_error {
                            ui.add_space(4.0);
                            ui.label(RichText::new(err).size(11.5).color(pal.status_danger));
                        }

                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if ui.add(primary_button("Save")).clicked() {
                                let name = state.form_name.trim();
                                let cmd = state.form_command.trim();
                                if name.is_empty() || cmd.is_empty() {
                                    state.form_error =
                                        Some("Name and command are required.".into());
                                } else {
                                    let now = Utc::now();
                                    let meta = if let Some(prev) = state
                                        .editing_id
                                        .and_then(|id| data.snippets.get(&id))
                                    {
                                        let mut m = prev.meta.clone();
                                        m.restore(now);
                                        m
                                    } else {
                                        RecordMeta::new_at(now)
                                    };
                                    let tags: Vec<String> = state
                                        .form_tags_csv
                                        .split(',')
                                        .map(|s| s.trim().to_owned())
                                        .filter(|s| !s.is_empty())
                                        .collect();
                                    action = SnippetAction::SaveSnippet(SnippetEntry {
                                        meta,
                                        name: name.to_owned(),
                                        command: cmd.to_owned(),
                                        description: state.form_description.trim().to_owned(),
                                        tags,
                                    });
                                    state.show_editor = false;
                                }
                            }
                            if ui.button("Cancel").clicked() {
                                state.show_editor = false;
                            }
                        });
                    });
                ui.add_space(8.0);
            }

            let q = state.search_query.trim().to_lowercase();
            let mut snippets: Vec<&SnippetEntry> = data
                .active_snippets()
                .filter(|s| {
                    if q.is_empty() {
                        return true;
                    }
                    s.name.to_lowercase().contains(&q)
                        || s.command.to_lowercase().contains(&q)
                        || s.description.to_lowercase().contains(&q)
                        || s.tags.iter().any(|t| t.to_lowercase().contains(&q))
                })
                .collect();
            snippets.sort_by_key(|a| a.name.to_lowercase());

            let mut edit_target: Option<SnippetEntry> = None;

            egui::ScrollArea::vertical()
                .id_salt("snippets_list_scroll")
                .show(ui, |ui| {
                    if snippets.is_empty() {
                        ui.add_space(12.0);
                        ui.label(
                            RichText::new(
                                "No snippets yet.\nSave reusable commands encrypted in your vault.",
                            )
                            .size(12.0)
                            .color(pal.text_muted),
                        );
                    } else {
                        for snippet in snippets {
                            ui.push_id(snippet.id(), |ui| {
                                egui::Frame::new()
                                    .fill(pal.bg_elevated)
                                    .stroke(Stroke::new(1.0, pal.border_subtle))
                                    .corner_radius(CornerRadius::same(6))
                                    .inner_margin(Margin::same(8))
                                    .show(ui, |ui| {
                                        ui.set_width((ui.available_width() - 16.0).max(150.0));
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                RichText::new(&snippet.name)
                                                    .strong()
                                                    .color(pal.text_primary),
                                            );
                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    ui.add_enabled_ui(has_active_terminal, |ui| {
                                                        if ui
                                                            .small_button("Run ▶")
                                                            .on_hover_text(
                                                                "Send command + Enter to active terminal",
                                                            )
                                                            .clicked()
                                                        {
                                                            action = SnippetAction::RunCommand {
                                                                command: snippet.command.clone(),
                                                                execute: true,
                                                            };
                                                        }
                                                        if ui
                                                            .small_button("Insert")
                                                            .on_hover_text(
                                                                "Paste command into terminal without running",
                                                            )
                                                            .clicked()
                                                        {
                                                            action = SnippetAction::RunCommand {
                                                                command: snippet.command.clone(),
                                                                execute: false,
                                                            };
                                                        }
                                                    });
                                                },
                                            );
                                        });

                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&snippet.command)
                                                    .monospace()
                                                    .size(11.5)
                                                    .color(pal.accent_teal),
                                            )
                                            .wrap(),
                                        );
                                        if !snippet.description.is_empty() {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(&snippet.description)
                                                        .size(11.0)
                                                        .color(pal.text_muted),
                                                )
                                                .wrap(),
                                            );
                                        }

                                        ui.horizontal(|ui| {
                                            for tag in snippet.tags.iter().take(3) {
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
                                                                    .size(10.5)
                                                                    .color(pal.status_danger),
                                                            )
                                                            .frame(false),
                                                        )
                                                        .clicked()
                                                    {
                                                        action = SnippetAction::DeleteSnippet(
                                                            snippet.id(),
                                                        );
                                                    }
                                                    if ui
                                                        .add(
                                                            egui::Button::new(
                                                                RichText::new("Edit")
                                                                    .size(10.5)
                                                                    .color(pal.text_muted),
                                                            )
                                                            .frame(false),
                                                        )
                                                        .clicked()
                                                    {
                                                        edit_target = Some(snippet.clone());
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

            if let Some(target) = edit_target {
                state.open_edit(&target);
            }
        });

    action
}

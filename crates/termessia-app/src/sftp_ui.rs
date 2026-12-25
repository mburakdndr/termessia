use eframe::egui::{self, CornerRadius, Key, Margin, RichText, Stroke};
use termessia_core::{
    RemoteFileEntry, SftpCommand, SftpEvent, SshSessionHandle, TransferDirection, join_remote_path,
    remote_parent_dir,
};
use uuid::Uuid;

use crate::theme::{palette, primary_button, text_input};

/// 2 MiB inline editor safety limit so huge binary logs never freeze memory.
const INLINE_EDITOR_MAX_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct TransferProgressState {
    pub label: String,
    pub direction: TransferDirection,
    pub bytes_transferred: u64,
    pub total_bytes: Option<u64>,
    pub done: bool,
}

#[derive(Debug, Clone)]
pub struct RemoteEditorState {
    pub remote_path: String,
    pub content: String,
    pub dirty: bool,
    pub saving: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SftpSortField {
    #[default]
    Name,
    Size,
    Modified,
}

#[derive(Debug, Default)]
pub struct SftpPaneState {
    pub initialized: bool,
    pub current_path: String,
    pub path_input: String,
    pub entries: Vec<RemoteFileEntry>,
    pub loading: bool,
    pub status_message: Option<(String, bool)>,
    pub active_transfer: Option<TransferProgressState>,
    pub show_hidden: bool,
    pub sort_by: SftpSortField,
    pub show_new_folder: bool,
    pub new_folder_name: String,
    pub show_new_file: bool,
    pub new_file_name: String,
    pub renaming: Option<(String, String)>,
    pub chmod_target: Option<(String, String)>,
    pub confirm_delete: Option<(String, bool)>,
    pub editor: Option<RemoteEditorState>,
}

impl SftpPaneState {
    pub fn ensure_initialized(&mut self, handle: &SshSessionHandle) {
        if !self.initialized {
            self.initialized = true;
            self.loading = true;
            handle.send_sftp(SftpCommand::ListDir { path: None });
        }
    }

    pub fn handle_event(&mut self, event: SftpEvent, handle: &SshSessionHandle) {
        match event {
            SftpEvent::DirListed { path, entries } => {
                self.current_path = path.clone();
                self.path_input = path;
                self.entries = entries;
                self.loading = false;
            }
            SftpEvent::TransferProgress {
                label,
                direction,
                bytes_transferred,
                total_bytes,
                done,
                ..
            } => {
                self.active_transfer = Some(TransferProgressState {
                    label,
                    direction,
                    bytes_transferred,
                    total_bytes,
                    done,
                });
            }
            SftpEvent::TextFileLoaded {
                remote_path,
                content,
            } => {
                self.loading = false;
                self.editor = Some(RemoteEditorState {
                    remote_path,
                    content,
                    dirty: false,
                    saving: false,
                });
            }
            SftpEvent::OperationDone {
                message,
                refresh_dir,
            } => {
                self.status_message = Some((message, false));
                if let Some(ed) = &mut self.editor
                    && ed.saving
                {
                    ed.saving = false;
                    ed.dirty = false;
                }
                if let Some(dir) = refresh_dir {
                    self.loading = true;
                    handle.send_sftp(SftpCommand::ListDir { path: Some(dir) });
                }
            }
            SftpEvent::Error(msg) => {
                self.loading = false;
                if let Some(ed) = &mut self.editor {
                    ed.saving = false;
                }
                self.status_message = Some((msg, true));
            }
        }
    }
}

pub fn show_sftp_pane(
    ui: &mut egui::Ui,
    state: &mut SftpPaneState,
    handle: &SshSessionHandle,
    connected: bool,
) {
    let pal = palette();
    if !connected {
        ui.add_space(24.0);
        ui.vertical_centered(|ui| {
            ui.label(
                RichText::new("Connect to the SSH server first to browse files via SFTP.")
                    .color(pal.text_muted),
            );
        });
        return;
    }

    state.ensure_initialized(handle);

    // Built-in Remote Config / Text File Editor view
    if state.editor.is_some() {
        show_remote_editor(ui, state, handle);
        return;
    }

    // Drag-and-drop file upload from Finder / Explorer / Linux file manager
    let hovering_files = ui.ctx().input(|i| !i.raw.hovered_files.is_empty());
    let dropped_files = ui.ctx().input(|i| i.raw.dropped_files.clone());
    if !dropped_files.is_empty() && !state.current_path.is_empty() {
        for file in dropped_files {
            if let Some(local_path) = file.path
                && local_path.is_file()
                && let Some(fname) = local_path.file_name().and_then(|n| n.to_str())
            {
                let remote_path = join_remote_path(&state.current_path, fname);
                handle.send_sftp(SftpCommand::UploadFile {
                    transfer_id: Uuid::new_v4(),
                    local_path,
                    remote_path,
                });
            }
        }
    }

    egui::Frame::new()
        .fill(pal.bg_root)
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            // Drop-zone visual banner when dragging local files over window
            if hovering_files {
                egui::Frame::new()
                    .fill(pal.accent_teal_subtle)
                    .stroke(Stroke::new(1.5, pal.accent_teal))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.vertical_centered(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "Drop files here to upload to {}",
                                    if state.current_path.is_empty() {
                                        "/"
                                    } else {
                                        &state.current_path
                                    }
                                ))
                                .strong()
                                .color(pal.accent_teal),
                            );
                        });
                    });
                ui.add_space(8.0);
            }

            // Toolbar: navigation & actions
            ui.horizontal(|ui| {
                if ui
                    .button("↑ Up")
                    .on_hover_text("Go to parent directory")
                    .clicked()
                {
                    let parent = remote_parent_dir(&state.current_path);
                    state.loading = true;
                    handle.send_sftp(SftpCommand::ListDir { path: Some(parent) });
                }

                let path_edit = ui.add(
                    text_input(&mut state.path_input, "/path/on/server")
                        .desired_width((ui.available_width() - 330.0).max(160.0))
                        .font(egui::TextStyle::Monospace),
                );
                if (path_edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)))
                    || ui.button("Go").clicked()
                {
                    let target = state.path_input.trim().to_owned();
                    if !target.is_empty() {
                        state.loading = true;
                        handle.send_sftp(SftpCommand::ListDir { path: Some(target) });
                    }
                }

                if ui.button("Refresh").clicked() {
                    state.loading = true;
                    let target = if state.current_path.is_empty() {
                        None
                    } else {
                        Some(state.current_path.clone())
                    };
                    handle.send_sftp(SftpCommand::ListDir { path: target });
                }

                if ui.button("+ Folder").clicked() {
                    state.show_new_folder = !state.show_new_folder;
                    state.show_new_file = false;
                    state.new_folder_name.clear();
                }

                if ui
                    .button("+ File")
                    .on_hover_text("Create a new remote file and open it in the built-in editor")
                    .clicked()
                {
                    state.show_new_file = !state.show_new_file;
                    state.show_new_folder = false;
                    state.new_file_name.clear();
                }

                if ui.add(primary_button("Upload…")).clicked()
                    && let Some(local_path) = rfd::FileDialog::new().pick_file()
                    && let Some(fname) = local_path.file_name().and_then(|n| n.to_str())
                {
                    let remote_path = join_remote_path(&state.current_path, fname);
                    handle.send_sftp(SftpCommand::UploadFile {
                        transfer_id: Uuid::new_v4(),
                        local_path,
                        remote_path,
                    });
                }
            });

            // Secondary SFTP toolbar: dotfiles toggle + sort selector
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.checkbox(&mut state.show_hidden, "Show .dotfiles");
                ui.add_space(10.0);
                ui.label(RichText::new("Sort:").size(12.0).color(pal.text_muted));
                ui.selectable_value(&mut state.sort_by, SftpSortField::Name, "Name");
                ui.selectable_value(&mut state.sort_by, SftpSortField::Size, "Size");
                ui.selectable_value(&mut state.sort_by, SftpSortField::Modified, "Modified");
            });

            if state.show_new_file {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("New file:").size(12.0).color(pal.text_muted));
                    ui.add(
                        text_input(&mut state.new_file_name, "e.g. .env or nginx.conf")
                            .desired_width(240.0),
                    );
                    if ui.add(primary_button("Create & Edit")).clicked() {
                        let name = state.new_file_name.trim();
                        if !name.is_empty() && !state.current_path.is_empty() {
                            let remote_path = join_remote_path(&state.current_path, name);
                            state.editor = Some(RemoteEditorState {
                                remote_path,
                                content: String::new(),
                                dirty: true,
                                saving: false,
                            });
                            state.new_file_name.clear();
                            state.show_new_file = false;
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        state.show_new_file = false;
                    }
                });
            }

            if state.show_new_folder {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("New folder:").size(12.0).color(pal.text_muted));
                    ui.add(
                        text_input(&mut state.new_folder_name, "folder-name").desired_width(220.0),
                    );
                    if ui.add(primary_button("Create")).clicked() {
                        let name = state.new_folder_name.trim();
                        if !name.is_empty() {
                            let remote_path = join_remote_path(&state.current_path, name);
                            handle.send_sftp(SftpCommand::CreateDir { remote_path });
                            state.new_folder_name.clear();
                            state.show_new_folder = false;
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        state.show_new_folder = false;
                    }
                });
            }

            let mut commit_rename: Option<(String, String)> = None;
            let mut cancel_rename = false;
            if let Some((old_path, new_name)) = &mut state.renaming {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("Rename {} →", old_path))
                            .size(12.0)
                            .color(pal.status_warn),
                    );
                    ui.add(text_input(new_name, "new-name").desired_width(220.0));
                    if ui.add(primary_button("Apply")).clicked() {
                        let trimmed = new_name.trim();
                        if !trimmed.is_empty() {
                            let parent = remote_parent_dir(old_path);
                            commit_rename =
                                Some((old_path.clone(), join_remote_path(&parent, trimmed)));
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        cancel_rename = true;
                    }
                });
            }
            if let Some((old_path, new_path)) = commit_rename {
                handle.send_sftp(SftpCommand::Rename { old_path, new_path });
                state.renaming = None;
            } else if cancel_rename {
                state.renaming = None;
            }

            let mut commit_chmod: Option<(String, u32)> = None;
            let mut cancel_chmod = false;
            if let Some((target_path, mode_str)) = &mut state.chmod_target {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("chmod {target_path} →"))
                            .size(12.0)
                            .color(pal.accent_teal),
                    );
                    ui.add(
                        text_input(mode_str, "0644 or 0755")
                            .font(egui::TextStyle::Monospace)
                            .desired_width(110.0),
                    );
                    if ui.add(primary_button("Apply")).clicked() {
                        let cleaned = mode_str.trim().trim_start_matches("0o");
                        if let Ok(mode) = u32::from_str_radix(cleaned, 8) {
                            commit_chmod = Some((target_path.clone(), mode & 0o7777));
                        } else {
                            state.status_message =
                                Some(("Enter a valid octal mode like 0644 or 0755.".into(), true));
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        cancel_chmod = true;
                    }
                });
            }
            if let Some((remote_path, mode)) = commit_chmod {
                handle.send_sftp(SftpCommand::Chmod { remote_path, mode });
                state.chmod_target = None;
            } else if cancel_chmod {
                state.chmod_target = None;
            }

            let mut commit_delete: Option<(String, bool)> = None;
            let mut cancel_delete = false;
            if let Some((target_path, is_dir)) = &state.confirm_delete {
                ui.add_space(6.0);
                egui::Frame::new()
                    .fill(pal.bg_elevated)
                    .stroke(Stroke::new(1.0, pal.status_danger))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::same(8))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "Delete {} '{}'?",
                                    if *is_dir { "folder" } else { "file" },
                                    target_path
                                ))
                                .color(pal.status_danger),
                            );
                            if ui.small_button("Confirm Delete").clicked() {
                                commit_delete = Some((target_path.clone(), *is_dir));
                            }
                            if ui.small_button("Cancel").clicked() {
                                cancel_delete = true;
                            }
                        });
                    });
            }
            if let Some((remote_path, is_dir)) = commit_delete {
                handle.send_sftp(SftpCommand::Delete {
                    remote_path,
                    is_dir,
                });
                state.confirm_delete = None;
            } else if cancel_delete {
                state.confirm_delete = None;
            }

            if let Some(tr) = &state.active_transfer {
                ui.add_space(6.0);
                let dir_label = match tr.direction {
                    TransferDirection::Upload => "Uploading",
                    TransferDirection::Download => "Downloading",
                };
                let frac = tr
                    .total_bytes
                    .filter(|t| *t > 0)
                    .map(|t| (tr.bytes_transferred as f32 / t as f32).clamp(0.0, 1.0))
                    .unwrap_or(if tr.done { 1.0 } else { 0.5 });
                let text = format!(
                    "{dir_label} {}: {}{}",
                    tr.label,
                    format_size(tr.bytes_transferred),
                    tr.total_bytes
                        .map(|t| format!(" / {}", format_size(t)))
                        .unwrap_or_default()
                );
                ui.add(egui::ProgressBar::new(frac).text(text).desired_height(18.0));
            }

            if let Some((msg, is_err)) = &state.status_message {
                ui.add_space(4.0);
                ui.label(RichText::new(msg).size(12.0).color(if *is_err {
                    pal.status_danger
                } else {
                    pal.status_ok
                }));
            }

            ui.add_space(6.0);
            ui.label(
                RichText::new(
                    "Tip: Drag & drop files from Finder/Explorer onto this view to upload, or click 'Edit' on config/text files.",
                )
                .size(11.0)
                .color(pal.text_muted),
            );
            ui.separator();

            if state.loading {
                ui.label(RichText::new("Loading…").color(pal.status_warn));
            }

            let mut navigate_to: Option<String> = None;
            let mut download_entry: Option<(String, String)> = None;
            let mut edit_remote: Option<String> = None;
            let mut start_rename: Option<(String, String)> = None;
            let mut start_chmod: Option<(String, String)> = None;
            let mut ask_delete: Option<(String, bool)> = None;

            let mut visible_entries: Vec<&RemoteFileEntry> = state
                .entries
                .iter()
                .filter(|e| state.show_hidden || !e.name.starts_with('.'))
                .collect();
            visible_entries.sort_by(|a, b| {
                b.is_dir.cmp(&a.is_dir).then_with(|| match state.sort_by {
                    SftpSortField::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                    SftpSortField::Size => b.size.cmp(&a.size),
                    SftpSortField::Modified => b.modified.cmp(&a.modified),
                })
            });

            egui::ScrollArea::vertical()
                .id_salt("sftp_file_table_scroll")
                .show(ui, |ui| {
                    if visible_entries.is_empty() && !state.loading {
                        ui.add_space(12.0);
                        ui.label(
                            RichText::new(if state.entries.is_empty() {
                                "Directory is empty."
                            } else {
                                "Only hidden (.dotfiles) in this directory — toggle 'Show .dotfiles' above."
                            })
                            .color(pal.text_muted),
                        );
                    } else {
                        for entry in visible_entries {
                            egui::Frame::new()
                                .fill(pal.bg_surface)
                                .stroke(Stroke::new(1.0, pal.border_hairline))
                                .corner_radius(CornerRadius::same(6))
                                .inner_margin(Margin::symmetric(10, 6))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        let kind_tag = if entry.is_dir {
                                            "[DIR]"
                                        } else if entry.is_symlink {
                                            "[LNK]"
                                        } else {
                                            "     "
                                        };
                                        ui.label(
                                            RichText::new(kind_tag)
                                                .monospace()
                                                .size(11.5)
                                                .color(if entry.is_dir {
                                                    pal.accent_teal
                                                } else {
                                                    pal.text_muted
                                                }),
                                        );

                                        if entry.is_dir {
                                            if ui
                                                .add(
                                                    egui::Button::new(
                                                        RichText::new(&entry.name)
                                                            .strong()
                                                            .color(pal.text_primary),
                                                    )
                                                    .frame(false),
                                                )
                                                .clicked()
                                            {
                                                navigate_to = Some(entry.path.clone());
                                            }
                                        } else {
                                            ui.label(
                                                RichText::new(&entry.name).color(pal.text_primary),
                                            );
                                        }

                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                if ui.small_button("Del").clicked() {
                                                    ask_delete =
                                                        Some((entry.path.clone(), entry.is_dir));
                                                }
                                                if ui.small_button("chmod").clicked() {
                                                    let cur = entry
                                                        .permissions
                                                        .map(|p| format!("{:04o}", p & 0o7777))
                                                        .unwrap_or_else(|| "0644".into());
                                                    start_chmod = Some((entry.path.clone(), cur));
                                                }
                                                if ui.small_button("Rename").clicked() {
                                                    start_rename = Some((
                                                        entry.path.clone(),
                                                        entry.name.clone(),
                                                    ));
                                                }
                                                if ui
                                                    .small_button("Path")
                                                    .on_hover_text("Copy full remote path")
                                                    .clicked()
                                                {
                                                    ui.ctx().copy_text(entry.path.clone());
                                                    state.status_message = Some((
                                                        format!("Copied {}", entry.path),
                                                        false,
                                                    ));
                                                }
                                                if !entry.is_dir {
                                                    if ui.small_button("Download").clicked() {
                                                        download_entry = Some((
                                                            entry.path.clone(),
                                                            entry.name.clone(),
                                                        ));
                                                    }
                                                    if ui
                                                        .small_button("Edit")
                                                        .on_hover_text(
                                                            "Open UTF-8 text/config file in built-in editor",
                                                        )
                                                        .clicked()
                                                    {
                                                        edit_remote = Some(entry.path.clone());
                                                    }
                                                }

                                                ui.add_space(10.0);
                                                if let Some(perms) = entry.permissions {
                                                    ui.label(
                                                        RichText::new(format!(
                                                            "{:04o}",
                                                            perms & 0o7777
                                                        ))
                                                        .monospace()
                                                        .size(11.0)
                                                        .color(pal.text_muted),
                                                    );
                                                }
                                                ui.add_space(8.0);
                                                if let Some(mod_time) = entry.modified {
                                                    ui.label(
                                                        RichText::new(
                                                            mod_time
                                                                .format("%Y-%m-%d %H:%M")
                                                                .to_string(),
                                                        )
                                                        .monospace()
                                                        .size(11.0)
                                                        .color(pal.text_muted),
                                                    );
                                                }
                                                ui.add_space(8.0);
                                                let size_str = if entry.is_dir {
                                                    "—".to_owned()
                                                } else {
                                                    format_size(entry.size)
                                                };
                                                ui.label(
                                                    RichText::new(size_str)
                                                        .monospace()
                                                        .size(11.5)
                                                        .color(pal.text_muted),
                                                );
                                            },
                                        );
                                    });
                                });
                            ui.add_space(3.0);
                        }
                    }
                });

            if let Some(path) = navigate_to {
                state.loading = true;
                handle.send_sftp(SftpCommand::ListDir { path: Some(path) });
            }
            if let Some(remote_path) = edit_remote {
                state.loading = true;
                handle.send_sftp(SftpCommand::ReadTextFile {
                    remote_path,
                    max_bytes: INLINE_EDITOR_MAX_BYTES,
                });
            }
            if let Some((remote_path, file_name)) = download_entry
                && let Some(local_path) = rfd::FileDialog::new()
                    .set_file_name(&file_name)
                    .save_file()
            {
                handle.send_sftp(SftpCommand::DownloadFile {
                    transfer_id: Uuid::new_v4(),
                    remote_path,
                    local_path,
                });
            }
            if let Some(pair) = start_rename {
                state.renaming = Some(pair);
            }
            if let Some(pair) = start_chmod {
                state.chmod_target = Some(pair);
            }
            if let Some(pair) = ask_delete {
                state.confirm_delete = Some(pair);
            }
        });
}

fn show_remote_editor(
    ui: &mut egui::Ui,
    state: &mut SftpPaneState,
    handle: &SshSessionHandle,
) {
    let pal = palette();
    let mut close_editor = false;
    let mut trigger_save = false;

    if ui.input(|i| i.modifiers.command && i.key_pressed(Key::S)) {
        trigger_save = true;
    }

    egui::Frame::new()
        .fill(pal.bg_root)
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            if let Some(ed) = &mut state.editor {
                ui.horizontal(|ui| {
                    if ui.button("← Back to Files").clicked() {
                        close_editor = true;
                    }
                    ui.label(
                        RichText::new(&ed.remote_path)
                            .monospace()
                            .strong()
                            .color(pal.accent_teal),
                    );
                    if ed.dirty {
                        ui.label(
                            RichText::new("• Modified")
                                .size(11.5)
                                .color(pal.status_warn),
                        );
                    }
                    let line_count = ed.content.lines().count().max(1);
                    ui.label(
                        RichText::new(format!(
                            "{} lines • {}",
                            line_count,
                            format_size(ed.content.len() as u64)
                        ))
                        .size(11.5)
                        .color(pal.text_muted),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let save_lbl = if ed.saving {
                            "Saving…"
                        } else {
                            "Save to Server (Cmd/Ctrl+S)"
                        };
                        ui.add_enabled_ui(!ed.saving, |ui| {
                            if ui.add(primary_button(save_lbl)).clicked() {
                                trigger_save = true;
                            }
                        });
                    });
                });

                if let Some((msg, is_err)) = &state.status_message {
                    ui.add_space(4.0);
                    ui.label(RichText::new(msg).size(12.0).color(if *is_err {
                        pal.status_danger
                    } else {
                        pal.status_ok
                    }));
                }

                ui.add_space(8.0);
                egui::Frame::new()
                    .fill(pal.bg_input)
                    .stroke(Stroke::new(1.0, pal.border_subtle))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        let avail = ui.available_size();
                        egui::ScrollArea::both()
                            .id_salt("sftp_remote_editor_scroll")
                            .show(ui, |ui| {
                                let resp = ui.add_sized(
                                    avail,
                                    egui::TextEdit::multiline(&mut ed.content)
                                        .frame(egui::Frame::NONE)
                                        .code_editor()
                                        .font(egui::TextStyle::Monospace),
                                );
                                if resp.changed() {
                                    ed.dirty = true;
                                }
                            });
                    });

                if trigger_save && !ed.saving {
                    ed.saving = true;
                    handle.send_sftp(SftpCommand::WriteTextFile {
                        remote_path: ed.remote_path.clone(),
                        content: ed.content.clone(),
                    });
                }
            }
        });

    if close_editor {
        state.editor = None;
    }
}

fn format_size(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

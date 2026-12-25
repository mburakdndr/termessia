use eframe::egui::{self, Align2, Color32, CornerRadius, FontId, Key, Margin, Pos2, Rect, Sense, Stroke, Vec2};
use termessia_core::{
    CursorKind, KeyModifiers, TerminalEmulator, TerminalKey, TerminalSearchMatch, TerminalSnapshot,
};

use crate::theme::{SELECTION_BG, palette, to_color32};

/// Context menu actions requested by right-clicking inside the terminal canvas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalContextAction {
    None,
    OpenFind,
    ClearScrollback,
    ExportTranscript,
    ToggleRecording,
    SplitHorizontal,
    SplitVertical,
    Reconnect,
    Disconnect,
}

/// Output produced by rendering and interacting with the terminal widget on one frame.
pub struct TerminalViewOutput {
    /// Encoded VT/ANSI bytes to send to the SSH channel.
    pub input_bytes: Vec<u8>,
    /// New `(cols, rows)` if the viewport size changed and requires a PTY resize.
    pub resized_to: Option<(usize, usize)>,
    /// Text the user asked to copy to clipboard.
    pub copy_text: Option<String>,
    /// Optional action chosen from the right-click context menu.
    pub context_action: TerminalContextAction,
    /// True if the user clicked this terminal pane (used to focus split panes).
    pub clicked: bool,
}

/// In-buffer scrollback search state (`Cmd/Ctrl+F`).
#[derive(Debug, Default)]
pub struct TerminalSearchState {
    pub open: bool,
    pub query: String,
    pub case_sensitive: bool,
    pub matches: Vec<TerminalSearchMatch>,
    pub current_idx: usize,
    pub focus_input: bool,
}

impl TerminalSearchState {
    pub fn open_find(&mut self) {
        self.open = true;
        self.focus_input = true;
    }

    pub fn recompute(&mut self, emulator: &TerminalEmulator) {
        if self.open && !self.query.is_empty() {
            self.matches = emulator.search(&self.query, self.case_sensitive);
            if self.current_idx >= self.matches.len() {
                self.current_idx = self.matches.len().saturating_sub(1);
            }
        } else {
            self.matches.clear();
            self.current_idx = 0;
        }
    }

    pub fn jump_next(&mut self, emulator: &mut TerminalEmulator) {
        if self.matches.is_empty() {
            return;
        }
        self.current_idx = (self.current_idx + 1) % self.matches.len();
        emulator.scroll_to_grid_line(self.matches[self.current_idx].grid_line);
    }

    pub fn jump_prev(&mut self, emulator: &mut TerminalEmulator) {
        if self.matches.is_empty() {
            return;
        }
        self.current_idx = if self.current_idx == 0 {
            self.matches.len() - 1
        } else {
            self.current_idx - 1
        };
        emulator.scroll_to_grid_line(self.matches[self.current_idx].grid_line);
    }
}

/// Persistent UI interaction state for a single terminal pane.
#[derive(Debug, Default)]
pub struct TerminalViewState {
    pub selection_anchor: Option<(usize, usize)>,
    pub selection_end: Option<(usize, usize)>,
    pub dragging_selection: bool,
    pub font_size: f32,
    pub search: TerminalSearchState,
}

impl TerminalViewState {
    pub fn new(font_size: f32) -> Self {
        Self {
            selection_anchor: None,
            selection_end: None,
            dragging_selection: false,
            font_size,
            search: TerminalSearchState::default(),
        }
    }

    pub fn selection_range(&self) -> Option<((usize, usize), (usize, usize))> {
        match (self.selection_anchor, self.selection_end) {
            (Some(a), Some(b)) if a != b => {
                if a <= b {
                    Some((a, b))
                } else {
                    Some((b, a))
                }
            }
            _ => None,
        }
    }

    pub fn clear_selection(&mut self) {
        self.selection_anchor = None;
        self.selection_end = None;
        self.dragging_selection = false;
    }
}

/// Renders an interactive `alacritty_terminal`-backed terminal grid in `egui` with
/// dynamic theme palette, in-buffer search highlights, and right-click context menu.
pub fn show_terminal_view(
    ui: &mut egui::Ui,
    emulator: &mut TerminalEmulator,
    view_state: &mut TerminalViewState,
    interactive: bool,
    is_connected: bool,
) -> TerminalViewOutput {
    let mut output = TerminalViewOutput {
        input_bytes: Vec::new(),
        resized_to: None,
        copy_text: None,
        context_action: TerminalContextAction::None,
        clicked: false,
    };

    // Optional docked Search bar at the top of the terminal pane
    if view_state.search.open {
        show_terminal_search_bar(ui, emulator, &mut view_state.search);
    }

    let font_size = view_state.font_size.clamp(10.0, 28.0);
    let font_id = FontId::monospace(font_size);

    let (cell_w, cell_h) = ui.fonts_mut(|fonts| {
        let w = fonts.glyph_width(&font_id, 'W').max(6.0);
        let h = (fonts.row_height(&font_id) * 1.15).ceil().max(12.0);
        (w, h)
    });

    let avail = ui.available_size();
    let pad = 8.0;
    let inner_w = (avail.x - pad * 2.0).max(cell_w * 4.0);
    let inner_h = (avail.y - pad * 2.0).max(cell_h * 2.0);

    let target_cols = (inner_w / cell_w).floor().max(10.0) as usize;
    let target_rows = (inner_h / cell_h).floor().max(4.0) as usize;

    if emulator.resize(target_cols, target_rows) {
        output.resized_to = Some((target_cols, target_rows));
    }

    if view_state.search.open {
        view_state.search.recompute(emulator);
    }

    let (rect, response) = ui.allocate_exact_size(avail, Sense::click_and_drag());
    let grid_origin = Pos2::new(rect.left() + pad, rect.top() + pad);

    if response.clicked() || response.drag_started() || response.secondary_clicked() {
        output.clicked = true;
        if !view_state.search.open {
            response.request_focus();
        }
    }

    // Auto-focus terminal when interactive and no other text widget currently owns focus.
    if interactive && !view_state.search.open && ui.ctx().memory(|m| m.focused().is_none()) {
        response.request_focus();
    }
    let has_focus = response.has_focus();

    // Mouse wheel scrollback
    if response.hovered() {
        let scroll_y = ui.input(|i| i.smooth_scroll_delta.y);
        if scroll_y.abs() > 0.5 {
            let lines = (scroll_y / cell_h).round() as i32;
            let delta = if lines == 0 {
                if scroll_y > 0.0 { 1 } else { -1 }
            } else {
                lines
            };
            emulator.scroll_display(delta);
        }
    }

    let snapshot = emulator.snapshot();

    // Mouse drag selection
    if response.drag_started()
        && let Some(pos) = response.interact_pointer_pos()
    {
        let cell = pos_to_cell(pos, grid_origin, cell_w, cell_h, snapshot.cols, snapshot.rows);
        view_state.selection_anchor = Some(cell);
        view_state.selection_end = Some(cell);
        view_state.dragging_selection = true;
    } else if response.dragged()
        && view_state.dragging_selection
        && let Some(pos) = response.interact_pointer_pos()
    {
        let cell = pos_to_cell(pos, grid_origin, cell_w, cell_h, snapshot.cols, snapshot.rows);
        view_state.selection_end = Some(cell);
    } else if response.drag_stopped() {
        view_state.dragging_selection = false;
    } else if response.clicked() {
        view_state.clear_selection();
    }

    // Right-click Context Menu
    let has_selection = view_state.selection_range().is_some();
    response.context_menu(|ui| {
        ui.set_min_width(185.0);
        if ui
            .add_enabled(has_selection, egui::Button::new("Copy Selection"))
            .clicked()
        {
            if let Some((start, end)) = view_state.selection_range() {
                let text = snapshot.text_in_range(start, end);
                if !text.is_empty() {
                    output.copy_text = Some(text);
                }
            }
            ui.close();
        }
        if ui.button("Find in Terminal (Cmd/Ctrl+F)").clicked() {
            output.context_action = TerminalContextAction::OpenFind;
            ui.close();
        }
        ui.separator();
        if ui.button("Split Side-by-Side").clicked() {
            output.context_action = TerminalContextAction::SplitHorizontal;
            ui.close();
        }
        if ui.button("Split Top-Bottom").clicked() {
            output.context_action = TerminalContextAction::SplitVertical;
            ui.close();
        }
        ui.separator();
        if ui.button("Export Terminal Log…").clicked() {
            output.context_action = TerminalContextAction::ExportTranscript;
            ui.close();
        }
        if ui.button("Start / Stop Recording").clicked() {
            output.context_action = TerminalContextAction::ToggleRecording;
            ui.close();
        }
        if ui.button("Clear Scrollback History").clicked() {
            output.context_action = TerminalContextAction::ClearScrollback;
            ui.close();
        }
        if is_connected {
            if ui.button("Disconnect").clicked() {
                output.context_action = TerminalContextAction::Disconnect;
                ui.close();
            }
        } else if ui.button("Reconnect").clicked() {
            output.context_action = TerminalContextAction::Reconnect;
            ui.close();
        }
    });

    // Keyboard & clipboard input capture when focused
    if has_focus && interactive {
        capture_terminal_input(ui, emulator, &snapshot, view_state, &mut output);
    }

    // Paint terminal canvas using the active TerminalTheme background
    let painter = ui.painter_at(rect);
    let default_bg = to_color32(emulator.palette().background);
    painter.rect_filled(rect, 0.0, default_bg);

    let selection = view_state.selection_range();
    let search_highlight = Color32::from_rgba_unmultiplied(232, 188, 92, 85);
    let active_match_highlight = Color32::from_rgba_unmultiplied(232, 188, 92, 190);
    let active_match = view_state
        .search
        .matches
        .get(view_state.search.current_idx)
        .copied();

    for row in 0..snapshot.rows {
        let y = grid_origin.y + (row as f32) * cell_h;
        let grid_line = snapshot.top_grid_line + row as i32;

        for col in 0..snapshot.cols {
            let Some(cell) = snapshot.cell(row, col) else {
                continue;
            };
            if cell.wide_char_spacer {
                continue;
            }

            let x = grid_origin.x + (col as f32) * cell_w;
            let width_mult = if cell.wide_char { 2.0 } else { 1.0 };
            let cell_rect =
                Rect::from_min_size(Pos2::new(x, y), Vec2::new(cell_w * width_mult, cell_h));

            let bg = to_color32(cell.bg);
            if bg != default_bg {
                painter.rect_filled(cell_rect, 0.0, bg);
            }

            // Search match highlighting
            if view_state.search.open && !view_state.search.matches.is_empty() {
                if let Some(am) = active_match
                    && am.grid_line == grid_line
                    && col >= am.start_col
                    && col < am.end_col
                {
                    painter.rect_filled(cell_rect, 0.0, active_match_highlight);
                } else if view_state
                    .search
                    .matches
                    .iter()
                    .any(|m| m.grid_line == grid_line && col >= m.start_col && col < m.end_col)
                {
                    painter.rect_filled(cell_rect, 0.0, search_highlight);
                }
            }

            if let Some((sel_start, sel_end)) = selection
                && is_cell_selected((row, col), sel_start, sel_end)
            {
                painter.rect_filled(cell_rect, 0.0, SELECTION_BG);
            }

            let fg = to_color32(cell.fg);
            if cell.ch != ' ' {
                let mut buf = [0u8; 4];
                let s: &str = cell.ch.encode_utf8(&mut buf);
                painter.text(
                    Pos2::new(x, y + cell_h * 0.5),
                    Align2::LEFT_CENTER,
                    s,
                    font_id.clone(),
                    fg,
                );
                if cell.bold {
                    painter.text(
                        Pos2::new(x + 0.6, y + cell_h * 0.5),
                        Align2::LEFT_CENTER,
                        s,
                        font_id.clone(),
                        fg,
                    );
                }
            }

            if cell.underline {
                let uy = y + cell_h - 1.5;
                painter.line_segment(
                    [Pos2::new(x, uy), Pos2::new(x + cell_w * width_mult, uy)],
                    Stroke::new(1.0, fg),
                );
            }
            if cell.strikeout {
                let sy = y + cell_h * 0.5;
                painter.line_segment(
                    [Pos2::new(x, sy), Pos2::new(x + cell_w * width_mult, sy)],
                    Stroke::new(1.0, fg),
                );
            }
        }
    }

    // Cursor rendering
    if let Some(cursor) = snapshot.cursor {
        let cx = grid_origin.x + (cursor.col as f32) * cell_w;
        let cy = grid_origin.y + (cursor.row as f32) * cell_h;
        let cursor_rect = Rect::from_min_size(Pos2::new(cx, cy), Vec2::new(cell_w, cell_h));
        let cursor_color = to_color32(emulator.palette().cursor);

        if !has_focus || cursor.shape == CursorKind::HollowBlock {
            painter.rect_stroke(
                cursor_rect,
                1.0,
                Stroke::new(1.2, cursor_color),
                egui::StrokeKind::Inside,
            );
        } else {
            match cursor.shape {
                CursorKind::Block => {
                    painter.rect_filled(
                        cursor_rect,
                        1.0,
                        Color32::from_rgba_unmultiplied(
                            cursor_color.r(),
                            cursor_color.g(),
                            cursor_color.b(),
                            190,
                        ),
                    );
                    if let Some(cell) = snapshot.cell(cursor.row, cursor.col)
                        && cell.ch != ' '
                    {
                        let mut buf = [0u8; 4];
                        let s: &str = cell.ch.encode_utf8(&mut buf);
                        painter.text(
                            Pos2::new(cx, cy + cell_h * 0.5),
                            Align2::LEFT_CENTER,
                            s,
                            font_id.clone(),
                            default_bg,
                        );
                    }
                }
                CursorKind::Underline => {
                    let bar = Rect::from_min_size(
                        Pos2::new(cx, cy + cell_h - 2.5),
                        Vec2::new(cell_w, 2.5),
                    );
                    painter.rect_filled(bar, 0.0, cursor_color);
                }
                CursorKind::Beam => {
                    let bar = Rect::from_min_size(Pos2::new(cx, cy), Vec2::new(2.0, cell_h));
                    painter.rect_filled(bar, 0.0, cursor_color);
                }
                CursorKind::HollowBlock => unreachable!(),
            }
        }
    }

    // Scrollback offset badge in top-right corner
    if snapshot.display_offset > 0 {
        let pal = palette();
        let badge_text = format!(
            "Scrolled +{} lines (Shift+PgDn / type to jump)",
            snapshot.display_offset
        );
        let badge_pos = Pos2::new(rect.right() - 12.0, rect.top() + 14.0);
        let galley =
            painter.layout_no_wrap(badge_text, FontId::proportional(11.5), pal.text_primary);
        let badge_rect = Rect::from_min_size(
            Pos2::new(badge_pos.x - galley.size().x - 14.0, badge_pos.y - 4.0),
            galley.size() + Vec2::new(14.0, 8.0),
        );
        painter.rect_filled(badge_rect, 5.0, pal.bg_elevated);
        painter.rect_stroke(
            badge_rect,
            5.0,
            Stroke::new(1.0, pal.status_warn),
            egui::StrokeKind::Inside,
        );
        painter.galley(badge_rect.min + Vec2::new(7.0, 4.0), galley, pal.accent_teal);
    }

    output
}

fn show_terminal_search_bar(
    ui: &mut egui::Ui,
    emulator: &mut TerminalEmulator,
    search: &mut TerminalSearchState,
) {
    let pal = palette();
    egui::Frame::new()
        .fill(pal.bg_surface)
        .stroke(Stroke::new(1.0, pal.border_subtle))
        .inner_margin(Margin::symmetric(10, 5))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("Find:").size(12.0).color(pal.text_muted));
                let edit_resp = egui::Frame::new()
                    .fill(pal.bg_input)
                    .stroke(Stroke::new(1.0, pal.border_strong))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::symmetric(8, 4))
                    .show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut search.query)
                                .frame(egui::Frame::NONE)
                                .desired_width(220.0)
                                .hint_text(
                                    egui::RichText::new("Search scrollback…")
                                        .color(pal.text_muted),
                                ),
                        )
                    })
                    .inner;

                if search.focus_input {
                    edit_resp.request_focus();
                    search.focus_input = false;
                }
                if edit_resp.changed() {
                    search.recompute(emulator);
                    if let Some(first) = search.matches.first() {
                        search.current_idx = 0;
                        emulator.scroll_to_grid_line(first.grid_line);
                    }
                }

                if ui.input(|i| i.key_pressed(Key::Escape)) {
                    search.open = false;
                    return;
                }
                if edit_resp.has_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    if ui.input(|i| i.modifiers.shift) {
                        search.jump_prev(emulator);
                    } else {
                        search.jump_next(emulator);
                    }
                }

                let count_label = if search.query.is_empty() {
                    String::new()
                } else if search.matches.is_empty() {
                    "0 matches".to_owned()
                } else {
                    format!("{} / {}", search.current_idx + 1, search.matches.len())
                };
                if !count_label.is_empty() {
                    ui.label(
                        egui::RichText::new(count_label)
                            .monospace()
                            .size(11.5)
                            .color(if search.matches.is_empty() {
                                pal.status_warn
                            } else {
                                pal.accent_teal
                            }),
                    );
                }

                if ui.small_button("Prev").clicked() {
                    search.jump_prev(emulator);
                }
                if ui.small_button("Next").clicked() {
                    search.jump_next(emulator);
                }
                if ui
                    .selectable_label(search.case_sensitive, "Aa")
                    .on_hover_text("Case sensitive")
                    .clicked()
                {
                    search.case_sensitive = !search.case_sensitive;
                    search.recompute(emulator);
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("Close").clicked() {
                        search.open = false;
                    }
                });
            });
        });
}

fn capture_terminal_input(
    ui: &mut egui::Ui,
    emulator: &mut TerminalEmulator,
    snapshot: &TerminalSnapshot,
    view_state: &mut TerminalViewState,
    output: &mut TerminalViewOutput,
) {
    let events = ui.input(|i| i.events.clone());

    for event in events {
        match event {
            egui::Event::Paste(text) => {
                if !text.is_empty() {
                    emulator.scroll_to_bottom();
                    output.input_bytes.extend_from_slice(&emulator.encode_paste(&text));
                }
            }
            egui::Event::Copy => {
                if let Some((start, end)) = view_state.selection_range() {
                    let text = snapshot.text_in_range(start, end);
                    if !text.is_empty() {
                        output.copy_text = Some(text);
                    }
                }
            }
            egui::Event::Text(text) => {
                let mods = ui.input(|i| i.modifiers);
                if !mods.ctrl && !mods.command && !text.is_empty() {
                    emulator.scroll_to_bottom();
                    if mods.alt {
                        output.input_bytes.push(0x1B);
                    }
                    output.input_bytes.extend_from_slice(text.as_bytes());
                }
            }
            egui::Event::Key {
                key,
                pressed: true,
                modifiers,
                ..
            } => {
                if modifiers.shift && !modifiers.ctrl && !modifiers.alt && !modifiers.command {
                    if key == Key::PageUp {
                        emulator.scroll_page_up();
                        continue;
                    }
                    if key == Key::PageDown {
                        emulator.scroll_page_down();
                        continue;
                    }
                }

                if key == Key::C
                    && ((modifiers.ctrl && modifiers.shift)
                        || (modifiers.mac_cmd && view_state.selection_range().is_some()))
                {
                    if let Some((start, end)) = view_state.selection_range() {
                        let text = snapshot.text_in_range(start, end);
                        if !text.is_empty() {
                            output.copy_text = Some(text);
                        }
                    }
                    continue;
                }

                // Reserve app-level Cmd/Ctrl shortcuts (Cmd+K, Cmd+F, Cmd+T, Cmd+W, etc.)
                if modifiers.mac_cmd {
                    continue;
                }

                let term_mods = KeyModifiers {
                    ctrl: modifiers.ctrl,
                    alt: modifiers.alt,
                    shift: modifiers.shift,
                };

                if let Some(term_key) = map_egui_key(key, term_mods)
                    && let Some(bytes) = emulator.encode_key(term_key, term_mods)
                {
                    emulator.scroll_to_bottom();
                    output.input_bytes.extend_from_slice(&bytes);
                }
            }
            _ => {}
        }
    }
}

fn map_egui_key(key: Key, mods: KeyModifiers) -> Option<TerminalKey> {
    match key {
        Key::Enter => Some(TerminalKey::Enter),
        Key::Backspace => Some(TerminalKey::Backspace),
        Key::Tab => Some(TerminalKey::Tab),
        Key::Escape => Some(TerminalKey::Escape),
        Key::ArrowUp => Some(TerminalKey::Up),
        Key::ArrowDown => Some(TerminalKey::Down),
        Key::ArrowLeft => Some(TerminalKey::Left),
        Key::ArrowRight => Some(TerminalKey::Right),
        Key::Home => Some(TerminalKey::Home),
        Key::End => Some(TerminalKey::End),
        Key::PageUp => Some(TerminalKey::PageUp),
        Key::PageDown => Some(TerminalKey::PageDown),
        Key::Insert => Some(TerminalKey::Insert),
        Key::Delete => Some(TerminalKey::Delete),
        Key::F1 => Some(TerminalKey::F(1)),
        Key::F2 => Some(TerminalKey::F(2)),
        Key::F3 => Some(TerminalKey::F(3)),
        Key::F4 => Some(TerminalKey::F(4)),
        Key::F5 => Some(TerminalKey::F(5)),
        Key::F6 => Some(TerminalKey::F(6)),
        Key::F7 => Some(TerminalKey::F(7)),
        Key::F8 => Some(TerminalKey::F(8)),
        Key::F9 => Some(TerminalKey::F(9)),
        Key::F10 => Some(TerminalKey::F(10)),
        Key::F11 => Some(TerminalKey::F(11)),
        Key::F12 => Some(TerminalKey::F(12)),
        _ if mods.ctrl => egui_key_to_ctrl_char(key).map(TerminalKey::Char),
        _ => None,
    }
}

fn egui_key_to_ctrl_char(key: Key) -> Option<char> {
    match key {
        Key::A => Some('a'),
        Key::B => Some('b'),
        Key::C => Some('c'),
        Key::D => Some('d'),
        Key::E => Some('e'),
        Key::F => Some('f'),
        Key::G => Some('g'),
        Key::H => Some('h'),
        Key::I => Some('i'),
        Key::J => Some('j'),
        Key::K => Some('k'),
        Key::L => Some('l'),
        Key::M => Some('m'),
        Key::N => Some('n'),
        Key::O => Some('o'),
        Key::P => Some('p'),
        Key::Q => Some('q'),
        Key::R => Some('r'),
        Key::S => Some('s'),
        Key::T => Some('t'),
        Key::U => Some('u'),
        Key::V => Some('v'),
        Key::W => Some('w'),
        Key::X => Some('x'),
        Key::Y => Some('y'),
        Key::Z => Some('z'),
        Key::OpenBracket => Some('['),
        Key::Backslash => Some('\\'),
        Key::CloseBracket => Some(']'),
        Key::Space => Some(' '),
        Key::Slash => Some('/'),
        _ => None,
    }
}

fn pos_to_cell(
    pos: Pos2,
    origin: Pos2,
    cell_w: f32,
    cell_h: f32,
    cols: usize,
    rows: usize,
) -> (usize, usize) {
    let col = ((pos.x - origin.x) / cell_w).floor().max(0.0) as usize;
    let row = ((pos.y - origin.y) / cell_h).floor().max(0.0) as usize;
    (row.min(rows.saturating_sub(1)), col.min(cols.saturating_sub(1)))
}

fn is_cell_selected(
    cell: (usize, usize),
    start: (usize, usize),
    end: (usize, usize),
) -> bool {
    cell >= start && cell <= end
}

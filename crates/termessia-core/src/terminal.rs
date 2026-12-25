use std::sync::{Arc, Mutex};

use alacritty_terminal::Term;
use alacritty_terminal::event::{Event, EventListener};
use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::index::{Column, Line, Point};
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::{Config as TermConfig, TermMode};
use alacritty_terminal::vte::ansi::{Color, CursorShape, NamedColor, Processor, Rgb};
use serde::{Deserialize, Serialize};

/// RGB triplet (0..=255) for UI-agnostic terminal rendering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RgbColor {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl RgbColor {
    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    /// Dimmed color (approx 68% intensity) for ANSI `DIM` attribute.
    pub fn dimmed(self) -> Self {
        Self {
            r: ((u16::from(self.r) * 174) / 255) as u8,
            g: ((u16::from(self.g) * 174) / 255) as u8,
            b: ((u16::from(self.b) * 174) / 255) as u8,
        }
    }
}

/// Built-in original terminal color themes for Termessia.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalTheme {
    #[default]
    ObsidianTeal,
    GraphiteAmber,
    NordicSlate,
    HighContrastDark,
}

impl TerminalTheme {
    pub const fn all() -> &'static [Self] {
        &[
            Self::ObsidianTeal,
            Self::GraphiteAmber,
            Self::NordicSlate,
            Self::HighContrastDark,
        ]
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::ObsidianTeal => "Obsidian Teal",
            Self::GraphiteAmber => "Graphite Amber",
            Self::NordicSlate => "Nordic Slate",
            Self::HighContrastDark => "High Contrast Dark",
        }
    }

    pub fn palette(self) -> TerminalPalette {
        match self {
            Self::ObsidianTeal => TerminalPalette::default(),
            Self::GraphiteAmber => TerminalPalette {
                foreground: RgbColor::new(236, 228, 216),
                background: RgbColor::new(18, 16, 15),
                cursor: RgbColor::new(240, 178, 86),
                ansi: [
                    RgbColor::new(36, 32, 30),
                    RgbColor::new(230, 108, 102),
                    RgbColor::new(146, 198, 126),
                    RgbColor::new(240, 186, 94),
                    RgbColor::new(118, 168, 218),
                    RgbColor::new(204, 146, 206),
                    RgbColor::new(114, 194, 184),
                    RgbColor::new(212, 202, 190),
                    RgbColor::new(108, 98, 90),
                    RgbColor::new(245, 138, 132),
                    RgbColor::new(174, 220, 152),
                    RgbColor::new(250, 210, 128),
                    RgbColor::new(152, 194, 238),
                    RgbColor::new(224, 174, 226),
                    RgbColor::new(146, 218, 208),
                    RgbColor::new(246, 240, 232),
                ],
            },
            Self::NordicSlate => TerminalPalette {
                foreground: RgbColor::new(216, 224, 236),
                background: RgbColor::new(20, 25, 34),
                cursor: RgbColor::new(130, 198, 228),
                ansi: [
                    RgbColor::new(40, 48, 62),
                    RgbColor::new(212, 106, 118),
                    RgbColor::new(148, 196, 148),
                    RgbColor::new(232, 202, 132),
                    RgbColor::new(126, 168, 212),
                    RgbColor::new(184, 148, 196),
                    RgbColor::new(130, 198, 214),
                    RgbColor::new(204, 214, 228),
                    RgbColor::new(92, 108, 132),
                    RgbColor::new(230, 136, 146),
                    RgbColor::new(174, 218, 174),
                    RgbColor::new(244, 220, 162),
                    RgbColor::new(156, 192, 232),
                    RgbColor::new(206, 174, 218),
                    RgbColor::new(160, 220, 234),
                    RgbColor::new(236, 242, 248),
                ],
            },
            Self::HighContrastDark => TerminalPalette {
                foreground: RgbColor::new(248, 250, 252),
                background: RgbColor::new(6, 8, 11),
                cursor: RgbColor::new(80, 240, 200),
                ansi: [
                    RgbColor::new(24, 28, 36),
                    RgbColor::new(255, 96, 104),
                    RgbColor::new(82, 236, 148),
                    RgbColor::new(255, 220, 88),
                    RgbColor::new(96, 178, 255),
                    RgbColor::new(218, 134, 255),
                    RgbColor::new(72, 232, 216),
                    RgbColor::new(224, 232, 242),
                    RgbColor::new(116, 128, 144),
                    RgbColor::new(255, 138, 144),
                    RgbColor::new(134, 248, 182),
                    RgbColor::new(255, 236, 142),
                    RgbColor::new(146, 204, 255),
                    RgbColor::new(234, 172, 255),
                    RgbColor::new(132, 248, 236),
                    RgbColor::new(255, 255, 255),
                ],
            },
        }
    }
}

/// A search hit inside the terminal's scrollback or active grid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalSearchMatch {
    /// Grid line index (negative for scrollback history, `0..rows` for live bottom screen).
    pub grid_line: i32,
    pub start_col: usize,
    /// Exclusive end column.
    pub end_col: usize,
}

/// Original Termessia terminal color palette (deep slate canvas, balanced contrast).
#[derive(Debug, Clone, Copy)]
pub struct TerminalPalette {
    pub foreground: RgbColor,
    pub background: RgbColor,
    pub cursor: RgbColor,
    pub ansi: [RgbColor; 16],
}

impl Default for TerminalPalette {
    fn default() -> Self {
        Self {
            foreground: RgbColor::new(224, 232, 240),
            background: RgbColor::new(14, 18, 23),
            cursor: RgbColor::new(94, 200, 178),
            ansi: [
                // Normal 0..7
                RgbColor::new(28, 35, 44),    // Black
                RgbColor::new(229, 107, 111), // Red
                RgbColor::new(112, 198, 148), // Green
                RgbColor::new(233, 196, 106), // Yellow
                RgbColor::new(108, 168, 234), // Blue
                RgbColor::new(186, 138, 224), // Magenta
                RgbColor::new(94, 200, 178),  // Cyan (Termessia seafoam)
                RgbColor::new(196, 206, 218), // White
                // Bright 8..15
                RgbColor::new(92, 106, 122),  // Bright Black
                RgbColor::new(244, 138, 142), // Bright Red
                RgbColor::new(144, 222, 174), // Bright Green
                RgbColor::new(246, 216, 138), // Bright Yellow
                RgbColor::new(142, 194, 248), // Bright Blue
                RgbColor::new(210, 170, 242), // Bright Magenta
                RgbColor::new(132, 224, 204), // Bright Cyan
                RgbColor::new(242, 246, 250), // Bright White
            ],
        }
    }
}

/// Terminal grid dimensions in cells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalSize {
    pub cols: usize,
    pub rows: usize,
}

impl TerminalSize {
    pub fn new(cols: usize, rows: usize) -> Self {
        Self {
            cols: cols.max(2),
            rows: rows.max(1),
        }
    }
}

impl Dimensions for TerminalSize {
    fn total_lines(&self) -> usize {
        self.rows
    }

    fn screen_lines(&self) -> usize {
        self.rows
    }

    fn columns(&self) -> usize {
        self.cols
    }
}

/// Cursor style reported by the terminal emulator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CursorKind {
    Block,
    HollowBlock,
    Underline,
    Beam,
}

/// Cursor position in visible viewport coordinates (0-indexed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CursorSnapshot {
    pub col: usize,
    pub row: usize,
    pub shape: CursorKind,
}

/// A single rendered terminal cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenderedCell {
    pub ch: char,
    pub fg: RgbColor,
    pub bg: RgbColor,
    pub bold: bool,
    pub dim: bool,
    pub italic: bool,
    pub underline: bool,
    pub strikeout: bool,
    pub wide_char: bool,
    pub wide_char_spacer: bool,
}

impl RenderedCell {
    fn blank(palette: &TerminalPalette) -> Self {
        Self {
            ch: ' ',
            fg: palette.foreground,
            bg: palette.background,
            bold: false,
            dim: false,
            italic: false,
            underline: false,
            strikeout: false,
            wide_char: false,
            wide_char_spacer: false,
        }
    }
}

/// Immutable snapshot of the visible terminal grid for any UI renderer (desktop or mobile).
#[derive(Debug, Clone)]
pub struct TerminalSnapshot {
    pub cols: usize,
    pub rows: usize,
    pub display_offset: usize,
    pub history_size: usize,
    /// Grid line coordinate of visible row 0 (`-(display_offset as i32)`).
    pub top_grid_line: i32,
    pub cells: Vec<RenderedCell>,
    pub cursor: Option<CursorSnapshot>,
    pub app_cursor_mode: bool,
    pub bracketed_paste: bool,
    pub alt_screen: bool,
}

impl TerminalSnapshot {
    pub fn cell(&self, row: usize, col: usize) -> Option<&RenderedCell> {
        if row < self.rows && col < self.cols {
            self.cells.get(row * self.cols + col)
        } else {
            None
        }
    }

    /// Extracts text of a single visible row with trailing whitespace trimmed.
    pub fn row_text(&self, row: usize) -> String {
        if row >= self.rows {
            return String::new();
        }
        let start = row * self.cols;
        let end = start + self.cols;
        let mut line = String::with_capacity(self.cols);
        for cell in &self.cells[start..end] {
            if !cell.wide_char_spacer {
                line.push(cell.ch);
            }
        }
        line.trim_end().to_owned()
    }

    /// Extracts all visible lines joined by `\n`.
    pub fn visible_text(&self) -> String {
        (0..self.rows)
            .map(|r| self.row_text(r))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Extracts text between two `(row, col)` inclusive points in reading order.
    pub fn text_in_range(&self, start: (usize, usize), end: (usize, usize)) -> String {
        let (a, b) = if start <= end {
            (start, end)
        } else {
            (end, start)
        };
        let mut lines = Vec::new();
        for row in a.0..=b.0.min(self.rows.saturating_sub(1)) {
            let c_start = if row == a.0 { a.1 } else { 0 };
            let c_end = if row == b.0 {
                b.1.min(self.cols.saturating_sub(1))
            } else {
                self.cols.saturating_sub(1)
            };
            let mut s = String::new();
            for col in c_start..=c_end {
                if let Some(cell) = self.cell(row, col)
                    && !cell.wide_char_spacer
                {
                    s.push(cell.ch);
                }
            }
            lines.push(s.trim_end().to_owned());
        }
        lines.join("\n")
    }
}

/// Notifications emitted by the terminal emulator when processing remote bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalNotification {
    /// Remote shell updated the window/tab title via OSC 0/2.
    TitleChanged(String),
    /// Remote shell reset the title.
    TitleReset,
    /// Terminal bell (BEL / `\x07`).
    Bell,
    /// Terminal must write bytes back to the SSH channel (e.g., DSR/DA queries).
    PtyWrite(Vec<u8>),
}

/// UI-agnostic keyboard keys that `TerminalEmulator::encode_key` translates to VT/ANSI sequences.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalKey {
    Char(char),
    Enter,
    Backspace,
    Tab,
    Escape,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PageUp,
    PageDown,
    Insert,
    Delete,
    F(u8),
}

/// Keyboard modifier state.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct KeyModifiers {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
}

#[derive(Clone, Default)]
struct EventCollector {
    queue: Arc<Mutex<Vec<TerminalNotification>>>,
}

impl EventCollector {
    fn drain(&self) -> Vec<TerminalNotification> {
        let mut guard = self.queue.lock().expect("terminal event mutex poisoned");
        std::mem::take(&mut *guard)
    }
}

impl EventListener for EventCollector {
    fn send_event(&self, event: Event) {
        let notif = match event {
            Event::Title(t) => Some(TerminalNotification::TitleChanged(t)),
            Event::ResetTitle => Some(TerminalNotification::TitleReset),
            Event::Bell => Some(TerminalNotification::Bell),
            Event::PtyWrite(text) => Some(TerminalNotification::PtyWrite(text.into_bytes())),
            _ => None,
        };
        if let Some(n) = notif
            && let Ok(mut guard) = self.queue.lock()
        {
            guard.push(n);
        }
    }
}

/// Platform-independent VT100 / xterm-256color terminal emulator powered by `alacritty_terminal`.
pub struct TerminalEmulator {
    term: Term<EventCollector>,
    processor: Processor,
    events: EventCollector,
    size: TerminalSize,
    palette: TerminalPalette,
    title: Option<String>,
}

impl TerminalEmulator {
    pub fn new(cols: usize, rows: usize) -> Self {
        let size = TerminalSize::new(cols, rows);
        let events = EventCollector::default();
        let config = TermConfig {
            scrolling_history: 10_000,
            ..TermConfig::default()
        };
        let term = Term::new(config, &size, events.clone());
        Self {
            term,
            processor: Processor::new(),
            events,
            size,
            palette: TerminalPalette::default(),
            title: None,
        }
    }

    pub fn size(&self) -> TerminalSize {
        self.size
    }

    pub fn palette(&self) -> &TerminalPalette {
        &self.palette
    }

    pub fn set_theme(&mut self, theme: TerminalTheme) {
        self.palette = theme.palette();
    }

    pub fn clear_scrollback(&mut self) {
        self.term.grid_mut().clear_history();
        self.term.scroll_display(Scroll::Bottom);
    }

    /// Searches across the entire scrollback history and visible screen for `query`.
    pub fn search(&self, query: &str, case_sensitive: bool) -> Vec<TerminalSearchMatch> {
        if query.is_empty() {
            return Vec::new();
        }
        let needle: Vec<char> = if case_sensitive {
            query.chars().collect()
        } else {
            query.to_lowercase().chars().collect()
        };
        if needle.is_empty() {
            return Vec::new();
        }

        let grid = self.term.grid();
        let top = grid.topmost_line().0;
        let bottom = grid.bottommost_line().0;
        let cols = self.size.cols;
        let mut matches = Vec::new();

        for line_idx in top..=bottom {
            let row = &grid[Line(line_idx)];
            let mut line_chars: Vec<(usize, char)> = Vec::with_capacity(cols);
            for c in 0..cols {
                let cell = &row[Column(c)];
                if cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                    continue;
                }
                let ch = if cell.c == '\0' { ' ' } else { cell.c };
                if case_sensitive {
                    line_chars.push((c, ch));
                } else {
                    for lc in ch.to_lowercase() {
                        line_chars.push((c, lc));
                    }
                }
            }

            if line_chars.len() < needle.len() {
                continue;
            }
            let mut i = 0;
            while i + needle.len() <= line_chars.len() {
                let mut matched = true;
                for (offset, &nc) in needle.iter().enumerate() {
                    if line_chars[i + offset].1 != nc {
                        matched = false;
                        break;
                    }
                }
                if matched {
                    let start_col = line_chars[i].0;
                    let end_col = (line_chars[i + needle.len() - 1].0 + 1).min(cols);
                    matches.push(TerminalSearchMatch {
                        grid_line: line_idx,
                        start_col,
                        end_col,
                    });
                    i += needle.len();
                } else {
                    i += 1;
                }
            }
        }

        matches
    }

    /// Scrolls the viewport so that `grid_line` is centered (or visible) on screen.
    pub fn scroll_to_grid_line(&mut self, grid_line: i32) {
        let history = self.term.grid().history_size() as i32;
        let half_screen = (self.size.rows / 2) as i32;
        let desired_offset = (half_screen - grid_line).clamp(0, history);
        let current_offset = self.term.grid().display_offset() as i32;
        let delta = desired_offset - current_offset;
        if delta != 0 {
            self.term.scroll_display(Scroll::Delta(delta));
        }
    }

    /// Exports the full scrollback history + visible viewport as clean plain UTF-8 text.
    pub fn dump_text(&self) -> String {
        let grid = self.term.grid();
        let history = grid.history_size() as i32;
        let screen_lines = self.size.rows as i32;
        let cols = self.size.cols;
        let mut lines: Vec<String> = Vec::new();

        for line_idx in -history..screen_lines {
            let row = &grid[Line(line_idx)];
            let mut s = String::with_capacity(cols);
            for col in 0..cols {
                let cell = &row[Column(col)];
                if !cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                    s.push(cell.c);
                }
            }
            lines.push(s.trim_end().to_owned());
        }

        while lines.last().is_some_and(|l| l.is_empty()) {
            lines.pop();
        }
        lines.join("\n")
    }

    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }

    /// Feeds raw bytes received from the SSH channel into the VT parser.
    pub fn feed_bytes(&mut self, bytes: &[u8]) -> Vec<TerminalNotification> {
        if !bytes.is_empty() {
            self.processor.advance(&mut self.term, bytes);
        }
        let notifications = self.events.drain();
        for notif in &notifications {
            match notif {
                TerminalNotification::TitleChanged(t) => self.title = Some(t.clone()),
                TerminalNotification::TitleReset => self.title = None,
                _ => {}
            }
        }
        notifications
    }

    /// Resizes the terminal grid if dimensions changed; returns `true` if resized.
    pub fn resize(&mut self, cols: usize, rows: usize) -> bool {
        let next = TerminalSize::new(cols, rows);
        if next == self.size {
            return false;
        }
        self.size = next;
        self.term.resize(next);
        true
    }

    /// Scrolls the viewport by `delta_lines` (positive scrolls up into history, negative scrolls down).
    pub fn scroll_display(&mut self, delta_lines: i32) {
        if delta_lines != 0 {
            self.term.scroll_display(Scroll::Delta(delta_lines));
        }
    }

    pub fn scroll_page_up(&mut self) {
        self.term.scroll_display(Scroll::PageUp);
    }

    pub fn scroll_page_down(&mut self) {
        self.term.scroll_display(Scroll::PageDown);
    }

    pub fn scroll_to_bottom(&mut self) {
        self.term.scroll_display(Scroll::Bottom);
    }

    pub fn mode(&self) -> TermMode {
        *self.term.mode()
    }

    /// Builds a clean, render-ready snapshot of the current visible grid.
    pub fn snapshot(&self) -> TerminalSnapshot {
        let content = self.term.renderable_content();
        let cols = self.size.cols;
        let rows = self.size.rows;
        let display_offset = content.display_offset;
        let mode = content.mode;
        let colors = content.colors;
        let history_size = self.term.grid().history_size();

        let mut cells = vec![RenderedCell::blank(&self.palette); rows * cols];

        for indexed in content.display_iter {
            let line_idx = indexed.point.line.0 + display_offset as i32;
            if line_idx < 0 {
                continue;
            }
            let row = line_idx as usize;
            let col = indexed.point.column.0;
            if row >= rows || col >= cols {
                continue;
            }

            let cell = indexed.cell;
            let flags = cell.flags;

            let mut fg = resolve_color(cell.fg, colors, &self.palette, flags.contains(Flags::BOLD));
            let mut bg = resolve_color(cell.bg, colors, &self.palette, false);

            if flags.contains(Flags::INVERSE) {
                std::mem::swap(&mut fg, &mut bg);
            }
            if flags.contains(Flags::DIM) {
                fg = fg.dimmed();
            }
            if flags.contains(Flags::HIDDEN) {
                fg = bg;
            }

            let ch = if cell.c == '\0' { ' ' } else { cell.c };

            cells[row * cols + col] = RenderedCell {
                ch,
                fg,
                bg,
                bold: flags.contains(Flags::BOLD),
                dim: flags.contains(Flags::DIM),
                italic: flags.contains(Flags::ITALIC),
                underline: flags.intersects(
                    Flags::UNDERLINE
                        | Flags::DOUBLE_UNDERLINE
                        | Flags::UNDERCURL
                        | Flags::DOTTED_UNDERLINE
                        | Flags::DASHED_UNDERLINE,
                ),
                strikeout: flags.contains(Flags::STRIKEOUT),
                wide_char: flags.contains(Flags::WIDE_CHAR),
                wide_char_spacer: flags.contains(Flags::WIDE_CHAR_SPACER),
            };
        }

        let cursor = if content.cursor.shape == CursorShape::Hidden {
            None
        } else {
            let line_idx = content.cursor.point.line.0 + display_offset as i32;
            if line_idx >= 0 && (line_idx as usize) < rows && content.cursor.point.column.0 < cols {
                let shape = match content.cursor.shape {
                    CursorShape::Block => CursorKind::Block,
                    CursorShape::HollowBlock => CursorKind::HollowBlock,
                    CursorShape::Underline => CursorKind::Underline,
                    CursorShape::Beam => CursorKind::Beam,
                    CursorShape::Hidden => unreachable!(),
                };
                Some(CursorSnapshot {
                    col: content.cursor.point.column.0,
                    row: line_idx as usize,
                    shape,
                })
            } else {
                None
            }
        };

        TerminalSnapshot {
            cols,
            rows,
            display_offset,
            history_size,
            top_grid_line: -(display_offset as i32),
            cells,
            cursor,
            app_cursor_mode: mode.contains(TermMode::APP_CURSOR),
            bracketed_paste: mode.contains(TermMode::BRACKETED_PASTE),
            alt_screen: mode.contains(TermMode::ALT_SCREEN),
        }
    }

    /// Encodes a key press into VT/ANSI byte sequences honoring active terminal modes
    /// (such as `DECCKM` application cursor keys).
    pub fn encode_key(&self, key: TerminalKey, mods: KeyModifiers) -> Option<Vec<u8>> {
        let app_cursor = self.mode().contains(TermMode::APP_CURSOR);
        let xterm_mod = xterm_modifier_param(mods);

        match key {
            TerminalKey::Enter => {
                if mods.alt {
                    Some(vec![0x1B, b'\r'])
                } else {
                    Some(vec![b'\r'])
                }
            }
            TerminalKey::Backspace => {
                if mods.ctrl {
                    Some(vec![0x08])
                } else if mods.alt {
                    Some(vec![0x1B, 0x7F])
                } else {
                    Some(vec![0x7F])
                }
            }
            TerminalKey::Tab => {
                if mods.shift {
                    Some(b"\x1b[Z".to_vec())
                } else {
                    Some(vec![b'\t'])
                }
            }
            TerminalKey::Escape => Some(vec![0x1B]),
            TerminalKey::Up => Some(csi_cursor('A', app_cursor, xterm_mod)),
            TerminalKey::Down => Some(csi_cursor('B', app_cursor, xterm_mod)),
            TerminalKey::Right => Some(csi_cursor('C', app_cursor, xterm_mod)),
            TerminalKey::Left => Some(csi_cursor('D', app_cursor, xterm_mod)),
            TerminalKey::Home => Some(csi_cursor('H', app_cursor, xterm_mod)),
            TerminalKey::End => Some(csi_cursor('F', app_cursor, xterm_mod)),
            TerminalKey::Insert => Some(csi_tilde(2, xterm_mod)),
            TerminalKey::Delete => Some(csi_tilde(3, xterm_mod)),
            TerminalKey::PageUp => Some(csi_tilde(5, xterm_mod)),
            TerminalKey::PageDown => Some(csi_tilde(6, xterm_mod)),
            TerminalKey::F(n) => encode_function_key(n, xterm_mod),
            TerminalKey::Char(ch) => encode_char(ch, mods),
        }
    }

    /// Encodes pasted text, wrapping in bracketed paste escapes (`\x1b[200~` ... `\x1b[201~`)
    /// when the remote shell has requested bracketed paste mode.
    pub fn encode_paste(&self, text: &str) -> Vec<u8> {
        // Normalize CRLF/LF to CR for interactive terminals
        let normalized = text.replace("\r\n", "\r").replace('\n', "\r");
        if self.mode().contains(TermMode::BRACKETED_PASTE) {
            let mut out = Vec::with_capacity(normalized.len() + 12);
            out.extend_from_slice(b"\x1b[200~");
            out.extend_from_slice(normalized.as_bytes());
            out.extend_from_slice(b"\x1b[201~");
            out
        } else {
            normalized.into_bytes()
        }
    }

    /// Convenience helper for testing cursor point directly.
    pub fn cursor_point(&self) -> (usize, usize) {
        let p: Point = self.term.grid().cursor.point;
        let row = p.line.0.max(0) as usize;
        let col = p.column.0;
        (row, col)
    }

    /// Reads the character at a grid coordinate `(row, col)` in the active viewport.
    pub fn char_at(&self, row: usize, col: usize) -> Option<char> {
        if row >= self.size.rows || col >= self.size.cols {
            return None;
        }
        let point = Point::new(Line(row as i32), Column(col));
        Some(self.term.grid()[point].c)
    }
}

fn xterm_modifier_param(mods: KeyModifiers) -> Option<u8> {
    let mut code: u8 = 1;
    if mods.shift {
        code += 1;
    }
    if mods.alt {
        code += 2;
    }
    if mods.ctrl {
        code += 4;
    }
    if code > 1 { Some(code) } else { None }
}

fn csi_cursor(final_char: char, app_cursor: bool, xterm_mod: Option<u8>) -> Vec<u8> {
    if let Some(m) = xterm_mod {
        format!("\x1b[1;{m}{final_char}").into_bytes()
    } else if app_cursor {
        format!("\x1bO{final_char}").into_bytes()
    } else {
        format!("\x1b[{final_char}").into_bytes()
    }
}

fn csi_tilde(num: u8, xterm_mod: Option<u8>) -> Vec<u8> {
    if let Some(m) = xterm_mod {
        format!("\x1b[{num};{m}~").into_bytes()
    } else {
        format!("\x1b[{num}~").into_bytes()
    }
}

fn encode_function_key(n: u8, xterm_mod: Option<u8>) -> Option<Vec<u8>> {
    match n {
        1 => Some(ss3_or_mod('P', xterm_mod)),
        2 => Some(ss3_or_mod('Q', xterm_mod)),
        3 => Some(ss3_or_mod('R', xterm_mod)),
        4 => Some(ss3_or_mod('S', xterm_mod)),
        5 => Some(csi_tilde(15, xterm_mod)),
        6 => Some(csi_tilde(17, xterm_mod)),
        7 => Some(csi_tilde(18, xterm_mod)),
        8 => Some(csi_tilde(19, xterm_mod)),
        9 => Some(csi_tilde(20, xterm_mod)),
        10 => Some(csi_tilde(21, xterm_mod)),
        11 => Some(csi_tilde(23, xterm_mod)),
        12 => Some(csi_tilde(24, xterm_mod)),
        _ => None,
    }
}

fn ss3_or_mod(letter: char, xterm_mod: Option<u8>) -> Vec<u8> {
    if let Some(m) = xterm_mod {
        format!("\x1b[1;{m}{letter}").into_bytes()
    } else {
        format!("\x1bO{letter}").into_bytes()
    }
}

fn encode_char(ch: char, mods: KeyModifiers) -> Option<Vec<u8>> {
    if mods.ctrl {
        let lower = ch.to_ascii_lowercase();
        let ctrl_byte = match lower {
            'a'..='z' => Some((lower as u8) - b'a' + 1),
            '@' | ' ' | '2' => Some(0x00),
            '[' | '3' => Some(0x1B),
            '\\' | '4' => Some(0x1C),
            ']' | '5' => Some(0x1D),
            '^' | '6' => Some(0x1E),
            '_' | '7' | '/' => Some(0x1F),
            '8' | '?' => Some(0x7F),
            _ => None,
        }?;
        return if mods.alt {
            Some(vec![0x1B, ctrl_byte])
        } else {
            Some(vec![ctrl_byte])
        };
    }

    let mut buf = [0u8; 4];
    let encoded = ch.encode_utf8(&mut buf).as_bytes();
    if mods.alt {
        let mut out = Vec::with_capacity(encoded.len() + 1);
        out.push(0x1B);
        out.extend_from_slice(encoded);
        Some(out)
    } else {
        Some(encoded.to_vec())
    }
}

fn resolve_color(
    color: Color,
    dynamic_colors: &alacritty_terminal::term::color::Colors,
    palette: &TerminalPalette,
    bold_as_bright: bool,
) -> RgbColor {
    match color {
        Color::Spec(Rgb { r, g, b }) => RgbColor::new(r, g, b),
        Color::Named(named) => {
            if let Some(Rgb { r, g, b }) = dynamic_colors[named] {
                return RgbColor::new(r, g, b);
            }
            match named {
                NamedColor::Foreground | NamedColor::BrightForeground => palette.foreground,
                NamedColor::DimForeground => palette.foreground.dimmed(),
                NamedColor::Background => palette.background,
                NamedColor::Cursor => palette.cursor,
                NamedColor::Black => palette.ansi[if bold_as_bright { 8 } else { 0 }],
                NamedColor::Red => palette.ansi[if bold_as_bright { 9 } else { 1 }],
                NamedColor::Green => palette.ansi[if bold_as_bright { 10 } else { 2 }],
                NamedColor::Yellow => palette.ansi[if bold_as_bright { 11 } else { 3 }],
                NamedColor::Blue => palette.ansi[if bold_as_bright { 12 } else { 4 }],
                NamedColor::Magenta => palette.ansi[if bold_as_bright { 13 } else { 5 }],
                NamedColor::Cyan => palette.ansi[if bold_as_bright { 14 } else { 6 }],
                NamedColor::White => palette.ansi[if bold_as_bright { 15 } else { 7 }],
                NamedColor::BrightBlack => palette.ansi[8],
                NamedColor::BrightRed => palette.ansi[9],
                NamedColor::BrightGreen => palette.ansi[10],
                NamedColor::BrightYellow => palette.ansi[11],
                NamedColor::BrightBlue => palette.ansi[12],
                NamedColor::BrightMagenta => palette.ansi[13],
                NamedColor::BrightCyan => palette.ansi[14],
                NamedColor::BrightWhite => palette.ansi[15],
                NamedColor::DimBlack => palette.ansi[0].dimmed(),
                NamedColor::DimRed => palette.ansi[1].dimmed(),
                NamedColor::DimGreen => palette.ansi[2].dimmed(),
                NamedColor::DimYellow => palette.ansi[3].dimmed(),
                NamedColor::DimBlue => palette.ansi[4].dimmed(),
                NamedColor::DimMagenta => palette.ansi[5].dimmed(),
                NamedColor::DimCyan => palette.ansi[6].dimmed(),
                NamedColor::DimWhite => palette.ansi[7].dimmed(),
            }
        }
        Color::Indexed(idx) => {
            if let Some(Rgb { r, g, b }) = dynamic_colors[usize::from(idx)] {
                return RgbColor::new(r, g, b);
            }
            xterm_256_color(idx, palette)
        }
    }
}

fn xterm_256_color(idx: u8, palette: &TerminalPalette) -> RgbColor {
    match idx {
        0..=15 => palette.ansi[usize::from(idx)],
        16..=231 => {
            let n = idx - 16;
            let r_i = n / 36;
            let g_i = (n % 36) / 6;
            let b_i = n % 6;
            let level = |v: u8| if v == 0 { 0 } else { 55 + v * 40 };
            RgbColor::new(level(r_i), level(g_i), level(b_i))
        }
        232..=255 => {
            let gray = 8 + (idx - 232) * 10;
            RgbColor::new(gray, gray, gray)
        }
    }
}

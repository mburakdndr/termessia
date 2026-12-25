use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Pos2,
    Response, Sense, Stroke, TextStyle, Vec2, Visuals,
};
use termessia_core::{RgbColor, UiTheme};

/// Soft midnight-slate top chrome bar colors (calm header in both Light & Dark workspaces).
pub const TOPBAR_BG: Color32 = Color32::from_rgb(31, 37, 50);
pub const TOPBAR_TAB_ACTIVE: Color32 = Color32::from_rgb(47, 56, 74);
pub const TOPBAR_HOVER: Color32 = Color32::from_rgb(41, 49, 65);
pub const TOPBAR_BORDER: Color32 = Color32::from_rgba_premultiplied(255, 255, 255, 16);
pub const TOPBAR_TEXT: Color32 = Color32::from_rgb(240, 244, 249);
pub const TOPBAR_MUTED: Color32 = Color32::from_rgb(154, 166, 186);
pub const TOPBAR_ACCENT: Color32 = Color32::from_rgb(94, 212, 192);
pub const TOPBAR_ACCENT_BG: Color32 = Color32::from_rgba_premultiplied(44, 96, 89, 170);

/// Terminal text selection highlight (always over dark terminal canvas).
pub const SELECTION_BG: Color32 = Color32::from_rgba_premultiplied(54, 128, 118, 120);

/// Original Termessia palette tokens for both soft Light and soft Dark workspaces.
#[derive(Debug, Clone, Copy)]
pub struct UiPalette {
    pub bg_root: Color32,
    pub bg_sidebar: Color32,
    pub bg_surface: Color32,
    pub bg_elevated: Color32,
    pub bg_hover: Color32,
    pub bg_input: Color32,
    pub border_hairline: Color32,
    pub border_subtle: Color32,
    pub border_strong: Color32,
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub text_muted: Color32,
    pub accent_teal: Color32,
    pub accent_teal_bg: Color32,
    pub accent_teal_text: Color32,
    pub accent_teal_subtle: Color32,
    pub status_ok: Color32,
    pub status_warn: Color32,
    pub status_danger: Color32,
    pub status_danger_bg: Color32,
    pub status_danger_text: Color32,
    pub card_shadow: Color32,
}

pub const LIGHT_PALETTE: UiPalette = UiPalette {
    bg_root: Color32::from_rgb(246, 247, 250),
    bg_sidebar: Color32::from_rgb(252, 253, 254),
    bg_surface: Color32::from_rgb(255, 255, 255),
    bg_elevated: Color32::from_rgb(239, 242, 247),
    bg_hover: Color32::from_rgb(231, 236, 244),
    bg_input: Color32::from_rgb(245, 247, 250),
    border_hairline: Color32::from_rgb(232, 236, 242),
    border_subtle: Color32::from_rgb(221, 227, 236),
    border_strong: Color32::from_rgb(197, 207, 220),
    text_primary: Color32::from_rgb(30, 37, 51),
    text_secondary: Color32::from_rgb(86, 97, 117),
    text_muted: Color32::from_rgb(132, 144, 164),
    accent_teal: Color32::from_rgb(31, 138, 128),
    accent_teal_bg: Color32::from_rgb(36, 143, 133),
    accent_teal_text: Color32::from_rgb(255, 255, 255),
    accent_teal_subtle: Color32::from_rgb(234, 246, 244),
    status_ok: Color32::from_rgb(22, 154, 108),
    status_warn: Color32::from_rgb(208, 126, 24),
    status_danger: Color32::from_rgb(212, 62, 68),
    status_danger_bg: Color32::from_rgb(253, 236, 236),
    status_danger_text: Color32::from_rgb(156, 36, 42),
    card_shadow: Color32::from_black_alpha(11),
};

pub const DARK_PALETTE: UiPalette = UiPalette {
    bg_root: Color32::from_rgb(17, 20, 27),
    bg_sidebar: Color32::from_rgb(21, 25, 34),
    bg_surface: Color32::from_rgb(27, 32, 43),
    bg_elevated: Color32::from_rgb(35, 42, 56),
    bg_hover: Color32::from_rgb(43, 51, 68),
    bg_input: Color32::from_rgb(20, 24, 33),
    border_hairline: Color32::from_rgb(36, 43, 58),
    border_subtle: Color32::from_rgb(46, 55, 73),
    border_strong: Color32::from_rgb(66, 78, 102),
    text_primary: Color32::from_rgb(230, 236, 244),
    text_secondary: Color32::from_rgb(166, 179, 198),
    text_muted: Color32::from_rgb(116, 130, 152),
    accent_teal: Color32::from_rgb(82, 201, 182),
    accent_teal_bg: Color32::from_rgb(33, 107, 98),
    accent_teal_text: Color32::from_rgb(240, 248, 247),
    accent_teal_subtle: Color32::from_rgba_premultiplied(28, 72, 66, 150),
    status_ok: Color32::from_rgb(82, 196, 142),
    status_warn: Color32::from_rgb(228, 184, 96),
    status_danger: Color32::from_rgb(228, 108, 114),
    status_danger_bg: Color32::from_rgb(72, 30, 35),
    status_danger_text: Color32::from_rgb(252, 224, 226),
    card_shadow: Color32::from_black_alpha(65),
};

static IS_LIGHT_THEME: AtomicBool = AtomicBool::new(true);

pub fn is_light_theme() -> bool {
    IS_LIGHT_THEME.load(Ordering::Relaxed)
}

pub fn palette() -> &'static UiPalette {
    if is_light_theme() {
        &LIGHT_PALETTE
    } else {
        &DARK_PALETTE
    }
}

pub fn to_color32(rgb: RgbColor) -> Color32 {
    Color32::from_rgb(rgb.r, rgb.g, rgb.b)
}

/// Loads crisp native OS sans-serif & monospace fonts when available while keeping
/// `egui`'s embedded fonts as guaranteed zero-dependency fallback on every platform.
pub fn install_system_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    let proportional_candidates: &[&str] = if cfg!(target_os = "macos") {
        &[
            "/System/Library/Fonts/SFNS.ttf",
            "/System/Library/Fonts/Supplemental/Arial.ttf",
        ]
    } else if cfg!(target_os = "windows") {
        &["C:\\Windows\\Fonts\\segoeui.ttf"]
    } else {
        &[
            "/usr/share/fonts/truetype/inter/Inter-Regular.ttf",
            "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        ]
    };

    for path in proportional_candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("termessia_ui_sans".into(), FontData::from_owned(bytes).into());
            if let Some(family) = fonts.families.get_mut(&FontFamily::Proportional) {
                family.insert(0, "termessia_ui_sans".into());
            }
            break;
        }
    }

    let mono_candidates: &[&str] = if cfg!(target_os = "macos") {
        &["/System/Library/Fonts/SFNSMono.ttf"]
    } else if cfg!(target_os = "windows") {
        &["C:\\Windows\\Fonts\\consola.ttf"]
    } else {
        &[
            "/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Regular.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        ]
    };

    for path in mono_candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("termessia_ui_mono".into(), FontData::from_owned(bytes).into());
            if let Some(family) = fonts.families.get_mut(&FontFamily::Monospace) {
                family.insert(0, "termessia_ui_mono".into());
            }
            break;
        }
    }

    ctx.set_fonts(fonts);
}

/// Applies Termessia's soft Light or Dark workspace style across BOTH `egui::Theme` slots
/// so the OS system appearance never causes mismatched half-light / half-dark widgets.
pub fn apply_theme(ctx: &egui::Context, ui_theme: UiTheme) {
    let is_light = matches!(ui_theme, UiTheme::Light);
    IS_LIGHT_THEME.store(is_light, Ordering::Relaxed);
    let p = palette();

    let mut style = egui::Style {
        text_styles: [
            (TextStyle::Heading, FontId::new(19.0, FontFamily::Proportional)),
            (TextStyle::Body, FontId::new(13.5, FontFamily::Proportional)),
            (TextStyle::Button, FontId::new(13.0, FontFamily::Proportional)),
            (TextStyle::Small, FontId::new(11.5, FontFamily::Proportional)),
            (TextStyle::Monospace, FontId::new(12.0, FontFamily::Monospace)),
        ]
        .into(),
        ..Default::default()
    };

    style.spacing.item_spacing = Vec2::new(8.0, 8.0);
    style.spacing.button_padding = Vec2::new(12.0, 6.0);
    style.spacing.interact_size = Vec2::new(40.0, 30.0);
    style.spacing.window_margin = Margin::same(20);
    style.spacing.menu_margin = Margin::same(8);
    style.spacing.indent = 16.0;
    style.spacing.scroll.bar_width = 5.0;
    style.spacing.scroll.floating = true;

    let mut visuals = if is_light {
        Visuals::light()
    } else {
        Visuals::dark()
    };
    visuals.dark_mode = !is_light;
    visuals.panel_fill = p.bg_root;
    visuals.window_fill = p.bg_surface;
    visuals.extreme_bg_color = p.bg_input;
    visuals.text_edit_bg_color = Some(p.bg_input);
    visuals.faint_bg_color = p.bg_elevated;
    visuals.override_text_color = Some(p.text_primary);
    visuals.hyperlink_color = p.accent_teal;

    visuals.selection.bg_fill = p.accent_teal_subtle;
    visuals.selection.stroke = Stroke::new(1.0, p.accent_teal);

    visuals.widgets.noninteractive.bg_fill = p.bg_surface;
    visuals.widgets.noninteractive.weak_bg_fill = p.bg_surface;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border_hairline);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text_secondary);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(9);

    // Whisper-light hairlines for inputs/native controls; custom buttons remain borderless.
    visuals.widgets.inactive.bg_fill = p.bg_elevated;
    visuals.widgets.inactive.weak_bg_fill = p.bg_elevated;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, p.border_hairline);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, p.text_primary);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(9);

    visuals.widgets.hovered.bg_fill = p.bg_hover;
    visuals.widgets.hovered.weak_bg_fill = p.bg_hover;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, p.border_subtle);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, p.text_primary);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(9);

    visuals.widgets.active.bg_fill = p.accent_teal_subtle;
    visuals.widgets.active.weak_bg_fill = p.accent_teal_subtle;
    visuals.widgets.active.bg_stroke = Stroke::NONE;
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, p.accent_teal);
    visuals.widgets.active.corner_radius = CornerRadius::same(9);

    visuals.widgets.open.bg_fill = p.bg_hover;
    visuals.widgets.open.weak_bg_fill = p.bg_hover;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0, p.border_subtle);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0, p.text_primary);
    visuals.widgets.open.corner_radius = CornerRadius::same(9);

    visuals.window_stroke = Stroke::new(1.0, p.border_hairline);
    visuals.window_corner_radius = CornerRadius::same(14);
    visuals.window_shadow = egui::epaint::Shadow {
        offset: [0, 8],
        blur: 28,
        spread: 0,
        color: if is_light {
            Color32::from_black_alpha(22)
        } else {
            Color32::from_black_alpha(120)
        },
    };

    style.visuals = visuals;

    let egui_theme = if is_light {
        egui::Theme::Light
    } else {
        egui::Theme::Dark
    };
    ctx.set_theme(egui_theme);
    ctx.set_style_of(egui::Theme::Dark, style.clone());
    ctx.set_style_of(egui::Theme::Light, style);
}

/// Draws a whisper-light 1px hairline horizontal divider.
pub fn hairline(ui: &mut egui::Ui) {
    let p = palette();
    let avail = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(avail, 1.0), Sense::hover());
    ui.painter().line_segment(
        [rect.left_center(), rect.right_center()],
        Stroke::new(1.0, p.border_hairline),
    );
}

/// Renders a mathematically centered soft card with gentle Gaussian elevation shadow.
pub fn centered_card(
    ui: &mut egui::Ui,
    max_width: f32,
    border_color: Color32,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    let p = palette();
    let avail_w = ui.available_width();
    let card_w = max_width.min((avail_w - 32.0).max(320.0));
    let side_pad = ((avail_w - card_w) * 0.5).max(16.0);
    let inner_pad: i8 = 28;
    let inner_w = (card_w - f32::from(inner_pad) * 2.0).max(260.0);

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        ui.add_space(side_pad);
        egui::Frame::new()
            .fill(p.bg_surface)
            .stroke(Stroke::new(1.0, border_color))
            .corner_radius(CornerRadius::same(16))
            .shadow(egui::epaint::Shadow {
                offset: [0, 6],
                blur: 24,
                spread: 0,
                color: p.card_shadow,
            })
            .inner_margin(Margin::same(inner_pad))
            .show(ui, |ui| {
                ui.set_width(inner_w);
                ui.set_max_width(inner_w);
                ui.vertical(|ui| {
                    ui.set_width(inner_w);
                    ui.set_max_width(inner_w);
                    add_contents(ui);
                });
            });
    });
}

/// Soft tonal segmented control without harsh inner wireframe borders.
pub fn segmented_control<T: Copy + PartialEq>(
    ui: &mut egui::Ui,
    current: &mut T,
    options: &[(T, &str)],
) {
    let p = palette();
    let total_w = ui.available_width();
    let count = options.len().max(1) as f32;
    let inner_pad = 3.0;
    let gap = 3.0;
    let seg_w = ((total_w - inner_pad * 2.0 - gap * (count - 1.0)) / count).max(52.0);

    egui::Frame::new()
        .fill(p.bg_elevated)
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(inner_pad as i8))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                for &(val, label) in options {
                    let selected = *current == val;
                    let (rect, resp) =
                        ui.allocate_exact_size(Vec2::new(seg_w, 28.0), Sense::click());
                    let painter = ui.painter();

                    if selected {
                        painter.rect_filled(rect, CornerRadius::same(8), p.bg_surface);
                        painter.rect_stroke(
                            rect,
                            CornerRadius::same(8),
                            Stroke::new(1.0, p.border_hairline),
                            egui::StrokeKind::Inside,
                        );
                    } else if resp.hovered() {
                        painter.rect_filled(rect, CornerRadius::same(8), p.bg_hover);
                    }

                    let text_color = if selected || resp.hovered() {
                        p.text_primary
                    } else {
                        p.text_muted
                    };
                    painter.text(
                        rect.center(),
                        egui::Align2::CENTER_CENTER,
                        label,
                        FontId::proportional(12.5),
                        text_color,
                    );

                    if resp.clicked() {
                        *current = val;
                    }
                }
            });
        });
}

/// Soft borderless pill chip for group filters.
pub fn filter_chip(ui: &mut egui::Ui, selected: bool, label: &str) -> Response {
    let p = palette();
    let font_id = FontId::proportional(12.5);
    let color = if selected {
        p.accent_teal
    } else {
        p.text_secondary
    };
    let galley = ui.fonts_mut(|f| f.layout_no_wrap(label.to_owned(), font_id, color));
    let size = Vec2::new(galley.size().x + 20.0, 28.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let painter = ui.painter();

    let fill = if selected {
        p.accent_teal_subtle
    } else if resp.hovered() {
        p.bg_hover
    } else {
        Color32::TRANSPARENT
    };

    if fill != Color32::TRANSPARENT {
        painter.rect_filled(rect, CornerRadius::same(14), fill);
    }

    let text_pos = Pos2::new(
        rect.center().x - galley.size().x * 0.5,
        rect.center().y - galley.size().y * 0.5,
    );
    painter.galley(text_pos, galley, color);
    resp
}

pub fn field_label(ui: &mut egui::Ui, text: &str) {
    let p = palette();
    ui.label(egui::RichText::new(text).size(12.0).color(p.text_secondary));
}

pub fn primary_button(text: &str) -> egui::Button<'_> {
    let p = palette();
    egui::Button::new(egui::RichText::new(text).color(p.accent_teal_text))
        .fill(p.accent_teal_bg)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::same(9))
}

pub fn danger_button(text: &str) -> egui::Button<'_> {
    let p = palette();
    egui::Button::new(egui::RichText::new(text).color(p.status_danger_text))
        .fill(p.status_danger_bg)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::same(9))
}

pub fn text_input<'a>(value: &'a mut String, hint: &'a str) -> egui::TextEdit<'a> {
    let p = palette();
    egui::TextEdit::singleline(value)
        .margin(Margin::symmetric(11, 8))
        .hint_text(egui::RichText::new(hint).color(p.text_muted))
}

pub fn password_input<'a>(value: &'a mut String, hint: &'a str) -> egui::TextEdit<'a> {
    let p = palette();
    egui::TextEdit::singleline(value)
        .password(true)
        .margin(Margin::symmetric(11, 8))
        .hint_text(egui::RichText::new(hint).color(p.text_muted))
}

/// Returns the cached embedded 256×256 RGBA Termessia window icon.
pub fn app_window_icon() -> Option<Arc<egui::IconData>> {
    static ICON: OnceLock<Option<Arc<egui::IconData>>> = OnceLock::new();
    ICON.get_or_init(|| {
        eframe::icon_data::from_png_bytes(include_bytes!(
            "../../../assets/icons/termessia-256.png"
        ))
        .ok()
        .map(Arc::new)
    })
    .clone()
}

/// Configuration for opening a dialog in its own separate native OS window.
pub struct NativeWindowSpec<'a> {
    pub id: &'a str,
    pub title: &'a str,
    pub inner_size: [f32; 2],
    pub min_size: [f32; 2],
    pub resizable: bool,
}

/// Opens a dialog in its own native OS window (separate viewport) rather than
/// floating inside the main application canvas.
///
/// Automatically applies the Termessia icon, soft surface fill, Escape-to-close,
/// and native OS window close handling (`close_requested`).
pub fn show_native_modal_window(
    ctx: &egui::Context,
    spec: NativeWindowSpec<'_>,
    open: &mut bool,
    mut add_contents: impl FnMut(&mut egui::Ui),
) {
    if !*open {
        return;
    }

    let viewport_id = egui::ViewportId::from_hash_of(spec.id);
    let mut builder = egui::ViewportBuilder::default()
        .with_title(spec.title)
        .with_inner_size(spec.inner_size)
        .with_min_inner_size(spec.min_size)
        .with_resizable(spec.resizable)
        .with_minimize_button(false)
        .with_maximize_button(spec.resizable);

    if let Some(icon) = app_window_icon() {
        builder = builder.with_icon(icon);
    }

    let mut close_requested = false;
    ctx.show_viewport_immediate(viewport_id, builder, |ui, _class| {
        if ui.ctx().input(|i| {
            i.viewport().close_requested() || i.key_pressed(egui::Key::Escape)
        }) {
            close_requested = true;
        }

        let pal = palette();
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(pal.bg_surface)
                    .inner_margin(Margin::same(18)),
            )
            .show(ui, |ui| add_contents(ui));
    });

    if close_requested {
        *open = false;
    }
}

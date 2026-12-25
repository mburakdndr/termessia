use eframe::egui::{self, Color32, CornerRadius, Painter, Pos2, Rect, Response, Sense, Stroke, Vec2};

use crate::theme::{
    TOPBAR_ACCENT, TOPBAR_ACCENT_BG, TOPBAR_HOVER, TOPBAR_MUTED, TOPBAR_TEXT, palette,
};

/// Crisp vector icons drawn directly via `egui::Painter` (Retina-sharp, zero missing font glyphs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Sidebar,
    Plus,
    Close,
    Search,
    Key,
    Sync,
    Lock,
    Vault,
    Import,
    Snippets,
    Terminal,
    Folder,
    Tunnel,
    Server,
    Shield,
    History,
    Sun,
    Moon,
}

/// Paints the original Termessia geometric emblem (`>_` inside a seafoam-accented squircle).
pub fn paint_logo_mark(ui: &mut egui::Ui, size: f32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    let p = ui.painter();

    p.rect_filled(
        rect,
        CornerRadius::same((size * 0.28) as u8),
        TOPBAR_ACCENT_BG,
    );
    p.rect_stroke(
        rect,
        CornerRadius::same((size * 0.28) as u8),
        Stroke::new(1.0, Color32::from_rgba_unmultiplied(63, 209, 180, 140)),
        egui::StrokeKind::Inside,
    );

    let cx = rect.center().x;
    let cy = rect.center().y;
    let s = size * 0.22;
    let stroke = Stroke::new(1.8, TOPBAR_ACCENT);

    // Chevron `>`
    p.line_segment(
        [
            Pos2::new(cx - s * 1.15, cy - s * 0.85),
            Pos2::new(cx - s * 0.2, cy),
        ],
        stroke,
    );
    p.line_segment(
        [
            Pos2::new(cx - s * 1.15, cy + s * 0.85),
            Pos2::new(cx - s * 0.2, cy),
        ],
        stroke,
    );
    // Prompt underscore `_`
    p.line_segment(
        [
            Pos2::new(cx + s * 0.15, cy + s * 0.75),
            Pos2::new(cx + s * 1.15, cy + s * 0.75),
        ],
        stroke,
    );

    resp
}

/// Paints a sleek modern square icon button on the main workspace surface.
pub fn icon_button(
    ui: &mut egui::Ui,
    icon: Icon,
    size: f32,
    active: bool,
    tooltip: &str,
) -> Response {
    let pal = palette();
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    let p = ui.painter();

    let fill = if active {
        pal.accent_teal_subtle
    } else if resp.hovered() {
        pal.bg_hover
    } else {
        Color32::TRANSPARENT
    };
    let fg = if active {
        pal.accent_teal
    } else if resp.hovered() {
        pal.text_primary
    } else {
        pal.text_muted
    };

    if fill != Color32::TRANSPARENT {
        p.rect_filled(rect, CornerRadius::same(8), fill);
    }

    paint_icon(p, rect.shrink(size * 0.25), icon, fg);
    resp.on_hover_text(tooltip)
}

/// Paints a soft borderless icon button styled for the dark top chrome bar.
pub fn topbar_icon_button(
    ui: &mut egui::Ui,
    icon: Icon,
    size: f32,
    active: bool,
    tooltip: &str,
) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    let p = ui.painter();

    let fill = if active {
        TOPBAR_ACCENT_BG
    } else if resp.hovered() {
        TOPBAR_HOVER
    } else {
        Color32::TRANSPARENT
    };
    let fg = if active {
        TOPBAR_ACCENT
    } else if resp.hovered() {
        TOPBAR_TEXT
    } else {
        TOPBAR_MUTED
    };

    if fill != Color32::TRANSPARENT {
        p.rect_filled(rect, CornerRadius::same(8), fill);
    }

    paint_icon(p, rect.shrink(size * 0.25), icon, fg);
    resp.on_hover_text(tooltip)
}

/// Paints a soft borderless pill button styled for the dark top chrome bar.
pub fn topbar_pill_button(
    ui: &mut egui::Ui,
    icon: Icon,
    label: &str,
    active: bool,
    min_width: f32,
) -> Response {
    let font_id = egui::FontId::proportional(12.5);
    let text_color = if active { TOPBAR_TEXT } else { TOPBAR_MUTED };
    let galley = ui.fonts_mut(|f| f.layout_no_wrap(label.to_owned(), font_id, text_color));

    let icon_sz = 13.0;
    let pad_x = 11.0;
    let gap = 6.0;
    let w = (pad_x * 2.0 + icon_sz + gap + galley.size().x).max(min_width);
    let h = 28.0;

    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, h), Sense::click());
    let p = ui.painter();

    let fill = if active {
        crate::theme::TOPBAR_TAB_ACTIVE
    } else if resp.hovered() {
        TOPBAR_HOVER
    } else {
        Color32::TRANSPARENT
    };

    if fill != Color32::TRANSPARENT {
        p.rect_filled(rect, CornerRadius::same(8), fill);
    }

    let total_content_w = icon_sz + gap + galley.size().x;
    let start_x = rect.center().x - total_content_w * 0.5;
    let icon_rect = Rect::from_center_size(
        Pos2::new(start_x + icon_sz * 0.5, rect.center().y),
        Vec2::splat(icon_sz),
    );
    let icon_color = if active {
        TOPBAR_ACCENT
    } else if resp.hovered() {
        TOPBAR_TEXT
    } else {
        TOPBAR_MUTED
    };
    paint_icon(p, icon_rect, icon, icon_color);

    let text_pos = Pos2::new(
        start_x + icon_sz + gap,
        rect.center().y - galley.size().y * 0.5,
    );
    p.galley(text_pos, galley, if resp.hovered() { TOPBAR_TEXT } else { text_color });

    resp
}

/// Paints a soft tonal pill button with a leading vector icon and text label on the workspace surface.
pub fn icon_label_button(
    ui: &mut egui::Ui,
    icon: Icon,
    label: &str,
    active: bool,
    min_width: f32,
) -> Response {
    let pal = palette();
    let font_id = egui::FontId::proportional(12.5);
    let text_color = if active {
        pal.accent_teal
    } else {
        pal.text_primary
    };
    let galley = ui.fonts_mut(|f| f.layout_no_wrap(label.to_owned(), font_id, text_color));

    let icon_sz = 13.5;
    let pad_x = 12.0;
    let gap = 7.0;
    let w = (pad_x * 2.0 + icon_sz + gap + galley.size().x).max(min_width);
    let h = 30.0;

    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, h), Sense::click());
    let p = ui.painter();

    let fill = if active {
        pal.accent_teal_subtle
    } else if resp.hovered() {
        pal.bg_hover
    } else {
        pal.bg_elevated
    };

    p.rect_filled(rect, CornerRadius::same(9), fill);

    let total_content_w = icon_sz + gap + galley.size().x;
    let start_x = rect.center().x - total_content_w * 0.5;
    let icon_rect = Rect::from_center_size(
        Pos2::new(start_x + icon_sz * 0.5, rect.center().y),
        Vec2::splat(icon_sz),
    );
    let icon_color = if active {
        pal.accent_teal
    } else if resp.hovered() {
        pal.text_primary
    } else {
        pal.text_secondary
    };
    paint_icon(p, icon_rect, icon, icon_color);

    let text_pos = Pos2::new(
        start_x + icon_sz + gap,
        rect.center().y - galley.size().y * 0.5,
    );
    p.galley(text_pos, galley, text_color);

    resp
}

pub fn paint_icon(p: &Painter, r: Rect, icon: Icon, color: Color32) {
    let stroke = Stroke::new(1.35, color);
    let c = r.center();
    let w = r.width();
    let h = r.height();

    match icon {
        Icon::Sidebar => {
            p.rect_stroke(r, CornerRadius::same(2), stroke, egui::StrokeKind::Inside);
            let split_x = r.left() + w * 0.34;
            p.line_segment(
                [
                    Pos2::new(split_x, r.top() + 1.0),
                    Pos2::new(split_x, r.bottom() - 1.0),
                ],
                stroke,
            );
        }
        Icon::Plus => {
            let m = w * 0.12;
            p.line_segment(
                [Pos2::new(c.x, r.top() + m), Pos2::new(c.x, r.bottom() - m)],
                stroke,
            );
            p.line_segment(
                [Pos2::new(r.left() + m, c.y), Pos2::new(r.right() - m, c.y)],
                stroke,
            );
        }
        Icon::Close => {
            let m = w * 0.18;
            p.line_segment(
                [
                    Pos2::new(r.left() + m, r.top() + m),
                    Pos2::new(r.right() - m, r.bottom() - m),
                ],
                stroke,
            );
            p.line_segment(
                [
                    Pos2::new(r.right() - m, r.top() + m),
                    Pos2::new(r.left() + m, r.bottom() - m),
                ],
                stroke,
            );
        }
        Icon::Search => {
            let radius = w * 0.31;
            let lens_c = Pos2::new(r.left() + w * 0.42, r.top() + h * 0.42);
            p.circle_stroke(lens_c, radius, stroke);
            p.line_segment(
                [
                    Pos2::new(lens_c.x + radius * 0.72, lens_c.y + radius * 0.72),
                    Pos2::new(r.right() - w * 0.08, r.bottom() - h * 0.08),
                ],
                stroke,
            );
        }
        Icon::Key => {
            let head_c = Pos2::new(r.left() + w * 0.30, c.y);
            let head_r = w * 0.22;
            p.circle_stroke(head_c, head_r, stroke);
            p.line_segment(
                [
                    Pos2::new(head_c.x + head_r, c.y),
                    Pos2::new(r.right() - 1.0, c.y),
                ],
                stroke,
            );
            p.line_segment(
                [
                    Pos2::new(r.right() - w * 0.22, c.y),
                    Pos2::new(r.right() - w * 0.22, c.y + h * 0.24),
                ],
                stroke,
            );
            p.line_segment(
                [
                    Pos2::new(r.right() - w * 0.06, c.y),
                    Pos2::new(r.right() - w * 0.06, c.y + h * 0.20),
                ],
                stroke,
            );
        }
        Icon::Sync => {
            let rad = w * 0.36;
            draw_arc(p, c, rad, -2.5, -0.35, stroke);
            draw_arc(p, c, rad, 0.65, 2.8, stroke);
            let top_tip = Pos2::new(
                c.x + rad * (-0.35f32).cos(),
                c.y + rad * (-0.35f32).sin(),
            );
            p.line_segment([top_tip, Pos2::new(top_tip.x - 3.0, top_tip.y - 1.0)], stroke);
            p.line_segment([top_tip, Pos2::new(top_tip.x - 0.5, top_tip.y - 3.5)], stroke);
            let bot_tip = Pos2::new(c.x + rad * (2.8f32).cos(), c.y + rad * (2.8f32).sin());
            p.line_segment([bot_tip, Pos2::new(bot_tip.x + 3.0, bot_tip.y + 1.0)], stroke);
            p.line_segment([bot_tip, Pos2::new(bot_tip.x + 0.5, bot_tip.y + 3.5)], stroke);
        }
        Icon::Lock => {
            let body = Rect::from_min_max(
                Pos2::new(r.left() + w * 0.14, r.top() + h * 0.44),
                Pos2::new(r.right() - w * 0.14, r.bottom() - h * 0.06),
            );
            p.rect_stroke(body, CornerRadius::same(2), stroke, egui::StrokeKind::Inside);
            let shackle_r = w * 0.22;
            let shackle_c = Pos2::new(c.x, r.top() + h * 0.34);
            draw_arc(
                p,
                shackle_c,
                shackle_r,
                std::f32::consts::PI,
                2.0 * std::f32::consts::PI,
                stroke,
            );
            p.line_segment(
                [
                    Pos2::new(shackle_c.x - shackle_r, shackle_c.y),
                    Pos2::new(shackle_c.x - shackle_r, body.top()),
                ],
                stroke,
            );
            p.line_segment(
                [
                    Pos2::new(shackle_c.x + shackle_r, shackle_c.y),
                    Pos2::new(shackle_c.x + shackle_r, body.top()),
                ],
                stroke,
            );
        }
        Icon::Vault => {
            let ys = [r.top() + h * 0.22, c.y, r.bottom() - h * 0.22];
            let knobs = [0.32, 0.68, 0.45];
            for (y, k) in ys.into_iter().zip(knobs) {
                p.line_segment(
                    [Pos2::new(r.left() + 1.0, y), Pos2::new(r.right() - 1.0, y)],
                    stroke,
                );
                p.circle_filled(Pos2::new(r.left() + w * k, y), 2.1, color);
            }
        }
        Icon::Import => {
            let arrow_x = c.x;
            p.line_segment(
                [
                    Pos2::new(arrow_x, r.top() + 1.0),
                    Pos2::new(arrow_x, c.y + h * 0.18),
                ],
                stroke,
            );
            p.line_segment(
                [
                    Pos2::new(arrow_x - w * 0.22, c.y - h * 0.02),
                    Pos2::new(arrow_x, c.y + h * 0.20),
                ],
                stroke,
            );
            p.line_segment(
                [
                    Pos2::new(arrow_x + w * 0.22, c.y - h * 0.02),
                    Pos2::new(arrow_x, c.y + h * 0.20),
                ],
                stroke,
            );
            let y_bot = r.bottom() - 1.5;
            p.line_segment(
                [
                    Pos2::new(r.left() + 1.5, c.y + h * 0.20),
                    Pos2::new(r.left() + 1.5, y_bot),
                ],
                stroke,
            );
            p.line_segment(
                [
                    Pos2::new(r.left() + 1.5, y_bot),
                    Pos2::new(r.right() - 1.5, y_bot),
                ],
                stroke,
            );
            p.line_segment(
                [
                    Pos2::new(r.right() - 1.5, y_bot),
                    Pos2::new(r.right() - 1.5, c.y + h * 0.20),
                ],
                stroke,
            );
        }
        Icon::Snippets => {
            // Crisp `{ }` code braces mark
            let left_x = r.left() + w * 0.28;
            let right_x = r.right() - w * 0.28;
            p.line_segment(
                [
                    Pos2::new(left_x + w * 0.12, r.top() + h * 0.10),
                    Pos2::new(left_x, r.top() + h * 0.24),
                ],
                stroke,
            );
            p.line_segment(
                [
                    Pos2::new(left_x, r.top() + h * 0.24),
                    Pos2::new(left_x, r.bottom() - h * 0.24),
                ],
                stroke,
            );
            p.line_segment(
                [
                    Pos2::new(left_x, r.bottom() - h * 0.24),
                    Pos2::new(left_x + w * 0.12, r.bottom() - h * 0.10),
                ],
                stroke,
            );
            p.line_segment(
                [
                    Pos2::new(left_x - w * 0.12, c.y),
                    Pos2::new(left_x, c.y),
                ],
                stroke,
            );

            p.line_segment(
                [
                    Pos2::new(right_x - w * 0.12, r.top() + h * 0.10),
                    Pos2::new(right_x, r.top() + h * 0.24),
                ],
                stroke,
            );
            p.line_segment(
                [
                    Pos2::new(right_x, r.top() + h * 0.24),
                    Pos2::new(right_x, r.bottom() - h * 0.24),
                ],
                stroke,
            );
            p.line_segment(
                [
                    Pos2::new(right_x, r.bottom() - h * 0.24),
                    Pos2::new(right_x - w * 0.12, r.bottom() - h * 0.10),
                ],
                stroke,
            );
            p.line_segment(
                [
                    Pos2::new(right_x, c.y),
                    Pos2::new(right_x + w * 0.12, c.y),
                ],
                stroke,
            );
        }
        Icon::Terminal => {
            p.rect_stroke(r, CornerRadius::same(2), stroke, egui::StrokeKind::Inside);
            p.line_segment(
                [
                    Pos2::new(r.left() + w * 0.24, r.top() + h * 0.34),
                    Pos2::new(r.left() + w * 0.44, c.y),
                ],
                stroke,
            );
            p.line_segment(
                [
                    Pos2::new(r.left() + w * 0.24, r.bottom() - h * 0.34),
                    Pos2::new(r.left() + w * 0.44, c.y),
                ],
                stroke,
            );
            p.line_segment(
                [
                    Pos2::new(r.left() + w * 0.52, r.bottom() - h * 0.32),
                    Pos2::new(r.right() - w * 0.22, r.bottom() - h * 0.32),
                ],
                stroke,
            );
        }
        Icon::Folder => {
            let body = Rect::from_min_max(
                Pos2::new(r.left() + 1.0, r.top() + h * 0.26),
                Pos2::new(r.right() - 1.0, r.bottom() - 1.0),
            );
            p.rect_stroke(body, CornerRadius::same(2), stroke, egui::StrokeKind::Inside);
            p.line_segment(
                [
                    Pos2::new(r.left() + 1.0, r.top() + h * 0.26),
                    Pos2::new(r.left() + w * 0.42, r.top() + h * 0.14),
                ],
                stroke,
            );
        }
        Icon::Tunnel => {
            let y1 = c.y - h * 0.18;
            let y2 = c.y + h * 0.18;
            p.line_segment(
                [Pos2::new(r.left() + 1.0, y1), Pos2::new(r.right() - 1.0, y1)],
                stroke,
            );
            p.line_segment(
                [
                    Pos2::new(r.right() - 4.0, y1 - 3.0),
                    Pos2::new(r.right() - 1.0, y1),
                ],
                stroke,
            );
            p.line_segment(
                [Pos2::new(r.left() + 1.0, y2), Pos2::new(r.right() - 1.0, y2)],
                stroke,
            );
            p.line_segment(
                [
                    Pos2::new(r.left() + 4.0, y2 + 3.0),
                    Pos2::new(r.left() + 1.0, y2),
                ],
                stroke,
            );
        }
        Icon::Server => {
            let top_box = Rect::from_min_max(
                Pos2::new(r.left() + 1.0, r.top() + h * 0.12),
                Pos2::new(r.right() - 1.0, c.y - h * 0.04),
            );
            let bot_box = Rect::from_min_max(
                Pos2::new(r.left() + 1.0, c.y + h * 0.06),
                Pos2::new(r.right() - 1.0, r.bottom() - h * 0.10),
            );
            p.rect_stroke(
                top_box,
                CornerRadius::same(2),
                stroke,
                egui::StrokeKind::Inside,
            );
            p.rect_stroke(
                bot_box,
                CornerRadius::same(2),
                stroke,
                egui::StrokeKind::Inside,
            );
            p.circle_filled(
                Pos2::new(top_box.left() + w * 0.18, top_box.center().y),
                1.3,
                color,
            );
            p.circle_filled(
                Pos2::new(bot_box.left() + w * 0.18, bot_box.center().y),
                1.3,
                color,
            );
        }
        Icon::Shield => {
            let pts = [
                Pos2::new(c.x, r.top() + h * 0.08),
                Pos2::new(r.right() - w * 0.12, r.top() + h * 0.24),
                Pos2::new(r.right() - w * 0.16, r.top() + h * 0.62),
                Pos2::new(c.x, r.bottom() - h * 0.08),
                Pos2::new(r.left() + w * 0.16, r.top() + h * 0.62),
                Pos2::new(r.left() + w * 0.12, r.top() + h * 0.24),
            ];
            for pair in pts.windows(2) {
                p.line_segment([pair[0], pair[1]], stroke);
            }
            p.line_segment([pts[5], pts[0]], stroke);
        }
        Icon::History => {
            let rad = w * 0.40;
            p.circle_stroke(c, rad, stroke);
            p.line_segment([c, Pos2::new(c.x, c.y - rad * 0.56)], stroke);
            p.line_segment([c, Pos2::new(c.x + rad * 0.46, c.y + rad * 0.22)], stroke);
        }
        Icon::Sun => {
            let rad = w * 0.24;
            p.circle_stroke(c, rad, stroke);
            for i in 0..8 {
                let a = (i as f32) * std::f32::consts::FRAC_PI_4;
                let inner = rad + w * 0.10;
                let outer = rad + w * 0.22;
                p.line_segment(
                    [
                        Pos2::new(c.x + inner * a.cos(), c.y + inner * a.sin()),
                        Pos2::new(c.x + outer * a.cos(), c.y + outer * a.sin()),
                    ],
                    stroke,
                );
            }
        }
        Icon::Moon => {
            let rad = w * 0.36;
            draw_arc(p, c, rad, 0.55, 4.45, stroke);
            draw_arc(
                p,
                Pos2::new(c.x + w * 0.16, c.y - h * 0.10),
                rad * 0.78,
                1.05,
                3.95,
                stroke,
            );
        }
    }
}

fn draw_arc(
    p: &Painter,
    center: Pos2,
    radius: f32,
    start_angle: f32,
    end_angle: f32,
    stroke: Stroke,
) {
    let steps = 10;
    let mut prev = Pos2::new(
        center.x + radius * start_angle.cos(),
        center.y + radius * start_angle.sin(),
    );
    for i in 1..=steps {
        let t = i as f32 / steps as f32;
        let a = start_angle + (end_angle - start_angle) * t;
        let next = Pos2::new(center.x + radius * a.cos(), center.y + radius * a.sin());
        p.line_segment([prev, next], stroke);
        prev = next;
    }
}

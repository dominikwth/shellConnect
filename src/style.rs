//! Aussehen: Einfarbiger Hintergrund, halbtransparente helle Karten, Tabs und Schilder.
//! Echter Glas-Blur ist in egui nicht vorgesehen, deshalb wirkt es ueber Transparenz und Verlaeufe.

use eframe::egui::{self, Color32, Margin, Rounding, Stroke};
use ssh_manager::appearance::{corner_t, lerp_rgb, Background};

pub const ACCENT: Color32 = Color32::from_rgb(122, 140, 255);
const INK: Color32 = Color32::from_rgb(8, 10, 24);

pub fn apply(ctx: &egui::Context) {
    let mut v = egui::Visuals::dark();
    v.panel_fill = Color32::TRANSPARENT;
    v.window_fill = Color32::from_rgb(250, 245, 248);
    v.window_stroke = Stroke::new(1.0_f32, Color32::from_black_alpha(45));
    v.window_rounding = Rounding::same(16.0);
    v.extreme_bg_color = Color32::from_white_alpha(230); // Eingabefelder
    v.selection.bg_fill = ACCENT.gamma_multiply(0.5);
    v.selection.stroke = Stroke::new(1.0_f32, INK);

    // Schwarze Schrift in allen Zustaenden.
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, INK);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, INK);
    v.widgets.hovered.fg_stroke = Stroke::new(1.5_f32, Color32::BLACK);
    v.widgets.active.fg_stroke = Stroke::new(2.0_f32, Color32::BLACK);
    v.widgets.open.fg_stroke = Stroke::new(1.0_f32, INK);
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, Color32::from_black_alpha(40));
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, Color32::from_black_alpha(35));

    let round = Rounding::same(10.0);
    v.widgets.noninteractive.rounding = round;
    v.widgets.inactive.rounding = round;
    v.widgets.hovered.rounding = round;
    v.widgets.active.rounding = round;
    v.widgets.open.rounding = round;
    v.widgets.inactive.weak_bg_fill = Color32::from_white_alpha(170);
    v.widgets.inactive.bg_fill = Color32::from_white_alpha(170);
    v.widgets.hovered.weak_bg_fill = Color32::from_white_alpha(220);
    v.widgets.hovered.bg_fill = Color32::from_white_alpha(220);
    v.widgets.active.weak_bg_fill = Color32::from_white_alpha(255);
    v.widgets.active.bg_fill = Color32::from_white_alpha(255);
    v.widgets.open.weak_bg_fill = Color32::from_white_alpha(220);
    ctx.set_visuals(v);

    ctx.style_mut(|s| {
        s.spacing.item_spacing = egui::vec2(8.0, 7.0);
        s.spacing.button_padding = egui::vec2(10.0, 5.0);
        use egui::{FontId, TextStyle};
        s.text_styles.insert(TextStyle::Body, FontId::proportional(15.0));
        s.text_styles.insert(TextStyle::Button, FontId::proportional(15.0));
        s.text_styles.insert(TextStyle::Heading, FontId::proportional(21.0));
        s.text_styles.insert(TextStyle::Small, FontId::proportional(13.0));
        s.text_styles.insert(TextStyle::Monospace, FontId::monospace(14.5));
    });
}

/// Hintergrund nach den Einstellungen des Benutzers: eine Farbe oder ein Verlauf.
/// Jeden Frame zuerst aufrufen.
pub fn paint_background(ctx: &egui::Context, bg: &Background) {
    let rect = ctx.screen_rect();
    let p = ctx.layer_painter(egui::LayerId::background());
    let (c1, c2) = (bg.rgb1(), bg.rgb2());
    let col = |c: (u8, u8, u8)| Color32::from_rgb(c.0, c.1, c.2);
    if !bg.gradient {
        p.rect_filled(rect, 0.0, col(c1));
        return;
    }
    let t = corner_t(bg.angle, rect.width(), rect.height());
    let corners = [rect.left_top(), rect.right_top(), rect.right_bottom(), rect.left_bottom()];
    let mut mesh = egui::Mesh::default();
    for (pos, t) in corners.iter().zip(t.iter()) {
        mesh.colored_vertex(*pos, col(lerp_rgb(c1, c2, *t)));
    }
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(0, 2, 3);
    p.add(egui::Shape::mesh(mesh));
}

/// Halbtransparente Flaeche mit feinem hellem Rand.
pub fn card(inner: f32) -> egui::Frame {
    egui::Frame::none()
        .fill(Color32::from_white_alpha(150))
        .stroke(Stroke::new(1.0_f32, Color32::from_black_alpha(30)))
        .rounding(Rounding::same(16.0))
        .inner_margin(Margin::same(inner))
}

/// Leiste fuer Menue und Statuszeile.
pub fn bar_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(Color32::from_white_alpha(140))
        .inner_margin(Margin::symmetric(10.0, 4.0))
}

/// Kleines abgerundetes Schild, z. B. "geerbt: Campus".
pub fn chip(ui: &mut egui::Ui, text: &str, color: Color32) {
    egui::Frame::none()
        .fill(color.gamma_multiply(0.18))
        .stroke(Stroke::new(1.0_f32, color.gamma_multiply(0.5)))
        .rounding(Rounding::same(99.0))
        .inner_margin(Margin::symmetric(8.0, 2.0))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).small().color(color));
        });
}

/// Tab als Pille.
pub fn tab(ui: &mut egui::Ui, label: &str, active: bool) -> egui::Response {
    let fill = if active { Color32::from_white_alpha(245) } else { Color32::from_black_alpha(14) };
    ui.add(egui::Button::new(egui::RichText::new(label)).fill(fill).rounding(Rounding::same(99.0)))
}

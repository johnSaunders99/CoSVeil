use eframe::egui::{self, Color32 as C, RichText, Stroke, Ui};
#[derive(Clone, Copy)]
pub struct Palette {
    pub bg: C,
    pub surface: C,
    pub inset: C,
    pub line: C,
    pub text: C,
    pub muted: C,
    pub accent: C,
    pub good: C,
    pub warn: C,
    pub bad: C,
    pub cyan: C,
    pub ink: C,
}
impl Palette {
    pub fn get(dark: bool) -> Self {
        let rgb = |x: u32| C::from_rgb((x >> 16) as u8, (x >> 8) as u8, x as u8);
        let v = if dark {
            [
                0x111921, 0x19242e, 0x101820, 0x354654, 0xe9f1f5, 0xa6bac7, 0x75e6bc, 0x71dfaf,
                0xf6c773, 0xff9aab, 0x80d6ef, 0x0a3025,
            ]
        } else {
            [
                0xf0f4f5, 0xffffff, 0xf6f8fa, 0xc4cfd5, 0x182935, 0x506672, 0x126b53, 0x116b48,
                0x895709, 0xad324f, 0x12657d, 0xffffff,
            ]
        };
        Self {
            bg: rgb(v[0]),
            surface: rgb(v[1]),
            inset: rgb(v[2]),
            line: rgb(v[3]),
            text: rgb(v[4]),
            muted: rgb(v[5]),
            accent: rgb(v[6]),
            good: rgb(v[7]),
            warn: rgb(v[8]),
            bad: rgb(v[9]),
            cyan: rgb(v[10]),
            ink: rgb(v[11]),
        }
    }
}
pub fn install(ctx: &egui::Context, dark: bool) {
    let p = Palette::get(dark);
    // Native system theme arrives with the first frame. Pin our explicit workstation choice.
    ctx.set_theme(if dark {
        egui::Theme::Dark
    } else {
        egui::Theme::Light
    });
    let mut v = if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    v.panel_fill = p.bg;
    v.window_fill = p.surface;
    v.extreme_bg_color = p.inset;
    v.faint_bg_color = p.inset;
    v.override_text_color = Some(p.text);
    v.widgets.noninteractive.bg_stroke = Stroke::new(1., p.line);
    for w in [
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.corner_radius = 5.into();
    }
    v.widgets.inactive.bg_fill = p.surface;
    v.widgets.inactive.weak_bg_fill = p.inset;
    v.widgets.inactive.bg_stroke = Stroke::new(1., p.line);
    v.widgets.hovered.bg_stroke = Stroke::new(1., p.accent);
    v.selection.bg_fill = if dark {
        C::from_rgb(30, 81, 72)
    } else {
        C::from_rgb(185, 229, 213)
    };
    v.selection.stroke = Stroke::new(1., p.accent);
    v.warn_fg_color = p.warn;
    v.error_fg_color = p.bad;
    ctx.set_visuals(v);
    ctx.style_mut(|s| {
        s.spacing.item_spacing = egui::vec2(8., 7.);
        s.spacing.button_padding = egui::vec2(10., 5.);
        s.spacing.interact_size.y = 27.;
        s.text_styles
            .insert(egui::TextStyle::Body, egui::FontId::proportional(14.));
        s.text_styles
            .insert(egui::TextStyle::Button, egui::FontId::proportional(14.));
    });
}
pub fn card(p: Palette) -> egui::Frame {
    egui::Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1., p.line))
        .corner_radius(9)
        .inner_margin(16)
}
pub fn eyebrow(ui: &mut Ui, s: &str, c: C) {
    ui.label(RichText::new(s).monospace().size(11.).strong().color(c));
}
pub fn muted(ui: &mut Ui, s: impl Into<String>, p: Palette) {
    ui.label(RichText::new(s).size(13.).color(p.muted));
}
pub fn heading(ui: &mut Ui, n: &str, title: &str, description: &str, p: Palette) {
    eyebrow(ui, n, p.accent);
    ui.label(RichText::new(title).size(30.).strong().color(p.text));
    muted(ui, description, p);
    ui.add_space(8.);
}
pub fn section(ui: &mut Ui, n: &str, title: &str, p: Palette) {
    ui.horizontal(|ui| {
        eyebrow(ui, n, p.accent);
        ui.label(RichText::new(title).strong().size(17.));
    });
    ui.add_space(3.);
}
pub fn badge(ui: &mut Ui, title: &str, color: C) {
    egui::Frame::new()
        .fill(color.gamma_multiply(0.13))
        .stroke(Stroke::new(1., color.gamma_multiply(0.52)))
        .corner_radius(5)
        .inner_margin(egui::Margin::symmetric(7, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(title).color(color).size(12.).strong());
        });
}
pub fn primary(ui: &mut Ui, title: &str, enabled: bool, p: Palette) -> bool {
    ui.add_enabled(
        enabled,
        egui::Button::new(RichText::new(title).strong().color(p.ink))
            .min_size(egui::vec2(0., 34.))
            .fill(p.accent)
            .stroke(Stroke::NONE),
    )
    .clicked()
}
pub fn mark(ui: &mut Ui, p: Palette) {
    let (r, _) = ui.allocate_exact_size(egui::vec2(31., 31.), egui::Sense::hover());
    let paint = ui.painter();
    paint.rect_filled(r, 7, p.accent);
    let q = |x, y| r.min + egui::vec2(x, y);
    for (a, b, c) in [
        (q(6., 12.), q(15.5, 7.), q(25., 12.)),
        (q(6., 17.), q(15.5, 22.), q(25., 17.)),
    ] {
        paint.line_segment([a, b], Stroke::new(2.4, p.ink));
        paint.line_segment([b, c], Stroke::new(2.4, p.ink));
    }
}
pub fn choices(ui: &mut Ui, current: &mut String, items: &[&str]) {
    ui.horizontal_wrapped(|ui| {
        for &item in items {
            ui.selectable_value(current, item.to_owned(), item.to_uppercase());
        }
    });
}

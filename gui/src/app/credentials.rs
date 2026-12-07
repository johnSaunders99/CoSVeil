use super::theme::{self, Palette};
use cosveil_gui::runner::Credentials;
use eframe::egui::{self, TextBuffer};
use std::ops::Range;
use zeroize::Zeroizing;

// egui's normal TextEdit undo buffer snapshots as_str(). Give it only display bullets,
// not the secret, even while editing. Replacing a backing allocation wipes the old one.
struct Mask<'a> {
    secret: &'a mut Zeroizing<String>,
    display: String,
}
impl<'a> Mask<'a> {
    fn new(secret: &'a mut Zeroizing<String>) -> Self {
        let display = "•".repeat(secret.chars().count());
        Self { secret, display }
    }
    fn edit(&mut self, r: Range<usize>, insert: &str) {
        let byte = |n| {
            self.secret
                .char_indices()
                .nth(n)
                .map_or(self.secret.len(), |(i, _)| i)
        };
        let (a, b) = (byte(r.start), byte(r.end));
        let mut next = Zeroizing::new(String::with_capacity(
            self.secret.len() - (b - a) + insert.len(),
        ));
        next.push_str(&self.secret[..a]);
        next.push_str(insert);
        next.push_str(&self.secret[b..]);
        *self.secret = next;
        self.display = "•".repeat(self.secret.chars().count());
    }
}
impl TextBuffer for Mask<'_> {
    fn is_mutable(&self) -> bool {
        true
    }
    fn as_str(&self) -> &str {
        &self.display
    }
    fn insert_text(&mut self, text: &str, at: usize) -> usize {
        self.edit(at..at, text);
        text.chars().count()
    }
    fn delete_char_range(&mut self, r: Range<usize>) {
        self.edit(r, "");
    }
    fn replace_with(&mut self, _: &str) {} // Undo/redo must not substitute a mask for real bytes.
}
fn field(ui: &mut egui::Ui, title: &str, v: &mut Zeroizing<String>) {
    ui.label(title);
    let mut b = Mask::new(v);
    ui.add(
        egui::TextEdit::singleline(&mut b)
            .password(true)
            .desired_width(f32::INFINITY)
            .hint_text("Not supplied"),
    );
}
pub enum Decision {
    Editing,
    Use,
    Cancel,
}
pub fn show(ctx: &egui::Context, c: &mut Credentials, p: Palette) -> Decision {
    let mut decision = Decision::Editing;
    let id = "session_credentials".into();
    let area = egui::Modal::default_area(id).anchor(egui::Align2::RIGHT_TOP, egui::vec2(-9., 9.));
    let modal = egui::Modal::new(id).area(area).frame(theme::card(p)).show(ctx, |ui| {
        ui.set_width(390.);
        ui.set_min_height((ctx.screen_rect().height() - 56.).max(450.));
        theme::eyebrow(ui, "PRIVATE  /  CURRENT REPOSITORY", p.accent);
        ui.heading("Session credentials");
        theme::muted(ui, "Kept in memory and passed to the selected CLI as child environment values. Replacing or switching this checkout clears the session.", p);
        ui.separator();
        field(ui, "Built-in vault passphrase", &mut c.pass);
        ui.add_space(4.);
        theme::eyebrow(ui, "EXTERNAL VAULT   /   OPTIONAL", p.muted);
        theme::muted(ui, "Use a trusted, offline provider executable or a JSON argv array. Never paste a shell pipeline.", p);
        field(ui, "Open command", &mut c.open);
        field(ui, "Seal command", &mut c.seal);
        ui.separator();
        ui.horizontal(|ui| {
            if theme::primary(ui, "Use session", true, p) {
                decision = Decision::Use;
            }
            if ui.button("Clear credentials").clicked() {
                c.clear();
                decision = Decision::Use;
            }
            if ui.button("Cancel").clicked() {
                decision = Decision::Cancel;
            }
        });
    });
    if modal.should_close() && matches!(decision, Decision::Editing) {
        Decision::Cancel
    } else {
        decision
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn editor_and_undo_never_receive_plaintext() {
        let mut s = Zeroizing::new("密字".to_owned());
        let mut b = Mask::new(&mut s);
        b.insert_text("A", 1);
        assert_eq!(b.as_str(), "•••");
        b.delete_char_range(2..3);
        b.replace_with("undo");
        assert_eq!(b.as_str(), "••");
        assert_eq!(s.as_str(), "密A");
    }
}

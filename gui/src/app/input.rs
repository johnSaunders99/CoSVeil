//! Enforce the CLI's byte budget at the editor boundary, including paste and undo.
use cosveil_gui::runner::INPUT_LIMIT;
use eframe::egui::TextBuffer;
use std::ops::Range;

pub(super) struct LimitedText<'a>(pub &'a mut String, pub &'a mut bool);
impl TextBuffer for LimitedText<'_> {
    fn is_mutable(&self) -> bool {
        true
    }
    fn as_str(&self) -> &str {
        self.0.as_str()
    }
    fn insert_text(&mut self, text: &str, pos: usize) -> usize {
        if text.len() > INPUT_LIMIT.saturating_sub(self.0.len()) {
            *self.1 = true;
            return 0; // don't turn a rejected paste into a truncated, different patch
        }
        self.0.insert_text(text, pos)
    }
    fn delete_char_range(&mut self, range: Range<usize>) {
        self.0.delete_char_range(range);
    }
    fn replace_with(&mut self, text: &str) {
        if text.len() > INPUT_LIMIT {
            *self.1 = true;
        } else {
            self.0.replace_with(text);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn multibyte_paste_is_rejected_whole_at_byte_boundary() {
        let mut text = "x".repeat(INPUT_LIMIT - 3);
        let mut rejected = false;
        let mut edit = LimitedText(&mut text, &mut rejected);
        assert_eq!(edit.insert_text("中文", 0), 0);
        assert_eq!(edit.insert_text("中", 0), 1);
        assert_eq!(edit.as_str().len(), INPUT_LIMIT);
        assert!(rejected);
    }
}

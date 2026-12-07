use super::*;
pub(super) struct Page {
    pub left: String,
    pub right: String,
    level: String,
    update: bool,
}
impl Default for Page {
    fn default() -> Self {
        Self {
            left: String::new(),
            right: String::new(),
            level: "auto".into(),
            update: false,
        }
    }
}
impl Workstation {
    pub(super) fn studio_page(&mut self, ctx: &egui::Context, ui: &mut egui::Ui, p: Palette) {
        theme::heading(
            ui,
            "WORKFLOW   /   03",
            "Prompt studio",
            "Translate questions and replies using the same vocabulary as your shadow. Text travels through stdin, not arguments.",
            p,
        );
        ui.horizontal_wrapped(|ui| {
            theme::eyebrow(ui, "LEVEL", p.muted);
            theme::choices(ui, &mut self.studio.level, &["auto", "l1", "l2", "l3"]);
            ui.separator();
            ui.checkbox(&mut self.studio.update, "Update vault when masking")
                .on_hover_text("Remember newly masked L1 values for future reversal. Unmask never updates the vault.");
        });
        ui.add_space(5.);
        let mut action = None;
        let mut too_large = false;
        ui.columns(2, |cols| {
            for (i, side) in cols.iter_mut().enumerate() {
                theme::card(p).show(side, |ui| {
                    ui.set_width(ui.available_width());
                    let private = i == 0;
                    theme::eyebrow(
                        ui,
                        if private {
                            "ORIGINAL   /   PRIVATE"
                        } else {
                            "SHADOW   /   ANONYMIZED"
                        },
                        if private {
                            p.warn
                        } else {
                            p.accent
                        },
                    );
                    ui.label(
                        RichText::new(if private {
                            "Private original prompt"
                        } else {
                            "Anonymized shadow prompt"
                        })
                        .size(18.)
                        .strong(),
                    );
                    let text = if private {
                        &mut self.studio.left
                    } else {
                        &mut self.studio.right
                    };
                    egui::ScrollArea::vertical().id_salt(("editor_scroll", i)).max_height(325.).show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut input::LimitedText(text, &mut too_large))
                                .id_salt(("prompt", i))
                                .font(egui::TextStyle::Monospace)
                                .desired_rows(13)
                                .desired_width(f32::INFINITY)
                                .hint_text(if private {
                                    "Type a question or paste original code…"
                                } else {
                                    "Masked text appears here. Paste a shadow reply here to unmask it…"
                                }),
                        );
                    });
                    ui.horizontal(|ui| {
                        if theme::primary(
                            ui,
                            if private {
                                "Mask  →"
                            } else {
                                "←  Unmask"
                            },
                            !text.is_empty() && matches!(self.vault, VaultState::Known(_)),
                            p,
                        ) {
                            action = Some(private);
                        }
                        if ui
                            .add_enabled(
                                !text.is_empty(),
                                egui::Button::new(if private {
                                    "Copy left"
                                } else {
                                    "Copy right"
                                }),
                            )
                            .clicked()
                        {
                            ctx.copy_text(text.clone());
                        }
                    });
                });
            }
        });
        ui.add_space(7.);
        ui.horizontal_wrapped(|ui| {
            if ui.button("Clear both").clicked() {
                self.studio.left.clear();
                self.studio.right.clear();
                forget_edits(ctx);
            }
            theme::muted(
                ui,
                "Copy is explicit. Private text placed on the system clipboard is outside CoSVeil.",
                p,
            );
        });
        if too_large {
            self.message("Prompt input is limited to 16 MiB. The oversized insertion was rejected; split the text before continuing.", true);
        } else if let Some(mask) = action {
            self.send(
                ctx,
                Request::Prompt {
                    mask,
                    level: (self.studio.level != "auto").then(|| self.studio.level.clone()),
                    update_vault: mask && self.studio.update,
                    text: if mask {
                        self.studio.left.clone()
                    } else {
                        self.studio.right.clone()
                    },
                },
            );
        }
    }
}

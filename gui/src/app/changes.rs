use super::*;
pub(super) struct Page {
    pub shadow: String,
    pub patch: String,
    pub ingest: bool,
    pub plan: Option<Plan>,
    pub file: usize,
    pub reviewed: bool,
    force: bool,
}
impl Default for Page {
    fn default() -> Self {
        Self {
            shadow: String::new(),
            patch: String::new(),
            ingest: true,
            plan: None,
            file: 0,
            reviewed: false,
            force: false,
        }
    }
}
impl Page {
    pub fn invalidate(&mut self) {
        self.set_force(false);
    }
    fn set_force(&mut self, force: bool) {
        self.plan = None;
        self.file = 0;
        self.reviewed = false;
        self.force = force;
    }
}
// The CLI remains authoritative. Only offer a drift override for its known original-side
// conflict classes; new/unknown conflicts fail closed (never infer eligibility from a filename).
fn original_drift(c: &Conflict) -> bool {
    let f = &c.original_rel_path;
    c.reason == "original file was deleted locally since export"
        || [
            format!("original file '{f}' was modified locally since export"),
            format!("cannot delete '{f}': file was modified locally since export"),
            format!("cannot create '{f}': file already exists in original repository"),
            format!("cannot rename '{f}': source file missing in original repository"),
            format!("cannot rename '{f}': source file was modified locally since export"),
        ]
        .contains(&c.reason)
}
fn can_apply(r: &Plan, reviewed: bool, force: bool) -> bool {
    reviewed && !r.applied && !r.operations.is_empty() && (r.conflicts.is_empty() || (force && r.conflicts.iter().all(original_drift)))
}
impl Workstation {
    pub(super) fn changes_page(&mut self, ctx: &egui::Context, ui: &mut egui::Ui, p: Palette) {
        theme::heading(
            ui,
            "WORKFLOW   /   04",
            "Review & apply changes",
            "Review the original-side diff. The CLI checks the reviewed bytes and force policy again before writing.",
            p,
        );
        let mut browse = false;
        let mut preview = false;
        let mut apply = false;
        let mut too_large = false;
        theme::card(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                theme::eyebrow(ui, "SOURCE", p.accent);
                let a = ui.selectable_value(&mut self.changes.ingest, true, "Web-AI unified diff");
                let b = ui.selectable_value(&mut self.changes.ingest, false, "Shadow workspace");
                if a.changed() || b.changed() {
                    self.changes.invalidate();
                }
            });
            ui.label("Local shadow directory");
            let (changed, b) = path_input(ui, &mut self.changes.shadow, "Path to the recorded shadow workspace");
            browse = b;
            if changed {
                self.changes.invalidate();
            }
            if self.changes.ingest {
                ui.label("Unified diff");
                egui::ScrollArea::vertical().id_salt("patch_entry").max_height(140.).show(ui, |ui| {
                    if ui
                        .add(
                            egui::TextEdit::multiline(&mut input::LimitedText(&mut self.changes.patch, &mut too_large))
                                .desired_rows(4)
                                .desired_width(f32::INFINITY)
                                .font(egui::TextStyle::Monospace)
                                .hint_text("Paste a unified diff, or drop a .diff / .patch file here…"),
                        )
                        .changed()
                    {
                        self.changes.invalidate();
                    }
                });
            }
            let allow_override = self.changes.force || self.changes.plan.as_ref().is_some_and(|plan|
                !plan.applied && !plan.conflicts.is_empty() && plan.conflicts.iter().all(original_drift));
            if allow_override {
                let mut force = self.changes.force;
                if ui.checkbox(&mut force, "Force original-side drift only: replace conflicting local edits").changed() {
                    self.changes.set_force(force);
                }
                ui.colored_label(p.warn, "This can discard original changes. Changing force requires a new preview; path, hunk and skeleton checks still apply.");
            }
            ui.horizontal_wrapped(|ui| {
                preview = theme::primary(
                    ui,
                    "Preview changes",
                    !self.changes.shadow.trim().is_empty()
                        && (!self.changes.ingest || !self.changes.patch.trim().is_empty())
                        && matches!(self.vault, VaultState::Known(_)),
                    p,
                );
                theme::muted(ui, "Dry run · no writes to either tree.", p);
            });
        });
        if let Some(plan) = &self.changes.plan {
            ui.add_space(8.);
            theme::card(p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    theme::badge(
                        ui,
                        if plan.applied {
                            "APPLIED"
                        } else {
                            "PREVIEW"
                        },
                        p.accent,
                    );
                    ui.strong(format!(
                        "{} file change{}",
                        plan.operations.len(),
                        if plan.operations.len() == 1 {
                            ""
                        } else {
                            "s"
                        }
                    ));
                    theme::muted(ui, format!("Baseline  {}", plan.baseline_commit.chars().take(12).collect::<String>()), p);
                });
                for c in &plan.conflicts {
                    egui::Frame::new().fill(p.bad.gamma_multiply(0.1)).stroke(egui::Stroke::new(1., p.bad)).corner_radius(5).inner_margin(8).show(ui, |ui| {
                        theme::eyebrow(ui, "CONFLICT", p.bad);
                        ui.strong(format!("Original (private): {}", c.original_rel_path));
                        if !c.shadow_rel_path.is_empty() {
                            ui.label(RichText::new(format!("Shadow: {}", c.shadow_rel_path)).monospace().color(p.muted));
                        }
                        ui.label(&c.reason);
                    });
                }
                if !plan.applied {
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        ui.checkbox(&mut self.changes.reviewed, "I reviewed this original-side diff.");
                        apply = ui
                            .add_enabled(
                                can_apply(plan, self.changes.reviewed, self.changes.force),
                                egui::Button::new(RichText::new("Apply to original").strong().color(p.bad)).stroke(egui::Stroke::new(1., p.bad)),
                            )
                            .clicked();
                    });
                }
                if !plan.operations.is_empty() {
                    ui.separator();
                    ui.horizontal_top(|ui| {
                        let width = (ui.available_width() * 0.26).clamp(140., 260.);
                        ui.allocate_ui_with_layout(egui::vec2(width, 0.), egui::Layout::top_down(egui::Align::Min), |ui| {
                            theme::eyebrow(ui, "ORIGINAL FILES", p.muted);
                            egui::ScrollArea::vertical().id_salt("change_paths").max_height(210.).show(ui, |ui| {
                                for (i, op) in plan.operations.iter().enumerate() {
                                    if ui.selectable_label(self.changes.file == i, &op.original_rel_path).on_hover_text(&op.shadow_rel_path).clicked() {
                                        self.changes.file = i;
                                    }
                                }
                            });
                        });
                        ui.separator();
                        ui.vertical(|ui| {
                            let op = &plan.operations[self.changes.file.min(plan.operations.len() - 1)];
                            theme::eyebrow(ui, &format!("{}   /   ORIGINAL-SIDE DIFF", op.kind.label().to_uppercase()), p.cyan);
                            let lines: Vec<_> = op.unified_diff.lines().collect();
                            if lines.is_empty() {
                                theme::muted(ui, "No textual diff (binary or path-only change).", p);
                            }
                            egui::ScrollArea::both().id_salt(("diff", self.changes.file)).max_height(220.).auto_shrink([false, true]).show_rows(
                                ui,
                                17.,
                                lines.len(),
                                |ui, range| {
                                    for line in &lines[range] {
                                        let color = if line.starts_with('+') {
                                            p.good
                                        } else if line.starts_with('-') {
                                            p.bad
                                        } else if line.starts_with("@@") {
                                            p.cyan
                                        } else {
                                            p.text
                                        };
                                        ui.add(egui::Label::new(RichText::new(*line).monospace().color(color)).extend());
                                    }
                                },
                            );
                        });
                    });
                } else {
                    theme::muted(ui, "No applicable file changes in this plan.", p);
                }
            });
        }
        if browse {
            self.browse(ctx, Target::Changes);
        }
        if too_large {
            self.changes.invalidate();
            self.message("Patch input is limited to 16 MiB. The oversized insertion was rejected; review the editor before previewing.", true);
        } else if preview || apply {
            let mode = if apply {
                WriteMode::Reviewed(Box::new(self.changes.plan.take().unwrap()))
            } else {
                WriteMode::Preview
            };
            let force = self.changes.force;
            if preview {
                self.changes.plan = None;
                self.changes.reviewed = false;
            }
            self.send(
                ctx,
                Request::Changes {
                    shadow: (&self.changes.shadow).into(),
                    patch: self.changes.ingest.then(|| self.changes.patch.clone()),
                    mode,
                    force,
                },
            );
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn apply_needs_review_and_invalidation_resets_force() {
        let mut plan = Plan {
            applied: false,
            plan_digest: "f".repeat(64),
            baseline_commit: "base".into(),
            operations: vec![Operation {
                kind: Change::Modified,
                original_rel_path: "a".into(),
                shadow_rel_path: "b".into(),
                unified_diff: "+two".into(),
            }],
            conflicts: vec![],
        };
        assert!(!can_apply(&plan, false, false));
        assert!(can_apply(&plan, true, false));
        plan.applied = true;
        assert!(!can_apply(&plan, true, true));
        plan.applied = false;
        plan.conflicts.push(Conflict {
            original_rel_path: "a".into(),
            shadow_rel_path: "b".into(),
            reason: "ambiguous destination".into(),
        });
        assert!(!can_apply(&plan, true, true));
        let mut pg = Page {
            plan: Some(plan),
            reviewed: true,
            force: false,
            ..Default::default()
        };
        pg.set_force(true);
        assert!(!pg.reviewed && pg.force && pg.plan.is_none());
        pg.invalidate();
        assert!(!pg.reviewed && !pg.force && pg.plan.is_none());
        let mut c = Conflict {
            original_rel_path: "a.rs".into(),
            shadow_rel_path: "b.rs".into(),
            reason: "original file 'a.rs' was modified locally since export".into(),
        };
        assert!(original_drift(&c));
        c.reason = "ambiguous original destination".into();
        assert!(!original_drift(&c));
    }
}

use super::*;
use std::collections::BTreeSet;
#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Full,
    Slice,
}
pub(super) struct Page {
    pub out: String,
    pub report: Option<Export>,
    pub index: files::Index,
    selected: BTreeSet<String>,
    scope: Scope,
    filter: String,
    matched: Vec<usize>,
    filter_dirty: bool,
    level: String,
    deps: String,
    pub(super) force: bool,
}
impl Default for Page {
    fn default() -> Self {
        Self {
            out: String::new(),
            report: None,
            index: Default::default(),
            selected: Default::default(),
            scope: Scope::Full,
            filter: String::new(),
            matched: vec![],
            filter_dirty: true,
            level: "l2".into(),
            deps: "full".into(),
            force: false,
        }
    }
}
impl Page {
    pub(super) fn select(&mut self, path: String) {
        self.scope = Scope::Slice;
        self.selected.insert(path);
    }
    fn full_export(&mut self) {
        self.selected.clear();
        self.scope = Scope::Full;
    }
    fn ready(&self) -> bool {
        self.scope == Scope::Full || !self.selected.is_empty()
    }
    pub(super) fn paths(&self) -> Option<Vec<String>> {
        self.ready()
            .then(|| self.selected.iter().cloned().collect())
    }
    pub fn set_index(&mut self, index: files::Index) {
        self.selected
            .retain(|s| index.files.binary_search(s).is_ok());
        self.index = index;
        self.filter_dirty = true;
    }
}
impl Workstation {
    pub(super) fn export_page(&mut self, ctx: &egui::Context, ui: &mut egui::Ui, p: Palette) {
        theme::heading(
            ui,
            "WORKFLOW   /   01",
            "Export & slice",
            "Create an anonymized Git workspace. Keep its baseline local; publish a separate clean copy for review.",
            p,
        );
        let mut browse = false;
        let mut run = false;
        ui.columns(2, |cols| {
            theme::card(p).show(&mut cols[0], |ui| {
                ui.set_width(ui.available_width());
                theme::section(ui, "A", "Shadow settings", p);
                ui.label("Destination directory");
                let (changed, b) = path_input(ui, &mut self.export.out, "e.g. ../project-shadow");
                browse = b;
                if changed {
                    self.export.force = false;
                }
                theme::muted(ui, "Use a separate directory outside the original repository.", p);
                ui.separator();
                ui.label("Anonymization level");
                theme::choices(ui, &mut self.export.level, &["l1", "l2", "l3"]);
                theme::muted(
                    ui,
                    match self.export.level.as_str() {
                        "l1" => "Mask credentials and infrastructure literals.",
                        "l3" => "Also mask supported project-wide symbols and strip comments.",
                        _ => "Mask secrets and domain vocabulary; preserve code structure.",
                    },
                    p,
                );
                ui.label("Slice dependencies");
                ui.add_enabled_ui(!self.export.selected.is_empty(), |ui| theme::choices(ui, &mut self.export.deps, &["full", "skeleton", "none"]));
                theme::muted(ui, "Dependency mode applies only to selected paths.", p);
                ui.separator();
                ui.checkbox(&mut self.export.force, "Replace an existing CoSVeil shadow");
                if self.export.force {
                    ui.colored_label(p.warn, "Pending and committed edits in that shadow may be lost.");
                }
                run = theme::primary(ui, "Export shadow  →", self.scan.is_none() && self.export.ready() && !self.export.out.trim().is_empty() && matches!(self.vault, VaultState::Known(_)), p);
            });
            theme::card(p).show(&mut cols[1], |ui| {
                ui.set_width(ui.available_width());
                theme::section(ui, "B", "Repository files", p);
                ui.horizontal(|ui| {
                    let full = self.export.scope == Scope::Full;
                    theme::badge(
                        ui,
                        &if full {
                            "FULL EXPORT".into()
                        } else if self.export.selected.is_empty() {
                            "0 SELECTED (stale slice)".into()
                        } else {
                            format!("{} SELECTED", self.export.selected.len())
                        },
                        if !self.export.ready() {
                            p.warn
                        } else if full {
                            p.cyan
                        } else {
                            p.accent
                        },
                    );
                    if ui.add_enabled(!full, egui::Button::new("Switch to full export")).clicked() {
                        self.export.full_export();
                    }
                });
                if ui.add(egui::TextEdit::singleline(&mut self.export.filter).hint_text("Filter repository paths…").desired_width(f32::INFINITY)).changed() {
                    self.export.filter_dirty = true;
                }
                let all = self.export.filter.is_empty();
                if self.export.filter_dirty {
                    self.export.matched.clear();
                    if !all {
                        let filter = self.export.filter.to_lowercase();
                        self.export
                            .matched
                            .extend(self.export.index.files.iter().enumerate().filter_map(|(i, p)| p.to_lowercase().contains(&filter).then_some(i)));
                    }
                    self.export.filter_dirty = false;
                }
                let count = if all {
                    self.export.index.files.len()
                } else {
                    self.export.matched.len()
                };
                if self.scan.is_some() {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Indexing repository…");
                    });
                } else if count == 0 {
                    theme::muted(ui, "No matching files.", p);
                }
                egui::ScrollArea::vertical().id_salt("checklist").max_height(255.).show_rows(ui, ui.spacing().interact_size.y, count, |ui, range| {
                    for row in range {
                        let path = &self.export.index.files[if all {
                            row
                        } else {
                            self.export.matched[row]
                        }];
                        let mut checked = self.export.selected.contains(path);
                        if ui.checkbox(&mut checked, RichText::new(path.as_str()).monospace().size(13.)).changed() {
                            if checked {
                                self.export.select(path.clone());
                            } else {
                                self.export.selected.remove(path);
                            }
                        }
                    }
                });
                ui.separator();
                if !self.export.ready() {
                    ui.colored_label(p.warn, "No selected file remains. Select files again or explicitly switch to full export.");
                }
                theme::muted(ui, format!("{} paths indexed. Select a file to start a slice.", self.export.index.files.len()), p);
                if self.export.index.skipped > 0 || self.export.index.truncated {
                    ui.colored_label(
                        p.warn,
                        "Index incomplete: unreadable or comma-containing paths, or the 100,000-file display limit. Full export still uses the CLI's own scan.",
                    );
                }
            });
        });
        if let Some(r) = &self.export.report {
            ui.add_space(8.);
            theme::card(p).show(ui, |ui| {
                theme::eyebrow(ui, "LAST SUCCESSFUL EXPORT", p.good);
                ui.horizontal_wrapped(|ui| {
                    theme::badge(ui, &r.level.to_uppercase(), p.accent);
                    ui.label(format!(
                        "{} files exported   /   {} binary",
                        r.files_exported, r.binary_files_copied
                    ));
                });
                ui.monospace(r.shadow_dir.to_string_lossy());
                theme::muted(ui, format!("Baseline  {}", r.baseline_commit), p);
            });
        } else {
            ui.add_space(13.);
            theme::eyebrow(ui, "DIRECTORY GUIDE", p.muted);
            theme::card(p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.columns(3, |cols| {
                    for (i, (label, body, color)) in [
                        (
                            "01  PRIVATE ORIGINAL",
                            "Owns the reversible vault and your source.",
                            p.warn,
                        ),
                        (
                            "02  LOCAL SHADOW",
                            "Editable workspace. Keep the Git baseline here.",
                            p.cyan,
                        ),
                        (
                            "03  CLEAN HANDOFF",
                            "Git-free copy; publish only after it passes audit.",
                            p.good,
                        ),
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        theme::eyebrow(&mut cols[i], label, color);
                        theme::muted(&mut cols[i], body, p);
                    }
                });
            });
            if let Some(s) = &self.stats {
                ui.add_space(3.);
                theme::muted(
                    ui,
                    format!(
                        "Repository inventory: {} mapped stems  ·  {} recorded shadows",
                        s.mapped_stems,
                        s.shadows.len()
                    ),
                    p,
                );
            }
        }
        if browse {
            self.browse(ctx, Target::Export);
        }
        if run {
            let Some(only) = self.export.paths() else { return; };
            self.send(
                ctx,
                Request::Export {
                    out: (&self.export.out).into(),
                    level: self.export.level.clone(),
                    only,
                    deps: self.export.deps.clone(),
                    force: self.export.force,
                },
            );
        }
    }
}

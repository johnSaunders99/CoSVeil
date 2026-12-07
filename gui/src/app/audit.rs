use super::*;
use cosveil_gui::runner::AuditOptions;
#[derive(Default)]
pub(super) struct Page {
    pub shadow: String,
    pub clean: String,
    opaque: String,
    html: String,
    snippets: bool,
    pub(super) force: bool,
    page: usize,
    severity: Option<String>,
    pub report: Option<Audit>,
    pub receipt: Option<(String, Handoff)>,
}
impl Page {
    pub fn reset_results(&mut self) {
        self.page = 0;
        self.report = None;
        self.receipt = None;
    }
}
impl Workstation {
    pub(super) fn audit_page(&mut self, ctx: &egui::Context, ui: &mut egui::Ui, p: Palette) {
        theme::heading(
            ui,
            "WORKFLOW   /   02",
            "Audit & handoff gate",
            "Inspect a local shadow, then publish only the Git-free copy that passes its own audit.",
            p,
        );
        let mut browse = None;
        let mut audit = false;
        let mut publish = false;
        ui.columns(2, |cols| {
            theme::card(p).show(&mut cols[0], |ui| {
                ui.set_width(ui.available_width());
                theme::section(ui, "A", "Inspect the shadow", p);
                ui.label("Shadow directory");
                let (edited, b) = path_input(ui, &mut self.audit.shadow, "Path to shadow");
                if b {
                    browse = Some(Target::Audit);
                }
                ui.label("Approved opaque extensions");
                let ext =
                    ui.add(egui::TextEdit::singleline(&mut self.audit.opaque).hint_text("Optional · e.g. png, ico").desired_width(f32::INFINITY)).changed();
                ui.label("Offline HTML report");
                ui.add(egui::TextEdit::singleline(&mut self.audit.html).hint_text("Optional output file outside the shadow").desired_width(f32::INFINITY));
                let priv_changed = ui.checkbox(&mut self.audit.snippets, "Show snippets").changed();
                ui.colored_label(
                    if self.audit.snippets {
                        p.warn
                    } else {
                        p.muted
                    },
                    "Local inspection only. Raw snippets can expose secrets in findings and HTML.",
                );
                if edited || ext || priv_changed {
                    self.audit.reset_results();
                }
                audit = theme::primary(ui, "Run audit", !self.audit.shadow.trim().is_empty() && matches!(self.vault, VaultState::Known(_)), p);
            });
            theme::card(p).show(&mut cols[1], |ui| {
                ui.set_width(ui.available_width());
                theme::section(ui, "B", "Publish clean handoff", p);
                theme::muted(ui, "CoSVeil stages a fresh copy without .git, checks its contents, and publishes only if the gate passes.", p);
                ui.label("Clean destination");
                let (edited, b) = path_input(ui, &mut self.audit.clean, "New handoff directory");
                if edited {
                    self.audit.receipt = None;
                    self.audit.force = false;
                }
                if b {
                    browse = Some(Target::Handoff);
                }
                ui.checkbox(&mut self.audit.force, "Replace my previously published handoff");
                ui.separator();
                publish = theme::primary(
                    ui,
                    "Publish clean handoff  →",
                    !self.audit.clean.trim().is_empty() && !self.audit.shadow.trim().is_empty() && matches!(self.vault, VaultState::Known(_)),
                    p,
                );
                if let Some((dest, r)) = &self.audit.receipt {
                    theme::badge(
                        ui,
                        if r.published {
                            "PUBLISHED"
                        } else {
                            "BLOCKED"
                        },
                        if r.published {
                            p.good
                        } else {
                            p.bad
                        },
                    );
                    ui.label(format!("{} files inspected in staged copy", r.report.files_scanned));
                    ui.monospace(dest);
                }
            });
        });
        let show = if let Some((_, r)) = &self.audit.receipt {
            Some((&r.report, "STAGED HANDOFF"))
        } else {
            self.audit.report.as_ref().map(|r| (r, "SHADOW WORKSPACE"))
        };
        if let Some((r, artifact)) = show {
            ui.add_space(8.);
            theme::card(p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                theme::eyebrow(ui, artifact, p.muted);
                ui.horizontal_wrapped(|ui| {
                    theme::badge(
                        ui,
                        if r.passed { "PASS" } else { "BLOCKED" },
                        if r.passed { p.good } else { p.bad },
                    );
                    ui.strong(format!(
                        "{} finding{}  ·  {} files  ·  risk {}",
                        r.findings.len(),
                        if r.findings.len() == 1 { "" } else { "s" },
                        r.files_scanned,
                        r.risk_score
                    ));
                });
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .selectable_value(&mut self.audit.severity, None, "All")
                        .changed()
                    {
                        self.audit.page = 0;
                    }
                    for s in ["Critical", "High", "Medium", "Low"] {
                        if ui
                            .selectable_value(&mut self.audit.severity, Some(s.to_lowercase()), s)
                            .changed()
                        {
                            self.audit.page = 0;
                        }
                    }
                });
                let matches = r.findings.iter().filter(|f| {
                    self.audit
                        .severity
                        .as_ref()
                        .is_none_or(|s| s == &f.severity)
                });
                let count = matches.clone().count();
                const PER_PAGE: usize = 40;
                let last = count.saturating_sub(1) / PER_PAGE;
                self.audit.page = self.audit.page.min(last);
                if last > 0 {
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(self.audit.page > 0, egui::Button::new("Previous"))
                            .clicked()
                        {
                            self.audit.page -= 1;
                        }
                        ui.label(format!("Page {} of {}", self.audit.page + 1, last + 1));
                        if ui
                            .add_enabled(self.audit.page < last, egui::Button::new("Next"))
                            .clicked()
                        {
                            self.audit.page += 1;
                        }
                    });
                }
                for f in matches.skip(self.audit.page * PER_PAGE).take(PER_PAGE) {
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        theme::badge(
                            ui,
                            &f.severity.to_uppercase(),
                            match f.severity.as_str() {
                                "critical" | "high" => p.bad,
                                "medium" => p.warn,
                                _ => p.cyan,
                            },
                        );
                        ui.strong(f.category.replace('_', " "));
                        ui.monospace(format!("{}:{}", f.file, f.line));
                    });
                    ui.label(&f.message);
                    ui.monospace(if self.audit.snippets {
                        f.snippet.as_str()
                    } else {
                        "[redacted]"
                    });
                }
                if count == 0 {
                    theme::muted(
                        ui,
                        if r.findings.is_empty() {
                            "No findings in this audited artifact."
                        } else {
                            "No findings at this severity."
                        },
                        p,
                    );
                }
            });
        }
        if let Some(t) = browse {
            self.browse(ctx, t);
        }
        let options = AuditOptions {
            opaque: self.audit.opaque.clone(),
            snippets: self.audit.snippets,
        };
        if audit {
            self.audit.reset_results();
            self.send(
                ctx,
                Request::Audit {
                    shadow: (&self.audit.shadow).into(),
                    options,
                    html: (!self.audit.html.trim().is_empty()).then(|| (&self.audit.html).into()),
                },
            );
        } else if publish {
            self.audit.receipt = None;
            self.send(
                ctx,
                Request::Handoff {
                    shadow: (&self.audit.shadow).into(),
                    out: (&self.audit.clean).into(),
                    options,
                    force: self.audit.force,
                },
            );
        }
    }
}

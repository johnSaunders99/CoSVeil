mod audit;
mod changes;
mod credentials;
mod export;
mod input;
mod picker;
mod studio;
#[cfg(test)]
mod tests;
use crate::theme::{self, Palette};
use cosveil_gui::{
    files, fonts,
    models::*,
    runner::{Credentials, Outcome, Request, Runner, WriteMode, SESSION_CHANGED},
};
use eframe::egui::{self, RichText};
use picker::{Pick, Picker, Target};
use std::{
    path::{Path, PathBuf},
    sync::mpsc::{self, Receiver, TryRecvError},
    thread,
};

#[derive(PartialEq, Eq, Clone, Copy)]
enum Tab {
    Export,
    Audit,
    Studio,
    Changes,
}
enum VaultState {
    Checking,
    Uninitialized,
    Known(Vault),
    Unavailable,
}
#[derive(Clone, Copy)]
enum Ticket {
    Vault,
    Status,
    Init,
    Export,
    Audit,
    Handoff,
    Mask,
    Unmask,
    Preview,
    Apply,
}
struct Pending {
    rx: Receiver<Outcome>,
    key: Ticket,
    label: &'static str,
    writes: bool,
}
pub struct Workstation {
    runner: Result<Runner, String>,
    repo: PathBuf,
    draft: String,
    tab: Tab,
    dark: bool,
    vault: VaultState,
    stats: Option<Status>,
    session: Credentials,
    drawer: Option<Credentials>,
    picker: Option<Picker>,
    export: export::Page,
    audit: audit::Page,
    studio: studio::Page,
    changes: changes::Page,
    pending: Option<Pending>,
    scan: Option<Receiver<Result<files::Index, String>>>,
    drop_rx: Option<Receiver<Result<String, &'static str>>>,
    note: String,
    error: bool,
    font: Option<String>,
    first: bool,
}
impl Workstation {
    pub fn new(ctx: &egui::Context, repo: PathBuf, cli: Option<&Path>) -> Self {
        theme::install(ctx, true);
        let font = fonts::install(ctx);
        let repo = std::path::absolute(&repo).unwrap_or(repo);
        let mut app = Self {
            runner: Runner::locate(cli),
            draft: repo.to_string_lossy().into_owned(),
            repo,
            tab: Tab::Export,
            dark: true,
            vault: VaultState::Checking,
            stats: None,
            session: Default::default(),
            drawer: None,
            picker: None,
            export: Default::default(),
            audit: Default::default(),
            studio: Default::default(),
            changes: Default::default(),
            pending: None,
            scan: None,
            drop_rx: None,
            note: "Ready".into(),
            error: false,
            font,
            first: true,
        };
        app.suggest_destinations();
        app
    }
    fn suggest_destinations(&mut self) {
        if let Some(name) = self.repo.file_name().and_then(|n| n.to_str()) {
            self.export.out = format!("../{name}-shadow");
            self.audit.clean = format!("../{name}-handoff");
        }
    }
    fn message(&mut self, s: impl Into<String>, error: bool) {
        self.note = s.into();
        self.error = error;
    }
    fn busy(&self) -> bool {
        self.pending.is_some() || self.drop_rx.is_some()
    }
    fn reject_session(&mut self, ctx: &egui::Context) {
        self.session.clear();
        self.drawer = None;
        self.vault = VaultState::Unavailable;
        self.stats = None;
        self.studio = Default::default();
        self.changes = Default::default();
        self.audit = Default::default();
        self.scan = None;
        self.export.report = None;
        self.export.set_index(Default::default()); // never turn an old slice into a full export
        forget_edits(ctx);
        self.message(SESSION_CHANGED, true);
    }
    fn send(&mut self, ctx: &egui::Context, req: Request) {
        if self.busy() {
            return;
        }
        if self.session.verify(&self.repo).is_err() {
            self.reject_session(ctx);
            return;
        }
        let runner = match &self.runner {
            Ok(r) => r,
            Err(e) => {
                self.message(e.clone(), true);
                return;
            }
        };
        let key = match &req {
            Request::Vault => Ticket::Vault,
            Request::Status => Ticket::Status,
            Request::Init => Ticket::Init,
            Request::Export {
                ..
            } => Ticket::Export,
            Request::Audit {
                ..
            } => Ticket::Audit,
            Request::Handoff {
                ..
            } => Ticket::Handoff,
            Request::Prompt {
                mask: true,
                ..
            } => Ticket::Mask,
            Request::Prompt {
                ..
            } => Ticket::Unmask,
            Request::Changes {
                mode: WriteMode::Preview,
                ..
            } => Ticket::Preview,
            Request::Changes {
                ..
            } => Ticket::Apply,
        };
        let label = req.summary();
        let writes = req.writes();
        let ctx = ctx.clone();
        let rx = runner.start(self.repo.clone(), req, self.session.clone(), move || ctx.request_repaint());
        self.pending = Some(Pending {
            rx,
            key,
            label,
            writes,
        });
        self.error = false;
    }
    fn refresh(&mut self, ctx: &egui::Context) {
        if self.busy() {
            return;
        }
        let next = match std::path::absolute(&self.draft) {
            Ok(p) if !self.draft.trim().is_empty() => p,
            _ => {
                self.message("Choose an existing local repository directory.", true);
                return;
            }
        };
        let switched = next != self.repo;
        if !switched && self.session.verify(&next).is_err() {
            self.reject_session(ctx);
            return;
        }
        if !next.is_dir() {
            if !switched {
                self.vault = VaultState::Unavailable;
                self.changes.invalidate();
            }
            self.message("Choose an existing local repository directory.", true);
            return;
        }
        if switched {
            self.session.clear();
            self.drawer = None;
            self.export = Default::default();
            self.audit = Default::default();
            self.studio = Default::default();
            self.changes = Default::default();
            forget_edits(ctx);
        }
        self.repo = next;
        if switched {
            self.suggest_destinations();
        }
        self.draft = self.repo.to_string_lossy().into_owned();
        self.stats = None;
        self.changes.invalidate();
        self.error = false;
        let (root, paint) = (self.repo.clone(), ctx.clone());
        let (tx, rx) = mpsc::channel();
        self.scan = Some(rx);
        thread::spawn(move || {
            let _ = tx.send(files::index(&root).map_err(|_| "Could not index this repository.".to_owned()));
            paint.request_repaint();
        });
        if let Err(e) = &self.runner {
            self.vault = VaultState::Unavailable;
            self.message(e.clone(), true);
            return;
        }
        match std::fs::symlink_metadata(self.repo.join(".cosveil")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.vault = VaultState::Uninitialized;
                self.message("No vault here yet. Initialize the repository to start.", false);
            }
            _ => {
                self.vault = VaultState::Checking;
                self.send(ctx, Request::Vault);
            }
        }
    }
    fn poll(&mut self, ctx: &egui::Context) {
        if let Some(index) = self.scan.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.scan = None;
            match index {
                Ok(i) => {
                    self.export.set_index(i);
                }
                Err(e) => {
                    self.export.set_index(Default::default());
                    self.message(e, true);
                }
            }
        }
        if let Some(result) = self.drop_rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.drop_rx = None;
            match result {
                Ok(s) => {
                    self.tab = Tab::Changes;
                    self.changes.ingest = true;
                    self.changes.patch = s;
                    self.changes.invalidate();
                    self.message("Patch loaded locally. Preview before applying.", false);
                }
                Err(e) => self.message(e, true),
            }
        }
        let result = match self.pending.as_ref().map(|p| (p.rx.try_recv(), p.writes)) {
            Some((Ok(r), _)) => r,
            Some((Err(TryRecvError::Disconnected), true)) => Err("The CLI worker stopped without a receipt. A write may have started; inspect the workspace and destination before retrying.".into()),
            Some((Err(TryRecvError::Disconnected), false)) => Err("The CLI worker stopped without returning a result.".into()),
            _ => return,
        };
        let job = self.pending.take().unwrap();
        let key = job.key;
        if self.session.verify(&self.repo).is_err() {
            self.reject_session(ctx);
            if job.writes && result.as_ref().err().map(String::as_str) != Some(SESSION_CHANGED) {
                self.note.push_str(" A write may have started. Inspect the checkout and destination before retrying.");
            }
            return;
        }
        let reply = match result {
            Ok(r) => r,
            Err(e) if e == SESSION_CHANGED => {
                self.reject_session(ctx);
                return;
            }
            Err(e) => {
                if matches!(key, Ticket::Vault) {
                    self.vault = VaultState::Unavailable;
                }
                if matches!(key, Ticket::Apply | Ticket::Preview) {
                    self.changes.invalidate();
                }
                self.message(e, true);
                return;
            }
        };
        match reply {
            Reply::Vault(v) => {
                let load = !v.locked || self.session.supplied();
                self.vault = VaultState::Known(v);
                if load {
                    self.send(ctx, Request::Status);
                } else {
                    self.message("Vault locked on disk. Supply session credentials to work with it.", false);
                }
            }
            Reply::Status(s) => {
                if s.shadows.len() == 1 && self.audit.shadow.is_empty() && self.changes.shadow.is_empty() {
                    self.sync_shadow(&s.shadows[0].shadow_path);
                }
                self.stats = Some(s);
                self.message("Repository refreshed.", false);
            }
            Reply::Init(r) => {
                self.refresh(ctx);
                self.message(format!("Initialized • {} files scanned, {} stems mapped.", r.files_scanned, r.stems_mapped), false);
            }
            Reply::Export(r) => {
                self.export.force = false;
                self.sync_shadow(&r.shadow_dir);
                self.export.report = Some(r);
                self.message("Shadow exported. Audit and Changes now use this shadow.", false);
            }
            Reply::Audit(r) => {
                let passed = r.passed;
                self.audit.report = Some(r);
                self.message(
                    if passed {
                        "Audit passed. Publish a fresh, Git-free handoff before sharing."
                    } else {
                        "Handoff blocked. Review the findings below."
                    },
                    !passed,
                );
            }
            Reply::Handoff(r) => {
                let ok = r.published;
                self.audit.force = false;
                self.audit.receipt = Some((self.audit.clean.clone(), r));
                self.message(
                    if ok {
                        "Clean handoff published."
                    } else {
                        "Publication blocked. The destination was not replaced."
                    },
                    !ok,
                );
            }
            Reply::Text(text) => {
                if matches!(key, Ticket::Mask) {
                    self.studio.right = text;
                } else {
                    self.studio.left = text;
                }
                self.message("Translation complete. Nothing was copied automatically.", false);
            }
            Reply::Changes(plan) => {
                let applied = plan.applied;
                self.changes.reviewed = false;
                self.changes.file = 0;
                self.changes.plan = Some(plan);
                self.message(
                    if applied {
                        "Applied to the original. Review the working tree and run its tests."
                    } else {
                        "Preview complete. No files were changed."
                    },
                    false,
                );
            }
        }
    }
    fn sync_shadow(&mut self, path: &Path) {
        let s = path.to_string_lossy().into_owned();
        self.audit.shadow = s.clone();
        self.audit.reset_results();
        self.changes.shadow = s;
        self.changes.invalidate();
    }
    fn browse(&mut self, ctx: &egui::Context, target: Target) {
        let seed = match target {
            Target::Repo => &self.draft,
            Target::Export => &self.export.out,
            Target::Audit => &self.audit.shadow,
            Target::Handoff => &self.audit.clean,
            Target::Changes => &self.changes.shadow,
        };
        self.picker = Some(Picker::new(ctx, target, Path::new(seed), &self.repo));
    }
    fn pick(&mut self, ctx: &egui::Context, target: Target, path: PathBuf) {
        let s = path.to_string_lossy().into_owned();
        match target {
            Target::Repo => {
                self.draft = s;
                self.refresh(ctx);
            }
            Target::Export => {
                self.export.out = s;
                self.export.force = false;
            }
            Target::Audit => {
                self.audit.shadow = s;
                self.audit.reset_results();
            }
            Target::Handoff => {
                self.audit.clean = s;
                self.audit.force = false;
                self.audit.receipt = None;
            }
            Target::Changes => {
                self.changes.shadow = s;
                self.changes.invalidate();
            }
        }
    }
    fn dropped(&mut self, ctx: &egui::Context) {
        let drops = ctx.input(|i| i.raw.dropped_files.clone());
        if drops.is_empty() {
            return;
        }
        if self.busy() || self.drawer.is_some() || self.picker.is_some() {
            self.message("Finish the current action before dropping a file.", true);
            return;
        }
        if drops.len() != 1 {
            self.message("Drop one repository folder or one UTF-8 patch at a time.", true);
            return;
        }
        if let Some(path) = drops.into_iter().next().and_then(|f| f.path) {
            if path.is_dir() {
                self.pick(ctx, Target::Repo, path);
            } else {
                let paint = ctx.clone();
                let (tx, rx) = mpsc::channel();
                self.drop_rx = Some(rx);
                thread::spawn(move || {
                    let _ = tx.send(files::load_patch(&path));
                    paint.request_repaint();
                });
            }
        }
    }
    fn header(&mut self, ctx: &egui::Context, p: Palette) {
        egui::TopBottomPanel::top("header").frame(egui::Frame::new().fill(p.surface).inner_margin(egui::Margin::symmetric(21, 10))).show(ctx, |ui| {
            ui.horizontal(|ui| {
                theme::mark(ui, p);
                ui.label(RichText::new("CoSVeil").size(23.).strong());
                theme::eyebrow(ui, "/  WORKSTATION", p.muted);
                if let Some(name) = self.repo.file_name() {
                    let name = name.to_string_lossy();
                    ui.label(RichText::new(name.chars().take(23).collect::<String>()).color(p.muted).small()).on_hover_text(name.as_ref());
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .button(if self.dark {
                            "Light theme"
                        } else {
                            "Dark theme"
                        })
                        .clicked()
                    {
                        self.dark = !self.dark;
                        theme::install(ctx, self.dark);
                    }
                    if ui
                        .add_enabled(
                            !self.busy() && self.draft == self.repo.to_string_lossy(),
                            egui::Button::new(if self.session.supplied() {
                                "Session credentials •"
                            } else {
                                "Session credentials"
                            }),
                        )
                        .clicked()
                    {
                        let mut draft = self.session.clone();
                        // Bind the draft before a single character is entered. A
                        // checkout swapped while the drawer is open is not trusted.
                        if draft.bind(&self.repo).is_ok() {
                            self.drawer = Some(draft);
                        } else {
                            self.reject_session(ctx);
                        }
                    }
                    theme::badge(ui, "LOCAL ONLY", p.good);
                });
            });
            ui.add_space(4.);
            ui.horizontal(|ui| {
                theme::eyebrow(ui, "REPO", p.muted);
                let w = (ui.available_width() - 390.).max(110.);
                let response = ui.add_enabled(!self.busy(), egui::TextEdit::singleline(&mut self.draft).desired_width(w).font(egui::TextStyle::Monospace));
                let changed = self.draft != self.repo.to_string_lossy();
                if ui.add_enabled(!self.busy(), egui::Button::new("Browse")).clicked() {
                    self.browse(ctx, Target::Repo);
                }
                if ui
                    .add_enabled(
                        !self.busy(),
                        egui::Button::new(if changed {
                            "Open"
                        } else {
                            "Refresh"
                        }),
                    )
                    .clicked()
                    || (response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                {
                    self.refresh(ctx);
                }
                let (label, color) = match &self.vault {
                    VaultState::Checking => ("Checking vault", p.muted),
                    VaultState::Uninitialized => ("Uninitialized", p.warn),
                    VaultState::Unavailable => ("Vault unavailable", p.bad),
                    VaultState::Known(v) => (
                        v.label(),
                        if v.locked {
                            p.warn
                        } else {
                            p.good
                        },
                    ),
                };
                theme::badge(ui, label, color);
                if ui
                    .add_enabled(!self.busy() && !changed && matches!(self.vault, VaultState::Uninitialized), egui::Button::new("Init repo"))
                    .on_hover_text("Create private .cosveil metadata. Never forces an overwrite.")
                    .clicked()
                {
                    self.send(ctx, Request::Init);
                }
            });
        });
        egui::TopBottomPanel::top("navigation").frame(egui::Frame::new().fill(p.inset).inner_margin(egui::Margin::symmetric(21, 7))).show(ctx, |ui| {
            ui.horizontal(|ui| {
                for (tab, title) in [
                    (Tab::Export, "01   Export & slice"),
                    (Tab::Audit, "02   Handoff gate"),
                    (Tab::Studio, "03   Prompt studio"),
                    (Tab::Changes, "04   Changes"),
                ] {
                    let active = self.tab == tab;
                    let b = egui::Button::new(RichText::new(title).strong().color(if active {
                        p.accent
                    } else {
                        p.muted
                    }))
                    .min_size(egui::vec2(128., 29.))
                    .fill(if active {
                        p.surface
                    } else {
                        p.inset
                    })
                    .stroke(egui::Stroke::new(
                        1.,
                        if active {
                            p.accent
                        } else {
                            p.inset
                        },
                    ));
                    if ui.add(b).clicked() {
                        self.tab = tab;
                    }
                }
            });
        });
    }
}
pub(super) fn forget_edits(ctx: &egui::Context) {
    ctx.data_mut(|d| d.remove_by_type::<egui::text_edit::TextEditState>());
}
pub(super) fn path_input(ui: &mut egui::Ui, value: &mut String, hint: &str) -> (bool, bool) {
    let mut edited = false;
    let mut browse = false;
    ui.horizontal(|ui| {
        let width = (ui.available_width() - 78.).max(50.);
        edited = ui.add(egui::TextEdit::singleline(value).desired_width(width).hint_text(hint).font(egui::TextStyle::Monospace)).changed();
        browse = ui.button("Browse").clicked();
    });
    (edited, browse)
}
impl eframe::App for Workstation {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.draw(ctx);
    }
    fn persist_egui_memory(&self) -> bool {
        false
    }
}
impl Workstation {
    fn draw(&mut self, ctx: &egui::Context) {
        if self.first {
            self.first = false;
            self.refresh(ctx);
        }
        self.poll(ctx);
        self.dropped(ctx);
        let p = Palette::get(self.dark);
        self.header(ctx, p);
        egui::TopBottomPanel::bottom("status").frame(egui::Frame::new().fill(p.inset).inner_margin(egui::Margin::symmetric(21, 7))).show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                if let Some(job) = &self.pending {
                    ui.spinner();
                    theme::eyebrow(ui, "RUNNING", p.warn);
                    ui.monospace(job.label);
                } else {
                    theme::eyebrow(
                        ui,
                        if self.error {
                            "ATTENTION"
                        } else {
                            "READY"
                        },
                        if self.error {
                            p.bad
                        } else {
                            p.good
                        },
                    );
                    ui.label(&self.note);
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(RichText::new(concat!("v", env!("CARGO_PKG_VERSION"))).monospace().small().color(p.muted))
                        .on_hover_text(format!("CJK fallback: {}", self.font.as_deref().unwrap_or("no supported OS font installed")));
                });
            });
        });
        egui::CentralPanel::default().frame(egui::Frame::new().fill(p.bg).inner_margin(egui::Margin::symmetric(23, 16))).show(ctx, |ui| {
            let changed = self.draft != self.repo.to_string_lossy();
            if changed {
                ui.colored_label(p.warn, "Repository path edited. Choose Open before running an operation.");
            }
            if let Err(e) = &self.runner {
                ui.colored_label(p.bad, e);
            }
            egui::ScrollArea::vertical().id_salt(("page", self.tab as u8)).auto_shrink([false, false]).show(ui, |ui| {
                ui.add_enabled_ui(!self.busy() && !changed && self.runner.is_ok(), |ui| match self.tab {
                    Tab::Export => self.export_page(ctx, ui, p),
                    Tab::Audit => self.audit_page(ctx, ui, p),
                    Tab::Studio => self.studio_page(ctx, ui, p),
                    Tab::Changes => self.changes_page(ctx, ui, p),
                });
            });
        });
        if let Some(draft) = &mut self.drawer {
            match credentials::show(ctx, draft, p) {
                credentials::Decision::Use => {
                    let draft = self.drawer.take().unwrap();
                    if draft.verify(&self.repo).is_ok() {
                        self.session = draft;
                        self.refresh(ctx);
                    } else {
                        self.reject_session(ctx);
                    }
                }
                credentials::Decision::Cancel => self.drawer = None,
                credentials::Decision::Editing => {}
            }
        }
        if let Some(picker) = &mut self.picker {
            let target = picker.target;
            match picker.show(ctx, p) {
                Pick::Cancel => self.picker = None,
                Pick::Use(path) => {
                    self.picker = None;
                    self.pick(ctx, target, path);
                }
                Pick::Open => {}
            }
        }
    }
}
pub fn icon() -> egui::IconData {
    let size = 32;
    let mut rgba = Vec::with_capacity(size * size * 4);
    for y in 0..size {
        for x in 0..size {
            let dx = (x as i32 - 16).abs();
            let line = dx <= 11 && ((y as i32 - (7 + dx / 2)).abs() <= 1 || (y as i32 - (24 - dx / 2)).abs() <= 1);
            rgba.extend(if line {
                [12, 47, 38, 255]
            } else {
                [117, 230, 188, 255]
            });
        }
    }
    egui::IconData {
        rgba,
        width: size as u32,
        height: size as u32,
    }
}

use super::theme::{self, Palette};
use cosveil_gui::files::directories;
use eframe::egui;
use std::{
    path::{Path, PathBuf},
    sync::mpsc::{self, Receiver},
    thread,
};
#[derive(Clone, Copy, PartialEq)]
pub enum Target {
    Repo,
    Export,
    Audit,
    Handoff,
    Changes,
}
pub struct Picker {
    pub target: Target,
    dir: PathBuf,
    text: String,
    dirs: Vec<PathBuf>,
    rx: Option<Receiver<Result<Vec<PathBuf>, String>>>,
    error: Option<String>,
}
pub enum Pick {
    Open,
    Cancel,
    Use(PathBuf),
}
impl Picker {
    pub fn new(ctx: &egui::Context, target: Target, path: &Path, repo: &Path) -> Self {
        let seed = repo.join(path);
        let dir = seed
            .ancestors()
            .find(|p| p.is_dir())
            .unwrap_or(repo)
            .to_owned();
        let mut s = Self {
            target,
            dir: dir.clone(),
            text: seed.to_string_lossy().into_owned(),
            dirs: vec![],
            rx: None,
            error: None,
        };
        s.navigate(ctx, dir, false);
        s
    }
    fn navigate(&mut self, ctx: &egui::Context, dir: PathBuf, select: bool) {
        self.dir = dir.clone();
        if select {
            self.text = dir.to_string_lossy().into_owned();
        }
        self.dirs.clear();
        self.error = None;
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        let ctx = ctx.clone();
        thread::spawn(move || {
            let _ = tx
                .send(directories(&dir).map_err(|_| "Could not list this directory.".to_string()));
            ctx.request_repaint();
        });
    }
    pub fn show(&mut self, ctx: &egui::Context, p: Palette) -> Pick {
        if let Some(result) = self.rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.rx = None;
            match result {
                Ok(dirs) => self.dirs = dirs,
                Err(e) => self.error = Some(e),
            }
        }
        let mut action = Pick::Open;
        let mut nav = None;
        let modal = egui::Modal::new("directory_picker".into()).show(ctx, |ui| {
            ui.set_width(475.);
            theme::eyebrow(ui, "LOCAL FILESYSTEM", p.accent);
            ui.heading("Choose a folder");
            ui.horizontal(|ui| {
                if ui.add_enabled(self.dir.parent().is_some(), egui::Button::new("Up")).clicked() {
                    nav = self.dir.parent().map(Path::to_owned);
                }
                ui.label(egui::RichText::new(self.dir.to_string_lossy()).monospace().small());
            });
            ui.separator();
            egui::ScrollArea::vertical().max_height(230.).show(ui, |ui| {
                if self.rx.is_some() {
                    ui.spinner();
                } else if self.dirs.is_empty() {
                    theme::muted(ui, "No subdirectories here.", p);
                }
                for dir in &self.dirs {
                    if ui.selectable_label(false, dir.file_name().unwrap_or_default().to_string_lossy()).clicked() {
                        nav = Some(dir.clone());
                    }
                }
            });
            if let Some(error) = &self.error {
                ui.colored_label(p.bad, error);
            }
            ui.separator();
            ui.label("Selected path");
            ui.add(egui::TextEdit::singleline(&mut self.text).desired_width(f32::INFINITY));
            theme::muted(ui, "For a new destination, type its name here. The CLI creates it only when you run the operation.", p);
            ui.horizontal(|ui| {
                if theme::primary(ui, "Use folder", !self.text.trim().is_empty(), p) {
                    action = Pick::Use(self.dir.join(&self.text));
                }
                if ui.button("Cancel").clicked() {
                    action = Pick::Cancel;
                }
            });
        });
        if let Some(next) = nav {
            self.navigate(ctx, next, true);
        }
        if modal.should_close() && matches!(action, Pick::Open) {
            Pick::Cancel
        } else {
            action
        }
    }
}

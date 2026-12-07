use super::*;
use egui::{Event, FullOutput, PointerButton, Pos2};
fn frame(ctx: &egui::Context, app: &mut Workstation, events: Vec<Event>) -> FullOutput {
    ctx.run(
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                Pos2::ZERO,
                egui::vec2(1090., 780.),
            )),
            system_theme: Some(egui::Theme::Light),
            events,
            ..Default::default()
        },
        |ctx| app.draw(ctx),
    )
}
fn text(output: &FullOutput, label: &str) -> Pos2 {
    output
        .shapes
        .iter()
        .find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.job.text == label => {
                Some(t.pos + t.galley.size() * 0.5)
            }
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing rendered label: {label}"))
}
fn click(ctx: &egui::Context, app: &mut Workstation, pos: Pos2) -> FullOutput {
    let draw = |app: &mut Workstation, pressed| {
        frame(
            ctx,
            app,
            vec![
                Event::PointerMoved(pos),
                Event::PointerButton {
                    pos,
                    button: PointerButton::Primary,
                    pressed,
                    modifiers: Default::default(),
                },
            ],
        )
    };
    draw(app, true);
    draw(app, false)
}
#[test]
fn native_widgets_navigate_copy_and_clear_without_a_display() {
    let ctx = egui::Context::default();
    let dir = tempfile::tempdir().unwrap();
    let mut app = Workstation::new(
        &ctx,
        dir.path().into(),
        Some(&std::env::current_exe().unwrap()),
    );
    app.first = false;
    app.vault = VaultState::Uninitialized;
    let out = frame(&ctx, &mut app, vec![]);
    assert!(
        ctx.style().visuals.dark_mode,
        "OS light mode must not override the default slate theme"
    );
    if app.font.is_some() {
        ctx.fonts(|f| {
            for id in [
                egui::FontId::proportional(14.),
                egui::FontId::monospace(14.),
            ] {
                assert!(f.has_glyphs(&id, "中文文件"));
            }
        });
    }
    let _ = click(&ctx, &mut app, text(&out, "03   Prompt studio"));
    assert!(matches!(app.tab, Tab::Studio));
    app.studio.left = "private text".into();
    app.studio.right = "shadow text".into();
    let out = frame(&ctx, &mut app, vec![]);
    let out = click(&ctx, &mut app, text(&out, "Copy right"));
    assert!(out
        .platform_output
        .commands
        .iter()
        .any(|c| matches!(c,egui::OutputCommand::CopyText(s) if s=="shadow text")));
    let out = click(&ctx, &mut app, text(&out, "Clear both"));
    assert!(app.studio.left.is_empty() && app.studio.right.is_empty());
    let _ = click(&ctx, &mut app, text(&out, "Light theme"));
    assert!(!app.dark && !ctx.style().visuals.dark_mode);
}
#[test]
fn opening_another_repository_forgets_session_private_buffers_and_approval() {
    let ctx = egui::Context::default();
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let mut app = Workstation::new(
        &ctx,
        a.path().into(),
        Some(&std::env::current_exe().unwrap()),
    );
    app.session.pass.push_str("private");
    app.studio.left = "private".into();
    app.changes.reviewed = true;
    app.changes.patch = "private".into();
    app.audit.shadow = "previous".into();
    app.draft = b.path().to_str().unwrap().into();
    app.refresh(&ctx);
    assert!(!app.session.supplied() && app.studio.left.is_empty() && app.changes.patch.is_empty());
    assert!(app.audit.shadow.is_empty() && !app.changes.reviewed && app.changes.plan.is_none());
    assert!(matches!(app.vault, VaultState::Uninitialized));
}

#[test]
fn refresh_never_widens_a_slice_when_its_last_file_disappears() {
    let mut page = export::Page::default();
    assert_eq!(page.paths(), Some(vec![])); // explicitly full
    page.select("selected.txt".into());
    let index = |name: &str| files::Index {
        files: vec![name.into()],
        ..Default::default()
    };
    page.set_index(index("selected.txt"));
    assert_eq!(page.paths(), Some(vec!["selected.txt".into()]));
    page.set_index(index("renamed.txt"));
    assert_eq!(page.paths(), None); // cannot construct a CLI export request
    page.select("renamed.txt".into());
    assert_eq!(page.paths(), Some(vec!["renamed.txt".into()]));
}

#[test]
fn replacing_checkout_at_same_path_refuses_request_and_wipes_session() {
    let ctx = egui::Context::default();
    let parent = tempfile::tempdir().unwrap();
    let repo = parent.path().join("checkout");
    std::fs::create_dir(&repo).unwrap();
    let mut app = Workstation::new(&ctx, repo.clone(), Some(&std::env::current_exe().unwrap()));
    app.session.bind(&repo).unwrap();
    app.session.pass.push_str("memory-only test value");
    app.drawer = Some(app.session.clone());
    std::fs::rename(&repo, parent.path().join("old")).unwrap();
    std::fs::create_dir(&repo).unwrap();
    app.send(&ctx, Request::Init);
    assert!(app.pending.is_none() && !app.session.supplied() && app.drawer.is_none());
    assert_eq!(app.note, SESSION_CHANGED);
    assert!(!repo.join(".cosveil").exists());
}

#[test]
fn rendered_scope_and_force_controls_require_new_consent() {
    let ctx = egui::Context::default();
    let dir = tempfile::tempdir().unwrap();
    let mut app = Workstation::new(
        &ctx,
        dir.path().into(),
        Some(&std::env::current_exe().unwrap()),
    );
    app.first = false;
    app.vault = VaultState::Known(Vault {
        state: "plaintext".into(),
        locked: false,
        format_version: None,
    });
    app.export.select("gone.txt".into());
    app.export.set_index(Default::default());
    let view = frame(&ctx, &mut app, vec![]);
    text(&view, "0 SELECTED (stale slice)");
    let view = click(&ctx, &mut app, text(&view, "Export shadow  →"));
    assert!(
        app.pending.is_none(),
        "a stale slice must not launch the CLI"
    );
    click(&ctx, &mut app, text(&view, "Switch to full export"));
    assert_eq!(app.export.paths(), Some(vec![]));

    app.tab = Tab::Changes;
    app.changes.ingest = false;
    app.changes.shadow = "../shadow".into();
    app.changes.reviewed = true;
    app.changes.plan = Some(Plan {
        applied: false,
        baseline_commit: "base".into(),
        plan_digest: "b".repeat(64),
        operations: vec![Operation {
            kind: Change::Added,
            shadow_rel_path: "masked.txt".into(),
            original_rel_path: "add.txt".into(),
            unified_diff: "-local\n+shadow".into(),
        }],
        conflicts: vec![Conflict {
            original_rel_path: "add.txt".into(),
            shadow_rel_path: "masked.txt".into(),
            reason: "cannot create 'add.txt': file already exists in original repository".into(),
        }],
    });
    let view = frame(&ctx, &mut app, vec![]);
    text(&view, "Original (private): add.txt");
    text(&view, "Shadow: masked.txt");
    let option = "Force original-side drift only: replace conflicting local edits";
    click(&ctx, &mut app, text(&view, option));
    assert!(app.changes.plan.is_none() && !app.changes.reviewed && app.pending.is_none());
    let view = frame(&ctx, &mut app, vec![]);
    text(&view, option); // the selected force policy remains visible for the new preview
    text(&view, "Preview changes");
}

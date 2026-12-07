#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]
mod app;
mod theme;
use cosveil_gui::args::{parse, Startup, HELP};
use eframe::egui;

fn main() -> eframe::Result<()> {
    let (repo, cli) = match parse(std::env::args_os().skip(1)) {
        Ok(Startup::Help) => {
            println!("{HELP}");
            return Ok(());
        }
        Ok(Startup::Version) => {
            println!("cosveil-gui {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Ok(Startup::Open { repo, cli }) => (repo, cli),
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("CoSVeil  ·  Local Workstation")
            .with_inner_size([1090., 780.])
            .with_min_inner_size([820., 570.])
            .with_drag_and_drop(true)
            .with_icon(app::icon()),
        persist_window: false,
        ..Default::default()
    };
    eframe::run_native(
        "CoSVeil",
        options,
        Box::new(move |cc| {
            Ok(Box::new(app::Workstation::new(
                &cc.egui_ctx,
                repo,
                cli.as_deref(),
            )))
        }),
    )
}

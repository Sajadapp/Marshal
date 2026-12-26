#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! `marshal-desktop` — native `egui`/`eframe` + `tray-icon` dashboard for Marshal.

mod app;
mod fonts;
mod mcp_config;
mod qr;
mod qr_panel;
mod startup;
mod state;
mod tray;
mod worker;

use std::env;
use std::path::{Path, PathBuf};

use app::MarshalDesktopApp;
use marshal_core::{discover_root, display_clean_path, MarshalError};
use marshal_platform::local_ipv4;

fn resolve_root() -> Result<PathBuf, MarshalError> {
    let args: Vec<String> = env::args().skip(1).collect();
    let explicit = args
        .iter()
        .position(|a| a == "--root")
        .and_then(|i| args.get(i + 1))
        .map(PathBuf::from);
    if args.last().is_some_and(|value| value == "--root") {
        return Err(MarshalError::InvalidInput(
            "--root requires a portable directory".into(),
        ));
    }
    let env_root = env::var_os("MARSHAL_ROOT")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let exe_dir = env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    discover_root(explicit, env_root, exe_dir)
}

fn main() -> eframe::Result<()> {
    if let Err(error) = marshal_platform::require_unprivileged_process() {
        eprintln!("{}: {error}", error.code());
        std::process::exit(2);
    }
    let startup = startup::prepare(resolve_root())
        .map_err(|error| eframe::Error::AppCreation(Box::new(error)))?;
    let root = startup.root();
    let preferences = startup.preferences();
    let fonts = fonts::definitions().map_err(|e| eframe::Error::AppCreation(Box::new(e)))?;
    let local_ip = local_ipv4();
    let visible = !preferences.general.run_minimized;
    let initial_title = format!(
        "Marshal v{} [default] PHP/Node/Python {} {}",
        env!("CARGO_PKG_VERSION"),
        local_ip,
        display_clean_path(root)
    );
    let (icon_rgba, icon_w, icon_h) = tray::generated_rgba_bytes();
    let initial_w = preferences.general.window_width.unwrap_or(780).max(680) as f32;
    let initial_h = preferences.general.window_height.unwrap_or(520).max(440) as f32;

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([initial_w, initial_h])
            .with_min_inner_size([680.0, 440.0])
            .with_visible(visible)
            .with_icon(eframe::egui::IconData {
                rgba: icon_rgba,
                width: icon_w,
                height: icon_h,
            })
            .with_title(initial_title),
        ..Default::default()
    };
    eframe::run_native(
        "Marshal",
        options,
        Box::new(move |cc| {
            cc.egui_ctx.set_fonts(fonts);
            Ok(Box::new(MarshalDesktopApp::new(
                startup,
                local_ip,
                cc.egui_ctx.clone(),
            )))
        }),
    )
}

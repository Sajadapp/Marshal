//! System tray integration (`tray-icon`) with embedded generated RGBA icon.

use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    ToggleShow,
    StartAll,
    StopAll,
    Quit,
}

pub struct TrayController {
    _tray: TrayIcon,
    toggle_id: MenuId,
    start_all_id: MenuId,
    stop_all_id: MenuId,
    quit_id: MenuId,
}

pub fn generated_rgba_bytes() -> (Vec<u8>, u32, u32) {
    let size = 32usize;
    let mut rgba = Vec::with_capacity(size * size * 4);
    for y in 0..size {
        for x in 0..size {
            let border = x <= 1 || y <= 1 || x >= size - 2 || y >= size - 2;
            let in_m = ((6..=9).contains(&x) || (22..=25).contains(&x)) && (7..=24).contains(&y)
                || ((10..=12).contains(&x) || (19..=21).contains(&x)) && (9..=14).contains(&y)
                || ((13..=14).contains(&x) || (17..=18).contains(&x)) && (12..=17).contains(&y)
                || ((15..=16).contains(&x) && (14..=19).contains(&y));
            if border {
                rgba.extend_from_slice(&[15, 157, 88, 255]);
            } else if in_m {
                rgba.extend_from_slice(&[255, 255, 255, 255]);
            } else {
                rgba.extend_from_slice(&[0, 103, 192, 255]);
            }
        }
    }
    (rgba, size as u32, size as u32)
}

fn generated_rgba_icon() -> Option<Icon> {
    let (rgba, w, h) = generated_rgba_bytes();
    Icon::from_rgba(rgba, w, h).ok()
}

impl TrayController {
    pub fn try_new() -> Option<Self> {
        let icon = generated_rgba_icon()?;
        let menu = Menu::new();
        let toggle = MenuItem::new("Show / Hide Dashboard", true, None);
        let start_all = MenuItem::new("Start All", true, None);
        let stop_all = MenuItem::new("Stop All", true, None);
        let quit = MenuItem::new("Quit", true, None);

        let toggle_id = toggle.id().clone();
        let start_all_id = start_all.id().clone();
        let stop_all_id = stop_all.id().clone();
        let quit_id = quit.id().clone();

        menu.append(&toggle).ok()?;
        menu.append(&start_all).ok()?;
        menu.append(&stop_all).ok()?;
        menu.append(&quit).ok()?;

        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("Marshal — Local Dev Orchestrator")
            .with_icon(icon)
            .build()
            .ok()?;

        Some(Self {
            _tray: tray,
            toggle_id,
            start_all_id,
            stop_all_id,
            quit_id,
        })
    }

    pub fn poll_action(&self) -> Option<TrayAction> {
        let event = MenuEvent::receiver().try_recv().ok()?;
        if event.id == self.toggle_id {
            Some(TrayAction::ToggleShow)
        } else if event.id == self.start_all_id {
            Some(TrayAction::StartAll)
        } else if event.id == self.stop_all_id {
            Some(TrayAction::StopAll)
        } else if event.id == self.quit_id {
            Some(TrayAction::Quit)
        } else {
            None
        }
    }
}

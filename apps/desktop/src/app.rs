//! `eframe` UI application: crisp light-mode Windows desktop ergonomics + unified context menu.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui;
use marshal_core::{
    display_clean_path, MarshalError, Preferences, ServicePortConfig, ServiceState,
};

use crate::mcp_config::McpAutoConnectTarget;
use crate::state::{
    format_mcp_snippet, ActiveModal, BannerKind, DashboardState, DashboardTab, McpClientPreset,
    PreferencesTab, ServiceRowView,
};
use crate::tray::{TrayAction, TrayController};
use crate::worker::{DesktopWorker, WorkerCommand};
use marshal_sites::ProjectKind;

const STATUS_POLL_INTERVAL: Duration = Duration::from_secs(3);
const ACCENT_BLUE: egui::Color32 = egui::Color32::from_rgb(0, 103, 192);
const BORDER_GRAY: egui::Color32 = egui::Color32::from_rgb(216, 220, 226);
const HOVER_FILL: egui::Color32 = egui::Color32::from_rgb(243, 246, 250);
const SELECT_BG: egui::Color32 = egui::Color32::from_rgb(226, 232, 240);
const SELECT_STROKE: egui::Color32 = egui::Color32::from_rgb(148, 163, 184);
const TEXT_DARK: egui::Color32 = egui::Color32::from_rgb(17, 24, 39);
const TEAL_ON: egui::Color32 = egui::Color32::from_rgb(15, 157, 88);
const MAGENTA_HOSTS: egui::Color32 = egui::Color32::from_rgb(198, 40, 130);

pub struct MarshalDesktopApp {
    root: PathBuf,
    state: DashboardState,
    worker: DesktopWorker,
    tray: Option<TrayController>,
    brand_texture: egui::TextureHandle,
    last_poll: Instant,
    last_title: String,
    theme_applied: bool,
    last_saved_window_size: Option<(u32, u32)>,
    window_resize_dirty_at: Option<Instant>,
}

impl MarshalDesktopApp {
    pub fn new(startup: crate::startup::Startup, local_ip: String, ctx: egui::Context) -> Self {
        let (root, preferences) = startup.into_parts();
        let repaint_ctx = ctx.clone();
        let start_auto = preferences.general.start_all_automatically;
        let worker = DesktopWorker::spawn(
            root.clone(),
            Arc::new(move || {
                repaint_ctx.request_repaint();
            }),
        );
        worker.send(WorkerCommand::RefreshAll);
        let saved_size = preferences
            .general
            .window_width
            .zip(preferences.general.window_height);
        let state = DashboardState::new_for_root(&root, preferences, local_ip);
        worker.send(WorkerCommand::ListVhosts);
        if start_auto {
            let enabled: Vec<String> = state
                .preferences
                .services
                .iter()
                .filter(|s| s.enabled)
                .map(|s| s.id.clone())
                .collect();
            worker.send(WorkerCommand::StartAll(enabled));
        }
        let tray = TrayController::try_new();
        let brand_texture = ctx.load_texture(
            "marshal-brand",
            egui::ColorImage::from_rgba_unmultiplied(
                [256, 256],
                include_bytes!("../../../resources/branding/marshal-app-256.rgba"),
            ),
            egui::TextureOptions::LINEAR,
        );
        Self {
            root,
            state,
            worker,
            tray,
            brand_texture,
            last_poll: Instant::now(),
            last_title: String::new(),
            theme_applied: false,
            last_saved_window_size: saved_size,
            window_resize_dirty_at: None,
        }
    }

    fn track_window_size(&mut self, ctx: &egui::Context) {
        let current = ctx.input(|i| {
            i.viewport()
                .inner_rect
                .map(|r| (r.width().round() as u32, r.height().round() as u32))
        });
        let Some((w, h)) = current else {
            return;
        };
        if w < 680 || h < 440 {
            return;
        }
        if self.last_saved_window_size != Some((w, h)) {
            let dirty_at = self.window_resize_dirty_at.get_or_insert_with(Instant::now);
            if dirty_at.elapsed() >= Duration::from_millis(600) {
                if let Err(error) = self.persist_window_size(w, h) {
                    self.state.banner = Some(crate::state::BannerMessage {
                        kind: BannerKind::Error,
                        code: Some(error.code().into()),
                        text: format!("Could not save window size beneath '{}'. {error}. Check directory permissions and available disk space, then retry.", self.root.display()),
                    });
                    self.window_resize_dirty_at = Some(Instant::now());
                }
            }
        } else {
            self.window_resize_dirty_at = None;
        }
    }

    fn persist_window_size(&mut self, w: u32, h: u32) -> Result<(), MarshalError> {
        self.state.preferences =
            crate::startup::persist_size(&self.root, &self.state.preferences, w, h)?;
        self.state.draft_preferences.general.window_width = Some(w);
        self.state.draft_preferences.general.window_height = Some(h);
        self.last_saved_window_size = Some((w, h));
        self.window_resize_dirty_at = None;
        Ok(())
    }

    fn configure_light_visuals(ctx: &egui::Context) {
        let mut style = (*ctx.style()).clone();
        style.spacing.button_padding = egui::vec2(12.0, 6.0);
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);

        let mut visuals = egui::Visuals::light();
        visuals.panel_fill = egui::Color32::WHITE;
        visuals.window_fill = egui::Color32::WHITE;
        visuals.extreme_bg_color = egui::Color32::from_rgb(248, 250, 252);
        visuals.override_text_color = Some(TEXT_DARK);
        visuals.selection.bg_fill = SELECT_BG;
        visuals.selection.stroke = egui::Stroke::new(1.0_f32, SELECT_STROKE);

        let pill = egui::CornerRadius::same(12);
        visuals.widgets.noninteractive.corner_radius = pill;
        visuals.widgets.inactive.corner_radius = pill;
        visuals.widgets.hovered.corner_radius = pill;
        visuals.widgets.active.corner_radius = pill;
        visuals.window_corner_radius = egui::CornerRadius::same(10);
        visuals.menu_corner_radius = egui::CornerRadius::same(10);

        visuals.widgets.inactive.bg_fill = egui::Color32::WHITE;
        visuals.widgets.inactive.weak_bg_fill = egui::Color32::WHITE;
        visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0_f32, BORDER_GRAY);
        visuals.widgets.hovered.bg_fill = HOVER_FILL;
        visuals.widgets.hovered.weak_bg_fill = HOVER_FILL;
        visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0_f32, SELECT_STROKE);
        visuals.widgets.active.bg_fill = SELECT_BG;
        visuals.widgets.active.bg_stroke = egui::Stroke::new(1.0_f32, SELECT_STROKE);
        visuals.window_stroke = egui::Stroke::new(1.0_f32, BORDER_GRAY);
        style.visuals = visuals;
        ctx.set_style(style);
    }

    fn apply_light_theme(&mut self, ctx: &egui::Context) {
        if self.theme_applied {
            return;
        }
        self.theme_applied = true;
        Self::configure_light_visuals(ctx);
    }

    fn update_title(&mut self, ctx: &egui::Context) {
        let title = format!(
            "Marshal v{} [default] {} {} {}",
            env!("CARGO_PKG_VERSION"),
            self.state.active_runtime_summary(),
            self.state.local_ip,
            display_clean_path(&self.root)
        );
        if title != self.last_title {
            self.last_title = title.clone();
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(title));
        }
    }

    fn drain_worker(&mut self) {
        while let Some(msg) = self.worker.try_recv() {
            self.state.apply_worker_message(msg);
        }
    }

    fn handle_tray(&mut self, ctx: &egui::Context) {
        let actions: Vec<TrayAction> = match &self.tray {
            Some(tray) => std::iter::from_fn(|| tray.poll_action()).collect(),
            None => return,
        };
        for action in actions {
            match action {
                TrayAction::ToggleShow => {
                    self.state.visible = !self.state.visible;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(self.state.visible));
                }
                TrayAction::StartAll => self.trigger_start_all(),
                TrayAction::StopAll => self.trigger_stop_all(),
                TrayAction::Quit => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
            }
        }
    }

    fn enabled_ids(&self) -> Vec<String> {
        self.state
            .preferences
            .services
            .iter()
            .filter(|s| s.enabled)
            .map(|s| s.id.clone())
            .collect()
    }

    fn trigger_start_all(&mut self) {
        self.state.begin_action();
        self.worker
            .send(WorkerCommand::StartAll(self.enabled_ids()));
    }

    fn trigger_stop_all(&mut self) {
        self.state.begin_action();
        self.worker.send(WorkerCommand::StopAll(self.enabled_ids()));
    }

    fn is_service_running(&self, id: &str) -> bool {
        self.state
            .live_services
            .iter()
            .find(|s| s.id == id)
            .is_some_and(|s| {
                matches!(
                    s.state,
                    ServiceState::Running | ServiceState::Starting | ServiceState::Degraded
                )
            })
    }

    fn paint_marshal_badge(&self, ui: &mut egui::Ui) {
        let (rect, _) = ui.allocate_exact_size(egui::vec2(32.0, 32.0), egui::Sense::hover());
        ui.painter().image(
            self.brand_texture.id(),
            rect.shrink(2.0),
            egui::Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(1.0, 1.0)),
            egui::Color32::WHITE,
        );
    }

    fn pill_toggle(ui: &mut egui::Ui, on: bool) -> egui::Response {
        let size = egui::vec2(34.0, 18.0);
        let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::click());
        if ui.is_rect_visible(rect) {
            let p = ui.painter();
            let radius = rect.height() * 0.5;
            if on {
                p.rect_filled(rect, radius, TEAL_ON);
                let knob = egui::pos2(rect.right() - radius, rect.center().y);
                p.circle_filled(knob, radius - 3.0, egui::Color32::WHITE);
            } else {
                p.rect_filled(rect, radius, egui::Color32::from_rgb(245, 247, 250));
                p.rect_stroke(
                    rect,
                    radius,
                    egui::Stroke::new(1.0_f32, BORDER_GRAY),
                    egui::StrokeKind::Inside,
                );
                let knob = egui::pos2(rect.left() + radius, rect.center().y);
                p.circle_filled(knob, radius - 3.0, egui::Color32::from_rgb(160, 165, 175));
            }
        }
        resp
    }

    fn render_unified_menu(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let doc_root = self.state.preferences.general.document_root.clone();

        ui.menu_button("Marshal", |ui| {
            if ui.button("Web").clicked() {
                self.worker
                    .send(WorkerCommand::OpenUrl("http://localhost".into()));
                ui.close_menu();
            }
            if ui.button("Database").clicked() {
                self.state.modal = ActiveModal::Database;
                self.worker.send(WorkerCommand::DbList);
                self.worker.send(WorkerCommand::DbBackups);
                ui.close_menu();
            }
            if ui.button("Terminal").clicked() {
                self.worker
                    .send(WorkerCommand::LaunchTerminal(doc_root.clone()));
                ui.close_menu();
            }
            if ui.button("Root").clicked() {
                self.worker
                    .send(WorkerCommand::OpenExplorer(doc_root.clone()));
                ui.close_menu();
            }
            ui.separator();
            ui.menu_button("Procfile", |ui| {
                if ui.button("Open Procfile").clicked() {
                    self.worker.send(WorkerCommand::OpenFile {
                        path: self.root.join("config").join("Procfile"),
                        default_content:
                            "# Marshal Procfile\n# web: php -S 127.0.0.1:8080 -t www\n".into(),
                    });
                    ui.close_menu();
                }
            });
            ui.menu_button("usr", |ui| {
                if ui.button("Open usr folder").clicked() {
                    self.worker
                        .send(WorkerCommand::OpenExplorer(self.root.join("usr")));
                    ui.close_menu();
                }
            });
            ui.separator();
            if ui.button("marshal.toml").clicked() {
                self.worker.send(WorkerCommand::OpenFile {
                    path: Preferences::config_path(&self.root),
                    default_content: self.state.preferences.to_toml(),
                });
                ui.close_menu();
            }
            if ui.button("marshal.log").clicked() {
                self.state.modal = ActiveModal::Logs;
                ui.close_menu();
            }
        });

        ui.menu_button("www", |ui| {
            if self.state.sites.is_empty() {
                ui.label("(no projects yet)");
            } else {
                let sites = self.state.sites.clone();
                for site in sites {
                    if let Some(domain) = site["domain"].as_str() {
                        if ui.button(domain).clicked() {
                            self.worker
                                .send(WorkerCommand::OpenUrl(format!("http://{domain}")));
                            ui.close_menu();
                        }
                    }
                }
            }
        });

        ui.menu_button("Quick app", |ui| {
            for (tpl, label) in [("php", "Blank"), ("wordpress", "WordPress")] {
                if ui.button(label).clicked() {
                    self.state.quick_app_template = tpl.to_string();
                    self.state.quick_app_https = self.state.root_ca_trusted;
                    self.state.quick_app_summary = None;
                    self.state.quick_app_error = None;
                    self.state.quick_app_progress = None;
                    self.state.modal = ActiveModal::QuickApp;
                    ui.close_menu();
                }
            }
            ui.separator();
            if ui.button("Laravel").clicked() {
                self.state.quick_app_template = "laravel-skeleton".to_string();
                self.state.modal = ActiveModal::QuickApp;
                ui.close_menu();
            }
            if ui.button("Laravel CLI").clicked() {
                self.state.quick_app_template = "laravel-skeleton".to_string();
                self.state.modal = ActiveModal::QuickApp;
                ui.close_menu();
            }
            ui.separator();
            if ui.button("Symfony").clicked() {
                self.state.quick_app_template = "symfony-skeleton".to_string();
                self.state.modal = ActiveModal::QuickApp;
                ui.close_menu();
            }
            ui.separator();
            if ui.button("Configuration...").clicked() {
                self.worker.send(WorkerCommand::OpenFile {
                    path: self.root.join("config").join("sites.toml"),
                    default_content: "[sites]\ntld = \"test\"\nauto_create_vhosts = true\n".into(),
                });
                ui.close_menu();
            }
            ui.menu_button("Clone", |ui| {
                if self.state.sites.is_empty() {
                    ui.label("(no projects to clone)");
                } else {
                    let sites = self.state.sites.clone();
                    for site in sites {
                        if let Some(name) = site["name"].as_str() {
                            if ui.button(name).clicked() {
                                self.state.clone_source = name.to_string();
                                self.state.clone_target = format!("{name}-copy");
                                self.state.modal = ActiveModal::CloneProject;
                                ui.close_menu();
                            }
                        }
                    }
                }
            });
        });

        ui.menu_button("Tools", |ui| {
            if ui.button("Notepad++").clicked() {
                self.worker.send(WorkerCommand::OpenNotepadPp);
                ui.close_menu();
            }
            if ui.button("HeidiSQL").clicked() {
                self.worker.send(WorkerCommand::OpenHeidiSql);
                ui.close_menu();
            }
            ui.separator();
            ui.menu_button("Quick add", |ui| {
                if ui.button("Runtimes & Packages...").clicked() {
                    self.state.modal = ActiveModal::Runtimes;
                    self.worker.send(WorkerCommand::RuntimesList);
                    self.worker.send(WorkerCommand::CatalogList);
                    ui.close_menu();
                }
            });
            ui.menu_button("Path", |ui| {
                if ui.button("Show Marshal PATH").clicked() {
                    self.state.modal = ActiveModal::PathViewer;
                    self.worker
                        .send(WorkerCommand::LoadIsolatedPath(doc_root.clone()));
                    ui.close_menu();
                }
                if ui.button("Copy PATH to clipboard").clicked() {
                    if let Some(p) = &self.state.isolated_path_text {
                        ctx.copy_text(p.clone());
                    } else {
                        self.worker
                            .send(WorkerCommand::LoadIsolatedPath(doc_root.clone()));
                        self.state.modal = ActiveModal::PathViewer;
                    }
                    ui.close_menu();
                }
            });
            ui.menu_button("WildcardDNS", |ui| {
                if ui.button("Manage .test Hosts & VHosts...").clicked() {
                    self.state.modal = ActiveModal::Hosts;
                    self.worker.send(WorkerCommand::SitesList);
                    ui.close_menu();
                }
            });
            if ui.button("TLS / SSL Certificates...").clicked() {
                self.state.modal = ActiveModal::Tls;
                self.worker.send(WorkerCommand::TlsStatus);
                ui.close_menu();
            }
            if ui.button("Rescan Binaries").clicked() {
                self.state.begin_action();
                self.worker.send(WorkerCommand::ScanBinaries(None));
                ui.close_menu();
            }
            if ui.button("AI Agent (MCP)...").clicked() {
                self.state.mcp_copied = false;
                self.state.mcp_auto_connect_status = None;
                self.state.modal = ActiveModal::McpIntegration;
                ui.close_menu();
            }
            if ui.button("Import from Laragon...").clicked() {
                self.state.laragon_import_report = None;
                self.state.modal = ActiveModal::LaragonImport;
                let path = PathBuf::from(&self.state.laragon_root_input);
                self.worker.send(WorkerCommand::InspectLaragon(path));
                ui.close_menu();
            }
            ui.separator();
            ui.menu_button("Cron", |ui| {
                if ui.button("Open cron.toml").clicked() {
                    self.worker.send(WorkerCommand::OpenFile {
                        path: self.root.join("config").join("cron.toml"),
                        default_content: "# Marshal scheduled tasks\n".into(),
                    });
                    ui.close_menu();
                }
            });
            if ui.button("netstat").clicked() {
                self.state.modal = ActiveModal::Netstat;
                self.state.begin_action();
                self.worker.send(WorkerCommand::RunNetstat);
                ui.close_menu();
            }
            ui.separator();
            ui.menu_button("Delete project", |ui| {
                if self.state.sites.is_empty() {
                    ui.label("(no projects)");
                } else {
                    let sites = self.state.sites.clone();
                    for site in sites {
                        if let Some(name) = site["name"].as_str() {
                            if ui.button(name).clicked() {
                                self.state.modal =
                                    ActiveModal::DeleteProjectConfirm(name.to_string());
                                ui.close_menu();
                            }
                        }
                    }
                }
            });
        });

        ui.separator();

        self.render_apache_menu(ui);
        self.render_mysql_menu(ui);
        self.render_mailpit_menu(ui);

        for (kind, label) in [("nodejs", "Node.js"), ("python", "Python")] {
            ui.menu_button(label, |ui| {
                self.render_version_submenu(ui, kind, label);
            });
        }
        self.render_php_menu(ui);

        ui.separator();
        if self.state.any_service_running() {
            if ui.button("Stop").clicked() {
                self.trigger_stop_all();
                ui.close_menu();
            }
        } else if ui.button("Start All").clicked() {
            self.trigger_start_all();
            ui.close_menu();
        }
        ui.separator();
        ui.menu_button("Profile", |ui| {
            let _ = ui.button("✓ default");
        });
        if ui.button("Setup Wizard...").clicked() {
            self.state.wizard_status = None;
            self.state.modal = ActiveModal::SetupWizard;
            self.worker.send(WorkerCommand::DetectLegacyStacks);
            ui.close_menu();
        }
        if ui.button("Preferences...").clicked() {
            self.state.open_preferences(PreferencesTab::General);
            ui.close_menu();
        }
        ui.menu_button("Help", |ui| {
            if ui.button("VPN & Proxy Guide...").clicked() {
                self.state.vpn_guide_copied = false;
                self.state.modal = ActiveModal::VpnGuide;
                ui.close_menu();
            }
            if ui.button("About Marshal...").clicked() {
                self.state.modal = ActiveModal::About;
                ui.close_menu();
            }
        });
        if ui.button("Exit").clicked() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn render_header(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.horizontal(|ui| {
            self.paint_marshal_badge(ui);
            ui.add_space(6.0);
            ui.menu_button("Menu", |ui| {
                self.render_unified_menu(ui, ctx);
            });
            ui.add_space(6.0);
            if ui
                .selectable_label(self.state.active_tab == DashboardTab::Services, "Services")
                .clicked()
            {
                self.state.active_tab = DashboardTab::Services;
            }
            let proj_label = format!("Projects ({})", self.state.project_cards.len());
            if ui
                .selectable_label(self.state.active_tab == DashboardTab::Projects, proj_label)
                .clicked()
            {
                self.state.active_tab = DashboardTab::Projects;
                self.worker.send(WorkerCommand::LoadProjectCards);
            }

            if self.state.loading {
                ui.spinner();
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let frameless_btn = |ui: &mut egui::Ui, text: egui::RichText, tip: &str| {
                    ui.scope(|ui| {
                        ui.visuals_mut().widgets.hovered.weak_bg_fill = SELECT_BG;
                        ui.visuals_mut().widgets.hovered.bg_fill = SELECT_BG;
                        ui.visuals_mut().widgets.hovered.bg_stroke = egui::Stroke::NONE;
                        ui.visuals_mut().widgets.hovered.corner_radius =
                            egui::CornerRadius::same(4);
                        ui.visuals_mut().widgets.active.weak_bg_fill = SELECT_BG;
                        ui.visuals_mut().widgets.active.bg_fill = SELECT_BG;
                        ui.visuals_mut().widgets.active.bg_stroke = egui::Stroke::NONE;
                        ui.add(egui::Button::new(text).frame(false))
                            .on_hover_text(tip)
                    })
                    .inner
                };
                if frameless_btn(ui, egui::RichText::new("⚙"), "Preferences").clicked() {
                    self.state.open_preferences(PreferencesTab::General);
                }
                if frameless_btn(ui, egui::RichText::new("?"), "About Marshal & Diagnostics")
                    .clicked()
                {
                    self.state.modal = ActiveModal::About;
                }
                if frameless_btn(
                    ui,
                    egui::RichText::new("h").strong().color(MAGENTA_HOSTS),
                    "Hosts & Virtual Hosts",
                )
                .clicked()
                {
                    self.state.modal = ActiveModal::Hosts;
                    self.worker.send(WorkerCommand::SitesList);
                }
                ui.label(
                    egui::RichText::new("[default]").color(egui::Color32::from_rgb(100, 105, 115)),
                );
            });
        });
    }

    fn render_service_list(&mut self, ui: &mut egui::Ui) {
        if let Some(conflict) = self.state.port_conflict.clone() {
            let pid_str = conflict
                .owner_pid
                .map(|p| format!("PID {p}"))
                .unwrap_or_else(|| "unknown PID".into());
            egui::Frame::new()
                .fill(egui::Color32::from_rgb(255, 248, 235))
                .stroke(egui::Stroke::new(
                    1.0_f32,
                    egui::Color32::from_rgb(218, 155, 35),
                ))
                .corner_radius(egui::CornerRadius::same(10))
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(
                            egui::Color32::from_rgb(155, 95, 10),
                            format!(
                                "Port {} is in use by {} ({pid_str}).",
                                conflict.port, conflict.owner_name
                            ),
                        );
                        if let Some(suggested) = conflict.suggested_port {
                            if ui
                                .small_button(format!(
                                    "Switch {} to Port {suggested}",
                                    conflict.service_label
                                ))
                                .clicked()
                            {
                                self.state.begin_action();
                                self.worker.send(WorkerCommand::ResolvePortConflict {
                                    service_id: conflict.service_id.clone(),
                                    new_port: suggested,
                                });
                            }
                        }
                        if ui.small_button("Inspect Ports").clicked() {
                            self.state.modal = ActiveModal::Netstat;
                            self.state.begin_action();
                            self.worker.send(WorkerCommand::RunNetstat);
                        }
                        if ui.small_button("×").on_hover_text("Dismiss").clicked() {
                            self.state.port_conflict = None;
                        }
                    });
                });
            ui.add_space(6.0);
        }

        let rows = self.state.enabled_service_rows();
        if rows.is_empty() {
            ui.centered_and_justified(|ui| {
                ui.label("No services enabled. Open Preferences -> Services & Ports.");
            });
            return;
        }
        let mut clicked_toggle: Option<ServiceRowView> = None;
        let mut clicked_reload: Option<String> = None;
        let mut clicked_install: Option<String> = None;

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Grid::new("center_services_grid")
                    .num_columns(3)
                    .spacing([18.0, 10.0])
                    .min_col_width(120.0)
                    .show(ui, |ui| {
                        for row in &rows {
                            let running = matches!(
                                row.state,
                                ServiceState::Running
                                    | ServiceState::Starting
                                    | ServiceState::Degraded
                            );
                            ui.horizontal(|ui| {
                                if ui
                                    .add_enabled_ui(!row.adopted, |ui| {
                                        Self::pill_toggle(ui, running)
                                    })
                                    .inner
                                    .on_hover_text(&row.readiness)
                                    .clicked()
                                {
                                    clicked_toggle = Some(row.clone());
                                }
                                ui.add_space(6.0);
                                ui.label(egui::RichText::new(&row.label).strong().size(14.0));
                                if row.adopted {
                                    ui.label("Inspect only").on_hover_text(&row.readiness);
                                } else if row.state == ServiceState::Degraded {
                                    ui.label("Degraded").on_hover_text(&row.readiness);
                                }
                                if !row.installed {
                                    ui.label(
                                        egui::RichText::new("(not installed)")
                                            .small()
                                            .color(egui::Color32::from_rgb(130, 136, 145)),
                                    );
                                    if ui.small_button("Install").clicked() {
                                        clicked_install = Some(row.id.clone());
                                    }
                                }
                                if row.ssl_enabled {
                                    ui.label(egui::RichText::new("🔒").color(TEAL_ON))
                                        .on_hover_text("SSL enabled");
                                } else if row.is_mail {
                                    ui.label("✉").on_hover_text("Local mail capture");
                                }
                            });

                            ui.label(
                                egui::RichText::new(&row.ports_display)
                                    .color(egui::Color32::from_rgb(80, 85, 95)),
                            );

                            ui.horizontal(|ui| {
                                if row.is_web {
                                    let reload =
                                        ui.link(egui::RichText::new("Reload").color(ACCENT_BLUE));
                                    if reload.clicked() {
                                        clicked_reload = Some(row.id.clone());
                                    }
                                }
                                if row.state == ServiceState::Failed || row.last_error.is_some() {
                                    let err_text = row
                                        .last_error
                                        .as_deref()
                                        .unwrap_or("Service failed or not registered");
                                    ui.label(
                                        egui::RichText::new("⚠")
                                            .color(egui::Color32::from_rgb(196, 43, 28)),
                                    )
                                    .on_hover_text(err_text);
                                }
                            });
                            ui.end_row();
                        }
                    });
            });

        if let Some(row) = clicked_toggle {
            self.state.begin_action();
            let running = matches!(
                row.state,
                ServiceState::Running | ServiceState::Starting | ServiceState::Degraded
            );
            if running {
                self.worker.send(WorkerCommand::StopService(row.id));
            } else {
                self.worker.send(WorkerCommand::StartService(row.id));
            }
        }
        if let Some(id) = clicked_reload {
            self.state.begin_action();
            self.worker.send(WorkerCommand::RestartService(id));
        }
        if let Some(id) = clicked_install {
            self.state.begin_action();
            self.worker.send(WorkerCommand::CatalogInstall(id));
        }
    }

    fn render_bottom_bar(&mut self, ui: &mut egui::Ui) {
        let running = self.state.any_service_running();
        let avail = ui.available_width();
        let gap = 8.0;
        let btn_w = ((avail - gap * 4.0) / 5.0).max(80.0);
        let btn_h = 34.0;

        ui.horizontal(|ui| {
            let start_label = if running { "⏹ Stop" } else { "▶ Start All" };
            if ui
                .add_sized([btn_w, btn_h], egui::Button::new(start_label))
                .clicked()
            {
                if running {
                    self.trigger_stop_all();
                } else {
                    self.trigger_start_all();
                }
            }
            if ui
                .add_sized([btn_w, btn_h], egui::Button::new("🌐 Web"))
                .clicked()
            {
                self.worker
                    .send(WorkerCommand::OpenUrl("http://localhost".into()));
            }
            if ui
                .add_sized([btn_w, btn_h], egui::Button::new("🗄 Database"))
                .clicked()
            {
                self.state.modal = ActiveModal::Database;
                self.worker.send(WorkerCommand::DbList);
                self.worker.send(WorkerCommand::DbBackups);
                let mysql_port = self
                    .state
                    .preferences
                    .services
                    .iter()
                    .find(|s| s.id == "mysql")
                    .map(|s| s.port)
                    .unwrap_or(3306);
                self.worker.send(WorkerCommand::MysqlListDbs {
                    mysql_dir: self.active_dir("mysql"),
                    port: mysql_port,
                });
            }
            if ui
                .add_sized([btn_w, btn_h], egui::Button::new("⌨ Terminal"))
                .clicked()
            {
                let doc_root = self.state.preferences.general.document_root.clone();
                self.worker.send(WorkerCommand::LaunchTerminal(doc_root));
            }
            if ui
                .add_sized([btn_w, btn_h], egui::Button::new("📁 Root"))
                .clicked()
            {
                let doc_root = self.state.preferences.general.document_root.clone();
                self.worker.send(WorkerCommand::OpenExplorer(doc_root));
            }
        });
    }

    fn render_modals(&mut self, ctx: &egui::Context) {
        let modal_clone = self.state.modal.clone();
        if modal_clone == ActiveModal::None {
            return;
        }
        if modal_clone == ActiveModal::MobileQr {
            let max_h = (ctx.screen_rect().height() - 48.0).clamp(360.0, 560.0);
            let max_w = (ctx.screen_rect().width() - 48.0).clamp(520.0, 680.0);
            // Also fit viewports smaller than the preferred minimum dimensions.
            let max_h = max_h.min((ctx.screen_rect().height() - 48.0).max(1.0));
            let max_w = max_w.min((ctx.screen_rect().width() - 48.0).max(1.0));
            let mut open = true;
            egui::Window::new("Mobile Preview & Branded QR")
                .id(egui::Id::new("modal_mobile_qr_compact"))
                .open(&mut open)
                .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
                .default_width(max_w)
                .max_width(max_w)
                .max_height(max_h)
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .max_height((max_h - 48.0).max(1.0))
                        .show(ui, |ui| {
                            let project = self.state.qr_panel.project.clone();
                            let lan = self.state.active_lan_previews.get(&project).cloned();
                            let share = self.state.active_tunnels.get(&project).cloned();
                            if self.state.qr_panel.label.trim().is_empty() {
                                self.state.qr_panel.label = share
                                    .as_deref()
                                    .filter(|_| {
                                        self.state.qr_panel.source == crate::qr_panel::Source::Share
                                    })
                                    .unwrap_or(&self.state.qr_panel.domain)
                                    .trim_start_matches("https://")
                                    .trim_start_matches("http://")
                                    .to_string();
                            }
                            let port = self
                                .state
                                .preferences
                                .services
                                .iter()
                                .find(|s| s.id == "apache")
                                .map(|s| s.port)
                                .unwrap_or(80);
                            crate::qr_panel::show(
                                ui,
                                &mut self.state.qr_panel,
                                lan.as_deref(),
                                share.as_deref(),
                                &self.worker,
                                &self.root,
                                port,
                            );
                        });
                });
            if !open {
                self.state.modal = ActiveModal::None;
            }
            return;
        }
        let (title, viewport_key, default_size) = match &modal_clone {
            ActiveModal::None | ActiveModal::MobileQr => return,
            ActiveModal::SetupWizard => (
                "Welcome to Marshal — Setup Wizard",
                "modal_setup_wizard",
                [640.0, 480.0],
            ),
            ActiveModal::QuickApp => ("Quick App — Marshal", "modal_quick_app", [560.0, 420.0]),
            ActiveModal::CloneProject => ("Clone Project — Marshal", "modal_clone", [460.0, 220.0]),
            ActiveModal::Runtimes => (
                "Runtimes & Stack Catalog — Marshal",
                "modal_runtimes",
                [600.0, 440.0],
            ),
            ActiveModal::Tls => ("TLS / SSL — Marshal", "modal_tls", [560.0, 400.0]),
            ActiveModal::Logs => ("Logs & Diagnostics — Marshal", "modal_logs", [640.0, 420.0]),
            ActiveModal::Hosts => (
                "Hosts & Virtual Hosts — Marshal",
                "modal_hosts",
                [600.0, 420.0],
            ),
            ActiveModal::About => ("About Marshal", "modal_about", [480.0, 260.0]),
            ActiveModal::Database => (
                "Database & Backup Manager — Marshal",
                "modal_database",
                [600.0, 460.0],
            ),
            ActiveModal::PathViewer => {
                ("Marshal Isolated PATH", "modal_path_viewer", [580.0, 340.0])
            }
            ActiveModal::Netstat => (
                "Active Listening Ports (netstat) — Marshal",
                "modal_netstat",
                [640.0, 420.0],
            ),
            ActiveModal::DeleteProjectConfirm(_) => (
                "Confirm Delete Project — Marshal",
                "modal_delete_confirm",
                [460.0, 200.0],
            ),
            ActiveModal::Preferences(_) => {
                ("Preferences — Marshal", "modal_preferences", [600.0, 460.0])
            }
            ActiveModal::PhpQuickSettings => (
                "PHP Quick Settings — Marshal",
                "modal_php_quick",
                [520.0, 320.0],
            ),
            ActiveModal::PhpExtensions => {
                ("PHP Extensions — Marshal", "modal_php_ext", [460.0, 440.0])
            }
            ActiveModal::MysqlCreateDb => (
                "MySQL: Create Database — Marshal",
                "modal_mysql_db",
                [440.0, 180.0],
            ),
            ActiveModal::MysqlRootPassword => (
                "MySQL Root Password — Marshal",
                "modal_mysql_pwd",
                [480.0, 240.0],
            ),
            ActiveModal::Snapshots(proj) => (
                "Project Snapshots — Marshal",
                if proj.is_empty() {
                    "modal_snapshots"
                } else {
                    "modal_snapshots_proj"
                },
                [600.0, 440.0],
            ),
            ActiveModal::McpIntegration => (
                "AI Agent (MCP) Integration — Marshal",
                "modal_mcp",
                [660.0, 500.0],
            ),
            ActiveModal::VpnGuide => (
                "VPN & Browser Proxy Guide — Marshal",
                "modal_vpn_guide",
                [540.0, 300.0],
            ),
            ActiveModal::LaragonImport => (
                "Import from Laragon — Marshal",
                "modal_laragon_import",
                [620.0, 500.0],
            ),
        };
        let window_title = match &modal_clone {
            ActiveModal::Snapshots(proj) if !proj.is_empty() => format!("Snapshots — {proj}"),
            _ => title.to_string(),
        };

        let (rgba, width, height) = crate::tray::generated_rgba_bytes();
        let builder = egui::ViewportBuilder::default()
            .with_title(window_title)
            .with_inner_size(default_size)
            .with_min_inner_size([360.0, 160.0])
            .with_icon(egui::IconData {
                rgba,
                width,
                height,
            });

        let viewport_id = egui::ViewportId::from_hash_of(viewport_key);
        ctx.show_viewport_immediate(viewport_id, builder, |child_ctx, _class| {
            Self::configure_light_visuals(child_ctx);
            if child_ctx.input(|i| i.viewport().close_requested()) {
                if modal_clone == ActiveModal::VpnGuide {
                    self.mark_vpn_guide_seen();
                }
                self.state.modal = ActiveModal::None;
                return;
            }
            egui::CentralPanel::default()
                .frame(
                    egui::Frame::new()
                        .fill(egui::Color32::WHITE)
                        .inner_margin(egui::Margin::same(14)),
                )
                .show(child_ctx, |ui| match modal_clone.clone() {
                    ActiveModal::None | ActiveModal::MobileQr => {}
                    ActiveModal::SetupWizard => self.modal_setup_wizard(ui),
                    ActiveModal::QuickApp => self.modal_quick_app(ui),
                    ActiveModal::CloneProject => self.modal_clone_project(ui),
                    ActiveModal::Runtimes => self.modal_runtimes(ui),
                    ActiveModal::Tls => self.modal_tls(ui),
                    ActiveModal::Logs => self.modal_logs(ui),
                    ActiveModal::Hosts => self.modal_hosts(ui),
                    ActiveModal::About => self.modal_about(ui),
                    ActiveModal::Database => self.modal_database(ui),
                    ActiveModal::PathViewer => self.modal_path_viewer(ui, child_ctx),
                    ActiveModal::Netstat => self.modal_netstat(ui),
                    ActiveModal::DeleteProjectConfirm(name) => self.modal_delete_confirm(ui, &name),
                    ActiveModal::Preferences(tab) => self.modal_preferences(ui, tab),
                    ActiveModal::PhpQuickSettings => self.modal_php_quick_settings(ui),
                    ActiveModal::PhpExtensions => self.modal_php_extensions(ui),
                    ActiveModal::MysqlCreateDb => self.modal_mysql_create_db(ui),
                    ActiveModal::MysqlRootPassword => self.modal_mysql_root_password(ui),
                    ActiveModal::Snapshots(proj) => self.modal_snapshots(ui, &proj),
                    ActiveModal::McpIntegration => self.modal_mcp_integration(ui, child_ctx),
                    ActiveModal::VpnGuide => self.modal_vpn_guide(ui, child_ctx),
                    ActiveModal::LaragonImport => self.modal_laragon_import(ui),
                });
        });
    }

    fn modal_quick_app(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.label("Template:");
            for tpl in [
                "php",
                "wordpress",
                "node",
                "python",
                "laravel-skeleton",
                "wordpress-skeleton",
                "symfony-skeleton",
            ] {
                ui.selectable_value(&mut self.state.quick_app_template, tpl.to_string(), tpl);
            }
        });
        ui.horizontal(|ui| {
            ui.label("Project name:");
            ui.text_edit_singleline(&mut self.state.quick_app_name);
        });
        ui.checkbox(
            &mut self.state.quick_app_https,
            "Issue local HTTPS certificate",
        );
        if self.state.root_ca_trusted {
            ui.label(
                egui::RichText::new(
                    "Local HTTPS certificate trusted — restart your browser once if it is already open.",
                )
                .small()
                .color(TEAL_ON),
            );
        }
        if self.state.quick_app_template != "wordpress" {
            ui.horizontal(|ui| {
                ui.label("Optional DB (sqlite / mysql / postgres):");
                ui.text_edit_singleline(&mut self.state.quick_app_db);
            });
        }
        if ui.button("Create Project").clicked() {
            self.state.quick_app_error = None;
            self.state.quick_app_summary = None;
            match self.state.validate_quick_app_form() {
                Ok(()) => {
                    self.state.begin_action();
                    let name = self.state.quick_app_name.trim().to_string();
                    if self.state.quick_app_template == "wordpress" {
                        let mysql_port = self
                            .state
                            .preferences
                            .services
                            .iter()
                            .find(|s| s.id == "mysql")
                            .map(|s| s.port)
                            .unwrap_or(3306);
                        self.worker.send(WorkerCommand::CreateWordpress {
                            name,
                            https: self.state.quick_app_https,
                            mysql_dir: self.active_dir("mysql"),
                            mysql_port,
                        });
                    } else {
                        let db = if self.state.quick_app_db.trim().is_empty() {
                            None
                        } else {
                            Some(self.state.quick_app_db.trim().to_string())
                        };
                        self.worker.send(WorkerCommand::CreateProject {
                            template: self.state.quick_app_template.clone(),
                            name,
                            https: self.state.quick_app_https,
                            db,
                        });
                    }
                }
                Err(err) => {
                    self.state.quick_app_error = Some(err);
                }
            }
        }
        if let Some(progress) = &self.state.quick_app_progress {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.spinner();
                ui.colored_label(ACCENT_BLUE, progress);
            });
        }
        if let Some(err) = &self.state.quick_app_error {
            ui.add_space(6.0);
            ui.colored_label(egui::Color32::from_rgb(196, 43, 28), err);
        }
        if let Some(summary) = self.state.quick_app_summary.clone() {
            ui.separator();
            egui::Frame::new()
                .fill(egui::Color32::from_rgb(245, 250, 248))
                .stroke(egui::Stroke::new(1.0_f32, TEAL_ON))
                .corner_radius(egui::CornerRadius::same(10))
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.label(
                        egui::RichText::new(format!("Project '{}' is ready!", summary.name))
                            .strong()
                            .color(TEAL_ON),
                    );
                    ui.horizontal(|ui| {
                        ui.label(format!("Site URL: {}", summary.url));
                        if ui.button("Open in Browser").clicked() {
                            self.worker
                                .send(WorkerCommand::OpenUrl(summary.url.clone()));
                        }
                    });
                    if !summary.clean_path.is_empty() {
                        ui.label(format!("Directory: {}", summary.clean_path));
                    }
                    ui.label(format!("Database: {}", summary.db_status));
                    ui.label(
                        egui::RichText::new(&summary.hosts_hint)
                            .small()
                            .color(egui::Color32::from_rgb(90, 96, 106)),
                    );
                    if summary.hosts_retry && ui.button("Apply to Windows Hosts (Admin)").clicked()
                    {
                        self.state.begin_action();
                        self.worker.send(WorkerCommand::ApplyHostsElevated);
                    }
                });
        }
    }

    fn modal_clone_project(&mut self, ui: &mut egui::Ui) {
        ui.label(format!("Source project: {}", self.state.clone_source));
        ui.horizontal(|ui| {
            ui.label("New project name:");
            ui.text_edit_singleline(&mut self.state.clone_target);
        });
        if ui.button("Clone Project").clicked() {
            self.state.begin_action();
            self.worker.send(WorkerCommand::CloneProject {
                source: self.state.clone_source.clone(),
                target: self.state.clone_target.trim().to_string(),
            });
            self.state.modal = ActiveModal::None;
        }
    }

    fn modal_delete_confirm(&mut self, ui: &mut egui::Ui, name: &str) {
        ui.colored_label(
            egui::Color32::from_rgb(196, 43, 28),
            format!("This will permanently delete www/{name} and its Marshal-managed vhosts."),
        );
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.button("Confirm Delete").clicked() {
                self.state.begin_action();
                self.worker.send(WorkerCommand::DeleteProject {
                    name: name.to_string(),
                    confirm: true,
                });
                self.state.modal = ActiveModal::None;
            }
            if ui.button("Cancel").clicked() {
                self.state.modal = ActiveModal::None;
            }
        });
    }

    fn modal_path_viewer(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        if ui.button("Copy PATH to clipboard").clicked() {
            if let Some(p) = &self.state.isolated_path_text {
                ctx.copy_text(p.clone());
            }
        }
        ui.separator();
        if let Some(p) = &self.state.isolated_path_text {
            egui::ScrollArea::vertical()
                .max_height(260.0)
                .show(ui, |ui| {
                    for entry in p.split(';') {
                        ui.monospace(entry);
                    }
                });
        } else {
            ui.label("Loading isolated PATH...");
        }
    }

    fn modal_netstat(&mut self, ui: &mut egui::Ui) {
        if ui.button("Refresh").clicked() {
            self.state.begin_action();
            self.worker.send(WorkerCommand::RunNetstat);
        }
        ui.separator();
        if let Some(text) = &self.state.netstat_output {
            egui::ScrollArea::vertical()
                .max_height(280.0)
                .show(ui, |ui| {
                    ui.monospace(text);
                });
        } else {
            ui.label("Running netstat...");
        }
    }

    fn installed_catalog_version(&self, id: &str) -> Option<String> {
        if id == "cloudflared" {
            let bin_dir = self.state.preferences.resolved_bin_dir(&self.root);
            if marshal_platform::find_cloudflared_exe(&self.root, Some(&bin_dir)).is_some() {
                return Some("installed".to_string());
            }
        } else if let Some(bin) = self.state.scan.list(id).first() {
            return Some(bin.version.clone());
        }
        self.state
            .runtimes
            .iter()
            .find(|rt| {
                rt["name"]
                    .as_str()
                    .is_some_and(|n| n.eq_ignore_ascii_case(id))
            })
            .and_then(|rt| rt["version"].as_str().map(str::to_string))
    }

    fn modal_runtimes(&mut self, ui: &mut egui::Ui) {
        let default_ready = ["apache", "mysql", "mailpit", "php"]
            .iter()
            .all(|id| self.installed_catalog_version(id).is_some());

        ui.horizontal(|ui| {
            if default_ready {
                ui.add_enabled(
                    false,
                    egui::Button::new(
                        egui::RichText::new("Default Stack Ready \u{2713}").color(TEAL_ON),
                    ),
                );
                if ui.button("Re-scan Stack").clicked() {
                    self.worker.send(WorkerCommand::ScanBinaries(None));
                    self.worker.send(WorkerCommand::RuntimesList);
                    self.worker.send(WorkerCommand::CatalogList);
                }
            } else {
                if ui
                    .button("Install Default Stack (Apache, MySQL, Mailpit, PHP)")
                    .clicked()
                {
                    self.state.begin_action();
                    self.worker.send(WorkerCommand::InstallDefaultStack);
                }
                if ui.button("Refresh").clicked() {
                    self.worker.send(WorkerCommand::ScanBinaries(None));
                    self.worker.send(WorkerCommand::RuntimesList);
                    self.worker.send(WorkerCommand::CatalogList);
                }
            }
        });
        ui.separator();
        ui.strong("Stack Catalog:");
        if self.state.catalog.is_empty() {
            ui.label("Loading catalog...");
        } else {
            let entries = self.state.catalog.clone();
            egui::Grid::new("stack_catalog_grid")
                .num_columns(4)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    for entry in entries {
                        ui.label(&entry.display_name);
                        ui.label(&entry.version);
                        if let Some(installed_ver) = self.installed_catalog_version(&entry.id) {
                            ui.colored_label(TEAL_ON, format!("Installed ({installed_ver})"));
                            ui.label(egui::RichText::new("Ready").weak());
                        } else {
                            let (status_text, status_color) = match entry.checksum_status {
                                marshal_packages::ChecksumStatus::Verified => ("verified", TEAL_ON),
                                marshal_packages::ChecksumStatus::PendingVerification => (
                                    "pending verification",
                                    egui::Color32::from_rgb(155, 110, 20),
                                ),
                            };
                            ui.colored_label(status_color, status_text);
                            if ui
                                .add_enabled(
                                    entry.checksum_status
                                        == marshal_packages::ChecksumStatus::Verified,
                                    egui::Button::new("Install"),
                                )
                                .clicked()
                            {
                                self.state.begin_action();
                                self.worker
                                    .send(WorkerCommand::CatalogInstall(entry.id.clone()));
                            }
                        }
                        ui.end_row();
                    }
                });
        }
        ui.separator();
        ui.strong("Installed Runtimes:");
        let mut items: Vec<(String, String, String)> = Vec::new();
        for rt in &self.state.runtimes {
            let name = rt["name"].as_str().unwrap_or("-").to_string();
            let ver = rt["version"].as_str().unwrap_or("-").to_string();
            let path = rt["path"].as_str().unwrap_or("-").to_string();
            items.push((name, ver, path));
        }
        for bins in self.state.scan.items.values() {
            for bin in bins {
                let exe = display_clean_path(&bin.executable);
                if !items.iter().any(|(_, _, p)| p.eq_ignore_ascii_case(&exe)) {
                    items.push((bin.display_name.clone(), bin.version.clone(), exe));
                }
            }
        }
        let bin_dir = self.state.preferences.resolved_bin_dir(&self.root);
        if let Some(cf) = marshal_platform::find_cloudflared_exe(&self.root, Some(&bin_dir)) {
            let cf_str = display_clean_path(&cf);
            if !items
                .iter()
                .any(|(_, _, p)| p.eq_ignore_ascii_case(&cf_str))
            {
                items.push((
                    "Cloudflare Tunnel (cloudflared)".to_string(),
                    "installed".to_string(),
                    cf_str,
                ));
            }
        }
        if items.is_empty() {
            ui.label("No runtimes installed yet.");
        } else {
            egui::ScrollArea::vertical()
                .max_height(130.0)
                .show(ui, |ui| {
                    for (name, ver, path) in &items {
                        ui.label(format!("{name} {ver} ({path})"));
                    }
                });
        }
    }

    fn modal_tls(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.button("Init Local CA (DPAPI)").clicked() {
                self.state.begin_action();
                self.worker.send(WorkerCommand::TlsInit);
            }
            if ui.button("Refresh Status").clicked() {
                self.worker.send(WorkerCommand::TlsStatus);
            }
            if ui.button("Preview Trust (Dry Run)").clicked() {
                self.worker.send(WorkerCommand::TlsTrustDryRun);
            }
            if ui.button("Trust Root CA (Admin)").clicked() {
                self.state.begin_action();
                self.worker.send(WorkerCommand::TrustRootCaElevated);
            }
        });
        ui.separator();
        if let Some(tls) = &self.state.tls_status {
            ui.monospace(serde_json::to_string_pretty(tls).unwrap_or_default());
        }
        if let Some(preview) = &self.state.elevation_preview {
            ui.separator();
            ui.strong("Explicit Elevation Preview (marshal-system):");
            ui.monospace(serde_json::to_string_pretty(preview).unwrap_or_default());
        }
    }

    fn modal_logs(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical()
            .max_height(300.0)
            .stick_to_bottom(true)
            .show(ui, |ui| {
                for line in &self.state.logs {
                    ui.monospace(line);
                }
            });
    }

    fn modal_hosts(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.button("Sync Virtual Hosts (Apache & Nginx)").clicked() {
                self.state.begin_action();
                self.worker.send(WorkerCommand::SitesSync);
            }
            if ui.button("Apply to Windows Hosts (Admin)").clicked() {
                self.state.begin_action();
                self.worker.send(WorkerCommand::ApplyHostsElevated);
            }
        });
        ui.separator();
        if self.state.sites.is_empty() {
            ui.label("No sites discovered under www/.");
        } else {
            let sites = self.state.sites.clone();
            for site in sites {
                let domain = site["domain"].as_str().unwrap_or("-");
                let synced = self
                    .state
                    .hosts_synced_map
                    .get(domain)
                    .copied()
                    .unwrap_or(false);
                ui.horizontal(|ui| {
                    ui.label(format!("127.0.0.1  {domain}"));
                    if synced {
                        ui.colored_label(TEAL_ON, "Synced");
                    } else {
                        ui.colored_label(egui::Color32::from_rgb(165, 110, 15), "Needs Hosts Sync");
                    }
                    if ui.link("Open").clicked() {
                        self.worker
                            .send(WorkerCommand::OpenUrl(format!("http://{domain}")));
                    }
                });
            }
        }
    }

    fn modal_about(&mut self, ui: &mut egui::Ui) {
        ui.heading(format!("Marshal v{}", env!("CARGO_PKG_VERSION")));
        ui.label("License: MIT OR Apache-2.0");
        ui.label(format!("Portable Root: {}", display_clean_path(&self.root)));
        ui.label(format!("Local IPv4: {}", self.state.local_ip));
        ui.separator();
        ui.horizontal(|ui| {
            if ui.button("Check Port 80").clicked() {
                self.worker.send(WorkerCommand::PortCheck(80));
            }
            if ui.button("Check Port 3306").clicked() {
                self.worker.send(WorkerCommand::PortCheck(3306));
            }
            if ui.button("VPN & Proxy Guide...").clicked() {
                self.state.vpn_guide_copied = false;
                self.state.modal = ActiveModal::VpnGuide;
            }
        });
        if let Some(diag) = &self.state.port_diag {
            ui.monospace(diag);
        }
    }

    fn modal_database(&mut self, ui: &mut egui::Ui) {
        let mysql_dir = self.active_dir("mysql");
        let mysql_running = self.is_service_running("mysql");
        let mysql_port = self
            .state
            .preferences
            .services
            .iter()
            .find(|s| s.id == "mysql")
            .map(|s| s.port)
            .unwrap_or(3306);
        let pg_installed = self.active_dir("postgresql").is_some();
        let redis_installed = self.active_dir("redis").is_some();

        ui.horizontal_wrapped(|ui| {
            ui.label("Engine:");
            for (eng, label) in [
                ("sqlite", "sqlite".to_string()),
                (
                    "mysql",
                    if mysql_dir.is_some() {
                        "mysql".to_string()
                    } else {
                        "mysql (not installed)".to_string()
                    },
                ),
                ("mariadb", "mariadb (not installed)".to_string()),
                (
                    "postgres",
                    if pg_installed {
                        "postgres".to_string()
                    } else {
                        "postgres (not installed)".to_string()
                    },
                ),
                (
                    "redis",
                    if redis_installed {
                        "redis".to_string()
                    } else {
                        "redis (not installed)".to_string()
                    },
                ),
            ] {
                ui.selectable_value(&mut self.state.db_init_engine, eng.to_string(), label);
            }
        });

        // Live engine status & quick actions
        egui::Frame::new()
            .fill(egui::Color32::from_rgb(248, 250, 252))
            .stroke(egui::Stroke::new(1.0_f32, BORDER_GRAY))
            .corner_radius(egui::CornerRadius::same(8))
            .inner_margin(egui::Margin::same(8))
            .show(ui, |ui| match self.state.db_init_engine.as_str() {
                "mysql" => {
                    if mysql_dir.is_none() {
                        ui.colored_label(
                            egui::Color32::from_rgb(130, 136, 145),
                            "MySQL: (not installed) — install MySQL or set Bin Directory in Preferences.",
                        );
                    } else if mysql_running {
                        ui.colored_label(
                            TEAL_ON,
                            format!("MySQL: Running on 127.0.0.1:{mysql_port}"),
                        );
                    } else {
                        ui.colored_label(
                            egui::Color32::from_rgb(165, 110, 15),
                            "MySQL: Installed (Stopped) — start MySQL to query live databases.",
                        );
                    }
                    ui.horizontal_wrapped(|ui| {
                        if ui.small_button("Open phpMyAdmin").clicked() {
                            self.worker
                                .send(WorkerCommand::OpenUrl("http://localhost/phpmyadmin".into()));
                        }
                        if ui.small_button("HeidiSQL").clicked() {
                            self.worker.send(WorkerCommand::OpenHeidiSql);
                        }
                        if ui.small_button("Create DB...").clicked() {
                            self.state.modal = ActiveModal::MysqlCreateDb;
                        }
                        if ui.small_button("Backup all").clicked() {
                            self.state.begin_action();
                            self.worker.send(WorkerCommand::MysqlBackupAll {
                                mysql_dir: mysql_dir.clone(),
                                port: mysql_port,
                            });
                        }
                        if ui.small_button("Refresh DBs").clicked() {
                            self.worker.send(WorkerCommand::MysqlListDbs {
                                mysql_dir: mysql_dir.clone(),
                                port: mysql_port,
                            });
                        }
                    });
                    if !self.state.mysql_databases.is_empty() {
                        ui.label(format!(
                            "MySQL databases: {}",
                            self.state.mysql_databases.join(", ")
                        ));
                    }
                }
                "sqlite" => {
                    ui.colored_label(TEAL_ON, "SQLite: Built-in portable file database engine");
                    let sqlite_count = self
                        .state
                        .databases
                        .iter()
                        .filter(|d| d["engine"].as_str() == Some("sqlite"))
                        .count();
                    ui.label(format!("Managed SQLite (.sqlite/.db) instances: {sqlite_count}"));
                }
                other => {
                    let installed = match other {
                        "postgres" => pg_installed,
                        "redis" => redis_installed,
                        _ => false,
                    };
                    if installed {
                        ui.colored_label(TEAL_ON, format!("{other}: Installed in bin/"));
                    } else {
                        ui.colored_label(
                            egui::Color32::from_rgb(130, 136, 145),
                            format!("{other}: (not installed) — no binary discovered in Bin Directory."),
                        );
                    }
                }
            });

        ui.horizontal(|ui| {
            ui.label("Instance:");
            ui.text_edit_singleline(&mut self.state.db_init_instance);
            if ui.button("Init Instance").clicked() {
                self.state.begin_action();
                self.worker.send(WorkerCommand::DbInit {
                    engine: self.state.db_init_engine.clone(),
                    instance: self.state.db_init_instance.trim().to_string(),
                });
                self.worker.send(WorkerCommand::DbList);
            }
        });
        ui.separator();
        ui.strong("Instances:");
        let mut backup_target: Option<String> = None;
        for db in &self.state.databases {
            let name = db["instance"].as_str().unwrap_or("-");
            let eng = db["engine"].as_str().unwrap_or("-");
            ui.horizontal(|ui| {
                ui.label(format!("{name} ({eng})"));
                if ui.button("Backup Now").clicked() {
                    backup_target = Some(name.to_string());
                }
            });
        }
        if let Some(target) = backup_target {
            self.state.begin_action();
            self.worker.send(WorkerCommand::DbBackup(target));
            self.worker.send(WorkerCommand::DbBackups);
        }

        ui.separator();
        ui.strong("Restore Backup (Requires Explicit Confirmation):");
        ui.horizontal(|ui| {
            ui.label("Instance:");
            ui.text_edit_singleline(&mut self.state.db_restore_instance);
            ui.label("Backup ID:");
            ui.text_edit_singleline(&mut self.state.db_restore_backup_id);
        });
        ui.checkbox(
            &mut self.state.db_restore_confirm,
            "I confirm overwriting the live database (safety snapshot will be taken)",
        );
        if ui.button("Restore").clicked() {
            self.state.begin_action();
            self.worker.send(WorkerCommand::DbRestore {
                instance: self.state.db_restore_instance.trim().to_string(),
                backup_id: self.state.db_restore_backup_id.trim().to_string(),
                confirm: self.state.db_restore_confirm,
            });
        }
        if !self.state.db_backups.is_empty() {
            ui.separator();
            for bak in self.state.db_backups.iter().take(5) {
                let id = bak["manifest"]["id"].as_str().unwrap_or("-");
                let inst = bak["manifest"]["instance"].as_str().unwrap_or("-");
                let verified = bak["verified"].as_bool().unwrap_or(false);
                if ui
                    .button(format!("{inst} | {id} | verified={verified}"))
                    .clicked()
                {
                    self.state.db_restore_instance = inst.to_string();
                    self.state.db_restore_backup_id = id.to_string();
                }
            }
        }
    }

    fn render_service_port_row(ui: &mut egui::Ui, svc: &mut ServicePortConfig) {
        ui.checkbox(&mut svc.enabled, "");
        ui.label(&svc.label);
        ui.add(egui::DragValue::new(&mut svc.port).range(1..=65535));
        if svc.ssl_supported {
            ui.horizontal(|ui| {
                ui.label("SSL:");
                ui.add_enabled(
                    svc.ssl_enabled,
                    egui::DragValue::new(&mut svc.ssl_port).range(1..=65535),
                );
                ui.checkbox(&mut svc.ssl_enabled, "Enabled");
            });
        } else if let Some(ref mut wp) = svc.web_port {
            ui.horizontal(|ui| {
                ui.label("Web UI:");
                ui.add(egui::DragValue::new(wp).range(1..=65535));
            });
        } else {
            ui.label("");
        }
        ui.end_row();
    }

    fn modal_preferences(&mut self, ui: &mut egui::Ui, tab: PreferencesTab) {
        ui.horizontal(|ui| {
            if ui
                .selectable_label(tab == PreferencesTab::General, "General")
                .clicked()
            {
                self.state.switch_preferences_tab(PreferencesTab::General);
            }
            if ui
                .selectable_label(tab == PreferencesTab::ServicesAndPorts, "Services & Ports")
                .clicked()
            {
                self.state
                    .switch_preferences_tab(PreferencesTab::ServicesAndPorts);
            }
        });
        ui.separator();

        match tab {
            PreferencesTab::General => {
                let g = &mut self.state.draft_preferences.general;
                ui.checkbox(&mut g.run_at_startup, "Run Marshal when Windows starts");
                ui.checkbox(&mut g.run_minimized, "Run minimized");
                ui.checkbox(&mut g.start_all_automatically, "Start All automatically");
                ui.horizontal(|ui| {
                    ui.label("Language:");
                    egui::ComboBox::from_id_salt("lang_combo")
                        .selected_text(&g.language)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut g.language, "English".to_string(), "English");
                        });
                });
                ui.horizontal(|ui| {
                    ui.label("Document Root:");
                    ui.text_edit_singleline(&mut self.state.draft_doc_root_text);
                    if ui.button("...").clicked() {
                        let p = PathBuf::from(&self.state.draft_doc_root_text);
                        self.worker.send(WorkerCommand::OpenExplorer(p));
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Data Directory:");
                    ui.text_edit_singleline(&mut self.state.draft_data_dir_text);
                    if ui.button("...").clicked() {
                        let p = PathBuf::from(&self.state.draft_data_dir_text);
                        self.worker.send(WorkerCommand::OpenExplorer(p));
                    }
                });
                let mut trigger_rescan = false;
                ui.horizontal(|ui| {
                    ui.label("Bin Directory:");
                    ui.text_edit_singleline(&mut self.state.draft_bin_dir_text);
                    if ui.button("...").clicked() {
                        let p = PathBuf::from(&self.state.draft_bin_dir_text);
                        self.worker.send(WorkerCommand::OpenExplorer(p));
                    }
                    if ui.button("Rescan Binaries").clicked() {
                        trigger_rescan = true;
                    }
                });
                ui.horizontal(|ui| {
                    ui.checkbox(&mut g.auto_create_vhosts, "Auto-create Virtual Hosts");
                    ui.label("Hostname:");
                    ui.text_edit_singleline(&mut g.hostname_pattern);
                });
                ui.label("Automatic backup and automatic updates are unavailable in this version.");
                ui.label("Use the manual backup, restore and package actions.");
                if trigger_rescan {
                    let p = PathBuf::from(self.state.draft_bin_dir_text.trim());
                    self.state.begin_action();
                    self.worker.send(WorkerCommand::ScanBinaries(Some(p)));
                }
            }
            PreferencesTab::ServicesAndPorts => {
                egui::Grid::new("prefs_primary_services_grid")
                    .num_columns(4)
                    .spacing([14.0, 8.0])
                    .show(ui, |ui| {
                        for svc in self
                            .state
                            .draft_preferences
                            .services
                            .iter_mut()
                            .filter(|s| !s.advanced)
                        {
                            Self::render_service_port_row(ui, svc);
                        }
                    });
                ui.add_space(6.0);
                ui.label(egui::RichText::new("Advanced").strong().color(ACCENT_BLUE));
                ui.separator();
                egui::Grid::new("prefs_advanced_services_grid")
                    .num_columns(4)
                    .spacing([14.0, 8.0])
                    .show(ui, |ui| {
                        for svc in self
                            .state
                            .draft_preferences
                            .services
                            .iter_mut()
                            .filter(|s| s.advanced)
                        {
                            Self::render_service_port_row(ui, svc);
                        }
                    });
            }
        }

        ui.separator();
        ui.horizontal(|ui| {
            if ui.button("Save & Apply").clicked() {
                self.state.draft_preferences.general.document_root =
                    PathBuf::from(self.state.draft_doc_root_text.trim());
                self.state.draft_preferences.general.data_directory =
                    PathBuf::from(self.state.draft_data_dir_text.trim());
                self.state.draft_preferences.general.bin_dir =
                    self.state.draft_bin_dir_text.trim().to_string();
                self.state.begin_action();
                self.worker.send(WorkerCommand::SavePreferences(
                    self.state.draft_preferences.clone(),
                ));
            }
            if ui.button("Close").clicked() {
                self.state.modal = ActiveModal::None;
            }
        });
    }

    fn active_dir(&self, kind: &str) -> Option<PathBuf> {
        self.state
            .scan
            .active(
                kind,
                self.state
                    .preferences
                    .active_versions
                    .get(kind)
                    .map(String::as_str),
            )
            .map(|b| b.root_dir.clone())
    }

    fn render_version_submenu(&mut self, ui: &mut egui::Ui, kind: &str, label: &str) {
        let active = self
            .state
            .scan
            .active(
                kind,
                self.state
                    .preferences
                    .active_versions
                    .get(kind)
                    .map(String::as_str),
            )
            .cloned();
        let active_tag = active
            .as_ref()
            .map(|b| b.version.as_str())
            .unwrap_or("none");
        let versions = self.state.scan.list(kind).to_vec();
        ui.menu_button(format!("Version [{active_tag}]"), |ui| {
            if versions.is_empty() {
                ui.label(format!("(none found in bin/{kind})"));
            } else {
                for bin in versions {
                    let is_active = active.as_ref().is_some_and(|a| a.version == bin.version);
                    let item_label = if is_active {
                        format!("✓ {}", bin.display_name)
                    } else {
                        bin.display_name.clone()
                    };
                    if ui.button(item_label).clicked() {
                        let mut updated = self.state.preferences.clone();
                        updated
                            .active_versions
                            .insert(kind.to_string(), bin.version.clone());
                        self.state.preferences = updated.clone();
                        self.state.begin_action();
                        self.worker.send(WorkerCommand::SwitchActiveVersion {
                            kind: kind.to_string(),
                            version: bin.version,
                            preferences: updated,
                        });
                        ui.close_menu();
                    }
                }
            }
            if let Some(act) = active {
                ui.separator();
                if ui.button(format!("dir: {}", act.version)).clicked() {
                    self.worker.send(WorkerCommand::OpenExplorer(act.root_dir));
                    ui.close_menu();
                }
            } else {
                let _ = label;
            }
        });
    }

    fn render_apache_menu(&mut self, ui: &mut egui::Ui) {
        let running = self.is_service_running("apache");
        let title = if running { "✓ Apache" } else { "Apache" };
        ui.menu_button(title, |ui| {
            if running {
                if ui.button("Stop Apache").clicked() {
                    self.state.begin_action();
                    self.worker
                        .send(WorkerCommand::StopService("apache".into()));
                    ui.close_menu();
                }
            } else if ui.button("Start Apache").clicked() {
                self.state.begin_action();
                self.worker
                    .send(WorkerCommand::StartService("apache".into()));
                ui.close_menu();
            }
            if ui.button("Reload").clicked() {
                self.state.begin_action();
                self.worker
                    .send(WorkerCommand::RestartService("apache".into()));
                ui.close_menu();
            }
            self.render_version_submenu(ui, "apache", "Apache");
            ui.separator();

            let apache_dir = self.active_dir("apache");
            if ui.button("httpd.conf").clicked() {
                let path = apache_dir
                    .as_ref()
                    .map(|d| d.join("conf").join("httpd.conf"))
                    .unwrap_or_else(|| self.root.join("etc").join("apache2").join("httpd.conf"));
                self.worker.send(WorkerCommand::OpenExistingFile(path));
                ui.close_menu();
            }
            ui.menu_button("sites-enabled", |ui| {
                let files = self.state.vhost_conf_files.clone();
                if files.is_empty() {
                    ui.label("(no .conf vhosts yet)");
                } else {
                    for conf in files {
                        let name = conf
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("vhost.conf");
                        if ui.button(name).clicked() {
                            self.worker.send(WorkerCommand::OpenExistingFile(conf));
                            ui.close_menu();
                        }
                    }
                }
                ui.separator();
                if ui.button("Refresh list").clicked() {
                    self.worker.send(WorkerCommand::ListVhosts);
                }
                if ui.button("dir: sites-enabled").clicked() {
                    self.worker.send(WorkerCommand::OpenExplorer(
                        self.root.join("etc").join("apache2").join("sites-enabled"),
                    ));
                    ui.close_menu();
                }
            });
            ui.menu_button("SSL", |ui| {
                if let Some(apache_svc) = self
                    .state
                    .preferences
                    .services
                    .iter()
                    .find(|s| s.id == "apache")
                {
                    let mut ssl_enabled = apache_svc.ssl_enabled;
                    if ui.checkbox(&mut ssl_enabled, "Enabled").changed() {
                        let mut updated = self.state.preferences.clone();
                        if let Some(svc) = updated.services.iter_mut().find(|s| s.id == "apache") {
                            svc.ssl_enabled = ssl_enabled;
                        }
                        self.state.preferences = updated.clone();
                        self.state.begin_action();
                        self.worker.send(WorkerCommand::SavePreferences(updated));
                        ui.close_menu();
                    }
                }
                if ui.button("Open TLS / CA Manager...").clicked() {
                    self.state.modal = ActiveModal::Tls;
                    self.worker.send(WorkerCommand::TlsStatus);
                    ui.close_menu();
                }
            });
            if ui.button("error.log").clicked() {
                let path = apache_dir
                    .as_ref()
                    .map(|d| d.join("logs").join("error.log"))
                    .unwrap_or_else(|| self.root.join("logs").join("apache-error.log"));
                self.worker.send(WorkerCommand::OpenExistingFile(path));
                ui.close_menu();
            }
            if ui.button("access.log").clicked() {
                let path = apache_dir
                    .as_ref()
                    .map(|d| d.join("logs").join("access.log"))
                    .unwrap_or_else(|| self.root.join("logs").join("apache-access.log"));
                self.worker.send(WorkerCommand::OpenExistingFile(path));
                ui.close_menu();
            }
            ui.separator();
            if ui.button("dir: conf").clicked() {
                let dir = apache_dir
                    .as_ref()
                    .map(|d| d.join("conf"))
                    .unwrap_or_else(|| self.root.join("etc").join("apache2"));
                self.worker.send(WorkerCommand::OpenExplorer(dir));
                ui.close_menu();
            }
            if ui.button("dir: alias").clicked() {
                self.worker.send(WorkerCommand::OpenExplorer(
                    self.root.join("etc").join("apache2").join("alias"),
                ));
                ui.close_menu();
            }
        });
    }

    fn render_mysql_menu(&mut self, ui: &mut egui::Ui) {
        let running = self.is_service_running("mysql");
        let title = if running { "✓ MySQL" } else { "MySQL" };
        let mysql_port = self
            .state
            .preferences
            .services
            .iter()
            .find(|s| s.id == "mysql")
            .map(|s| s.port)
            .unwrap_or(3306);
        let mysql_dir = self.active_dir("mysql");

        ui.menu_button(title, |ui| {
            if ui.button("phpMyAdmin").clicked() {
                self.worker
                    .send(WorkerCommand::OpenUrl("http://localhost/phpmyadmin".into()));
                ui.close_menu();
            }
            if ui.button("HeidiSQL").clicked() {
                self.worker.send(WorkerCommand::OpenHeidiSql);
                ui.close_menu();
            }
            ui.separator();
            if running {
                if ui.button("Stop MySQL").clicked() {
                    self.state.begin_action();
                    self.worker.send(WorkerCommand::StopService("mysql".into()));
                    ui.close_menu();
                }
            } else if ui.button("Start MySQL").clicked() {
                self.state.begin_action();
                self.worker
                    .send(WorkerCommand::StartService("mysql".into()));
                ui.close_menu();
            }
            self.render_version_submenu(ui, "mysql", "MySQL");
            ui.separator();
            if ui.button("Create database...").clicked() {
                self.state.modal = ActiveModal::MysqlCreateDb;
                ui.close_menu();
            }
            if ui.button("Change root password...").clicked() {
                self.state.mysql_revealed_password = None;
                self.state.modal = ActiveModal::MysqlRootPassword;
                ui.close_menu();
            }
            if ui.button("Get root password...").clicked() {
                self.state.modal = ActiveModal::MysqlRootPassword;
                self.worker.send(WorkerCommand::MysqlGetRootPassword);
                ui.close_menu();
            }
            if ui.button("Backup all databases").clicked() {
                self.state.begin_action();
                self.worker.send(WorkerCommand::MysqlBackupAll {
                    mysql_dir: mysql_dir.clone(),
                    port: mysql_port,
                });
                ui.close_menu();
            }
            ui.separator();
            if ui.button("my.ini").clicked() {
                let managed = self
                    .root
                    .join("data")
                    .join("db")
                    .join("mysql")
                    .join("default")
                    .join("my.ini");
                let path = if managed.is_file() {
                    managed
                } else {
                    mysql_dir
                        .as_ref()
                        .map(|d| d.join("my.ini"))
                        .unwrap_or(managed)
                };
                self.worker.send(WorkerCommand::OpenExistingFile(path));
                ui.close_menu();
            }
            if ui.button("mysqld.log").clicked() {
                let path = self
                    .state
                    .preferences
                    .general
                    .data_directory
                    .join("mysql")
                    .join("mysqld.log");
                self.worker.send(WorkerCommand::OpenExistingFile(path));
                ui.close_menu();
            }
            if ui.button("dir: data").clicked() {
                self.worker.send(WorkerCommand::OpenExplorer(
                    self.state.preferences.general.data_directory.clone(),
                ));
                ui.close_menu();
            }
            if ui.button("dir: backup").clicked() {
                self.worker.send(WorkerCommand::OpenExplorer(
                    self.root.join("data").join("backups"),
                ));
                ui.close_menu();
            }
        });
    }

    fn render_mailpit_menu(&mut self, ui: &mut egui::Ui) {
        let running = self.is_service_running("mailpit");
        let title = if running { "✓ Mailpit" } else { "Mailpit" };
        let web_port = self
            .state
            .preferences
            .services
            .iter()
            .find(|s| s.id == "mailpit")
            .and_then(|s| s.web_port)
            .unwrap_or(8025);
        ui.menu_button(title, |ui| {
            if ui.button("Open Mailpit Web UI").clicked() {
                self.worker.send(WorkerCommand::OpenUrl(format!(
                    "http://127.0.0.1:{web_port}"
                )));
                ui.close_menu();
            }
            if running {
                if ui.button("Stop Mailpit").clicked() {
                    self.state.begin_action();
                    self.worker
                        .send(WorkerCommand::StopService("mailpit".into()));
                    ui.close_menu();
                }
            } else if ui.button("Start Mailpit").clicked() {
                self.state.begin_action();
                self.worker
                    .send(WorkerCommand::StartService("mailpit".into()));
                ui.close_menu();
            }
            self.render_version_submenu(ui, "mailpit", "Mailpit");
        });
    }

    fn render_php_menu(&mut self, ui: &mut egui::Ui) {
        let php_dir = self.active_dir("php");
        ui.menu_button("PHP", |ui| {
            self.render_version_submenu(ui, "php", "PHP");
            ui.separator();
            if ui.button("Quick settings...").clicked() {
                if let Some(dir) = php_dir.clone() {
                    self.worker.send(WorkerCommand::PhpIniRead(dir));
                }
                self.state.modal = ActiveModal::PhpQuickSettings;
                ui.close_menu();
            }
            if ui.button("Extensions...").clicked() {
                if let Some(dir) = php_dir.clone() {
                    self.worker.send(WorkerCommand::PhpIniRead(dir));
                }
                self.state.modal = ActiveModal::PhpExtensions;
                ui.close_menu();
            }
            if ui.button("php.ini").clicked() {
                let path = php_dir
                    .as_ref()
                    .map(|d| d.join("php.ini"))
                    .unwrap_or_else(|| self.root.join("bin").join("php").join("php.ini"));
                self.worker.send(WorkerCommand::OpenExistingFile(path));
                ui.close_menu();
            }
            if ui.button("dir: ext").clicked() {
                let dir = php_dir
                    .as_ref()
                    .map(|d| d.join("ext"))
                    .unwrap_or_else(|| self.root.join("bin").join("php").join("ext"));
                self.worker.send(WorkerCommand::OpenExplorer(dir));
                ui.close_menu();
            }
            if ui.button("php_errors.log").clicked() {
                let path = self.root.join("logs").join("php_errors.log");
                self.worker.send(WorkerCommand::OpenExistingFile(path));
                ui.close_menu();
            }
        });
    }

    fn modal_php_quick_settings(&mut self, ui: &mut egui::Ui) {
        let Some(php_dir) = self.active_dir("php") else {
            ui.label("No active PHP installation found in Bin Directory.");
            return;
        };
        ui.label(format!("Active PHP: {}", display_clean_path(&php_dir)));
        ui.separator();
        egui::Grid::new("php_quick_settings_grid")
            .num_columns(2)
            .spacing([12.0, 8.0])
            .show(ui, |ui| {
                ui.label("display_errors:");
                ui.text_edit_singleline(&mut self.state.php_quick_draft.display_errors);
                ui.end_row();
                ui.label("memory_limit:");
                ui.text_edit_singleline(&mut self.state.php_quick_draft.memory_limit);
                ui.end_row();
                ui.label("upload_max_filesize:");
                ui.text_edit_singleline(&mut self.state.php_quick_draft.upload_max_filesize);
                ui.end_row();
                ui.label("post_max_size:");
                ui.text_edit_singleline(&mut self.state.php_quick_draft.post_max_size);
                ui.end_row();
                ui.label("max_execution_time:");
                ui.text_edit_singleline(&mut self.state.php_quick_draft.max_execution_time);
                ui.end_row();
            });
        ui.separator();
        ui.horizontal(|ui| {
            if ui.button("Save to php.ini").clicked() {
                self.state.begin_action();
                self.worker.send(WorkerCommand::PhpIniSaveSettings {
                    php_dir,
                    settings: self.state.php_quick_draft.clone(),
                });
            }
            if ui.button("Reload").clicked() {
                self.worker.send(WorkerCommand::PhpIniRead(
                    self.active_dir("php").unwrap_or_default(),
                ));
            }
        });
    }

    fn modal_php_extensions(&mut self, ui: &mut egui::Ui) {
        let Some(php_dir) = self.active_dir("php") else {
            ui.label("No active PHP installation found in Bin Directory.");
            return;
        };
        let Some(ini_state) = self.state.php_ini_state.clone() else {
            ui.label("Loading PHP extensions from php.ini...");
            return;
        };
        ui.label(format!("INI: {}", display_clean_path(&ini_state.ini_path)));
        ui.separator();
        egui::ScrollArea::vertical()
            .max_height(320.0)
            .show(ui, |ui| {
                for ext in ini_state.extensions {
                    let mut checked = ext.enabled;
                    let suffix = if ext.dll_present { "" } else { " (no .dll)" };
                    if ui
                        .checkbox(&mut checked, format!("{}{suffix}", ext.name))
                        .changed()
                    {
                        self.state.begin_action();
                        self.worker.send(WorkerCommand::PhpToggleExtension {
                            php_dir: php_dir.clone(),
                            ext_name: ext.name,
                            enable: checked,
                        });
                    }
                }
            });
    }

    fn modal_mysql_create_db(&mut self, ui: &mut egui::Ui) {
        let port = self
            .state
            .preferences
            .services
            .iter()
            .find(|s| s.id == "mysql")
            .map(|s| s.port)
            .unwrap_or(3306);
        let mysql_dir = self.active_dir("mysql");
        ui.horizontal(|ui| {
            ui.label("Database name:");
            ui.text_edit_singleline(&mut self.state.mysql_new_db_name);
        });
        ui.add_space(6.0);
        if ui.button("Create Database").clicked() {
            self.state.begin_action();
            self.worker.send(WorkerCommand::MysqlCreateDb {
                mysql_dir,
                port,
                db_name: self.state.mysql_new_db_name.clone(),
            });
        }
    }

    fn modal_mysql_root_password(&mut self, ui: &mut egui::Ui) {
        let port = self
            .state
            .preferences
            .services
            .iter()
            .find(|s| s.id == "mysql")
            .map(|s| s.port)
            .unwrap_or(3306);
        let mysql_dir = self.active_dir("mysql");
        ui.strong("Set / Change MySQL Root Password (DPAPI-protected):");
        ui.horizontal(|ui| {
            ui.label("New password:");
            ui.add(egui::TextEdit::singleline(&mut self.state.mysql_new_password).password(true));
            if ui.button("Apply").clicked() {
                self.state.begin_action();
                self.worker.send(WorkerCommand::MysqlChangeRootPassword {
                    mysql_dir,
                    port,
                    new_password: self.state.mysql_new_password.clone(),
                });
            }
        });
        ui.separator();
        ui.horizontal(|ui| {
            if ui.button("Get Stored Root Password").clicked() {
                self.worker.send(WorkerCommand::MysqlGetRootPassword);
            }
            ui.checkbox(&mut self.state.mysql_show_password, "Reveal");
        });
        if let Some(pwd) = &self.state.mysql_revealed_password {
            if pwd.is_empty() {
                ui.label("Stored password: (empty)");
            } else if self.state.mysql_show_password {
                ui.monospace(pwd);
            } else {
                ui.monospace("••••••••••••");
            }
        }
    }

    fn render_projects_view(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.button("+ New Project").clicked() {
                self.state.quick_app_https = self.state.root_ca_trusted;
                self.state.quick_app_summary = None;
                self.state.quick_app_error = None;
                self.state.quick_app_progress = None;
                self.state.modal = ActiveModal::QuickApp;
            }
            if ui.button("Refresh").clicked() {
                self.worker.send(WorkerCommand::LoadProjectCards);
            }
        });
        ui.add_space(6.0);

        let cards = self.state.project_cards.clone();
        if cards.is_empty() {
            ui.centered_and_justified(|ui| {
                ui.label("No projects in www/ yet. Click '+ New Project' to create one.");
            });
            return;
        }

        let php_versions: Vec<String> = self
            .state
            .scan
            .list("php")
            .iter()
            .map(|b| b.version.clone())
            .collect();
        let active_global_php = self
            .state
            .scan
            .active(
                "php",
                self.state
                    .preferences
                    .active_versions
                    .get("php")
                    .map(String::as_str),
            )
            .map(|b| b.version.clone())
            .unwrap_or_default();

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for card in cards {
                    egui::Frame::new()
                        .fill(egui::Color32::from_rgb(248, 250, 252))
                        .stroke(egui::Stroke::new(1.0_f32, BORDER_GRAY))
                        .corner_radius(egui::CornerRadius::same(10))
                        .inner_margin(egui::Margin::same(10))
                        .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new(&card.name).strong().size(14.0));
                            ui.colored_label(ACCENT_BLUE, format!("[{}]", card.kind.label()));
                            if card.hosts_synced {
                                ui.colored_label(TEAL_ON, "Synced");
                            } else {
                                ui.colored_label(
                                    egui::Color32::from_rgb(165, 110, 15),
                                    "Needs Hosts",
                                );
                            }
                            let effective_url = if card.has_https && self.state.root_ca_trusted {
                                format!("https://{}", card.domain)
                            } else {
                                format!("http://{}", card.domain)
                            };
                            if ui.link(&effective_url).clicked() {
                                self.worker
                                    .send(WorkerCommand::OpenUrl(effective_url.clone()));
                            }
                        });
                        ui.scope(|ui| {
                            ui.spacing_mut().interact_size.y = 26.0;
                            ui.spacing_mut().button_padding = egui::vec2(10.0, 4.0);
                            let card_btn = |ui: &mut egui::Ui, label: &str| {
                                ui.add(egui::Button::new(label))
                            };
                            ui.horizontal_wrapped(|ui| {
                                let effective_url = if card.has_https && self.state.root_ca_trusted
                                {
                                    format!("https://{}", card.domain)
                                } else {
                                    format!("http://{}", card.domain)
                                };
                                if card_btn(ui, "Open").clicked() {
                                    self.worker
                                        .send(WorkerCommand::OpenUrl(effective_url.clone()));
                                }
                                if card.kind == ProjectKind::WordPress
                                    && card_btn(ui, "WP-Admin").clicked()
                                {
                                    self.worker.send(WorkerCommand::OpenUrl(format!(
                                        "{effective_url}/wp-admin/"
                                    )));
                                }
                                if card.has_https
                                    && !self.state.root_ca_trusted
                                    && card_btn(ui, "Fix SSL").clicked()
                                {
                                    self.state.begin_action();
                                    self.worker.send(WorkerCommand::TrustRootCaElevated);
                                }
                                if card_btn(ui, "Code").clicked() {
                                    self.worker
                                        .send(WorkerCommand::OpenCodeEditor(card.path.clone()));
                                }
                                if card_btn(ui, "DB").clicked() {
                                    self.state.db_init_instance = card.name.clone();
                                    self.state.modal = ActiveModal::Database;
                                    self.worker.send(WorkerCommand::DbList);
                                    self.worker.send(WorkerCommand::DbBackups);
                                    let mysql_port = self
                                        .state
                                        .preferences
                                        .services
                                        .iter()
                                        .find(|s| s.id == "mysql")
                                        .map(|s| s.port)
                                        .unwrap_or(3306);
                                    self.worker.send(WorkerCommand::MysqlListDbs {
                                        mysql_dir: self.active_dir("mysql"),
                                        port: mysql_port,
                                    });
                                }
                                if card_btn(ui, "QR").clicked() {
                                    self.state.qr_panel.open(&card.name,&card.domain);
                                    self.state.modal=ActiveModal::MobileQr;
                                    let port=self.state.preferences.services.iter().find(|s|s.id=="apache").map(|s|s.port).unwrap_or(80);
                                    self.worker.send(WorkerCommand::StartLan{project:card.name.clone(),domain:card.domain.clone(),local_port:port});
                                }
                                if card_btn(ui, "Snapshots").clicked() {
                                    self.state.snapshot_confirm_restore = None;
                                    self.state.snapshots_list.clear();
                                    self.state.modal = ActiveModal::Snapshots(card.name.clone());
                                    self.worker
                                        .send(WorkerCommand::SnapshotList(card.name.clone()));
                                }
                                let active_tunnel_url =
                                    self.state.active_tunnels.get(&card.name).cloned();
                                let is_installing_tunnel =
                                    self.state.tunnel_installing_project.as_deref()
                                        == Some(card.name.as_str());
                                let is_prompting_tunnel =
                                    self.state.tunnel_prompt_project.as_deref()
                                        == Some(card.name.as_str());
                                if active_tunnel_url.is_none()
                                    && !is_installing_tunnel
                                    && !is_prompting_tunnel
                                    && card_btn(ui, "Share").clicked()
                                {
                                    let bin_dir =
                                        self.state.preferences.resolved_bin_dir(&self.root);
                                    if marshal_platform::find_cloudflared_exe(
                                        &self.root,
                                        Some(&bin_dir),
                                    )
                                    .is_some()
                                    {
                                        let http_port = self
                                            .state
                                            .preferences
                                            .services
                                            .iter()
                                            .find(|s| s.id == "apache")
                                            .map(|s| s.port)
                                            .unwrap_or(80);
                                        self.state.begin_action();
                                        self.worker.send(WorkerCommand::StartShare {
                                            project: card.name.clone(),
                                            domain: card.domain.clone(),
                                            local_port: http_port,
                                        });
                                    } else {
                                        self.state.tunnel_prompt_project = Some(card.name.clone());
                                    }
                                }
                                if !php_versions.is_empty() {
                                    let current_pin = card
                                        .pinned_php
                                        .as_deref()
                                        .unwrap_or(&active_global_php)
                                        .to_string();
                                    let mut selected = current_pin.clone();
                                    egui::ComboBox::from_id_salt(format!("php_pin_{}", card.name))
                                        .width(140.0)
                                        .selected_text(format!("PHP: {current_pin}"))
                                        .show_ui(ui, |ui| {
                                            for ver in &php_versions {
                                                ui.selectable_value(
                                                    &mut selected,
                                                    ver.clone(),
                                                    ver,
                                                );
                                            }
                                        });
                                    if selected != current_pin {
                                        self.worker.send(WorkerCommand::PinProjectPhp {
                                            project: card.name.clone(),
                                            php_version: selected.clone(),
                                        });
                                    }
                                    if !selected.is_empty()
                                        && selected != active_global_php
                                        && card_btn(ui, "Use for Apache")
                                            .on_hover_text("Switch active Apache PHP & reload")
                                            .clicked()
                                    {
                                        let mut updated = self.state.preferences.clone();
                                        updated
                                            .active_versions
                                            .insert("php".into(), selected.clone());
                                        self.state.preferences = updated.clone();
                                        self.state.begin_action();
                                        self.worker.send(WorkerCommand::SwitchActiveVersion {
                                            kind: "php".into(),
                                            version: selected,
                                            preferences: updated,
                                        });
                                    }
                                }
                            });

                            let active_tunnel_url =
                                self.state.active_tunnels.get(&card.name).cloned();
                            let is_installing_tunnel =
                                self.state.tunnel_installing_project.as_deref()
                                    == Some(card.name.as_str());
                            let is_prompting_tunnel = self.state.tunnel_prompt_project.as_deref()
                                == Some(card.name.as_str());
                            if is_installing_tunnel
                                || active_tunnel_url.is_some()
                                || is_prompting_tunnel
                            {
                                ui.add_space(6.0);
                                ui.horizontal_wrapped(|ui| {
                                    if is_installing_tunnel {
                                        ui.spinner();
                                        ui.label("Downloading Cloudflare Tunnel...");
                                        if let Some((dl, Some(total))) =
                                            self.state.tunnel_download_progress
                                        {
                                            if total > 0 {
                                                let frac = (dl as f32 / total as f32).clamp(0.0, 1.0);
                                                let pct = (frac * 100.0).round() as u32;
                                                let (rect, _) = ui.allocate_exact_size(
                                                    egui::vec2(180.0, 14.0),
                                                    egui::Sense::hover(),
                                                );
                                                let painter = ui.painter();
                                                let radius = egui::CornerRadius::same(4);
                                                painter.rect_filled(rect, radius, SELECT_BG);
                                                painter.rect_stroke(
                                                    rect,
                                                    radius,
                                                    egui::Stroke::new(
                                                        1.0_f32,
                                                        egui::Color32::from_rgb(203, 213, 225),
                                                    ),
                                                    egui::StrokeKind::Inside,
                                                );
                                                if frac > 0.0 {
                                                    let fill_rect = egui::Rect::from_min_size(
                                                        rect.min,
                                                        egui::vec2(
                                                            (rect.width() * frac).max(4.0),
                                                            rect.height(),
                                                        ),
                                                    );
                                                    painter.rect_filled(
                                                        fill_rect,
                                                        radius,
                                                        egui::Color32::from_rgb(71, 85, 105),
                                                    );
                                                }
                                                ui.label(
                                                    egui::RichText::new(format!("{pct}%"))
                                                        .small()
                                                        .color(TEXT_DARK),
                                                );
                                            }
                                        }
                                    } else if let Some(tunnel_url) = active_tunnel_url {
                                        ui.hyperlink_to(
                                            egui::RichText::new(&tunnel_url).color(TEAL_ON),
                                            &tunnel_url,
                                        );
                                        if card_btn(ui, "Copy URL").clicked() {
                                            ui.ctx().copy_text(tunnel_url);
                                        }
                                        if card_btn(ui, "Stop Share").clicked() {
                                            self.state.begin_action();
                                            self.worker
                                                .send(WorkerCommand::StopShare(card.name.clone()));
                                        }
                                    } else if is_prompting_tunnel {
                                        ui.label("First-time setup: download free Cloudflare Tunnel (~35 MB)?");
                                        if card_btn(ui, "Install & Share").clicked() {
                                            let http_port = self
                                                .state
                                                .preferences
                                                .services
                                                .iter()
                                                .find(|s| s.id == "apache")
                                                .map(|s| s.port)
                                                .unwrap_or(80);
                                            self.state.tunnel_prompt_project = None;
                                            self.state.tunnel_installing_project =
                                                Some(card.name.clone());
                                            self.state.tunnel_download_progress = None;
                                            self.state.begin_action();
                                            self.worker.send(
                                                WorkerCommand::InstallAndStartShare {
                                                    project: card.name.clone(),
                                                    domain: card.domain.clone(),
                                                    local_port: http_port,
                                                },
                                            );
                                        }
                                        if card_btn(ui, "Cancel").clicked() {
                                            self.state.tunnel_prompt_project = None;
                                        }
                                    }
                                });
                            }
                        });
                    });
                ui.add_space(6.0);
            }
        });
    }

    fn mark_vpn_guide_seen(&mut self) {
        if !self.state.preferences.general.vpn_guide_seen {
            self.state.preferences.general.vpn_guide_seen = true;
            self.state.draft_preferences.general.vpn_guide_seen = true;
            self.worker.send(WorkerCommand::SavePreferences(
                self.state.preferences.clone(),
            ));
        }
    }

    fn modal_vpn_guide(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.heading("VPN & Browser Proxy Guide");
        ui.add_space(4.0);
        ui.add(
            egui::Label::new(
                "Windows proxy settings change only when you apply the bypass below. Browser extensions may require their own bypass rules.",
            )
            .wrap(),
        );
        ui.add_space(8.0);
        let tld = self
            .state
            .preferences
            .general
            .hostname_pattern
            .rsplit('.')
            .next()
            .filter(|s| !s.contains('{'))
            .unwrap_or("test");
        ui.label(format!("Add localhost; 127.0.0.1; [::1]; *.{tld}; <local> to your current-user Windows ProxyOverride. Existing entries are preserved. This affects applications using Windows proxy settings."));
        if ui
            .button("Apply local proxy bypass to Windows settings")
            .clicked()
        {
            self.worker.send(WorkerCommand::ApplyProxyBypass);
        }
        ui.add_space(8.0);
        ui.strong("Using a browser proxy/VPN extension?");
        ui.add(
            egui::Label::new(
                "If you use ZeroOmega, SwitchyOmega, or a Chrome/Edge VPN extension, add *.test once to the extension's Bypass List and click Apply so local sites never route through the proxy.",
            )
            .wrap(),
        );
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            if ui.button("Copy *.test").clicked() {
                ctx.copy_text("*.test".to_string());
                self.state.vpn_guide_copied = true;
            }
            if self.state.vpn_guide_copied {
                ui.colored_label(TEAL_ON, "Copied!");
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Got it").clicked() {
                    self.mark_vpn_guide_seen();
                    self.state.modal = ActiveModal::None;
                }
            });
        });
    }

    fn modal_mcp_integration(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.heading("AI Agent (MCP) Integration");
        ui.label("Connect any MCP-compatible AI agent to Marshal over local stdio JSON-RPC 2.0 (`marshal mcp`).");
        ui.add_space(6.0);

        ui.horizontal_wrapped(|ui| {
            for preset in McpClientPreset::ALL {
                if ui
                    .selectable_value(&mut self.state.mcp_preset, preset, preset.label())
                    .changed()
                {
                    self.state.mcp_copied = false;
                    self.state.mcp_auto_connect_status = None;
                }
            }
        });
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new(self.state.mcp_preset.target_hint())
                .small()
                .color(egui::Color32::from_rgb(71, 85, 105)),
        );
        ui.add_space(6.0);

        let marshal_exe = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("marshal.exe")))
            .filter(|p| p.is_file())
            .unwrap_or_else(|| PathBuf::from("marshal.exe"));
        let exe_clean = display_clean_path(&marshal_exe);
        let root_clean = display_clean_path(&self.root);
        let snippet = format_mcp_snippet(self.state.mcp_preset, &exe_clean, &root_clean);

        ui.horizontal_wrapped(|ui| {
            if ui.button("Copy Config").clicked() {
                ctx.copy_text(snippet.clone());
                self.state.mcp_copied = true;
            }
            if self.state.mcp_copied {
                ui.colored_label(TEAL_ON, "Copied!");
            }
            match self.state.mcp_preset {
                McpClientPreset::Codex => {
                    if ui.button("Auto-Connect Codex Desktop").clicked() {
                        self.state.begin_action();
                        self.worker.send(WorkerCommand::McpAutoConnect {
                            target: McpAutoConnectTarget::Codex,
                            marshal_exe: exe_clean.clone(),
                            root_clean: root_clean.clone(),
                        });
                    }
                }
                McpClientPreset::CursorClaudeCline => {
                    if ui.button("Auto-Connect Cursor").clicked() {
                        self.state.begin_action();
                        self.worker.send(WorkerCommand::McpAutoConnect {
                            target: McpAutoConnectTarget::Cursor,
                            marshal_exe: exe_clean.clone(),
                            root_clean: root_clean.clone(),
                        });
                    }
                    if ui.button("Auto-Connect Claude Desktop").clicked() {
                        self.state.begin_action();
                        self.worker.send(WorkerCommand::McpAutoConnect {
                            target: McpAutoConnectTarget::ClaudeDesktop,
                            marshal_exe: exe_clean.clone(),
                            root_clean: root_clean.clone(),
                        });
                    }
                }
                McpClientPreset::OpenCode => {
                    if ui.button("Auto-Connect OpenCode").clicked() {
                        self.state.begin_action();
                        self.worker.send(WorkerCommand::McpAutoConnect {
                            target: McpAutoConnectTarget::OpenCode,
                            marshal_exe: exe_clean.clone(),
                            root_clean: root_clean.clone(),
                        });
                    }
                }
                McpClientPreset::VsCode | McpClientPreset::Generic => {}
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").clicked() {
                    self.state.modal = ActiveModal::None;
                }
            });
        });
        if let Some(status) = &self.state.mcp_auto_connect_status {
            ui.add_space(4.0);
            ui.add(egui::Label::new(egui::RichText::new(status).small().color(TEAL_ON)).wrap());
        }
        ui.add_space(6.0);

        let mut text_view = snippet;
        egui::ScrollArea::vertical()
            .id_salt("mcp_snippet_scroll")
            .auto_shrink([false, false])
            .max_height(175.0)
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut text_view)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .interactive(false),
                );
            });

        ui.add_space(8.0);
        ui.strong(
            "Available MCP Tools (10 tools; read-only + safe actions; secrets never exposed):",
        );
        egui::ScrollArea::vertical()
            .id_salt("mcp_tools_scroll")
            .auto_shrink([false, false])
            .max_height(130.0)
            .show(ui, |ui| {
                for (name, desc) in [
                    ("marshal_status", "Inspect running services and port status"),
                    (
                        "marshal_list_projects",
                        "List local projects, domains, and HTTPS state",
                    ),
                    ("marshal_read_logs", "Tail Marshal or service logs"),
                    (
                        "marshal_snapshot_create",
                        "Create a Time-Machine project snapshot",
                    ),
                    (
                        "marshal_reload_service",
                        "Reload a running service (e.g. apache, nginx)",
                    ),
                    (
                        "marshal_list_snapshots",
                        "List Time-Machine snapshots for a project",
                    ),
                    (
                        "marshal_read_php_errors",
                        "Tail wp-content/debug.log and PHP/Apache error logs",
                    ),
                    (
                        "marshal_toggle_wp_debug",
                        "Safely toggle WP_DEBUG & WP_DEBUG_LOG in wp-config.php",
                    ),
                    (
                        "marshal_db_schema",
                        "Inspect MySQL tables and columns (no row data or passwords)",
                    ),
                    (
                        "marshal_site_health",
                        "Check project directory, VHosts, hosts, TLS, PHP, and WordPress",
                    ),
                ] {
                    ui.label(format!("• {name} — {desc}"));
                }
            });
    }

    fn modal_laragon_import(&mut self, ui: &mut egui::Ui) {
        ui.heading("Import from Laragon");
        ui.colored_label(
            egui::Color32::from_rgb(180, 83, 9),
            "Keep both servers running on distinct loopback ports; stop application writers. Files and databases are reported separately.",
        );
        ui.add_space(6.0);

        ui.horizontal(|ui| {
            ui.label("Laragon Root:");
            ui.add(
                egui::TextEdit::singleline(&mut self.state.laragon_root_input).desired_width(280.0),
            );
            if ui.button("Scan").clicked() {
                self.state.laragon_import_report = None;
                self.worker
                    .send(WorkerCommand::InspectLaragon(PathBuf::from(
                        &self.state.laragon_root_input,
                    )));
            }
            if ui.button("C:\\laragon").clicked() {
                self.state.laragon_root_input = r"C:\laragon".to_string();
                self.worker
                    .send(WorkerCommand::InspectLaragon(PathBuf::from(r"C:\laragon")));
            }
        });
        ui.add_space(6.0);

        if let Some(report) = self.state.laragon_inspect.clone() {
            ui.strong(format!("Discovered Projects ({}):", report.projects.len()));
            egui::ScrollArea::vertical()
                .max_height(160.0)
                .show(ui, |ui| {
                    if report.projects.is_empty() {
                        ui.label("No projects found in www/.");
                    } else {
                        for proj in &report.projects {
                            let selected = self
                                .state
                                .laragon_selected
                                .entry(proj.name.clone())
                                .or_insert(true);
                            let mut label = proj.name.clone();
                            if proj.is_wordpress {
                                label.push_str("  [WordPress]");
                            }
                            if let Some(db) = &proj.db_name {
                                label.push_str(&format!("  [DB: {db}]"));
                            }
                            ui.checkbox(selected, label);
                        }
                    }
                });

            ui.add_space(6.0);
            ui.checkbox(
                &mut self.state.laragon_copy_runtimes,
                "Copy Apache, Nginx, MySQL, PHP & Mailpit into Marshal (so you can safely uninstall Laragon later)",
            );
            ui.checkbox(
                &mut self.state.laragon_overwrite,
                "Overwrite existing projects in Marshal www/",
            );
            ui.label("Database migration: same schema name on two separate servers");
            for (title, port, user, password, datadir, bin) in [
                (
                    "Laragon source",
                    &mut self.state.laragon_source_port,
                    &mut self.state.laragon_source_user,
                    &mut self.state.laragon_source_password,
                    &mut self.state.laragon_source_datadir,
                    &mut self.state.laragon_source_bin,
                ),
                (
                    "Marshal destination",
                    &mut self.state.laragon_destination_port,
                    &mut self.state.laragon_destination_user,
                    &mut self.state.laragon_destination_password,
                    &mut self.state.laragon_destination_datadir,
                    &mut self.state.laragon_destination_bin,
                ),
            ] {
                ui.strong(title);
                ui.horizontal(|ui| {
                    ui.label("Port");
                    ui.text_edit_singleline(port);
                    ui.label("User");
                    ui.text_edit_singleline(user);
                });
                ui.horizontal(|ui| {
                    ui.label("Password");
                    ui.add(egui::TextEdit::singleline(password).password(true));
                });
                ui.horizontal(|ui| {
                    ui.label("Expected data directory");
                    ui.text_edit_singleline(datadir);
                });
                ui.horizontal(|ui| {
                    ui.label("Client bin directory");
                    ui.text_edit_singleline(bin);
                });
            }
            ui.checkbox(
                &mut self.state.laragon_db_overwrite,
                "Replace existing destination databases (verified safety backups retained)",
            );
            ui.add_space(8.0);

            let selected_projects: Vec<String> = self
                .state
                .laragon_selected
                .iter()
                .filter_map(|(k, &v)| v.then_some(k.clone()))
                .collect();
            if ui
                .add_enabled(
                    !selected_projects.is_empty(),
                    egui::Button::new("Import Selected"),
                )
                .clicked()
            {
                self.state.laragon_import_report = None;
                self.state.begin_action();
                self.worker.send(WorkerCommand::ImportFromLaragon {
                    laragon_root: report.laragon_root,
                    selected_projects,
                    overwrite_existing: self.state.laragon_overwrite,
                    copy_runtimes: self.state.laragon_copy_runtimes,
                    source: marshal_services::MigrationEndpoint {
                        port: self.state.laragon_source_port.parse().unwrap_or(0),
                        user: self.state.laragon_source_user.clone(),
                        password: self.state.laragon_source_password.clone(),
                        expected_datadir: PathBuf::from(&self.state.laragon_source_datadir),
                        mysql_exe: PathBuf::from(&self.state.laragon_source_bin).join("mysql.exe"),
                        mysqldump_exe: PathBuf::from(&self.state.laragon_source_bin)
                            .join("mysqldump.exe"),
                    },
                    destination: marshal_services::MigrationEndpoint {
                        port: self.state.laragon_destination_port.parse().unwrap_or(0),
                        user: self.state.laragon_destination_user.clone(),
                        password: self.state.laragon_destination_password.clone(),
                        expected_datadir: PathBuf::from(&self.state.laragon_destination_datadir),
                        mysql_exe: PathBuf::from(&self.state.laragon_destination_bin)
                            .join("mysql.exe"),
                        mysqldump_exe: PathBuf::from(&self.state.laragon_destination_bin)
                            .join("mysqldump.exe"),
                    },
                    overwrite_database: self.state.laragon_db_overwrite,
                });
            }
        } else {
            ui.label("Enter your Laragon folder path and click Scan.");
        }

        if let Some(done) = &self.state.laragon_import_report {
            ui.separator();
            ui.colored_label(
                TEAL_ON,
                format!(
                    "Imported {} project(s), {} database(s), {} runtime(s).",
                    done.imported_projects.len(),
                    done.imported_dbs.len(),
                    done.copied_runtimes.len()
                ),
            );
            for note in &done.db_notes {
                ui.label(note);
            }
        }
    }

    fn modal_setup_wizard(&mut self, ui: &mut egui::Ui) {
        ui.heading("Welcome to Marshal");
        ui.label(format!(
            "Portable Root: {} (self-contained bin/ and www/)",
            display_clean_path(&self.root)
        ));
        ui.separator();

        // Option A: Standalone Setup
        ui.strong("Option A (Recommended) — 100% Standalone Setup");
        ui.label(
            "Install Apache, MySQL, Mailpit, and PHP directly into Marshal's own bin/ folder.",
        );
        ui.horizontal(|ui| {
            if ui.button("Install Default Stack").clicked() {
                self.state.begin_action();
                self.worker.send(WorkerCommand::InstallDefaultStack);
            }
            if ui.button("Open Stack Catalog...").clicked() {
                self.state.modal = ActiveModal::Runtimes;
                self.worker.send(WorkerCommand::RuntimesList);
                self.worker.send(WorkerCommand::CatalogList);
            }
        });

        // Option B: Copy & Leave Legacy Stack Behind
        let stacks = self.state.legacy_stacks.clone();
        if !stacks.is_empty() || !self.state.wizard_custom_src.is_empty() {
            ui.separator();
            ui.strong("Option B (Optional) — Copy & Leave Laragon/XAMPP Behind");
            ui.label(
                "Copies your projects (and optionally binaries) into Marshal's own root so you can safely uninstall the old tool afterward.",
            );
            ui.checkbox(
                &mut self.state.wizard_copy_bins,
                "Also copy binaries (bin/) into Marshal",
            );
            for stack in stacks {
                ui.horizontal(|ui| {
                    ui.label(format!(
                        "{} — {} project(s)",
                        stack.label, stack.project_count
                    ));
                    if ui.button("Copy into Marshal").clicked() {
                        self.state.begin_action();
                        self.worker.send(WorkerCommand::MigrateLegacyStack {
                            src_root: stack.root,
                            copy_bins: self.state.wizard_copy_bins,
                        });
                    }
                });
            }
        }
        ui.horizontal(|ui| {
            ui.label("Custom legacy folder to copy:");
            ui.text_edit_singleline(&mut self.state.wizard_custom_src);
            if ui.button("Copy Folder").clicked() {
                let p = PathBuf::from(self.state.wizard_custom_src.trim());
                if !self.state.wizard_custom_src.trim().is_empty() {
                    self.state.begin_action();
                    self.worker.send(WorkerCommand::MigrateLegacyStack {
                        src_root: p,
                        copy_bins: self.state.wizard_copy_bins,
                    });
                }
            }
        });

        ui.separator();
        ui.strong("System Integration (1-Click UAC)");
        ui.horizontal(|ui| {
            if ui.button("Trust Local CA & Sync Hosts (Admin)").clicked() {
                self.state.begin_action();
                self.worker
                    .send(WorkerCommand::RunSystemIntegrationElevated);
            }
        });

        if let Some(status) = &self.state.wizard_status {
            ui.add_space(4.0);
            ui.colored_label(TEAL_ON, status);
        }

        ui.separator();
        ui.horizontal(|ui| {
            if ui.button("Finish Setup").clicked() {
                let mut updated = self.state.preferences.clone();
                updated.general.onboarding_completed = true;
                self.state.preferences = updated.clone();
                self.state.modal = ActiveModal::None;
                self.worker.send(WorkerCommand::SavePreferences(updated));
            }
            if ui.button("Skip").clicked() {
                let mut updated = self.state.preferences.clone();
                updated.general.onboarding_completed = true;
                self.state.preferences = updated.clone();
                self.state.modal = ActiveModal::None;
                self.worker.send(WorkerCommand::SavePreferences(updated));
            }
        });
    }

    fn modal_snapshots(&mut self, ui: &mut egui::Ui, project: &str) {
        ui.checkbox(
            &mut self.state.snapshot_files_only,
            "Files only (exclude database)",
        );
        ui.label("Pause application writers before full snapshots and restores. Legacy SQL without a digest cannot be restored automatically.");
        ui.horizontal(|ui| {
            ui.label("Label (optional):");
            ui.text_edit_singleline(&mut self.state.snapshot_label_input);
            if ui.button("+ Take Snapshot").clicked() {
                let lbl = self.state.snapshot_label_input.trim().to_string();
                let label = if lbl.is_empty() { None } else { Some(lbl) };
                self.state.begin_action();
                self.worker.send(WorkerCommand::SnapshotCreate {
                    files_only: self.state.snapshot_files_only,
                    project: project.to_string(),
                    label,
                });
            }
            if ui.button("Refresh").clicked() {
                self.worker
                    .send(WorkerCommand::SnapshotList(project.to_string()));
            }
        });
        ui.separator();

        let items = self.state.snapshots_list.clone();
        if items.is_empty() {
            ui.label("No snapshots yet for this project.");
            return;
        }
        egui::ScrollArea::vertical()
            .max_height(320.0)
            .show(ui, |ui| {
                for snap in items {
                    let size_kb = (snap.files_size_bytes / 1024).max(1);
                    let lbl = if snap.label.is_empty() {
                        String::new()
                    } else {
                        format!(" — {}", snap.label)
                    };
                    egui::Frame::new()
                        .fill(egui::Color32::from_rgb(248, 250, 252))
                        .stroke(egui::Stroke::new(1.0_f32, BORDER_GRAY))
                        .corner_radius(egui::CornerRadius::same(8))
                        .inner_margin(egui::Margin::same(8))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.strong(&snap.id);
                                ui.label(format!("{size_kb} KB{lbl}"));
                                if snap.has_database {
                                    ui.colored_label(TEAL_ON, "[DB]");
                                }
                            });
                            ui.horizontal(|ui| {
                                let confirming = self.state.snapshot_confirm_restore.as_deref()
                                    == Some(snap.id.as_str());
                                if confirming {
                                    if ui.small_button("Confirm Restore").clicked() {
                                        self.state.begin_action();
                                        self.worker.send(WorkerCommand::SnapshotRestore {
                                            project: project.to_string(),
                                            snapshot_id: snap.id.clone(),
                                        });
                                    }
                                    if ui.small_button("Cancel").clicked() {
                                        self.state.snapshot_confirm_restore = None;
                                    }
                                } else if ui.small_button("Restore").clicked() {
                                    self.state.snapshot_confirm_restore = Some(snap.id.clone());
                                }
                                if ui.small_button("Delete").clicked() {
                                    self.state.begin_action();
                                    self.worker.send(WorkerCommand::SnapshotDelete {
                                        project: project.to_string(),
                                        snapshot_id: snap.id.clone(),
                                    });
                                }
                            });
                        });
                    ui.add_space(4.0);
                }
            });
    }
}

impl eframe::App for MarshalDesktopApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.apply_light_theme(ctx);
        self.drain_worker();
        self.handle_tray(ctx);
        self.update_title(ctx);
        self.track_window_size(ctx);

        if self.last_poll.elapsed() >= STATUS_POLL_INTERVAL {
            self.last_poll = Instant::now();
            self.worker.send(WorkerCommand::RefreshStatus);
        }
        ctx.request_repaint_after(STATUS_POLL_INTERVAL);

        egui::TopBottomPanel::top("header_strip")
            .frame(
                egui::Frame::new()
                    .fill(egui::Color32::WHITE)
                    .inner_margin(egui::Margin::symmetric(12, 8)),
            )
            .show(ctx, |ui| {
                self.render_header(ui, ctx);
                let mut clear_banner = false;
                if let Some(banner) = &self.state.banner {
                    let color = match banner.kind {
                        BannerKind::Info => TEAL_ON,
                        BannerKind::Error => egui::Color32::from_rgb(196, 43, 28),
                    };
                    ui.horizontal(|ui| {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::TOP), |ui| {
                            let close_clicked = ui
                                .scope(|ui| {
                                    ui.visuals_mut().widgets.hovered.weak_bg_fill = SELECT_BG;
                                    ui.visuals_mut().widgets.hovered.bg_fill = SELECT_BG;
                                    ui.visuals_mut().widgets.hovered.bg_stroke = egui::Stroke::NONE;
                                    ui.visuals_mut().widgets.hovered.corner_radius =
                                        egui::CornerRadius::same(4);
                                    ui.add(egui::Button::new("×").frame(false))
                                        .on_hover_text("Dismiss")
                                        .clicked()
                                })
                                .inner;
                            if close_clicked {
                                clear_banner = true;
                            }
                            ui.with_layout(egui::Layout::left_to_right(egui::Align::TOP), |ui| {
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(&banner.text).color(color),
                                    )
                                    .wrap(),
                                );
                            });
                        });
                    });
                }
                if clear_banner {
                    self.state.banner = None;
                }
            });

        egui::TopBottomPanel::bottom("action_bar")
            .frame(
                egui::Frame::new()
                    .fill(egui::Color32::from_rgb(248, 250, 252))
                    .inner_margin(egui::Margin::symmetric(12, 10)),
            )
            .show(ctx, |ui| {
                self.render_bottom_bar(ui);
            });

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(egui::Color32::WHITE)
                    .inner_margin(egui::Margin::symmetric(16, 12)),
            )
            .show(ctx, |ui| {
                let area = ui.allocate_response(ui.available_size(), egui::Sense::click());
                let mut child_ui = ui.new_child(egui::UiBuilder::new().max_rect(area.rect));
                match self.state.active_tab {
                    DashboardTab::Services => self.render_service_list(&mut child_ui),
                    DashboardTab::Projects => self.render_projects_view(&mut child_ui),
                }
                area.context_menu(|ui| {
                    self.render_unified_menu(ui, ctx);
                });
            });

        self.render_modals(ctx);
    }
}

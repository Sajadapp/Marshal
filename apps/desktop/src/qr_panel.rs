//! Mobile preview modal state and layout. Platform operations stay on the worker.
use crate::qr::{CardScene, CardSpec, Theme, CARD_HEIGHT, CARD_WIDTH};
use crate::worker::{DesktopWorker, WorkerCommand};
use eframe::egui;
use std::path::Path;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Source {
    #[default]
    Lan,
    Share,
    Custom,
}
#[derive(Debug, Default)]
pub struct QrPanel {
    pub project: String,
    pub domain: String,
    pub source: Source,
    pub title: String,
    pub label: String,
    pub custom_url: String,
    pub theme: Theme,
    pub status: String,
    pub exporting: bool,
    pub sharing: bool,
    cache: Option<(String, String, String, Theme, CardScene)>,
}
impl QrPanel {
    pub fn open(&mut self, project: &str, domain: &str) {
        *self = Self {
            project: project.into(),
            domain: if domain.trim().is_empty() {
                format!("{}.test", project.to_ascii_lowercase())
            } else {
                domain.into()
            },
            title: project.into(),
            label: if domain.trim().is_empty() {
                format!("{}.test", project.to_ascii_lowercase())
            } else {
                domain.into()
            },
            custom_url: "https://example.com".into(),
            ..Default::default()
        };
    }
}
pub fn show(
    ui: &mut egui::Ui,
    panel: &mut QrPanel,
    lan_url: Option<&str>,
    share_url: Option<&str>,
    worker: &DesktopWorker,
    root: &Path,
    port: u16,
) {
    ui.horizontal_top(|ui| {
        let available = ui.available_width();
        let preview_width = (available * 0.38).min(220.0);
        let controls_width = (available - preview_width - ui.spacing().item_spacing.x).max(1.0);
        ui.allocate_ui_with_layout(
            egui::vec2(controls_width, 0.0),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ui.set_max_width(controls_width);
                ui.strong(&panel.project);
                let previous = panel.source;
                ui.horizontal_wrapped(|ui| {
                    ui.selectable_value(&mut panel.source, Source::Lan, "Wi-Fi (Same Router)");
                    ui.selectable_value(
                        &mut panel.source,
                        Source::Share,
                        "Public Share (Mobile Data)",
                    );
                    ui.selectable_value(&mut panel.source, Source::Custom, "Custom URL");
                });
                if previous != panel.source {
                    panel.label = match panel.source {
                        Source::Lan => panel.domain.clone(),
                        Source::Share => share_url
                            .unwrap_or(&panel.domain)
                            .trim_start_matches("https://")
                            .into(),
                        Source::Custom => panel
                            .custom_url
                            .trim_start_matches("https://")
                            .trim_start_matches("http://")
                            .into(),
                    };
                    panel.status.clear();
                }
                match panel.source {
                    Source::Lan => {
                        ui.small("Works ONLY on the same Wi-Fi network (not mobile data).");
                        if lan_url.is_none() && ui.button("Start LAN Preview").clicked() {
                            worker.send(WorkerCommand::StartLan {
                                project: panel.project.clone(),
                                domain: panel.domain.clone(),
                                local_port: port,
                            });
                            panel.status = "Starting LAN preview...".into();
                        }
                    }
                    Source::Share => {
                        if share_url.is_some() {
                            ui.small("Works on mobile data & anywhere in the world.");
                        } else {
                            ui.small(
                                "Public Share (Mobile Data / Internet) requires an active tunnel.",
                            );
                            if ui
                                .add_enabled(
                                    !panel.sharing,
                                    egui::Button::new(
                                        egui::RichText::new("Start Public Share Now").strong(),
                                    ),
                                )
                                .clicked()
                            {
                                panel.sharing = true;
                                panel.status = "Starting Public Share...".into();
                                worker.send(WorkerCommand::StartShare {
                                    project: panel.project.clone(),
                                    domain: panel.domain.clone(),
                                    local_port: port,
                                });
                            }
                        }
                    }
                    Source::Custom => {
                        ui.add(
                            egui::TextEdit::singleline(&mut panel.custom_url)
                                .hint_text("https://your-domain.com")
                                .desired_width(f32::INFINITY),
                        );
                    }
                }
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    for theme in Theme::ALL {
                        ui.selectable_value(&mut panel.theme, theme, theme.label());
                    }
                });
                ui.label("Site Title");
                ui.add(
                    egui::TextEdit::singleline(&mut panel.title)
                        .char_limit(80)
                        .desired_width(f32::INFINITY),
                );
                ui.label("Domain");
                ui.add(
                    egui::TextEdit::singleline(&mut panel.label)
                        .char_limit(100)
                        .desired_width(f32::INFINITY),
                );
                let url = match panel.source {
                    Source::Lan => lan_url.unwrap_or(""),
                    Source::Share => share_url.unwrap_or(""),
                    Source::Custom => panel.custom_url.as_str(),
                }
                .to_string();
                ui.add(egui::Label::new(egui::RichText::new(&url).monospace().small()).wrap());
                let key = (
                    url.clone(),
                    panel.title.clone(),
                    panel.label.clone(),
                    panel.theme,
                );
                let spec = CardSpec {
                    url: url.clone(),
                    title: panel.title.clone(),
                    label: panel.label.clone(),
                    theme: panel.theme,
                };
                if panel.cache.as_ref().is_none_or(|(u, t, l, theme, _)| {
                    (u, t, l, *theme) != (&key.0, &key.1, &key.2, key.3)
                }) {
                    match CardScene::new(&spec) {
                        Ok(scene) => panel.cache = Some((key.0, key.1, key.2, key.3, scene)),
                        Err(error) => {
                            panel.cache = None;
                            if !url.is_empty() {
                                ui.colored_label(egui::Color32::from_rgb(169, 58, 42), error);
                            }
                        }
                    }
                }
                ui.add_enabled_ui(panel.cache.is_some(), |ui| {
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("Copy URL").clicked() {
                            ui.ctx().copy_text(url.clone());
                            panel.status = "URL copied.".into();
                        }
                        for (caption, png) in [("Save SVG", false), ("Save PNG", true)] {
                            if ui
                                .add_enabled(!panel.exporting, egui::Button::new(caption))
                                .clicked()
                            {
                                panel.exporting = true;
                                panel.status = "Exporting card...".into();
                                worker.send(WorkerCommand::ExportQr {
                                    spec: spec.clone(),
                                    png,
                                });
                            }
                        }
                    });
                });
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Open Folder").clicked() {
                        worker.send(WorkerCommand::OpenExplorer(root.join("exports/qr")));
                    }
                    if lan_url.is_some() && ui.button("Stop LAN Preview").clicked() {
                        worker.send(WorkerCommand::StopLan(panel.project.clone()));
                        panel.status = "Stopping LAN preview...".into();
                    }
                });
                if !panel.status.is_empty() {
                    ui.label(&panel.status);
                }
            },
        );
        ui.allocate_ui_with_layout(
            egui::vec2(preview_width, 0.0),
            egui::Layout::top_down(egui::Align::Center),
            |ui| {
                if let Some((_, _, _, _, scene)) = &panel.cache {
                    let width = ui
                        .available_width()
                        .min(220.0)
                        .min(275.0 * CARD_WIDTH / CARD_HEIGHT);
                    let (rect, _) = ui.allocate_exact_size(
                        egui::vec2(width, width * CARD_HEIGHT / CARD_WIDTH),
                        egui::Sense::hover(),
                    );
                    scene.paint(&ui.painter_at(rect), rect.min, width / CARD_WIDTH);
                } else {
                    ui.small("Choose an active URL to preview the QR card.");
                }
                ui.small("PNG: 900 x 1120. SVG: full vector.");
            },
        );
    });
}

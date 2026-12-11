//! Non-blocking background worker thread bridging the UI to `marshal-services`,
//! `marshal-platform`, and `marshal-core` preferences.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;

use marshal_commands::{dispatch, new_correlation_id, new_idempotency_key};
use marshal_core::{
    display_clean_path, DataProtector, EngineCommand, EnvironmentBuilder, IpcEndpoint, IpcRequest,
    IpcResponse, MarshalError, Preferences, ServiceState, StartupRegistry, SCHEMA_VERSION,
};
use marshal_packages::{
    bootstrap_service, detect_legacy_stacks, install_catalog_entry, install_wordpress,
    migrate_legacy_folder, prepare_catalog_install, read_php_ini_state, toggle_php_extension,
    update_php_ini_settings, BinScanner, LaragonImportRequest, LaragonScanner, PhpQuickSettings,
    ScanResult, StackCatalog, WordpressInstallRequest, WORDPRESS_LATEST_URL,
};
use marshal_platform::{
    diagnose_port_conflict, ensure_local_proxy_bypass, find_cloudflared_exe, flush_dns_cache,
    hosts_contains_domain, is_root_ca_trusted, is_system_proxy_or_pac_active, launch_heidisql,
    launch_notepad_pp, launch_terminal, open_explorer, open_file_in_editor, open_in_code_editor,
    open_url, resolve_system_helper_exe,
    run_elevated_system_helper_checked as run_elevated_system_helper, run_netstat, TunnelManager,
    WindowsDataProtector, WindowsEnvironmentBuilder, WindowsNamedPipe, WindowsPathPolicy,
    WindowsPortInspector, WindowsStartupRegistry, WindowsSupervisor,
};
use marshal_services::Engine;
use marshal_sites::project::{clone_project, delete_project};
use marshal_sites::{inspect_project_cards, ProjectPins, TlsManager};

use crate::mcp_config::{auto_connect_client, McpAutoConnectTarget};
use crate::state::{PortConflictBanner, WorkerActionTag, WorkerMessage};

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub enum WorkerCommand {
    RefreshAll,
    RefreshStatus,
    ApplyProxyBypass,
    StartService(String),
    StopService(String),
    RestartService(String),
    StartAll(Vec<String>),
    StopAll(Vec<String>),
    SitesList,
    SitesSync,
    TlsInit,
    TlsStatus,
    TlsTrustDryRun,
    LoadTemplates,
    CreateProject {
        template: String,
        name: String,
        https: bool,
        db: Option<String>,
    },
    CreateWordpress {
        name: String,
        https: bool,
        mysql_dir: Option<PathBuf>,
        mysql_port: u16,
    },
    RuntimesList,
    DbList,
    DbInit {
        engine: String,
        instance: String,
    },
    DbBackup(String),
    DbBackups,
    DbRestore {
        instance: String,
        backup_id: String,
        confirm: bool,
    },
    PortCheck(u16),
    SavePreferences(Preferences),
    OpenUrl(String),
    OpenExplorer(PathBuf),
    OpenFile {
        path: PathBuf,
        default_content: String,
    },
    LaunchTerminal(PathBuf),
    OpenNotepadPp,
    OpenHeidiSql,
    LoadIsolatedPath(PathBuf),
    RunNetstat,
    CloneProject {
        source: String,
        target: String,
    },
    DeleteProject {
        name: String,
        confirm: bool,
    },
    ScanBinaries(Option<PathBuf>),
    SwitchActiveVersion {
        kind: String,
        version: String,
        preferences: Preferences,
    },
    OpenExistingFile(PathBuf),
    ListVhosts,
    PhpIniRead(PathBuf),
    PhpIniSaveSettings {
        php_dir: PathBuf,
        settings: PhpQuickSettings,
    },
    PhpToggleExtension {
        php_dir: PathBuf,
        ext_name: String,
        enable: bool,
    },
    MysqlCreateDb {
        mysql_dir: Option<PathBuf>,
        port: u16,
        db_name: String,
    },
    MysqlChangeRootPassword {
        mysql_dir: Option<PathBuf>,
        port: u16,
        new_password: String,
    },
    MysqlGetRootPassword,
    MysqlBackupAll {
        mysql_dir: Option<PathBuf>,
        port: u16,
    },
    CatalogList,
    CatalogInstall(String),
    InstallDefaultStack,
    ApplyHostsElevated,
    TrustRootCaElevated,
    LoadProjectCards,
    PinProjectPhp {
        project: String,
        php_version: String,
    },
    OpenCodeEditor(PathBuf),
    DetectLegacyStacks,
    MigrateLegacyStack {
        src_root: PathBuf,
        copy_bins: bool,
    },
    RunSystemIntegrationElevated,
    ResolvePortConflict {
        service_id: String,
        new_port: u16,
    },
    SnapshotList(String),
    SnapshotCreate {
        project: String,
        label: Option<String>,
        files_only: bool,
    },
    SnapshotRestore {
        project: String,
        snapshot_id: String,
    },
    SnapshotDelete {
        project: String,
        snapshot_id: String,
    },
    MysqlListDbs {
        mysql_dir: Option<PathBuf>,
        port: u16,
    },
    StartShare {
        project: String,
        domain: String,
        local_port: u16,
    },
    InstallAndStartShare {
        project: String,
        domain: String,
        local_port: u16,
    },
    StopShare(String),
    StartLan {
        project: String,
        domain: String,
        local_port: u16,
    },
    StopLan(String),
    ExportQr {
        spec: crate::qr::CardSpec,
        png: bool,
    },
    InspectLaragon(PathBuf),
    ImportFromLaragon {
        laragon_root: PathBuf,
        selected_projects: Vec<String>,
        overwrite_existing: bool,
        copy_runtimes: bool,
        source: marshal_services::MigrationEndpoint,
        destination: marshal_services::MigrationEndpoint,
        overwrite_database: bool,
    },
    McpAutoConnect {
        target: McpAutoConnectTarget,
        marshal_exe: String,
        root_clean: String,
    },
    Shutdown,
}

pub struct DesktopWorker {
    tx: Sender<WorkerCommand>,
    rx: Receiver<WorkerMessage>,
    handle: Option<thread::JoinHandle<()>>,
}

impl DesktopWorker {
    pub fn spawn(root: PathBuf, notify: Arc<dyn Fn() + Send + Sync>) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel::<WorkerCommand>();
        let (msg_tx, msg_rx) = mpsc::channel::<WorkerMessage>();

        let handle = thread::spawn(move || {
            let (engine, pipe) = match open_backend(&root) {
                Ok(backend) => backend,
                Err(error) => {
                    let _ = msg_tx.send(WorkerMessage::Error {
                        tag: WorkerActionTag::Status,
                        code: error.code().into(),
                        message: error.to_string(),
                    });
                    notify();
                    return;
                }
            };
            let engine_arc = Arc::new(Mutex::new(engine));
            let ipc_stop = Arc::new(AtomicBool::new(false));
            let ipc_handle = if pipe.0.is_none() {
                let ipc_root = root.clone();
                let ipc_stop_thread = Arc::clone(&ipc_stop);
                let ipc_engine = Arc::clone(&engine_arc);
                let ipc_notify = Arc::clone(&notify);
                let ipc_messages = msg_tx.clone();
                Some(thread::spawn(move || {
                    let handler = Arc::new(move |request: &IpcRequest| -> IpcResponse {
                        if matches!(&request.command, EngineCommand::Shutdown { .. }) {
                            return IpcResponse::Err {
                                code: "E_FORBIDDEN".into(),
                                message:
                                    "Cannot shut down desktop-hosted IPC from an external client"
                                        .into(),
                                retryable: false,
                                correlation_id: request.command.correlation_id().into(),
                            };
                        }
                        let mut guard = match ipc_engine.lock() {
                            Ok(guard) => guard,
                            Err(_) => {
                                return IpcResponse::Err {
                                    code: "E_ENGINE_LOCK".into(),
                                    message: "engine lock poisoned".into(),
                                    retryable: false,
                                    correlation_id: request.command.correlation_id().into(),
                                }
                            }
                        };
                        let response = match guard.as_mut() {
                            Some(engine) => marshal_services::handle_request(engine, request),
                            None => IpcResponse::Err {
                                code: "E_ENGINE_OWNED".into(),
                                message: "this desktop is a remote client".into(),
                                retryable: false,
                                correlation_id: request.command.correlation_id().into(),
                            },
                        };
                        ipc_notify();
                        response
                    });
                    if let Err(error) =
                        WindowsNamedPipe::new().serve(&ipc_root, ipc_stop_thread, handler)
                    {
                        let _ = ipc_messages.send(WorkerMessage::Error {
                            tag: WorkerActionTag::Status,
                            code: error.code().into(),
                            message: error.to_string(),
                        });
                    }
                }))
            } else {
                None
            };
            let mut tunnels = TunnelManager::new();
            let mut lan_previews = marshal_platform::LanPreviewManager::new();
            while let Ok(cmd) = cmd_rx.recv() {
                if matches!(cmd, WorkerCommand::Shutdown) {
                    tunnels.stop_all();
                    lan_previews.stop_all();
                    // Closing a client must not shut down a separately owned daemon.
                    if let Ok(mut guard) = engine_arc.lock() {
                        if let Some(local) = guard.as_mut() {
                            if let Err(error) = local.apply(EngineCommand::Shutdown {
                                correlation_id: new_correlation_id(),
                            }) {
                                eprintln!("Desktop shutdown could not complete graceful/persisted cleanup: {error}; owned Job drop remains the forced safety fallback");
                                let _ = msg_tx.send(WorkerMessage::Error {
                                    tag: WorkerActionTag::ServiceOp,
                                    code: error.code().into(),
                                    message: error.to_string(),
                                });
                            }
                        }
                    }
                    break;
                }
                let mut engine = engine_arc.lock().unwrap_or_else(|e| e.into_inner());
                match cmd {
                    WorkerCommand::McpAutoConnect {
                        target,
                        marshal_exe,
                        root_clean,
                    } => {
                        let msg = match auto_connect_client(target, &marshal_exe, &root_clean) {
                            Ok((path, backup_created)) => {
                                let bak_note = if backup_created {
                                    " (backup saved)"
                                } else {
                                    ""
                                };
                                WorkerMessage::Outcome {
                                    tag: WorkerActionTag::McpAutoConnect,
                                    message: format!(
                                        "Connected! Updated {}{bak_note}. Restart {} once to activate.",
                                        display_clean_path(&path),
                                        target.display_name()
                                    ),
                                    services: Vec::new(),
                                    events: Vec::new(),
                                    data: serde_json::Value::Null,
                                }
                            }
                            Err(err) => WorkerMessage::Error {
                                tag: WorkerActionTag::McpAutoConnect,
                                code: "E_MCP_CONFIG".into(),
                                message: err,
                            },
                        };
                        let _ = msg_tx.send(msg);
                        notify();
                    }
                    WorkerCommand::Shutdown => {
                        tunnels.stop_all();
                        lan_previews.stop_all();
                        break;
                    }
                    WorkerCommand::StartLan {
                        project,
                        domain,
                        local_port,
                    } => {
                        let ip = marshal_platform::local_ipv4();
                        let message = match lan_previews.start(&project, &domain, local_port, &ip) {
                            Ok(url) => WorkerMessage::Outcome {
                                tag: WorkerActionTag::LanPreview,
                                message: format!("LAN preview for {project}: {url}"),
                                services: Vec::new(),
                                events: Vec::new(),
                                data: serde_json::json!(lan_previews.active_urls()),
                            },
                            Err(message) => WorkerMessage::Error {
                                tag: WorkerActionTag::LanPreview,
                                code: "E_LAN_PREVIEW".into(),
                                message,
                            },
                        };
                        let _ = msg_tx.send(message);
                        notify();
                    }
                    WorkerCommand::StopLan(project) => {
                        lan_previews.stop(&project);
                        let _ = msg_tx.send(WorkerMessage::Outcome {
                            tag: WorkerActionTag::LanPreview,
                            message: format!("Stopped LAN preview for {project}"),
                            services: Vec::new(),
                            events: Vec::new(),
                            data: serde_json::json!(lan_previews.active_urls()),
                        });
                        notify();
                    }
                    WorkerCommand::ExportQr { spec, png } => {
                        let result = (|| -> Result<PathBuf, String> {
                            let folder = root.join("exports/qr");
                            std::fs::create_dir_all(&folder)
                                .map_err(|e| format!("Cannot create QR export folder: {e}"))?;
                            let actual = folder
                                .canonicalize()
                                .map_err(|e| format!("Cannot resolve export folder: {e}"))?;
                            let base = root
                                .canonicalize()
                                .map_err(|e| format!("Cannot resolve Marshal root: {e}"))?;
                            if !actual.starts_with(base) {
                                return Err("QR export folder resolves outside Marshal root. Remove the folder link and retry.".into());
                            }
                            let bytes = if png {
                                crate::qr::render_branded_qr_png(&spec)?
                            } else {
                                crate::qr::render_branded_qr_svg(&spec)?.into_bytes()
                            };
                            let output = folder.join(format!(
                                "{}.{}",
                                crate::qr::export_name(&spec.title),
                                if png { "png" } else { "svg" }
                            ));
                            if output.exists() {
                                let actual_output = output
                                    .canonicalize()
                                    .map_err(|e| format!("Cannot resolve previous export: {e}"))?;
                                if !actual_output.starts_with(&actual) {
                                    return Err("QR export target resolves outside export folder. Remove the file link and retry.".into());
                                }
                            }
                            std::fs::write(&output, bytes).map_err(|e| {
                                format!("Cannot save QR card {}: {e}", output.display())
                            })?;
                            Ok(output)
                        })();
                        let message = match result {
                            Ok(path) => WorkerMessage::Outcome {
                                tag: WorkerActionTag::QrExport,
                                message: "QR card exported".into(),
                                services: Vec::new(),
                                events: Vec::new(),
                                data: serde_json::json!(display_clean_path(&path)),
                            },
                            Err(message) => WorkerMessage::Error {
                                tag: WorkerActionTag::QrExport,
                                code: "E_QR_EXPORT".into(),
                                message,
                            },
                        };
                        let _ = msg_tx.send(message);
                        notify();
                    }
                    WorkerCommand::StartShare {
                        project,
                        domain,
                        local_port,
                    } => {
                        let prefs = Preferences::load_for_root(&root)
                            .unwrap_or_else(|_| Preferences::defaults_for_root(&root));
                        let bin_dir = prefs.resolved_bin_dir(&root);
                        let log_path = root
                            .join("logs")
                            .join("tunnel")
                            .join(format!("{project}.log"));
                        let cf_exe = find_cloudflared_exe(&root, Some(&bin_dir));
                        let msg = match tunnels.start(
                            &project,
                            cf_exe.as_deref(),
                            local_port,
                            &domain,
                            Some(&log_path),
                        ) {
                            Ok(url) => WorkerMessage::Outcome {
                                tag: WorkerActionTag::TunnelStart,
                                message: format!("Shared {project} at {url}"),
                                services: Vec::new(),
                                events: Vec::new(),
                                data: serde_json::json!(tunnels.active_urls()),
                            },
                            Err(err) => WorkerMessage::Error {
                                tag: WorkerActionTag::TunnelStart,
                                code: "E_TUNNEL_FAILED".into(),
                                message: err,
                            },
                        };
                        let _ = msg_tx.send(msg);
                        notify();
                    }

                    WorkerCommand::InstallAndStartShare {
                        project,
                        domain,
                        local_port,
                    } => {
                        let prefs = Preferences::load_for_root(&root)
                            .unwrap_or_else(|_| Preferences::defaults_for_root(&root));
                        let bin_dir = prefs.resolved_bin_dir(&root);
                        let msg = match StackCatalog::load_for_root(&root, None) {
                            Err(err) => WorkerMessage::Error {
                                tag: WorkerActionTag::TunnelStart,
                                code: err.code().to_string(),
                                message: err.to_string(),
                            },
                            Ok(catalog) => match catalog.get("cloudflared").cloned() {
                                None => WorkerMessage::Error {
                                    tag: WorkerActionTag::TunnelStart,
                                    code: "E_PACKAGE_NOT_FOUND".into(),
                                    message: "Cloudflare Tunnel entry missing from catalog.".into(),
                                },
                                Some(entry) => {
                                    match install_catalog_entry(&root, &bin_dir, &entry, &mut |p| {
                                        let _ = msg_tx.send(WorkerMessage::Progress {
                                            id: p.id,
                                            bytes_downloaded: p.bytes_downloaded,
                                            total_bytes: p.total_bytes,
                                        });
                                        notify();
                                    }) {
                                        Err(err) => WorkerMessage::Error {
                                            tag: WorkerActionTag::TunnelStart,
                                            code: err.code().to_string(),
                                            message: err.to_string(),
                                        },
                                        Ok(outcome) => {
                                            let log_path = root
                                                .join("logs")
                                                .join("tunnel")
                                                .join(format!("{project}.log"));
                                            match tunnels.start(
                                                &project,
                                                Some(&outcome.entrypoint),
                                                local_port,
                                                &domain,
                                                Some(&log_path),
                                            ) {
                                                Ok(url) => WorkerMessage::Outcome {
                                                    tag: WorkerActionTag::TunnelStart,
                                                    message: format!("Shared {project} at {url}"),
                                                    services: Vec::new(),
                                                    events: Vec::new(),
                                                    data: serde_json::json!(tunnels.active_urls()),
                                                },
                                                Err(err) => WorkerMessage::Error {
                                                    tag: WorkerActionTag::TunnelStart,
                                                    code: "E_TUNNEL_FAILED".into(),
                                                    message: err,
                                                },
                                            }
                                        }
                                    }
                                }
                            },
                        };
                        let _ = msg_tx.send(msg);
                        notify();
                    }

                    WorkerCommand::StopShare(project) => {
                        let _ = tunnels.stop(&project);
                        let _ = msg_tx.send(WorkerMessage::Outcome {
                            tag: WorkerActionTag::TunnelStop,
                            message: format!("Stopped share for {project}"),
                            services: Vec::new(),
                            events: Vec::new(),
                            data: serde_json::json!(tunnels.active_urls()),
                        });
                        notify();
                    }
                    WorkerCommand::InspectLaragon(laragon_root) => {
                        let msg = match LaragonScanner::inspect(&laragon_root) {
                            Ok(report) => WorkerMessage::Outcome {
                                tag: WorkerActionTag::LaragonInspect,
                                message: format!(
                                    "Found {} project(s) in {}",
                                    report.projects.len(),
                                    laragon_root.display()
                                ),
                                services: Vec::new(),
                                events: Vec::new(),
                                data: serde_json::to_value(report)
                                    .unwrap_or(serde_json::Value::Null),
                            },
                            Err(err) => WorkerMessage::Error {
                                tag: WorkerActionTag::LaragonInspect,
                                code: err.code().to_string(),
                                message: err.to_string(),
                            },
                        };
                        let _ = msg_tx.send(msg);
                        notify();
                    }

                    WorkerCommand::ImportFromLaragon {
                        laragon_root,
                        selected_projects,
                        overwrite_existing,
                        copy_runtimes,
                        source,
                        destination,
                        overwrite_database,
                    } => {
                        let req = LaragonImportRequest {
                            laragon_root,
                            selected_projects,
                            overwrite_existing,
                            copy_runtimes,
                        };
                        let msg = match marshal_services::import_from_laragon(
                            &root,
                            &req,
                            &source,
                            &destination,
                            overwrite_database,
                        ) {
                            Ok(report) => {
                                sync_vhosts_for_root(&root);
                                let _ = msg_tx.send(run_scan_and_register(
                                    &root,
                                    &pipe,
                                    &mut engine,
                                    None,
                                ));
                                let _ = msg_tx.send(load_project_cards_msg(&root));
                                WorkerMessage::Outcome {
                                    tag: WorkerActionTag::LaragonImport,
                                    message: format!(
                                        "Imported {} project(s), {} database(s), {} runtime(s).",
                                        report.imported_projects.len(),
                                        report.imported_dbs.len(),
                                        report.copied_runtimes.len()
                                    ),
                                    services: Vec::new(),
                                    events: Vec::new(),
                                    data: serde_json::to_value(report)
                                        .unwrap_or(serde_json::Value::Null),
                                }
                            }
                            Err(err) => WorkerMessage::Error {
                                tag: WorkerActionTag::LaragonImport,
                                code: err.code().to_string(),
                                message: err.to_string(),
                            },
                        };
                        let _ = msg_tx.send(msg);
                        notify();
                    }

                    WorkerCommand::RefreshAll => {
                        let scan_msg = run_scan_and_register(&root, &pipe, &mut engine, None);
                        let _ = msg_tx.send(scan_msg);
                        for (tag, eng_cmd) in [
                            (
                                WorkerActionTag::Status,
                                EngineCommand::Status {
                                    id: None,
                                    correlation_id: new_correlation_id(),
                                },
                            ),
                            (
                                WorkerActionTag::SitesList,
                                EngineCommand::SiteList {
                                    correlation_id: new_correlation_id(),
                                },
                            ),
                            (
                                WorkerActionTag::TlsStatus,
                                EngineCommand::TlsStatus {
                                    correlation_id: new_correlation_id(),
                                },
                            ),
                            (
                                WorkerActionTag::ProjectTemplates,
                                EngineCommand::ProjectTemplates {
                                    correlation_id: new_correlation_id(),
                                },
                            ),
                            (
                                WorkerActionTag::RuntimesList,
                                EngineCommand::RuntimeList {
                                    name: None,
                                    correlation_id: new_correlation_id(),
                                },
                            ),
                            (
                                WorkerActionTag::DbList,
                                EngineCommand::DbList {
                                    correlation_id: new_correlation_id(),
                                },
                            ),
                            (
                                WorkerActionTag::DbBackups,
                                EngineCommand::DbBackups {
                                    instance: None,
                                    correlation_id: new_correlation_id(),
                                },
                            ),
                            (
                                WorkerActionTag::CatalogList,
                                EngineCommand::CatalogList {
                                    catalog: None,
                                    correlation_id: new_correlation_id(),
                                },
                            ),
                        ] {
                            let msg = execute(&root, &pipe, &mut engine, tag, eng_cmd);
                            let _ = msg_tx.send(msg);
                        }
                        let _ = msg_tx.send(hosts_status_msg(&root, &pipe, &mut engine));
                        let _ = msg_tx.send(load_project_cards_msg(&root));
                        let _ = msg_tx.send(detect_legacy_msg());
                        let _ = msg_tx.send(trust_status_msg(&root));
                        sync_vhosts_for_root(&root);
                        let _ = msg_tx.send(proxy_status_msg());
                        notify();
                    }
                    WorkerCommand::ApplyProxyBypass => {
                        let _ = msg_tx.send(proxy_bypass_action(&root, ensure_local_proxy_bypass));
                        notify();
                    }
                    WorkerCommand::StartService(id) => {
                        if id == "apache" || id == "nginx" {
                            sync_vhosts_for_root(&root);
                        }
                        let msg = execute(
                            &root,
                            &pipe,
                            &mut engine,
                            WorkerActionTag::ServiceOp,
                            EngineCommand::Start {
                                id: id.clone(),
                                correlation_id: new_correlation_id(),
                                idempotency_key: new_idempotency_key(),
                            },
                        );
                        if matches!(&msg, WorkerMessage::Error { code, .. } if code == "E_PORT_CONFLICT")
                        {
                            emit_port_conflict_diag(&root, &id, &msg_tx);
                        }
                        let _ = msg_tx.send(msg);
                        notify();
                    }

                    WorkerCommand::StartAll(preferred_ids) => {
                        let registered = current_service_ids(&root, &pipe, &mut engine);
                        let targets: Vec<String> = preferred_ids
                            .into_iter()
                            .filter(|id| registered.contains(id))
                            .collect();
                        if targets.is_empty() {
                            let _ = msg_tx.send(WorkerMessage::Outcome {
                                tag: WorkerActionTag::StartAll,
                                message: "no enabled services registered yet".into(),
                                services: Vec::new(),
                                events: Vec::new(),
                                data: serde_json::Value::Null,
                            });
                        } else {
                            if targets.iter().any(|id| id == "apache" || id == "nginx") {
                                sync_vhosts_for_root(&root);
                            }
                            for id in targets {
                                let msg = execute(
                                    &root,
                                    &pipe,
                                    &mut engine,
                                    WorkerActionTag::StartAll,
                                    EngineCommand::Start {
                                        id: id.clone(),
                                        correlation_id: new_correlation_id(),
                                        idempotency_key: new_idempotency_key(),
                                    },
                                );
                                if matches!(&msg, WorkerMessage::Error { code, .. } if code == "E_PORT_CONFLICT")
                                {
                                    emit_port_conflict_diag(&root, &id, &msg_tx);
                                }
                                let _ = msg_tx.send(msg);
                            }
                        }
                        notify();
                    }
                    WorkerCommand::StopAll(preferred_ids) => {
                        let registered = current_service_ids(&root, &pipe, &mut engine);
                        let targets: Vec<String> = preferred_ids
                            .into_iter()
                            .filter(|id| registered.contains(id))
                            .collect();
                        for id in targets {
                            let msg = execute(
                                &root,
                                &pipe,
                                &mut engine,
                                WorkerActionTag::StopAll,
                                EngineCommand::Stop {
                                    id,
                                    correlation_id: new_correlation_id(),
                                    idempotency_key: new_idempotency_key(),
                                },
                            );
                            let _ = msg_tx.send(msg);
                        }
                        notify();
                    }
                    WorkerCommand::SavePreferences(prefs) => {
                        let msg = save_preferences_action(&root, &prefs);
                        let _ = msg_tx.send(msg);
                        let scan_msg = run_scan_and_register(&root, &pipe, &mut engine, None);
                        let _ = msg_tx.send(scan_msg);
                        notify();
                    }
                    WorkerCommand::ScanBinaries(bin_dir) => {
                        let scan_msg = run_scan_and_register(&root, &pipe, &mut engine, bin_dir);
                        let _ = msg_tx.send(scan_msg);
                        notify();
                    }
                    WorkerCommand::SwitchActiveVersion {
                        kind,
                        version,
                        preferences,
                    } => {
                        let save_msg = save_preferences_action(&root, &preferences);
                        let _ = msg_tx.send(save_msg);
                        let scan_msg = run_scan_and_register(&root, &pipe, &mut engine, None);
                        let _ = msg_tx.send(scan_msg);
                        if kind == "php" {
                            let bin_dir = preferences.resolved_bin_dir(&root);
                            if let Ok(scan) = BinScanner::scan(&bin_dir) {
                                if let Some(php_bin) = scan.active("php", Some(&version)) {
                                    let _ = msg_tx.send(read_php_ini_msg(&php_bin.root_dir));
                                }
                            }
                        }
                        notify();
                    }
                    WorkerCommand::OpenExistingFile(path) => {
                        if path.is_file() {
                            if let Err(err) = open_file_in_editor(&path, "") {
                                let _ = msg_tx.send(WorkerMessage::Error {
                                    tag: WorkerActionTag::Status,
                                    code: err.code().to_string(),
                                    message: err.to_string(),
                                });
                            }
                        } else {
                            let _ = msg_tx.send(WorkerMessage::Outcome {
                                tag: WorkerActionTag::ServiceOp,
                                message: format!("File not created yet: {}", path.display()),
                                services: Vec::new(),
                                events: Vec::new(),
                                data: serde_json::Value::Null,
                            });
                        }
                        notify();
                    }
                    WorkerCommand::ListVhosts => {
                        let files = list_vhost_files(&root);
                        let _ = msg_tx.send(WorkerMessage::Outcome {
                            tag: WorkerActionTag::VhostList,
                            message: format!("found {} vhost config(s)", files.len()),
                            services: Vec::new(),
                            events: Vec::new(),
                            data: serde_json::to_value(files).unwrap_or(serde_json::Value::Null),
                        });
                        notify();
                    }
                    WorkerCommand::PhpIniRead(php_dir) => {
                        let _ = msg_tx.send(read_php_ini_msg(&php_dir));
                        notify();
                    }
                    WorkerCommand::PhpIniSaveSettings { php_dir, settings } => {
                        let msg = match update_php_ini_settings(&php_dir, &settings) {
                            Ok(_) => match read_php_ini_state(&php_dir) {
                                Ok(state) => WorkerMessage::Outcome {
                                    tag: WorkerActionTag::PhpIniSave,
                                    message: "Updated php.ini quick settings (backup: php.ini.bak)"
                                        .into(),
                                    services: Vec::new(),
                                    events: Vec::new(),
                                    data: serde_json::to_value(state)
                                        .unwrap_or(serde_json::Value::Null),
                                },
                                Err(err) => WorkerMessage::Error {
                                    tag: WorkerActionTag::PhpIniSave,
                                    code: err.code().to_string(),
                                    message: err.to_string(),
                                },
                            },
                            Err(err) => WorkerMessage::Error {
                                tag: WorkerActionTag::PhpIniSave,
                                code: err.code().to_string(),
                                message: err.to_string(),
                            },
                        };
                        let _ = msg_tx.send(msg);
                        notify();
                    }

                    WorkerCommand::PhpToggleExtension {
                        php_dir,
                        ext_name,
                        enable,
                    } => {
                        let msg = match toggle_php_extension(&php_dir, &ext_name, enable) {
                            Ok(_) => match read_php_ini_state(&php_dir) {
                                Ok(state) => WorkerMessage::Outcome {
                                    tag: WorkerActionTag::PhpIniSave,
                                    message: format!(
                                        "{} PHP extension '{ext_name}'",
                                        if enable { "Enabled" } else { "Disabled" }
                                    ),
                                    services: Vec::new(),
                                    events: Vec::new(),
                                    data: serde_json::to_value(state)
                                        .unwrap_or(serde_json::Value::Null),
                                },
                                Err(err) => WorkerMessage::Error {
                                    tag: WorkerActionTag::PhpIniSave,
                                    code: err.code().to_string(),
                                    message: err.to_string(),
                                },
                            },
                            Err(err) => WorkerMessage::Error {
                                tag: WorkerActionTag::PhpIniSave,
                                code: err.code().to_string(),
                                message: err.to_string(),
                            },
                        };
                        let _ = msg_tx.send(msg);
                        notify();
                    }

                    WorkerCommand::MysqlCreateDb {
                        mysql_dir,
                        port,
                        db_name,
                    } => {
                        let msg = mysql_create_db(&root, mysql_dir.as_deref(), port, &db_name);
                        let _ = msg_tx.send(msg);
                        let _ = msg_tx.send(mysql_list_dbs(&root, mysql_dir.as_deref(), port));
                        notify();
                    }
                    WorkerCommand::MysqlListDbs { mysql_dir, port } => {
                        let msg = mysql_list_dbs(&root, mysql_dir.as_deref(), port);
                        let _ = msg_tx.send(msg);
                        notify();
                    }

                    WorkerCommand::MysqlChangeRootPassword {
                        mysql_dir,
                        port,
                        new_password,
                    } => {
                        let msg = mysql_change_root_password(
                            &root,
                            mysql_dir.as_deref(),
                            port,
                            &new_password,
                        );
                        let _ = msg_tx.send(msg);
                        notify();
                    }

                    WorkerCommand::MysqlGetRootPassword => {
                        let msg = mysql_get_root_password(&root);
                        let _ = msg_tx.send(msg);
                        notify();
                    }

                    WorkerCommand::MysqlBackupAll { mysql_dir, port } => {
                        let msg =
                            mysql_backup_all(&root, &pipe, &mut engine, mysql_dir.as_deref(), port);
                        let _ = msg_tx.send(msg);
                        notify();
                    }

                    WorkerCommand::CatalogList => {
                        let msg = execute(
                            &root,
                            &pipe,
                            &mut engine,
                            WorkerActionTag::CatalogList,
                            EngineCommand::CatalogList {
                                catalog: None,
                                correlation_id: new_correlation_id(),
                            },
                        );
                        let _ = msg_tx.send(msg);
                        notify();
                    }

                    WorkerCommand::CatalogInstall(id) => {
                        let msg = install_from_catalog_with_progress(
                            &root,
                            &pipe,
                            &mut engine,
                            &id,
                            &msg_tx,
                            &notify,
                        );
                        let _ = msg_tx.send(msg);
                        notify();
                    }

                    WorkerCommand::InstallDefaultStack => {
                        for id in ["php", "apache", "mysql", "mailpit"] {
                            let msg = install_from_catalog_with_progress(
                                &root,
                                &pipe,
                                &mut engine,
                                id,
                                &msg_tx,
                                &notify,
                            );
                            let is_err = matches!(msg, WorkerMessage::Error { .. });
                            let _ = msg_tx.send(msg);
                            notify();
                            if is_err {
                                break;
                            }
                        }
                    }
                    WorkerCommand::CreateWordpress {
                        name,
                        https,
                        mysql_dir,
                        mysql_port,
                    } => {
                        let msg = create_wordpress_action(
                            &root,
                            &pipe,
                            &mut engine,
                            &name,
                            https,
                            mysql_dir.as_deref(),
                            mysql_port,
                            &msg_tx,
                            &notify,
                        );
                        let _ = msg_tx.send(msg);
                        notify();
                    }
                    WorkerCommand::CreateProject {
                        template,
                        name,
                        https,
                        db,
                    } => {
                        let msg = create_standard_project_action(
                            &root,
                            &pipe,
                            &mut engine,
                            &template,
                            &name,
                            https,
                            db,
                            &msg_tx,
                        );
                        let _ = msg_tx.send(msg);
                        notify();
                    }
                    WorkerCommand::ApplyHostsElevated => {
                        let msg = apply_hosts_elevated(&root, &pipe, &mut engine);
                        let _ = msg_tx.send(msg);
                        let _ = msg_tx.send(load_project_cards_msg(&root));
                        notify();
                    }
                    WorkerCommand::TrustRootCaElevated => {
                        let msg = trust_root_ca_elevated(&root, &pipe, &mut engine);
                        let _ = msg_tx.send(msg);
                        let _ = msg_tx.send(trust_status_msg(&root));
                        let _ = msg_tx.send(load_project_cards_msg(&root));
                        notify();
                    }
                    WorkerCommand::LoadProjectCards => {
                        sync_vhosts_for_root(&root);
                        let _ = msg_tx.send(load_project_cards_msg(&root));
                        let _ = msg_tx.send(proxy_status_msg());
                        notify();
                    }
                    WorkerCommand::PinProjectPhp {
                        project,
                        php_version,
                    } => {
                        let msg = pin_project_php_action(&root, &project, &php_version);
                        let _ = msg_tx.send(msg);
                        notify();
                    }

                    WorkerCommand::OpenCodeEditor(path) => {
                        let msg = match open_in_code_editor(&path) {
                            Ok(m) => WorkerMessage::Outcome {
                                tag: WorkerActionTag::OpenCodeEditor,
                                message: m,
                                services: Vec::new(),
                                events: Vec::new(),
                                data: serde_json::Value::Null,
                            },
                            Err(err) => WorkerMessage::Error {
                                tag: WorkerActionTag::OpenCodeEditor,
                                code: "E_PLATFORM".into(),
                                message: err,
                            },
                        };
                        let _ = msg_tx.send(msg);
                        notify();
                    }

                    WorkerCommand::DetectLegacyStacks => {
                        let _ = msg_tx.send(detect_legacy_msg());
                        notify();
                    }
                    WorkerCommand::MigrateLegacyStack {
                        src_root,
                        copy_bins,
                    } => {
                        let msg = migrate_legacy_action(
                            &root,
                            &pipe,
                            &mut engine,
                            &src_root,
                            copy_bins,
                            &msg_tx,
                        );
                        let _ = msg_tx.send(msg);
                        let _ = msg_tx.send(load_project_cards_msg(&root));
                        notify();
                    }
                    WorkerCommand::RunSystemIntegrationElevated => {
                        let msg = run_system_integration_action(&root, &pipe, &mut engine);
                        let _ = msg_tx.send(msg);
                        let _ = msg_tx.send(hosts_status_msg(&root, &pipe, &mut engine));
                        let _ = msg_tx.send(load_project_cards_msg(&root));
                        let _ = msg_tx.send(trust_status_msg(&root));
                        notify();
                    }
                    WorkerCommand::ResolvePortConflict {
                        service_id,
                        new_port,
                    } => {
                        let msg = resolve_port_conflict_action(
                            &root,
                            &pipe,
                            &mut engine,
                            &service_id,
                            new_port,
                            &msg_tx,
                        );
                        let _ = msg_tx.send(msg);
                        notify();
                    }

                    WorkerCommand::SnapshotList(project) => {
                        let msg = execute(
                            &root,
                            &pipe,
                            &mut engine,
                            WorkerActionTag::SnapshotList,
                            EngineCommand::SnapshotList {
                                project,
                                correlation_id: new_correlation_id(),
                            },
                        );
                        let _ = msg_tx.send(msg);
                        notify();
                    }

                    WorkerCommand::SnapshotCreate {
                        project,
                        label,
                        files_only,
                    } => {
                        let msg = execute(
                            &root,
                            &pipe,
                            &mut engine,
                            WorkerActionTag::SnapshotCreate,
                            EngineCommand::SnapshotCreate {
                                files_only,
                                project: project.clone(),
                                label,
                                correlation_id: new_correlation_id(),
                            },
                        );
                        let _ = msg_tx.send(msg);
                        let _ = msg_tx.send(execute(
                            &root,
                            &pipe,
                            &mut engine,
                            WorkerActionTag::SnapshotList,
                            EngineCommand::SnapshotList {
                                project,
                                correlation_id: new_correlation_id(),
                            },
                        ));
                        notify();
                    }
                    WorkerCommand::SnapshotRestore {
                        project,
                        snapshot_id,
                    } => {
                        let msg = execute(
                            &root,
                            &pipe,
                            &mut engine,
                            WorkerActionTag::SnapshotRestore,
                            EngineCommand::SnapshotRestore {
                                project: project.clone(),
                                snapshot_id,
                                correlation_id: new_correlation_id(),
                            },
                        );
                        let _ = msg_tx.send(msg);
                        let _ = msg_tx.send(load_project_cards_msg(&root));
                        notify();
                    }
                    WorkerCommand::SnapshotDelete {
                        project,
                        snapshot_id,
                    } => {
                        let msg = execute(
                            &root,
                            &pipe,
                            &mut engine,
                            WorkerActionTag::SnapshotDelete,
                            EngineCommand::SnapshotDelete {
                                project: project.clone(),
                                snapshot_id,
                                correlation_id: new_correlation_id(),
                            },
                        );
                        let _ = msg_tx.send(msg);
                        let _ = msg_tx.send(execute(
                            &root,
                            &pipe,
                            &mut engine,
                            WorkerActionTag::SnapshotList,
                            EngineCommand::SnapshotList {
                                project,
                                correlation_id: new_correlation_id(),
                            },
                        ));
                        notify();
                    }
                    WorkerCommand::SitesList | WorkerCommand::SitesSync => {
                        let (tag, eng_cmd) = to_engine_command(cmd);
                        let msg = execute(&root, &pipe, &mut engine, tag, eng_cmd);
                        let _ = msg_tx.send(msg);
                        let _ = msg_tx.send(hosts_status_msg(&root, &pipe, &mut engine));
                        let _ = msg_tx.send(load_project_cards_msg(&root));
                        notify();
                    }
                    WorkerCommand::OpenUrl(url) => {
                        if let Err(err) = open_url(&url) {
                            let _ = msg_tx.send(WorkerMessage::Error {
                                tag: WorkerActionTag::Status,
                                code: err.code().to_string(),
                                message: err.to_string(),
                            });
                            notify();
                        }
                    }
                    WorkerCommand::OpenExplorer(dir) => {
                        let _ = std::fs::create_dir_all(&dir);
                        if let Err(err) = open_explorer(&dir) {
                            let _ = msg_tx.send(WorkerMessage::Error {
                                tag: WorkerActionTag::Status,
                                code: err.code().to_string(),
                                message: err.to_string(),
                            });
                            notify();
                        }
                    }
                    WorkerCommand::LaunchTerminal(dir) => {
                        let _ = std::fs::create_dir_all(&dir);
                        let env_vars = build_isolated_env(&root, &dir, &pipe, &mut engine);
                        if let Err(err) = launch_terminal(&dir, &env_vars) {
                            let _ = msg_tx.send(WorkerMessage::Error {
                                tag: WorkerActionTag::Status,
                                code: err.code().to_string(),
                                message: err.to_string(),
                            });
                            notify();
                        }
                    }
                    WorkerCommand::OpenFile {
                        path,
                        default_content,
                    } => {
                        if let Err(err) = open_file_in_editor(&path, &default_content) {
                            let _ = msg_tx.send(WorkerMessage::Error {
                                tag: WorkerActionTag::Status,
                                code: err.code().to_string(),
                                message: err.to_string(),
                            });
                            notify();
                        }
                    }
                    WorkerCommand::OpenNotepadPp => {
                        let msg = match launch_notepad_pp() {
                            Ok(true) => WorkerMessage::Outcome {
                                tag: WorkerActionTag::OpenNotepadPp,
                                message: "Launched Notepad++".into(),
                                services: Vec::new(),
                                events: Vec::new(),
                                data: serde_json::Value::Null,
                            },
                            Ok(false) => WorkerMessage::Outcome {
                                tag: WorkerActionTag::OpenNotepadPp,
                                message: "Notepad++ not found; opened Windows Notepad".into(),
                                services: Vec::new(),
                                events: Vec::new(),
                                data: serde_json::Value::Null,
                            },
                            Err(err) => WorkerMessage::Error {
                                tag: WorkerActionTag::OpenNotepadPp,
                                code: err.code().to_string(),
                                message: err.to_string(),
                            },
                        };
                        let _ = msg_tx.send(msg);
                        notify();
                    }

                    WorkerCommand::OpenHeidiSql => {
                        let msg = match launch_heidisql() {
                            Ok(found) => WorkerMessage::Outcome {
                                tag: WorkerActionTag::OpenHeidiSql,
                                message: if found {
                                    "Launched HeidiSQL".into()
                                } else {
                                    "HeidiSQL not installed".into()
                                },
                                services: Vec::new(),
                                events: Vec::new(),
                                data: serde_json::Value::Bool(found),
                            },
                            Err(err) => WorkerMessage::Error {
                                tag: WorkerActionTag::OpenHeidiSql,
                                code: err.code().to_string(),
                                message: err.to_string(),
                            },
                        };
                        let _ = msg_tx.send(msg);
                        notify();
                    }

                    WorkerCommand::LoadIsolatedPath(dir) => {
                        let env_vars = build_isolated_env(&root, &dir, &pipe, &mut engine);
                        let path_val = env_vars
                            .into_iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("PATH"))
                            .map(|(_, v)| v)
                            .unwrap_or_default();
                        let _ = msg_tx.send(WorkerMessage::Outcome {
                            tag: WorkerActionTag::IsolatedPath,
                            message: "Resolved Marshal isolated PATH".into(),
                            services: Vec::new(),
                            events: Vec::new(),
                            data: serde_json::Value::String(path_val),
                        });
                        notify();
                    }
                    WorkerCommand::RunNetstat => {
                        let msg = match run_netstat() {
                            Ok(text) => WorkerMessage::Outcome {
                                tag: WorkerActionTag::Netstat,
                                message: "Active listening TCP ports refreshed".into(),
                                services: Vec::new(),
                                events: Vec::new(),
                                data: serde_json::Value::String(text),
                            },
                            Err(err) => WorkerMessage::Error {
                                tag: WorkerActionTag::Netstat,
                                code: err.code().to_string(),
                                message: err.to_string(),
                            },
                        };
                        let _ = msg_tx.send(msg);
                        notify();
                    }

                    WorkerCommand::CloneProject { source, target } => {
                        let msg = match clone_project(&root, &source, &target) {
                            Ok(out) => WorkerMessage::Outcome {
                                tag: WorkerActionTag::CloneProject,
                                message: format!("Cloned '{}' -> '{}'", source, out.name),
                                services: Vec::new(),
                                events: Vec::new(),
                                data: serde_json::Value::Null,
                            },
                            Err(err) => WorkerMessage::Error {
                                tag: WorkerActionTag::CloneProject,
                                code: err.code().to_string(),
                                message: err.to_string(),
                            },
                        };
                        let _ = msg_tx.send(msg);
                        let sites = execute(
                            &root,
                            &pipe,
                            &mut engine,
                            WorkerActionTag::SitesList,
                            EngineCommand::SiteList {
                                correlation_id: new_correlation_id(),
                            },
                        );
                        let _ = msg_tx.send(sites);
                        notify();
                    }
                    WorkerCommand::DeleteProject { name, confirm } => {
                        let msg = match delete_project(&root, &name, confirm) {
                            Ok(()) => WorkerMessage::Outcome {
                                tag: WorkerActionTag::DeleteProject,
                                message: format!("Deleted project '{name}'"),
                                services: Vec::new(),
                                events: Vec::new(),
                                data: serde_json::Value::Null,
                            },
                            Err(err) => WorkerMessage::Error {
                                tag: WorkerActionTag::DeleteProject,
                                code: err.code().to_string(),
                                message: err.to_string(),
                            },
                        };
                        let _ = msg_tx.send(msg);
                        let sites = execute(
                            &root,
                            &pipe,
                            &mut engine,
                            WorkerActionTag::SitesList,
                            EngineCommand::SiteList {
                                correlation_id: new_correlation_id(),
                            },
                        );
                        let _ = msg_tx.send(sites);
                        notify();
                    }
                    other => {
                        let (tag, eng_cmd) = to_engine_command(other);
                        let msg = execute(&root, &pipe, &mut engine, tag, eng_cmd);
                        let _ = msg_tx.send(msg);
                        notify();
                    }
                }
            }

            if let Some(handle) = ipc_handle {
                ipc_stop.store(true, Ordering::Relaxed);
                let _ = handle.join();
            }
        });

        Self {
            tx: cmd_tx,
            rx: msg_rx,
            handle: Some(handle),
        }
    }

    pub fn send(&self, cmd: WorkerCommand) {
        let _ = self.tx.send(cmd);
    }

    pub fn try_recv(&self) -> Option<WorkerMessage> {
        self.rx.try_recv().ok()
    }

    #[cfg(test)]
    pub fn recv_timeout(&self, timeout: std::time::Duration) -> Option<WorkerMessage> {
        self.rx.recv_timeout(timeout).ok()
    }
}

impl Drop for DesktopWorker {
    fn drop(&mut self) {
        let _ = self.tx.send(WorkerCommand::Shutdown);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn proxy_status_msg() -> WorkerMessage {
    WorkerMessage::Outcome {
        tag: WorkerActionTag::ProxyStatus,
        message: String::new(),
        services: Vec::new(),
        events: Vec::new(),
        data: serde_json::Value::Bool(is_system_proxy_or_pac_active()),
    }
}

fn tld_for_root(root: &Path) -> String {
    let prefs =
        Preferences::load_for_root(root).unwrap_or_else(|_| Preferences::defaults_for_root(root));
    prefs
        .general
        .hostname_pattern
        .rsplit('.')
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('{'))
        .unwrap_or("test")
        .to_string()
}

fn sync_vhosts_for_root(root: &Path) {
    let tld = tld_for_root(root);
    let _ = marshal_sites::sync_sites(root, &tld);
}

fn proxy_bypass_action(
    root: &Path,
    apply: impl FnOnce(&str) -> Result<bool, String>,
) -> WorkerMessage {
    let tld = tld_for_root(root);
    match apply(&tld) {
        Ok(changed) => WorkerMessage::Outcome {
            tag: WorkerActionTag::ProxyBypass,
            message: if changed {
                "Local proxy bypass entries added; existing entries preserved."
            } else {
                "Local proxy bypass entries already present."
            }
            .into(),
            services: Vec::new(),
            events: Vec::new(),
            data: serde_json::json!({"changed": changed}),
        },
        Err(message) => WorkerMessage::Error {
            tag: WorkerActionTag::ProxyBypass,
            code: "E_PROXY_SETTINGS".into(),
            message,
        },
    }
}

fn save_preferences_action(root: &Path, prefs: &Preferences) -> WorkerMessage {
    save_preferences_with_startup(
        root,
        prefs,
        &WindowsStartupRegistry::new(),
        std::env::current_exe(),
    )
}

fn save_preferences_with_startup(
    root: &Path,
    prefs: &Preferences,
    startup: &dyn StartupRegistry,
    executable: std::io::Result<PathBuf>,
) -> WorkerMessage {
    if let Err(err) = prefs.save_for_root(root) {
        return WorkerMessage::Error {
            tag: WorkerActionTag::SavePreferences,
            code: err.code().to_string(),
            message: err.to_string(),
        };
    }
    let startup_result = executable
        .map_err(|error| {
            MarshalError::io("locate desktop executable for startup registration", error)
        })
        .and_then(|exe| startup.set_enabled(&exe, prefs.general.run_at_startup));
    if let Err(error) = startup_result {
        return WorkerMessage::Error {
            tag: WorkerActionTag::SavePreferences,
            code: error.code().into(),
            message: format!("Preferences were saved at '{}', but Windows startup registration was not confirmed: {error}; inspect HKCU Run/Marshal and retry the explicit startup setting after correcting the error", root.display()),
        };
    }
    let data = serde_json::to_value(prefs).unwrap_or(serde_json::Value::Null);
    WorkerMessage::Outcome {
        tag: WorkerActionTag::SavePreferences,
        message: "Preferences saved".to_string(),
        services: Vec::new(),
        events: Vec::new(),
        data,
    }
}

fn build_isolated_env(
    root: &Path,
    project: &Path,
    pipe: &PipeTarget,
    engine: &mut Option<Engine>,
) -> Vec<(String, String)> {
    let msg = execute(
        root,
        pipe,
        engine,
        WorkerActionTag::Status,
        EngineCommand::EnvPrint {
            project: project.to_path_buf(),
            correlation_id: new_correlation_id(),
        },
    );
    if let WorkerMessage::Outcome { data, .. } = msg {
        if let Some(map) = data["env"].as_object() {
            return map
                .iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect();
        }
    }
    WindowsEnvironmentBuilder::new().child_environment(root, Some(project), &[])
}

fn current_service_ids(root: &Path, pipe: &PipeTarget, engine: &mut Option<Engine>) -> Vec<String> {
    let msg = execute(
        root,
        pipe,
        engine,
        WorkerActionTag::Status,
        EngineCommand::Status {
            id: None,
            correlation_id: new_correlation_id(),
        },
    );
    match msg {
        WorkerMessage::Outcome { services, .. } => services.into_iter().map(|s| s.id).collect(),
        WorkerMessage::Error { .. } | WorkerMessage::Progress { .. } => Vec::new(),
    }
}

fn to_engine_command(cmd: WorkerCommand) -> (WorkerActionTag, EngineCommand) {
    let correlation_id = new_correlation_id();
    let idempotency_key = new_idempotency_key();
    match cmd {
        WorkerCommand::RefreshStatus => (
            WorkerActionTag::Status,
            EngineCommand::Status {
                id: None,
                correlation_id,
            },
        ),
        WorkerCommand::StartService(id) => (
            WorkerActionTag::ServiceOp,
            EngineCommand::Start {
                id,
                correlation_id,
                idempotency_key,
            },
        ),
        WorkerCommand::StopService(id) => (
            WorkerActionTag::ServiceOp,
            EngineCommand::Stop {
                id,
                correlation_id,
                idempotency_key,
            },
        ),
        WorkerCommand::RestartService(id) => (
            WorkerActionTag::ServiceOp,
            EngineCommand::Restart {
                id,
                correlation_id,
                idempotency_key,
            },
        ),
        WorkerCommand::SitesList => (
            WorkerActionTag::SitesList,
            EngineCommand::SiteList { correlation_id },
        ),
        WorkerCommand::SitesSync => (
            WorkerActionTag::SitesSync,
            EngineCommand::SiteSync { correlation_id },
        ),
        WorkerCommand::TlsInit => (
            WorkerActionTag::TlsInit,
            EngineCommand::TlsInit { correlation_id },
        ),
        WorkerCommand::TlsStatus => (
            WorkerActionTag::TlsStatus,
            EngineCommand::TlsStatus { correlation_id },
        ),
        WorkerCommand::TlsTrustDryRun => (
            WorkerActionTag::TlsTrustPreview,
            EngineCommand::TlsTrust {
                confirm: false,
                dry_run: true,
                correlation_id,
            },
        ),
        WorkerCommand::LoadTemplates => (
            WorkerActionTag::ProjectTemplates,
            EngineCommand::ProjectTemplates { correlation_id },
        ),
        WorkerCommand::CreateProject {
            template,
            name,
            https,
            db,
        } => (
            WorkerActionTag::ProjectCreate,
            EngineCommand::ProjectCreate {
                template,
                name,
                https,
                db,
                dry_run: false,
                correlation_id,
            },
        ),
        WorkerCommand::RuntimesList => (
            WorkerActionTag::RuntimesList,
            EngineCommand::RuntimeList {
                name: None,
                correlation_id,
            },
        ),
        WorkerCommand::DbList => (
            WorkerActionTag::DbList,
            EngineCommand::DbList { correlation_id },
        ),
        WorkerCommand::DbInit { engine, instance } => (
            WorkerActionTag::DbInit,
            EngineCommand::DbInit {
                engine,
                instance,
                port: None,
                correlation_id,
            },
        ),
        WorkerCommand::DbBackup(instance) => (
            WorkerActionTag::DbBackup,
            EngineCommand::DbBackup {
                instance,
                keep: None,
                correlation_id,
            },
        ),
        WorkerCommand::DbBackups => (
            WorkerActionTag::DbBackups,
            EngineCommand::DbBackups {
                instance: None,
                correlation_id,
            },
        ),
        WorkerCommand::DbRestore {
            instance,
            backup_id,
            confirm,
        } => (
            WorkerActionTag::DbRestore,
            EngineCommand::DbRestore {
                instance,
                backup_id,
                confirm,
                dry_run: false,
                correlation_id,
            },
        ),
        WorkerCommand::PortCheck(port) => (
            WorkerActionTag::PortCheck,
            EngineCommand::PortCheck {
                port,
                correlation_id,
            },
        ),
        _ => (
            WorkerActionTag::Status,
            EngineCommand::Status {
                id: None,
                correlation_id,
            },
        ),
    }
}

struct PipeTarget(Option<WindowsNamedPipe>);

fn open_backend(root: &Path) -> Result<(Option<Engine>, PipeTarget), MarshalError> {
    let pipe = WindowsNamedPipe::new();
    let request = IpcRequest {
        schema_version: SCHEMA_VERSION,
        token: String::new(),
        command: EngineCommand::Status {
            id: None,
            correlation_id: new_correlation_id(),
        },
    };
    match pipe.call(root,&request){
        Ok(IpcResponse::Ok(_))=>Ok((None,PipeTarget::external(pipe))),
        Ok(IpcResponse::Err{code,message,..})=>Err(MarshalError::Platform{operation:"probe existing Engine".into(),detail:format!("{code}: {message}; preserve the current owner's token and resolve IPC before retrying")}),
        Err(MarshalError::DaemonUnavailable)=>{
            let engine=Engine::new(root.to_path_buf(),Box::new(WindowsSupervisor::new()),Box::new(WindowsPortInspector::new()))?
                .with_env_builder(Box::new(WindowsEnvironmentBuilder::new()))
                .with_data_protector(Box::new(WindowsDataProtector::new()))
                .with_trust_store(Box::new(marshal_platform::BrokerTrustStore::new(root.to_path_buf())))
                .with_path_policy(Box::new(WindowsPathPolicy::new()))
                .with_sqlite_database(Arc::new(marshal_platform::WindowsSqliteDatabase));
            Ok((Some(engine),PipeTarget::in_process()))
        }
        Err(error)=>Err(error),
    }
}

impl PipeTarget {
    fn in_process() -> Self {
        Self(None)
    }

    fn external(pipe: WindowsNamedPipe) -> Self {
        Self(Some(pipe))
    }
}

fn execute(
    root: &Path,
    pipe: &PipeTarget,
    engine: &mut Option<Engine>,
    tag: WorkerActionTag,
    command: EngineCommand,
) -> WorkerMessage {
    let response = match pipe.0 {
        Some(ref external_pipe) => {
            let request = IpcRequest {
                schema_version: SCHEMA_VERSION,
                token: String::new(),
                command: command.clone(),
            };
            match external_pipe.call(root, &request) {
                Ok(r) => r,
                Err(error) => {
                    return WorkerMessage::Error {
                        tag,
                        code: error.code().to_string(),
                        message: error.to_string(),
                    };
                }
            }
        }
        None => match engine.as_mut() {
            Some(engine) => dispatch(engine, command),
            None => {
                return WorkerMessage::Error {
                    tag,
                    code: "E_ENGINE_OWNED".into(),
                    message: "No local Engine lease; reconnect to the current owner".into(),
                }
            }
        },
    };
    match response {
        IpcResponse::Ok(outcome) => WorkerMessage::Outcome {
            tag,
            message: outcome.message,
            services: outcome.status.services,
            events: outcome.events.into_iter().map(|e| e.event).collect(),
            data: outcome.data,
        },
        IpcResponse::Err { code, message, .. } => WorkerMessage::Error { tag, code, message },
    }
}

fn run_scan_and_register(
    root: &Path,
    pipe: &PipeTarget,
    engine: &mut Option<Engine>,
    bin_dir: Option<PathBuf>,
) -> WorkerMessage {
    let msg = execute(
        root,
        pipe,
        engine,
        WorkerActionTag::ScanBin,
        EngineCommand::Scan {
            bin_dir,
            correlation_id: new_correlation_id(),
        },
    );
    match msg {
        WorkerMessage::Outcome {
            message,
            services,
            events,
            data,
            ..
        } => {
            let scan = ScanResult {
                bin_dir: data["bin_dir"]
                    .as_str()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| root.join("bin")),
                items: serde_json::from_value(data["discovered"].clone()).unwrap_or_default(),
            };
            WorkerMessage::Outcome {
                tag: WorkerActionTag::ScanBin,
                message,
                services,
                events,
                data: serde_json::to_value(scan).unwrap_or(serde_json::Value::Null),
            }
        }
        err => err,
    }
}

fn read_php_ini_msg(php_dir: &Path) -> WorkerMessage {
    match read_php_ini_state(php_dir) {
        Ok(state) => WorkerMessage::Outcome {
            tag: WorkerActionTag::PhpIniRead,
            message: format!("Loaded {}", state.ini_path.display()),
            services: Vec::new(),
            events: Vec::new(),
            data: serde_json::to_value(state).unwrap_or(serde_json::Value::Null),
        },
        Err(err) => WorkerMessage::Error {
            tag: WorkerActionTag::PhpIniRead,
            code: err.code().to_string(),
            message: err.to_string(),
        },
    }
}

fn list_vhost_files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for dir in [
        root.join("etc").join("apache2").join("sites-enabled"),
        root.join("etc").join("apache2").join("vhosts"),
    ] {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for entry in rd.filter_map(Result::ok) {
                let path = entry.path();
                if path.is_file()
                    && path
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("conf"))
                {
                    files.push(path);
                }
            }
        }
    }
    files.sort();
    files
}

fn mysql_tool_path(mysql_dir: Option<&Path>, tool_exe: &str) -> Option<PathBuf> {
    let dir = mysql_dir?;
    for rel in [format!("bin/{tool_exe}"), tool_exe.to_string()] {
        let candidate = dir.join(rel);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn mysql_secret_path(root: &Path) -> PathBuf {
    root.join("data")
        .join("db")
        .join("mysql")
        .join("root.dpapi")
}

fn load_mysql_root_password(root: &Path) -> Result<Option<String>, MarshalError> {
    let path = mysql_secret_path(root);
    let cipher = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(MarshalError::io(path.display().to_string(), e)),
    };
    let plain = WindowsDataProtector::new().unprotect(&cipher)?;
    let text = String::from_utf8(plain).map_err(|_| MarshalError::Platform {
        operation: "DPAPI".into(),
        detail: "stored MySQL root secret is not valid UTF-8".into(),
    })?;
    Ok(Some(text))
}

fn save_mysql_root_password(root: &Path, password: &str) -> Result<(), MarshalError> {
    let path = mysql_secret_path(root);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| MarshalError::io(parent.display().to_string(), e))?;
    }
    let cipher = WindowsDataProtector::new().protect(password.as_bytes())?;
    std::fs::write(&path, cipher).map_err(|e| MarshalError::io(path.display().to_string(), e))
}

fn run_mysql_sql(
    root: &Path,
    mysql_dir: Option<&Path>,
    port: u16,
    sql: &str,
) -> Result<(), MarshalError> {
    let Some(exe) = mysql_tool_path(mysql_dir, "mysql.exe") else {
        return Err(MarshalError::io(
            "mysql.exe",
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "mysql.exe not found in active MySQL bin directory",
            ),
        ));
    };
    let mut cmd = std::process::Command::new(&exe);
    cmd.args([
        "-h",
        "127.0.0.1",
        "-P",
        &port.to_string(),
        "-u",
        "root",
        "-e",
        sql,
    ]);
    if let Ok(Some(pwd)) = load_mysql_root_password(root) {
        if !pwd.is_empty() {
            cmd.env("MYSQL_PWD", pwd);
        }
    }
    let out = cmd
        .output()
        .map_err(|e| MarshalError::io(exe.display().to_string(), e))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(MarshalError::Platform {
            operation: "mysql.exe".into(),
            detail: if stderr.is_empty() {
                "MySQL command failed (ensure MySQL service is running)".into()
            } else {
                stderr
            },
        });
    }
    Ok(())
}

fn mysql_list_dbs(root: &Path, mysql_dir: Option<&Path>, port: u16) -> WorkerMessage {
    let Some(exe) = mysql_tool_path(mysql_dir, "mysql.exe") else {
        return WorkerMessage::Outcome {
            tag: WorkerActionTag::MysqlListDbs,
            message: "mysql.exe not found".into(),
            services: Vec::new(),
            events: Vec::new(),
            data: serde_json::json!([]),
        };
    };
    let mut cmd = std::process::Command::new(&exe);
    cmd.args([
        "-h",
        "127.0.0.1",
        "-P",
        &port.to_string(),
        "-u",
        "root",
        "-N",
        "-B",
        "-e",
        "SHOW DATABASES;",
    ]);
    if let Ok(Some(pwd)) = load_mysql_root_password(root) {
        if !pwd.is_empty() {
            cmd.env("MYSQL_PWD", pwd);
        }
    }
    let list: Vec<String> = match cmd.output() {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect(),
        _ => Vec::new(),
    };
    WorkerMessage::Outcome {
        tag: WorkerActionTag::MysqlListDbs,
        message: format!("listed {} MySQL database(s)", list.len()),
        services: Vec::new(),
        events: Vec::new(),
        data: serde_json::to_value(list).unwrap_or_else(|_| serde_json::json!([])),
    }
}

fn mysql_create_db(
    root: &Path,
    mysql_dir: Option<&Path>,
    port: u16,
    db_name: &str,
) -> WorkerMessage {
    let trimmed = db_name.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return WorkerMessage::Error {
            tag: WorkerActionTag::MysqlCreateDb,
            code: "E_INVALID_INPUT".into(),
            message: "Database name must use ASCII letters, digits, or '_'.".into(),
        };
    }
    let sql = format!("CREATE DATABASE IF NOT EXISTS `{trimmed}`;");
    match run_mysql_sql(root, mysql_dir, port, &sql) {
        Ok(()) => WorkerMessage::Outcome {
            tag: WorkerActionTag::MysqlCreateDb,
            message: format!("Created MySQL database '{trimmed}'"),
            services: Vec::new(),
            events: Vec::new(),
            data: serde_json::Value::Null,
        },
        Err(err) => WorkerMessage::Error {
            tag: WorkerActionTag::MysqlCreateDb,
            code: err.code().to_string(),
            message: err.to_string(),
        },
    }
}

fn mysql_change_root_password(
    root: &Path,
    mysql_dir: Option<&Path>,
    port: u16,
    new_password: &str,
) -> WorkerMessage {
    if new_password.chars().any(char::is_control) {
        return WorkerMessage::Error {
            tag: WorkerActionTag::MysqlSetPassword,
            code: "E_INVALID_INPUT".into(),
            message: "Password must not contain control characters.".into(),
        };
    }
    let escaped = new_password.replace('\'', "''");
    let sql = format!("ALTER USER 'root'@'localhost' IDENTIFIED BY '{escaped}'; FLUSH PRIVILEGES;");
    let live_applied = run_mysql_sql(root, mysql_dir, port, &sql).is_ok();
    if let Err(err) = save_mysql_root_password(root, new_password) {
        return WorkerMessage::Error {
            tag: WorkerActionTag::MysqlSetPassword,
            code: err.code().to_string(),
            message: err.to_string(),
        };
    }
    WorkerMessage::Outcome {
        tag: WorkerActionTag::MysqlSetPassword,
        message: if live_applied {
            "Updated MySQL root password and saved DPAPI-protected credential.".into()
        } else {
            "Saved DPAPI-protected MySQL root credential (start MySQL to apply live if needed)."
                .into()
        },
        services: Vec::new(),
        events: Vec::new(),
        data: serde_json::Value::Null,
    }
}

fn mysql_get_root_password(root: &Path) -> WorkerMessage {
    match load_mysql_root_password(root) {
        Ok(Some(pwd)) => WorkerMessage::Outcome {
            tag: WorkerActionTag::MysqlGetPassword,
            message: "Loaded DPAPI-protected MySQL root credential".into(),
            services: Vec::new(),
            events: Vec::new(),
            data: serde_json::Value::String(pwd),
        },
        Ok(None) => WorkerMessage::Outcome {
            tag: WorkerActionTag::MysqlGetPassword,
            message: "No MySQL root password stored (default empty)".into(),
            services: Vec::new(),
            events: Vec::new(),
            data: serde_json::Value::String(String::new()),
        },
        Err(err) => WorkerMessage::Error {
            tag: WorkerActionTag::MysqlGetPassword,
            code: err.code().to_string(),
            message: err.to_string(),
        },
    }
}

fn mysql_backup_all(
    root: &Path,
    pipe: &PipeTarget,
    engine: &mut Option<Engine>,
    mysql_dir: Option<&Path>,
    port: u16,
) -> WorkerMessage {
    if let Some(dump_exe) = mysql_tool_path(mysql_dir, "mysqldump.exe") {
        let backup_dir = root.join("data").join("backups");
        let _ = std::fs::create_dir_all(&backup_dir);
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let out_file = backup_dir.join(format!("mysql-all-{ts}.sql"));
        let mut cmd = std::process::Command::new(&dump_exe);
        cmd.args([
            "-h",
            "127.0.0.1",
            "-P",
            &port.to_string(),
            "-u",
            "root",
            "--all-databases",
        ]);
        if let Ok(Some(pwd)) = load_mysql_root_password(root) {
            if !pwd.is_empty() {
                cmd.env("MYSQL_PWD", pwd);
            }
        }
        if let Ok(output) = cmd.output() {
            if output.status.success() {
                if let Err(err) = std::fs::write(&out_file, &output.stdout) {
                    return WorkerMessage::Error {
                        tag: WorkerActionTag::DbBackup,
                        code: "E_IO".into(),
                        message: err.to_string(),
                    };
                }
                return WorkerMessage::Outcome {
                    tag: WorkerActionTag::DbBackup,
                    message: format!("Backed up all MySQL databases to {}", out_file.display()),
                    services: Vec::new(),
                    events: Vec::new(),
                    data: serde_json::Value::Null,
                };
            }
        }
    }
    execute(
        root,
        pipe,
        engine,
        WorkerActionTag::DbBackup,
        EngineCommand::DbBackup {
            instance: "default".into(),
            keep: Some(5),
            correlation_id: new_correlation_id(),
        },
    )
}

fn install_from_catalog_with_progress(
    root: &Path,
    pipe: &PipeTarget,
    engine: &mut Option<Engine>,
    id: &str,
    msg_tx: &Sender<WorkerMessage>,
    notify: &Arc<dyn Fn() + Send + Sync>,
) -> WorkerMessage {
    let prefs = match Preferences::load_for_root(root) {
        Ok(p) => p,
        Err(err) => {
            return WorkerMessage::Error {
                tag: WorkerActionTag::CatalogInstall,
                code: err.code().to_string(),
                message: err.to_string(),
            };
        }
    };
    let bin_dir = prefs.resolved_bin_dir(root);
    let catalog = match StackCatalog::load_for_root(root, None) {
        Ok(c) => c,
        Err(err) => {
            return WorkerMessage::Error {
                tag: WorkerActionTag::CatalogInstall,
                code: err.code().to_string(),
                message: err.to_string(),
            };
        }
    };
    let Some(entry) = catalog.get(id).cloned() else {
        return WorkerMessage::Error {
            tag: WorkerActionTag::CatalogInstall,
            code: "E_PACKAGE".into(),
            message: format!("unknown catalog entry '{id}'"),
        };
    };

    let install_out = match install_catalog_entry(root, &bin_dir, &entry, &mut |p| {
        let _ = msg_tx.send(WorkerMessage::Progress {
            id: p.id,
            bytes_downloaded: p.bytes_downloaded,
            total_bytes: p.total_bytes,
        });
        notify();
    }) {
        Ok(out) => out,
        Err(err) => {
            return WorkerMessage::Error {
                tag: WorkerActionTag::CatalogInstall,
                code: err.code().to_string(),
                message: err.to_string(),
            };
        }
    };

    let boot_detail = match prepare_catalog_install(root, id, &prefs, &WindowsSupervisor::new()) {
        Ok(b) => b.detail,
        Err(err) => {
            return WorkerMessage::Error {
                tag: WorkerActionTag::CatalogInstall,
                code: err.code().to_string(),
                message: format!("Downloaded payload retained; setup failed: {err}"),
            }
        }
    };
    let scan_msg = run_scan_and_register(root, pipe, engine, Some(bin_dir.clone()));

    match scan_msg {
        WorkerMessage::Outcome {
            services,
            events,
            data,
            ..
        } => WorkerMessage::Outcome {
            tag: WorkerActionTag::CatalogInstall,
            message: format!(
                "Installed {} {} ({boot_detail})",
                entry.display_name, install_out.version
            ),
            services,
            events,
            data: serde_json::json!({
                "scan": data,
                "install": install_out,
            }),
        },
        err => err,
    }
}

#[allow(clippy::too_many_arguments)]
fn create_wordpress_action(
    root: &Path,
    pipe: &PipeTarget,
    engine: &mut Option<Engine>,
    name: &str,
    https: bool,
    mysql_dir: Option<&Path>,
    mysql_port: u16,
    msg_tx: &Sender<WorkerMessage>,
    notify: &Arc<dyn Fn() + Send + Sync>,
) -> WorkerMessage {
    let trimmed = name.trim().to_ascii_lowercase();
    let safe_db = trimmed.replace('-', "_");
    let db_pass = load_mysql_root_password(root)
        .ok()
        .flatten()
        .unwrap_or_default();

    let install_out = match install_wordpress(
        &WordpressInstallRequest {
            root,
            project_name: &trimmed,
            download_url: WORDPRESS_LATEST_URL,
            db_name: &safe_db,
            db_user: "root",
            db_password: &db_pass,
            db_host: "127.0.0.1",
        },
        &mut |bytes_downloaded, total_bytes| {
            let _ = msg_tx.send(WorkerMessage::Progress {
                id: "wordpress".into(),
                bytes_downloaded,
                total_bytes,
            });
            notify();
        },
    ) {
        Ok(out) => out,
        Err(err) => {
            return WorkerMessage::Error {
                tag: WorkerActionTag::ProjectCreate,
                code: err.code().to_string(),
                message: err.to_string(),
            };
        }
    };

    let db_status = if let Some(dir) = mysql_dir {
        let sql = format!("CREATE DATABASE IF NOT EXISTS `{safe_db}`;");
        match run_mysql_sql(root, Some(dir), mysql_port, &sql) {
            Ok(()) => format!("Database '{safe_db}' created on 127.0.0.1:{mysql_port}"),
            Err(err) => format!("wp-config.php ready; DB creation skipped ({err})"),
        }
    } else {
        "wp-config.php ready (MySQL not installed yet)".to_string()
    };

    let domain = format!("{trimmed}.test");
    let (hosts_hint, hosts_retry) =
        finalize_quick_app_vhost_and_hosts(root, pipe, engine, &domain, https, msg_tx);

    let scheme = if https { "https" } else { "http" };
    let url = format!("{scheme}://{domain}");
    let clean_path = display_clean_path(&install_out.project_dir);

    WorkerMessage::Outcome {
        tag: WorkerActionTag::ProjectCreate,
        message: format!("Installed WordPress '{trimmed}' at {url}"),
        services: Vec::new(),
        events: Vec::new(),
        data: serde_json::json!({
            "name": trimmed,
            "domain": domain,
            "url": url,
            "path": clean_path,
            "db_status": db_status,
            "hosts_hint": hosts_hint,
            "hosts_retry": hosts_retry,
            "files_extracted": install_out.files_extracted,
            "wp_config_written": install_out.wp_config_written,
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn create_standard_project_action(
    root: &Path,
    pipe: &PipeTarget,
    engine: &mut Option<Engine>,
    template: &str,
    name: &str,
    https: bool,
    db: Option<String>,
    msg_tx: &Sender<WorkerMessage>,
) -> WorkerMessage {
    let msg = execute(
        root,
        pipe,
        engine,
        WorkerActionTag::ProjectCreate,
        EngineCommand::ProjectCreate {
            template: template.to_string(),
            name: name.to_string(),
            https,
            db,
            dry_run: false,
            correlation_id: new_correlation_id(),
        },
    );
    match msg {
        WorkerMessage::Outcome {
            message,
            services,
            events,
            mut data,
            ..
        } => {
            let domain = data["domain"]
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| format!("{}.test", name.trim().to_ascii_lowercase()));
            let (hosts_hint, hosts_retry) =
                finalize_quick_app_vhost_and_hosts(root, pipe, engine, &domain, https, msg_tx);
            if let Some(obj) = data.as_object_mut() {
                obj.insert("hosts_hint".into(), serde_json::Value::String(hosts_hint));
                obj.insert("hosts_retry".into(), serde_json::Value::Bool(hosts_retry));
            }
            WorkerMessage::Outcome {
                tag: WorkerActionTag::ProjectCreate,
                message,
                services,
                events,
                data,
            }
        }
        err => err,
    }
}

fn finalize_quick_app_vhost_and_hosts(
    root: &Path,
    pipe: &PipeTarget,
    engine: &mut Option<Engine>,
    domain: &str,
    https: bool,
    msg_tx: &Sender<WorkerMessage>,
) -> (String, bool) {
    if https {
        let _ = execute(
            root,
            pipe,
            engine,
            WorkerActionTag::TlsInit,
            EngineCommand::TlsInit {
                correlation_id: new_correlation_id(),
            },
        );
        let _ = execute(
            root,
            pipe,
            engine,
            WorkerActionTag::TlsStatus,
            EngineCommand::TlsIssue {
                domain: domain.to_string(),
                correlation_id: new_correlation_id(),
            },
        );
        let _ = msg_tx.send(trust_status_msg(root));
    }

    let prefs =
        Preferences::load_for_root(root).unwrap_or_else(|_| Preferences::defaults_for_root(root));
    if !prefs.general.auto_create_vhosts {
        return (
            "Auto-create Virtual Hosts is disabled in Preferences.".to_string(),
            false,
        );
    }

    // 1. Ensure Apache managed httpd.conf is bootstrapped if Apache is active.
    let bin_dir = prefs.resolved_bin_dir(root);
    if let Ok(scan) = BinScanner::scan(&bin_dir) {
        if scan
            .active(
                "apache",
                prefs.active_versions.get("apache").map(String::as_str),
            )
            .is_some()
        {
            let _ = bootstrap_service(root, "apache", &prefs, &scan);
        }
    }

    // 2. Sync .test VHosts + refresh site/vhost lists.
    let _ = execute(
        root,
        pipe,
        engine,
        WorkerActionTag::SitesSync,
        EngineCommand::SiteSync {
            correlation_id: new_correlation_id(),
        },
    );
    let _ = msg_tx.send(execute(
        root,
        pipe,
        engine,
        WorkerActionTag::SitesList,
        EngineCommand::SiteList {
            correlation_id: new_correlation_id(),
        },
    ));
    let vhost_files = list_vhost_files(root);
    let _ = msg_tx.send(WorkerMessage::Outcome {
        tag: WorkerActionTag::VhostList,
        message: format!("found {} vhost config(s)", vhost_files.len()),
        services: Vec::new(),
        events: Vec::new(),
        data: serde_json::to_value(vhost_files).unwrap_or(serde_json::Value::Null),
    });

    // Site creation is not consent to modify system files. The existing explicit
    // admin button remains the only hosts mutation route.
    let (hosts_hint, hosts_retry) = if hosts_contains_domain(domain) {
        (
            format!("'{domain}' is already mapped in Windows hosts."),
            false,
        )
    } else {
        (format!("'{domain}' needs a hosts mapping. Review and click 'Apply to Windows Hosts (Admin)' to authorize it."), true)
    };
    let _ = msg_tx.send(hosts_status_msg(root, pipe, engine));
    let _ = msg_tx.send(load_project_cards_msg(root));

    // 4. Reload Apache if currently running.
    if let WorkerMessage::Outcome { services, .. } = execute(
        root,
        pipe,
        engine,
        WorkerActionTag::Status,
        EngineCommand::Status {
            id: Some("apache".into()),
            correlation_id: new_correlation_id(),
        },
    ) {
        if services.iter().any(|s| {
            s.id == "apache" && matches!(s.state, ServiceState::Running | ServiceState::Degraded)
        }) {
            let _ = execute(
                root,
                pipe,
                engine,
                WorkerActionTag::ServiceOp,
                EngineCommand::Restart {
                    id: "apache".into(),
                    correlation_id: new_correlation_id(),
                    idempotency_key: new_idempotency_key(),
                },
            );
        }
    }

    (hosts_hint, hosts_retry)
}

fn hosts_status_msg(root: &Path, pipe: &PipeTarget, engine: &mut Option<Engine>) -> WorkerMessage {
    let mut map: BTreeMap<String, bool> = BTreeMap::new();
    if let WorkerMessage::Outcome { data, .. } = execute(
        root,
        pipe,
        engine,
        WorkerActionTag::SitesList,
        EngineCommand::SiteList {
            correlation_id: new_correlation_id(),
        },
    ) {
        if let Some(arr) = data.as_array() {
            for site in arr {
                if let Some(domain) = site["domain"].as_str() {
                    map.insert(domain.to_string(), hosts_contains_domain(domain));
                }
            }
        }
    }
    WorkerMessage::Outcome {
        tag: WorkerActionTag::HostsStatus,
        message: "Checked Windows hosts status".into(),
        services: Vec::new(),
        events: Vec::new(),
        data: serde_json::to_value(map).unwrap_or(serde_json::Value::Null),
    }
}

fn apply_hosts_elevated(
    root: &Path,
    pipe: &PipeTarget,
    engine: &mut Option<Engine>,
) -> WorkerMessage {
    let Some(helper) = resolve_system_helper_exe() else {
        return WorkerMessage::Error {
            tag: WorkerActionTag::ElevatedHostsSync,
            code: "E_PLATFORM".into(),
            message: "marshal-system.exe not found next to marshal-desktop.exe.".into(),
        };
    };
    let clean_root = display_clean_path(root);
    let args = vec![
        "hosts-sync".to_string(),
        "--root".to_string(),
        clean_root,
        "--confirm".to_string(),
    ];
    match run_elevated_system_helper(&helper, &args) {
        Ok(()) => {
            flush_dns_cache();
            let mut map: BTreeMap<String, bool> = BTreeMap::new();
            if let WorkerMessage::Outcome { data, .. } = hosts_status_msg(root, pipe, engine) {
                if let Ok(parsed) = serde_json::from_value::<BTreeMap<String, bool>>(data) {
                    map = parsed;
                }
            }
            WorkerMessage::Outcome {
                tag: WorkerActionTag::ElevatedHostsSync,
                message: "Applied .test domains to Windows hosts and flushed DNS cache.".into(),
                services: Vec::new(),
                events: Vec::new(),
                data: serde_json::to_value(map).unwrap_or(serde_json::Value::Null),
            }
        }
        Err(error) => WorkerMessage::Error {
            tag: WorkerActionTag::ElevatedHostsSync,
            code: error.code().into(),
            message: error.to_string(),
        },
    }
}

fn trust_root_ca_elevated(
    root: &Path,
    pipe: &PipeTarget,
    engine: &mut Option<Engine>,
) -> WorkerMessage {
    let _ = execute(
        root,
        pipe,
        engine,
        WorkerActionTag::TlsInit,
        EngineCommand::TlsInit {
            correlation_id: new_correlation_id(),
        },
    );
    let Some(helper) = resolve_system_helper_exe() else {
        return WorkerMessage::Error {
            tag: WorkerActionTag::ElevatedTlsTrust,
            code: "E_PLATFORM".into(),
            message: "marshal-system.exe not found next to marshal-desktop.exe.".into(),
        };
    };
    let clean_root = display_clean_path(root);
    let args = vec![
        "ca-trust".to_string(),
        "--root".to_string(),
        clean_root,
        "--confirm".to_string(),
    ];
    match run_elevated_system_helper(&helper, &args) {
        Ok(()) => {
            let status_data = match execute(
                root,
                pipe,
                engine,
                WorkerActionTag::TlsStatus,
                EngineCommand::TlsStatus {
                    correlation_id: new_correlation_id(),
                },
            ) {
                WorkerMessage::Outcome { data, .. } => data,
                _ => serde_json::Value::Null,
            };
            WorkerMessage::Outcome {
                tag: WorkerActionTag::ElevatedTlsTrust,
                message: "Trusted Marshal Local Root CA in Windows LocalMachine\\ROOT.".into(),
                services: Vec::new(),
                events: Vec::new(),
                data: status_data,
            }
        }
        Err(error) => WorkerMessage::Error {
            tag: WorkerActionTag::ElevatedTlsTrust,
            code: error.code().into(),
            message: error.to_string(),
        },
    }
}

fn load_project_cards_msg(root: &Path) -> WorkerMessage {
    let prefs =
        Preferences::load_for_root(root).unwrap_or_else(|_| Preferences::defaults_for_root(root));
    match inspect_project_cards(
        root,
        &prefs.general.document_root,
        "test",
        &hosts_contains_domain,
    ) {
        Ok(cards) => WorkerMessage::Outcome {
            tag: WorkerActionTag::ProjectCards,
            message: format!("loaded {} project card(s)", cards.len()),
            services: Vec::new(),
            events: Vec::new(),
            data: serde_json::to_value(cards).unwrap_or(serde_json::Value::Null),
        },
        Err(err) => WorkerMessage::Error {
            tag: WorkerActionTag::ProjectCards,
            code: err.code().to_string(),
            message: err.to_string(),
        },
    }
}

fn pin_project_php_action(root: &Path, project: &str, php_version: &str) -> WorkerMessage {
    let mut pins = match ProjectPins::load_for_root(root) {
        Ok(p) => p,
        Err(err) => {
            return WorkerMessage::Error {
                tag: WorkerActionTag::PinProjectPhp,
                code: err.code().to_string(),
                message: err.to_string(),
            };
        }
    };
    if php_version.trim().is_empty() {
        pins.php.remove(project);
    } else {
        pins.php
            .insert(project.to_string(), php_version.to_string());
    }
    if let Err(err) = pins.save_for_root(root) {
        return WorkerMessage::Error {
            tag: WorkerActionTag::PinProjectPhp,
            code: err.code().to_string(),
            message: err.to_string(),
        };
    }
    let prefs =
        Preferences::load_for_root(root).unwrap_or_else(|_| Preferences::defaults_for_root(root));
    match inspect_project_cards(
        root,
        &prefs.general.document_root,
        "test",
        &hosts_contains_domain,
    ) {
        Ok(cards) => WorkerMessage::Outcome {
            tag: WorkerActionTag::PinProjectPhp,
            message: format!("Pinned PHP '{php_version}' for project '{project}'"),
            services: Vec::new(),
            events: Vec::new(),
            data: serde_json::to_value(cards).unwrap_or(serde_json::Value::Null),
        },
        Err(err) => WorkerMessage::Error {
            tag: WorkerActionTag::PinProjectPhp,
            code: err.code().to_string(),
            message: err.to_string(),
        },
    }
}

fn detect_legacy_msg() -> WorkerMessage {
    let stacks = detect_legacy_stacks();
    WorkerMessage::Outcome {
        tag: WorkerActionTag::LegacyScan,
        message: format!("detected {} legacy stack(s)", stacks.len()),
        services: Vec::new(),
        events: Vec::new(),
        data: serde_json::to_value(stacks).unwrap_or(serde_json::Value::Null),
    }
}

fn migrate_legacy_action(
    root: &Path,
    pipe: &PipeTarget,
    engine: &mut Option<Engine>,
    src_root: &Path,
    copy_bins: bool,
    msg_tx: &Sender<WorkerMessage>,
) -> WorkerMessage {
    let src_www = [src_root.join("www"), src_root.join("htdocs")]
        .into_iter()
        .find(|p| p.is_dir());
    let mut total_copied = 0usize;
    let mut total_skipped = 0usize;

    if let Some(www) = src_www {
        match migrate_legacy_folder(&www, &root.join("www")) {
            Ok(out) => {
                total_copied += out.files_copied;
                total_skipped += out.files_skipped;
            }
            Err(err) => {
                return WorkerMessage::Error {
                    tag: WorkerActionTag::MigrateLegacy,
                    code: err.code().to_string(),
                    message: err.to_string(),
                };
            }
        }
    }
    if copy_bins {
        let src_bin = src_root.join("bin");
        if src_bin.is_dir() {
            match migrate_legacy_folder(&src_bin, &root.join("bin")) {
                Ok(out) => {
                    total_copied += out.files_copied;
                    total_skipped += out.files_skipped;
                }
                Err(err) => {
                    return WorkerMessage::Error {
                        tag: WorkerActionTag::MigrateLegacy,
                        code: err.code().to_string(),
                        message: err.to_string(),
                    };
                }
            }
        }
    }

    let _ = msg_tx.send(run_scan_and_register(
        root,
        pipe,
        engine,
        Some(root.join("bin")),
    ));
    let _ = execute(
        root,
        pipe,
        engine,
        WorkerActionTag::SitesSync,
        EngineCommand::SiteSync {
            correlation_id: new_correlation_id(),
        },
    );
    WorkerMessage::Outcome {
        tag: WorkerActionTag::MigrateLegacy,
        message: format!(
            "Copied {total_copied} file(s) into Marshal ({total_skipped} existing file(s) preserved). You can safely uninstall the old stack anytime."
        ),
        services: Vec::new(),
        events: Vec::new(),
        data: serde_json::Value::Null,
    }
}

fn run_system_integration_action(
    root: &Path,
    pipe: &PipeTarget,
    engine: &mut Option<Engine>,
) -> WorkerMessage {
    let hosts_res = apply_hosts_elevated(root, pipe, engine);
    if let WorkerMessage::Error { code, message, .. } = hosts_res {
        return WorkerMessage::Error {
            tag: WorkerActionTag::SystemIntegrate,
            code,
            message,
        };
    }
    let tls_res = trust_root_ca_elevated(root, pipe, engine);
    if let WorkerMessage::Error { code, message, .. } = tls_res {
        return WorkerMessage::Error {
            tag: WorkerActionTag::SystemIntegrate,
            code,
            message,
        };
    }
    WorkerMessage::Outcome {
        tag: WorkerActionTag::SystemIntegrate,
        message: "Windows hosts synced, DNS flushed, and Local Root CA trusted.".into(),
        services: Vec::new(),
        events: Vec::new(),
        data: serde_json::Value::Null,
    }
}

fn trust_status_msg(root: &Path) -> WorkerMessage {
    trust_status_msg_with_probe(root, is_root_ca_trusted)
}

fn trust_status_msg_with_probe(root: &Path, probe: impl FnOnce(&Path) -> bool) -> WorkerMessage {
    let ca_pem = TlsManager::new(root.to_path_buf()).ca_cert_path();
    let trusted = probe(&ca_pem);
    WorkerMessage::Outcome {
        tag: WorkerActionTag::TrustStatus,
        message: if trusted {
            "Local Root CA is trusted".into()
        } else {
            "Local Root CA is not trusted yet".into()
        },
        services: Vec::new(),
        events: Vec::new(),
        data: serde_json::Value::Bool(trusted),
    }
}

fn emit_port_conflict_diag(root: &Path, service_id: &str, msg_tx: &Sender<WorkerMessage>) {
    let prefs =
        Preferences::load_for_root(root).unwrap_or_else(|_| Preferences::defaults_for_root(root));
    let Some(svc) = prefs.services.iter().find(|s| s.id == service_id) else {
        return;
    };
    let diag = diagnose_port_conflict(svc.port);
    let banner = PortConflictBanner {
        service_id: svc.id.clone(),
        service_label: svc.label.clone(),
        port: diag.port,
        owner_pid: diag.owner_pid,
        owner_name: diag.owner_name,
        suggested_port: diag.suggested_port,
    };
    let _ = msg_tx.send(WorkerMessage::Outcome {
        tag: WorkerActionTag::PortConflictDiag,
        message: format!("Port {} conflict detected for {}", diag.port, svc.label),
        services: Vec::new(),
        events: Vec::new(),
        data: serde_json::to_value(banner).unwrap_or(serde_json::Value::Null),
    });
}

fn resolve_port_conflict_action(
    root: &Path,
    pipe: &PipeTarget,
    engine: &mut Option<Engine>,
    service_id: &str,
    new_port: u16,
    msg_tx: &Sender<WorkerMessage>,
) -> WorkerMessage {
    let mut prefs = match Preferences::load_for_root(root) {
        Ok(p) => p,
        Err(err) => {
            return WorkerMessage::Error {
                tag: WorkerActionTag::ResolvePortConflict,
                code: err.code().to_string(),
                message: err.to_string(),
            };
        }
    };
    if let Some(svc) = prefs.services.iter_mut().find(|s| s.id == service_id) {
        svc.port = new_port;
    } else {
        return WorkerMessage::Error {
            tag: WorkerActionTag::ResolvePortConflict,
            code: "E_SERVICE_NOT_FOUND".into(),
            message: format!("unknown service '{service_id}'"),
        };
    }
    if let Err(err) = prefs.save_for_root(root) {
        return WorkerMessage::Error {
            tag: WorkerActionTag::ResolvePortConflict,
            code: err.code().to_string(),
            message: err.to_string(),
        };
    }

    let bin_dir = prefs.resolved_bin_dir(root);
    let _ = msg_tx.send(run_scan_and_register(
        root,
        pipe,
        engine,
        Some(bin_dir.clone()),
    ));
    if let Ok(scan) = BinScanner::scan(&bin_dir) {
        let _ = bootstrap_service(root, service_id, &prefs, &scan);
    }
    if matches!(service_id, "apache" | "nginx") {
        let _ = execute(
            root,
            pipe,
            engine,
            WorkerActionTag::SitesSync,
            EngineCommand::SiteSync {
                correlation_id: new_correlation_id(),
            },
        );
    }
    let start_msg = execute(
        root,
        pipe,
        engine,
        WorkerActionTag::ServiceOp,
        EngineCommand::Start {
            id: service_id.to_string(),
            correlation_id: new_correlation_id(),
            idempotency_key: new_idempotency_key(),
        },
    );
    let _ = msg_tx.send(start_msg);

    WorkerMessage::Outcome {
        tag: WorkerActionTag::ResolvePortConflict,
        message: format!("Switched {service_id} to port {new_port} and started service."),
        services: Vec::new(),
        events: Vec::new(),
        data: serde_json::to_value(prefs).unwrap_or(serde_json::Value::Null),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::Duration;

    #[test]
    fn startup_failure_reports_persisted_preferences_without_touching_registry() {
        struct DeniedStartup;
        impl StartupRegistry for DeniedStartup {
            fn is_enabled(&self) -> Result<bool, MarshalError> {
                Ok(false)
            }
            fn set_enabled(&self, _: &Path, _: bool) -> Result<(), MarshalError> {
                Err(MarshalError::Platform {
                    operation: "test startup registration".into(),
                    detail: "access denied".into(),
                })
            }
        }
        let root =
            std::env::temp_dir().join(format!("marshal-startup-result-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let mut prefs = Preferences::defaults_for_root(&root);
        prefs.general.run_at_startup = true;
        for executable in [
            Ok(PathBuf::from("C:/fixture/marshal-desktop.exe")),
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "fixture executable denied",
            )),
        ] {
            let message = save_preferences_with_startup(&root, &prefs, &DeniedStartup, executable);
            match message {
                WorkerMessage::Error {
                    tag: WorkerActionTag::SavePreferences,
                    message,
                    ..
                } => {
                    assert!(message.contains("Preferences were saved"));
                    assert!(message.contains("startup registration was not confirmed"));
                }
                other => panic!("incorrect startup outcome: {other:?}"),
            }
            assert!(
                Preferences::load_for_root(&root)
                    .unwrap()
                    .general
                    .run_at_startup
            );
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn existing_owner_is_probed_before_recovery_and_uncertainty_preserves_token() {
        let root = std::env::temp_dir().join(format!(
            "marshal-desktop-owner-probe-{}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let mut owner = Engine::new(
            root.clone(),
            Box::new(WindowsSupervisor::new()),
            Box::new(WindowsPortInspector::new()),
        )
        .unwrap();
        owner
            .apply(EngineCommand::Register {
                id: "fixture".into(),
                program: PathBuf::from("C:/fixture/service.exe"),
                args: vec![],
                port: None,
                grace_ms: None,
                correlation_id: "fixture".into(),
                idempotency_key: "fixture".into(),
            })
            .unwrap();
        let journal = root.join("data/journal.jsonl");
        let before = fs::read(&journal).unwrap();
        let owner = Arc::new(Mutex::new(owner));
        let server_owner = owner.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = stop.clone();
        let server_root = root.clone();
        let thread = std::thread::spawn(move || {
            WindowsNamedPipe::new().serve(
                &server_root,
                server_stop,
                Arc::new(move |request| {
                    marshal_services::handle_request(&mut server_owner.lock().unwrap(), request)
                }),
            )
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while !root.join("data/ipc.token").exists() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        let token = fs::read(root.join("data/ipc.token")).unwrap();
        let (local, pipe) = open_backend(&root).unwrap();
        assert!(local.is_none());
        assert!(pipe.0.is_some());
        assert_eq!(fs::read(&journal).unwrap(), before);
        let worker = DesktopWorker::spawn(root.clone(), Arc::new(|| {}));
        worker.send(WorkerCommand::RefreshStatus);
        assert!(matches!(
            worker.recv_timeout(Duration::from_secs(3)).unwrap(),
            WorkerMessage::Outcome { .. }
        ));
        drop(worker);
        assert_eq!(fs::read(root.join("data/ipc.token")).unwrap(), token);
        fs::write(root.join("data/ipc.token"), b"wrong-but-do-not-delete").unwrap();
        assert!(open_backend(&root).is_err());
        assert_eq!(
            fs::read(root.join("data/ipc.token")).unwrap(),
            b"wrong-but-do-not-delete"
        );
        assert_eq!(fs::read(&journal).unwrap(), before);
        fs::write(root.join("data/ipc.token"), &token).unwrap();
        stop.store(true, Ordering::Relaxed);
        thread.join().unwrap().unwrap();
        // Confirmed pipe absence still cannot override a live root owner.
        fs::write(root.join("data/ipc.token"), b"retained-owner-token").unwrap();
        assert!(matches!(
            open_backend(&root),
            Err(MarshalError::EngineOwned { .. })
        ));
        assert_eq!(
            fs::read(root.join("data/ipc.token")).unwrap(),
            b"retained-owner-token"
        );
        drop(owner);
        let (local, pipe) = open_backend(&root).unwrap();
        assert!(local.is_some());
        assert!(pipe.0.is_none());
        drop(local);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn ca_trust_status_uses_tls_manager_certificate_and_probe_result() {
        let root = Path::new("C:/Marshal root");
        for trusted in [true, false] {
            let message = trust_status_msg_with_probe(root, |path| {
                assert_eq!(path, root.join("data/ca/ca.crt"));
                trusted
            });
            match message {
                WorkerMessage::Outcome {
                    tag, data, message, ..
                } => {
                    assert!(matches!(tag, WorkerActionTag::TrustStatus));
                    assert_eq!(data, serde_json::Value::Bool(trusted));
                    assert_eq!(
                        message,
                        if trusted {
                            "Local Root CA is trusted"
                        } else {
                            "Local Root CA is not trusted yet"
                        }
                    );
                }
                other => panic!("unexpected trust status: {other:?}"),
            }
        }
    }

    #[test]
    fn worker_executes_status_and_templates_off_ui_thread() {
        let root = std::env::temp_dir().join(format!("marshal-desktop-w-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let worker = DesktopWorker::spawn(root.clone(), Arc::new(|| {}));
        worker.send(WorkerCommand::RefreshStatus);
        let msg = worker.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(
            msg,
            WorkerMessage::Outcome {
                tag: WorkerActionTag::Status,
                ..
            }
        ));

        worker.send(WorkerCommand::LoadTemplates);
        let msg2 = worker.recv_timeout(Duration::from_secs(5)).unwrap();
        match msg2 {
            WorkerMessage::Outcome {
                tag: WorkerActionTag::ProjectTemplates,
                data,
                ..
            } => {
                assert!(data.as_array().unwrap().len() >= 5);
            }
            other => panic!("unexpected worker response: {other:?}"),
        }

        // Desktop worker also serves local named-pipe IPC and cleans up ipc.token on drop
        let token_file = root.join("data").join("ipc.token");
        for _ in 0..200 {
            if token_file.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let ipc_resp = WindowsNamedPipe::new()
            .call(
                &root,
                &IpcRequest {
                    schema_version: SCHEMA_VERSION,
                    token: String::new(),
                    command: EngineCommand::Status {
                        id: None,
                        correlation_id: new_correlation_id(),
                    },
                },
            )
            .unwrap();
        assert!(matches!(ipc_resp, IpcResponse::Ok(o) if o.status.daemon));

        drop(worker);
        assert!(!root.join("data/ipc.token").exists());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn worker_recovers_from_stale_ipc_token_without_error() {
        let root = std::env::temp_dir().join(format!(
            "marshal-desktop-stale-token-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("data")).unwrap();
        fs::write(
            root.join("data").join("ipc.token"),
            "stale-corrupt-token-from-crashed-session",
        )
        .unwrap();

        let worker = DesktopWorker::spawn(root.clone(), Arc::new(|| {}));
        worker.send(WorkerCommand::RefreshStatus);
        let msg = worker.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(
            matches!(
                msg,
                WorkerMessage::Outcome {
                    tag: WorkerActionTag::Status,
                    ..
                }
            ),
            "expected Status Outcome after stale token recovery, got: {msg:?}"
        );

        worker.send(WorkerCommand::LoadTemplates);
        let msg2 = worker.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(
            matches!(
                msg2,
                WorkerMessage::Outcome {
                    tag: WorkerActionTag::ProjectTemplates,
                    ..
                }
            ),
            "expected ProjectTemplates Outcome after stale token recovery, got: {msg2:?}"
        );

        drop(worker);
        assert!(!root.join("data/ipc.token").exists());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn external_ipc_client_connects_to_desktop_hosted_pipe_with_token() {
        let root =
            std::env::temp_dir().join(format!("marshal-desktop-ext-ipc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let worker = DesktopWorker::spawn(root.clone(), Arc::new(|| {}));
        let token_file = root.join("data").join("ipc.token");
        for _ in 0..200 {
            if token_file.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            token_file.exists(),
            "desktop worker should publish ipc.token"
        );

        let ipc_resp = WindowsNamedPipe::new()
            .call(
                &root,
                &IpcRequest {
                    schema_version: SCHEMA_VERSION,
                    token: String::new(),
                    command: EngineCommand::Status {
                        id: None,
                        correlation_id: new_correlation_id(),
                    },
                },
            )
            .unwrap();
        assert!(
            matches!(ipc_resp, IpcResponse::Ok(o) if o.status.daemon),
            "expected Ok(daemon: true) from desktop-hosted pipe"
        );

        drop(worker);
        assert!(!token_file.exists());
        let _ = fs::remove_dir_all(root);
    }
    #[test]
    fn proxy_change_requires_explicit_command_and_reports_failure() {
        let root = PathBuf::from("C:/fixture");
        let result = proxy_bypass_action(&root, |tld| {
            assert_eq!(tld, "test");
            Err("fixture registry write denied; settings unchanged".into())
        });
        assert!(
            matches!(result, WorkerMessage::Error { ref code, .. } if code == "E_PROXY_SETTINGS")
        );
        let result = proxy_bypass_action(&root, |_| Ok(false));
        assert!(
            matches!(result, WorkerMessage::Outcome { ref data, .. } if data["changed"] == false)
        );
        // Audit all worker arms: there is one writer dispatch, exclusively in the
        // explicit ApplyProxyBypass arm. Refresh/start/install paths cannot invoke it.
        let source = include_str!("worker.rs");
        let production = source.split("#[cfg(test)]").next().unwrap();
        assert_eq!(
            production
                .matches("proxy_bypass_action(&root, ensure_local_proxy_bypass)")
                .count(),
            1
        );
        assert!(production.contains("WorkerCommand::ApplyProxyBypass =>"));
        assert!(!production.contains("ensure_proxy_bypass_for_root"));
    }
}

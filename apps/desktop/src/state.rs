//! Pure, headless-testable UI state and reducer for `marshal-desktop`.

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};

use marshal_core::{
    display_clean_path, EngineEvent, Preferences, ServicePortConfig, ServiceSnapshot, ServiceState,
};
use marshal_packages::{
    CatalogEntry, LaragonImportReport, LaragonInspectReport, LegacyStackInfo, PhpIniState,
    PhpQuickSettings, ScanResult,
};
use marshal_sites::{ProjectCardInfo, SnapshotManifest};
use serde::{Deserialize, Serialize};

pub const MAX_LOGS: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DashboardTab {
    Services,
    Projects,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreferencesTab {
    General,
    ServicesAndPorts,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActiveModal {
    None,
    SetupWizard,
    QuickApp,
    CloneProject,
    Runtimes,
    Tls,
    Logs,
    Hosts,
    About,
    Database,
    PathViewer,
    Netstat,
    DeleteProjectConfirm(String),
    Preferences(PreferencesTab),
    PhpQuickSettings,
    PhpExtensions,
    MysqlCreateDb,
    MysqlRootPassword,
    Snapshots(String),
    McpIntegration,
    VpnGuide,
    LaragonImport,
    MobileQr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpClientPreset {
    CursorClaudeCline,
    Codex,
    VsCode,
    OpenCode,
    Generic,
}

impl McpClientPreset {
    pub const ALL: [Self; 5] = [
        Self::CursorClaudeCline,
        Self::Codex,
        Self::VsCode,
        Self::OpenCode,
        Self::Generic,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::CursorClaudeCline => "Cursor / Cline / Kilo",
            Self::Codex => "Codex",
            Self::VsCode => "VS Code",
            Self::OpenCode => "OpenCode",
            Self::Generic => "Generic / Harness",
        }
    }

    pub fn target_hint(self) -> &'static str {
        match self {
            Self::CursorClaudeCline => {
                "Target: ~/.cursor/mcp.json  |  claude_desktop_config.json  |  Cline / Kilo Code"
            }
            Self::Codex => "Target: ~/.codex/config.toml  (or run the CLI command below)",
            Self::VsCode => "Target: .vscode/mcp.json",
            Self::OpenCode => "Target: opencode.json  (or ~/.config/opencode/opencode.json)",
            Self::Generic => "Target: Any stdio MCP harness (DeepSeek, custom agents, etc.)",
        }
    }
}

fn toml_literal(value: &str) -> String {
    if !value.contains('\'') {
        format!("'{value}'")
    } else {
        serde_json::to_string(value).unwrap_or_else(|_| format!("\"{value}\""))
    }
}

/// Formats an MCP client configuration snippet for `preset` with properly escaped Windows paths.
pub fn format_mcp_snippet(preset: McpClientPreset, marshal_exe: &str, root: &str) -> String {
    match preset {
        McpClientPreset::CursorClaudeCline => serde_json::to_string_pretty(&serde_json::json!({
            "mcpServers": {
                "marshal": {
                    "command": marshal_exe,
                    "args": ["mcp", "--root", root]
                }
            }
        }))
        .unwrap_or_default(),
        McpClientPreset::Codex => {
            let exe_toml = toml_literal(marshal_exe);
            let root_toml = toml_literal(root);
            format!(
                "[mcp_servers.marshal]\n\
                 command = {exe_toml}\n\
                 args = ['mcp', '--root', {root_toml}]\n\n\
                 # Or via Codex CLI:\n\
                 codex mcp add marshal -- \"{marshal_exe}\" mcp --root \"{root}\""
            )
        }
        McpClientPreset::VsCode => serde_json::to_string_pretty(&serde_json::json!({
            "servers": {
                "marshal": {
                    "type": "stdio",
                    "command": marshal_exe,
                    "args": ["mcp", "--root", root]
                }
            }
        }))
        .unwrap_or_default(),
        McpClientPreset::OpenCode => serde_json::to_string_pretty(&serde_json::json!({
            "mcp": {
                "marshal": {
                    "type": "local",
                    "command": [marshal_exe, "mcp", "--root", root]
                }
            }
        }))
        .unwrap_or_default(),
        McpClientPreset::Generic => serde_json::to_string_pretty(&serde_json::json!({
            "transport": "stdio",
            "command": marshal_exe,
            "args": ["mcp", "--root", root],
            "cli": format!("\"{marshal_exe}\" mcp --root \"{root}\"")
        }))
        .unwrap_or_default(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BannerKind {
    Info,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BannerMessage {
    pub kind: BannerKind,
    pub code: Option<String>,
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerActionTag {
    Status,
    StartAll,
    StopAll,
    ServiceOp,
    SitesList,
    SitesSync,
    TlsInit,
    TlsStatus,
    TlsTrustPreview,
    ProjectTemplates,
    ProjectCreate,
    RuntimesList,
    DbList,
    DbInit,
    DbBackup,
    DbBackups,
    DbRestore,
    PortCheck,
    SavePreferences,
    Netstat,
    IsolatedPath,
    CloneProject,
    DeleteProject,
    OpenHeidiSql,
    OpenNotepadPp,
    ScanBin,
    PhpIniRead,
    PhpIniSave,
    MysqlCreateDb,
    MysqlSetPassword,
    MysqlGetPassword,
    VhostList,
    CatalogList,
    CatalogInstall,
    ElevatedHostsSync,
    ElevatedTlsTrust,
    HostsStatus,
    ProjectCards,
    PinProjectPhp,
    OpenCodeEditor,
    LegacyScan,
    MigrateLegacy,
    SystemIntegrate,
    TrustStatus,
    PortConflictDiag,
    ResolvePortConflict,
    SnapshotList,
    SnapshotCreate,
    SnapshotRestore,
    SnapshotDelete,
    MysqlListDbs,
    TunnelStart,
    TunnelStop,
    ProxyStatus,
    ProxyBypass,
    LaragonInspect,
    LaragonImport,
    McpAutoConnect,
    LanPreview,
    QrExport,
}

#[derive(Debug, Clone)]
pub enum WorkerMessage {
    Progress {
        id: String,
        bytes_downloaded: u64,
        total_bytes: Option<u64>,
    },
    Outcome {
        tag: WorkerActionTag,
        message: String,
        services: Vec<ServiceSnapshot>,
        events: Vec<EngineEvent>,
        data: serde_json::Value,
    },
    Error {
        tag: WorkerActionTag,
        code: String,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRowView {
    pub id: String,
    pub label: String,
    pub state: ServiceState,
    pub ports_display: String,
    pub is_web: bool,
    pub ssl_enabled: bool,
    pub is_mail: bool,
    pub installed: bool,
    pub last_error: Option<String>,
    pub readiness: String,
    pub adopted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortConflictBanner {
    pub service_id: String,
    pub service_label: String,
    pub port: u16,
    pub owner_pid: Option<u32>,
    pub owner_name: String,
    pub suggested_port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickAppSummary {
    pub name: String,
    pub url: String,
    pub clean_path: String,
    pub db_status: String,
    pub hosts_hint: String,
    pub hosts_retry: bool,
}

pub struct DashboardState {
    pub active_tab: DashboardTab,
    pub modal: ActiveModal,
    pub loading: bool,
    pub visible: bool,
    pub local_ip: String,
    pub banner: Option<BannerMessage>,
    pub preferences: Preferences,
    pub draft_preferences: Preferences,
    pub draft_doc_root_text: String,
    pub draft_data_dir_text: String,
    pub draft_bin_dir_text: String,
    pub scan: ScanResult,
    pub catalog: Vec<CatalogEntry>,
    pub vhost_conf_files: Vec<PathBuf>,
    pub php_ini_state: Option<PhpIniState>,
    pub php_quick_draft: PhpQuickSettings,
    pub mysql_new_db_name: String,
    pub mysql_new_password: String,
    pub mysql_revealed_password: Option<String>,
    pub mysql_show_password: bool,
    pub live_services: Vec<ServiceSnapshot>,
    pub sites: Vec<serde_json::Value>,
    pub hosts_synced_map: BTreeMap<String, bool>,
    pub project_cards: Vec<ProjectCardInfo>,
    pub legacy_stacks: Vec<LegacyStackInfo>,
    pub wizard_custom_src: String,
    pub wizard_copy_bins: bool,
    pub wizard_status: Option<String>,
    pub initial_scan_checked: bool,
    pub root_ca_trusted: bool,
    pub port_conflict: Option<PortConflictBanner>,
    pub snapshots_list: Vec<SnapshotManifest>,
    pub snapshot_label_input: String,
    pub snapshot_files_only: bool,
    pub snapshot_confirm_restore: Option<String>,
    pub tls_status: Option<serde_json::Value>,
    pub elevation_preview: Option<serde_json::Value>,
    pub templates: Vec<serde_json::Value>,
    pub quick_app_template: String,
    pub quick_app_name: String,
    pub quick_app_https: bool,
    pub quick_app_db: String,
    pub quick_app_result: Option<String>,
    pub quick_app_summary: Option<QuickAppSummary>,
    pub quick_app_error: Option<String>,
    pub quick_app_progress: Option<String>,
    pub runtimes: Vec<serde_json::Value>,
    pub databases: Vec<serde_json::Value>,
    pub mysql_databases: Vec<String>,
    pub db_backups: Vec<serde_json::Value>,
    pub db_init_engine: String,
    pub db_init_instance: String,
    pub db_restore_instance: String,
    pub db_restore_backup_id: String,
    pub db_restore_confirm: bool,
    pub port_diag: Option<String>,
    pub netstat_output: Option<String>,
    pub isolated_path_text: Option<String>,
    pub clone_source: String,
    pub clone_target: String,
    pub qr_panel: crate::qr_panel::QrPanel,
    pub active_lan_previews: BTreeMap<String, String>,
    pub active_tunnels: BTreeMap<String, String>,
    pub tunnel_prompt_project: Option<String>,
    pub tunnel_installing_project: Option<String>,
    pub tunnel_download_progress: Option<(u64, Option<u64>)>,
    pub system_proxy_active: bool,
    pub vpn_guide_copied: bool,
    pub laragon_root_input: String,
    pub laragon_inspect: Option<LaragonInspectReport>,
    pub laragon_selected: BTreeMap<String, bool>,
    pub laragon_copy_runtimes: bool,
    pub laragon_overwrite: bool,
    pub laragon_db_overwrite: bool,
    pub laragon_source_port: String,
    pub laragon_destination_port: String,
    pub laragon_source_user: String,
    pub laragon_destination_user: String,
    pub laragon_source_password: String,
    pub laragon_destination_password: String,
    pub laragon_source_datadir: String,
    pub laragon_destination_datadir: String,
    pub laragon_source_bin: String,
    pub laragon_destination_bin: String,
    pub laragon_import_report: Option<LaragonImportReport>,
    pub mcp_preset: McpClientPreset,
    pub mcp_copied: bool,
    pub mcp_auto_connect_status: Option<String>,
    pub logs: VecDeque<String>,
}

impl DashboardState {
    pub fn new_for_root(_root: &Path, preferences: Preferences, local_ip: String) -> Self {
        let doc_text = display_clean_path(&preferences.general.document_root);
        let data_text = display_clean_path(&preferences.general.data_directory);
        let bin_text = preferences.general.bin_dir.clone();
        Self {
            active_tab: DashboardTab::Services,
            modal: ActiveModal::None,
            loading: false,
            visible: !preferences.general.run_minimized,
            local_ip,
            banner: None,
            draft_preferences: preferences.clone(),
            preferences,
            draft_doc_root_text: doc_text,
            draft_data_dir_text: data_text,
            draft_bin_dir_text: bin_text,
            scan: ScanResult::default(),
            catalog: Vec::new(),
            vhost_conf_files: Vec::new(),
            php_ini_state: None,
            php_quick_draft: PhpQuickSettings::default(),
            mysql_new_db_name: String::new(),
            mysql_new_password: String::new(),
            mysql_revealed_password: None,
            mysql_show_password: false,
            live_services: Vec::new(),
            sites: Vec::new(),
            hosts_synced_map: BTreeMap::new(),
            project_cards: Vec::new(),
            legacy_stacks: Vec::new(),
            wizard_custom_src: String::new(),
            wizard_copy_bins: false,
            wizard_status: None,
            initial_scan_checked: false,
            root_ca_trusted: false,
            port_conflict: None,
            snapshots_list: Vec::new(),
            snapshot_label_input: String::new(),
            snapshot_files_only: false,
            snapshot_confirm_restore: None,
            tls_status: None,
            elevation_preview: None,
            templates: Vec::new(),
            quick_app_template: "php".to_string(),
            quick_app_name: String::new(),
            quick_app_https: false,
            quick_app_db: String::new(),
            quick_app_result: None,
            quick_app_summary: None,
            quick_app_error: None,
            quick_app_progress: None,
            runtimes: Vec::new(),
            databases: Vec::new(),
            mysql_databases: Vec::new(),
            db_backups: Vec::new(),
            db_init_engine: "sqlite".to_string(),
            db_init_instance: "app".to_string(),
            db_restore_instance: String::new(),
            db_restore_backup_id: String::new(),
            db_restore_confirm: false,
            port_diag: None,
            netstat_output: None,
            isolated_path_text: None,
            clone_source: String::new(),
            clone_target: String::new(),
            qr_panel: crate::qr_panel::QrPanel::default(),
            active_lan_previews: BTreeMap::new(),
            active_tunnels: BTreeMap::new(),
            tunnel_prompt_project: None,
            tunnel_installing_project: None,
            tunnel_download_progress: None,
            system_proxy_active: false,
            vpn_guide_copied: false,
            laragon_root_input: r"C:\laragon".to_string(),
            laragon_inspect: None,
            laragon_selected: BTreeMap::new(),
            laragon_copy_runtimes: true,
            laragon_overwrite: false,
            laragon_db_overwrite: false,
            laragon_source_port: "3306".into(),
            laragon_destination_port: "3307".into(),
            laragon_source_user: "root".into(),
            laragon_destination_user: "root".into(),
            laragon_source_password: String::new(),
            laragon_destination_password: String::new(),
            laragon_source_datadir: String::new(),
            laragon_destination_datadir: String::new(),
            laragon_source_bin: String::new(),
            laragon_destination_bin: String::new(),
            laragon_import_report: None,
            mcp_preset: McpClientPreset::CursorClaudeCline,
            mcp_copied: false,
            mcp_auto_connect_status: None,
            logs: VecDeque::with_capacity(MAX_LOGS),
        }
    }

    pub fn open_preferences(&mut self, tab: PreferencesTab) {
        self.draft_preferences = self.preferences.clone();
        self.draft_doc_root_text = self
            .draft_preferences
            .general
            .document_root
            .to_string_lossy()
            .to_string();
        self.draft_data_dir_text = self
            .draft_preferences
            .general
            .data_directory
            .to_string_lossy()
            .to_string();
        self.draft_bin_dir_text = self.draft_preferences.general.bin_dir.clone();
        self.modal = ActiveModal::Preferences(tab);
    }

    pub fn switch_preferences_tab(&mut self, tab: PreferencesTab) {
        self.modal = ActiveModal::Preferences(tab);
    }

    pub fn enabled_service_rows(&self) -> Vec<ServiceRowView> {
        self.preferences
            .services
            .iter()
            .filter(|cfg| cfg.enabled)
            .map(|cfg| row_from_config(cfg, &self.live_services, &self.scan, &self.preferences))
            .collect()
    }

    pub fn any_service_running(&self) -> bool {
        self.enabled_service_rows().iter().any(|row| {
            matches!(
                row.state,
                ServiceState::Running | ServiceState::Starting | ServiceState::Degraded
            )
        })
    }

    pub fn active_runtime_summary(&self) -> String {
        if let Some(php) = self.scan.active(
            "php",
            self.preferences
                .active_versions
                .get("php")
                .map(String::as_str),
        ) {
            return php.display_name.clone();
        }
        for kind in ["nodejs", "python"] {
            if let Some(rt) = self.scan.active(
                kind,
                self.preferences
                    .active_versions
                    .get(kind)
                    .map(String::as_str),
            ) {
                return rt.display_name.clone();
            }
        }
        if self.runtimes.is_empty() {
            return "PHP/Node/Python".to_string();
        }
        let mut parts = Vec::new();
        for rt in self.runtimes.iter().take(2) {
            if let (Some(n), Some(v)) = (rt["name"].as_str(), rt["version"].as_str()) {
                parts.push(format!("{n} {v}"));
            }
        }
        if parts.is_empty() {
            "PHP/Node/Python".to_string()
        } else {
            parts.join(" ")
        }
    }

    pub fn begin_action(&mut self) {
        self.loading = true;
    }

    pub fn push_log(&mut self, line: String) {
        if self.logs.len() >= MAX_LOGS {
            self.logs.pop_front();
        }
        self.logs.push_back(line);
    }

    pub fn validate_quick_app_form(&self) -> Result<(), String> {
        let name = self.quick_app_name.trim();
        if name.is_empty() {
            return Err("Project name is required.".to_string());
        }
        if name.contains("..") || name.contains('/') || name.contains('\\') || name.contains(' ') {
            return Err(
                "Project name must not contain spaces, '..', or path separators.".to_string(),
            );
        }
        if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(
                "Project name may only contain ASCII letters, digits, and '-'.".to_string(),
            );
        }
        Ok(())
    }

    pub fn apply_worker_message(&mut self, msg: WorkerMessage) {
        if !matches!(msg, WorkerMessage::Progress { .. }) {
            self.loading = false;
        }
        match msg {
            WorkerMessage::Progress {
                id,
                bytes_downloaded,
                total_bytes,
            } => {
                let text = if let Some(total) = total_bytes.filter(|&t| t > 0) {
                    let pct = (bytes_downloaded.saturating_mul(100) / total).min(100);
                    format!("Downloading {id}... {pct}% ({bytes_downloaded}/{total} bytes)")
                } else {
                    format!("Downloading {id}... {bytes_downloaded} bytes")
                };
                if id == "wordpress" {
                    self.quick_app_progress = Some(text.clone());
                }
                if id == "cloudflared" && self.tunnel_installing_project.is_some() {
                    self.tunnel_download_progress = Some((bytes_downloaded, total_bytes));
                }
                self.banner = Some(BannerMessage {
                    kind: BannerKind::Info,
                    code: None,
                    text,
                });
            }
            WorkerMessage::Outcome {
                tag,
                message,
                services,
                events,
                data,
            } => {
                if !services.is_empty()
                    || matches!(
                        tag,
                        WorkerActionTag::Status
                            | WorkerActionTag::ServiceOp
                            | WorkerActionTag::StartAll
                            | WorkerActionTag::StopAll
                            | WorkerActionTag::ScanBin
                            | WorkerActionTag::CatalogInstall
                    )
                {
                    self.live_services = services;
                }
                for event in events {
                    self.push_log(marshal_commands::event_text(&event));
                }
                if !matches!(
                    tag,
                    WorkerActionTag::Status
                        | WorkerActionTag::VhostList
                        | WorkerActionTag::PhpIniRead
                        | WorkerActionTag::MysqlGetPassword
                        | WorkerActionTag::CatalogList
                        | WorkerActionTag::HostsStatus
                        | WorkerActionTag::ProjectCards
                        | WorkerActionTag::LegacyScan
                        | WorkerActionTag::TrustStatus
                        | WorkerActionTag::PortConflictDiag
                        | WorkerActionTag::SnapshotList
                        | WorkerActionTag::MysqlListDbs
                ) {
                    self.banner = Some(BannerMessage {
                        kind: BannerKind::Info,
                        code: None,
                        text: message.clone(),
                    });
                    self.push_log(format!("OK: {message}"));
                }
                match tag {
                    WorkerActionTag::SitesList => {
                        if let Some(arr) = data.as_array() {
                            self.sites = arr.clone();
                        }
                    }
                    WorkerActionTag::SitesSync => {
                        if let Some(arr) = data["sites"].as_array() {
                            self.sites = arr.clone();
                        }
                    }
                    WorkerActionTag::TlsInit | WorkerActionTag::TlsStatus => {
                        self.tls_status = Some(data);
                    }
                    WorkerActionTag::TlsTrustPreview => {
                        self.elevation_preview = Some(data);
                    }
                    WorkerActionTag::ProjectTemplates => {
                        if let Some(arr) = data.as_array() {
                            self.templates = arr.clone();
                        }
                    }
                    WorkerActionTag::ProjectCreate => {
                        self.quick_app_progress = None;
                        self.quick_app_error = None;
                        self.quick_app_result = Some(message.clone());
                        let name = data["name"]
                            .as_str()
                            .unwrap_or(&self.quick_app_name)
                            .to_string();
                        let url = data["url"]
                            .as_str()
                            .map(str::to_string)
                            .unwrap_or_else(|| format!("http://{name}.test"));
                        let raw_path = data["path"].as_str().unwrap_or("");
                        let clean_path = if raw_path.is_empty() {
                            String::new()
                        } else {
                            display_clean_path(Path::new(raw_path))
                        };
                        let db_status = data["db_status"]
                            .as_str()
                            .map(str::to_string)
                            .unwrap_or_else(|| {
                                data["database"]["instance"]["engine"]
                                    .as_str()
                                    .map(|e| format!("Initialized {e} instance"))
                                    .unwrap_or_else(|| "None".to_string())
                            });
                        let hosts_hint = data["hosts_hint"]
                            .as_str()
                            .map(str::to_string)
                            .unwrap_or_else(|| {
                                "Run Hosts Sync (via 'h' -> Sync Hosts) if .test domain is not yet in Windows hosts."
                                    .to_string()
                            });
                        let hosts_retry = data["hosts_retry"].as_bool().unwrap_or(false);
                        self.quick_app_summary = Some(QuickAppSummary {
                            name,
                            url,
                            clean_path,
                            db_status,
                            hosts_hint,
                            hosts_retry,
                        });
                    }
                    WorkerActionTag::RuntimesList => {
                        if let Some(arr) = data["installed"].as_array() {
                            self.runtimes = arr.clone();
                        }
                    }
                    WorkerActionTag::DbList => {
                        if let Some(arr) = data.as_array() {
                            self.databases = arr.clone();
                        }
                    }
                    WorkerActionTag::MysqlListDbs => {
                        if let Ok(list) = serde_json::from_value::<Vec<String>>(data) {
                            self.mysql_databases = list;
                        }
                    }
                    WorkerActionTag::DbBackups => {
                        if let Some(arr) = data.as_array() {
                            self.db_backups = arr.clone();
                        }
                    }
                    WorkerActionTag::PortCheck => {
                        self.port_diag = Some(message);
                    }
                    WorkerActionTag::SavePreferences => {
                        if let Ok(saved) = serde_json::from_value::<Preferences>(data) {
                            self.preferences = saved;
                        }
                    }
                    WorkerActionTag::Netstat => {
                        self.netstat_output = data.as_str().map(|s| s.to_string());
                    }
                    WorkerActionTag::IsolatedPath => {
                        self.isolated_path_text = data.as_str().map(|s| s.to_string());
                    }
                    WorkerActionTag::OpenHeidiSql => {
                        if data.as_bool() == Some(false) {
                            self.modal = ActiveModal::Database;
                            self.banner = Some(BannerMessage {
                                kind: BannerKind::Info,
                                code: None,
                                text: "HeidiSQL not found; opened built-in Database Manager."
                                    .into(),
                            });
                        }
                    }
                    WorkerActionTag::ScanBin => {
                        if let Ok(parsed) = serde_json::from_value::<ScanResult>(data) {
                            self.scan = parsed;
                        }
                        if !self.initial_scan_checked {
                            self.initial_scan_checked = true;
                            if !self.preferences.general.onboarding_completed
                                && self.scan.items.is_empty()
                                && self.modal == ActiveModal::None
                            {
                                self.modal = ActiveModal::SetupWizard;
                            }
                        }
                    }
                    WorkerActionTag::ProjectCards | WorkerActionTag::PinProjectPhp => {
                        if let Ok(cards) = serde_json::from_value::<Vec<ProjectCardInfo>>(data) {
                            self.project_cards = cards;
                        }
                    }
                    WorkerActionTag::LegacyScan => {
                        if let Ok(stacks) = serde_json::from_value::<Vec<LegacyStackInfo>>(data) {
                            self.legacy_stacks = stacks;
                        }
                    }
                    WorkerActionTag::MigrateLegacy | WorkerActionTag::SystemIntegrate => {
                        self.wizard_status = Some(message);
                        if tag == WorkerActionTag::SystemIntegrate {
                            self.root_ca_trusted = true;
                        }
                    }
                    WorkerActionTag::TrustStatus => {
                        let trusted = data.as_bool().unwrap_or(false);
                        self.root_ca_trusted = trusted;
                        if self.modal != ActiveModal::QuickApp {
                            self.quick_app_https = trusted;
                        }
                    }
                    WorkerActionTag::PortConflictDiag => {
                        if let Ok(banner) = serde_json::from_value::<PortConflictBanner>(data) {
                            self.port_conflict = Some(banner);
                        }
                    }
                    WorkerActionTag::ResolvePortConflict => {
                        self.port_conflict = None;
                        if let Ok(saved) = serde_json::from_value::<Preferences>(data) {
                            self.preferences = saved;
                        }
                    }
                    WorkerActionTag::SnapshotList => {
                        if let Ok(items) = serde_json::from_value::<Vec<SnapshotManifest>>(data) {
                            self.snapshots_list = items;
                        }
                    }
                    WorkerActionTag::SnapshotCreate
                    | WorkerActionTag::SnapshotRestore
                    | WorkerActionTag::SnapshotDelete => {
                        self.snapshot_confirm_restore = None;
                        if tag == WorkerActionTag::SnapshotCreate {
                            self.snapshot_label_input.clear();
                        }
                    }
                    WorkerActionTag::OpenCodeEditor => {}
                    WorkerActionTag::CatalogList => {
                        if let Ok(entries) = serde_json::from_value::<Vec<CatalogEntry>>(data) {
                            self.catalog = entries;
                        }
                    }
                    WorkerActionTag::CatalogInstall => {
                        if let Ok(parsed) =
                            serde_json::from_value::<ScanResult>(data["scan"].clone())
                        {
                            self.scan = parsed;
                        }
                    }
                    WorkerActionTag::PhpIniRead | WorkerActionTag::PhpIniSave => {
                        if let Ok(parsed) = serde_json::from_value::<PhpIniState>(data) {
                            self.php_quick_draft = parsed.quick_settings.clone();
                            self.php_ini_state = Some(parsed);
                        }
                    }
                    WorkerActionTag::VhostList => {
                        if let Ok(files) = serde_json::from_value::<Vec<PathBuf>>(data) {
                            self.vhost_conf_files = files;
                        }
                    }
                    WorkerActionTag::MysqlGetPassword => {
                        self.mysql_revealed_password = data.as_str().map(str::to_string);
                    }
                    WorkerActionTag::MysqlCreateDb => {
                        self.mysql_new_db_name.clear();
                    }
                    WorkerActionTag::MysqlSetPassword => {
                        self.mysql_new_password.clear();
                        self.mysql_revealed_password = None;
                    }
                    WorkerActionTag::HostsStatus => {
                        if let Ok(map) = serde_json::from_value::<BTreeMap<String, bool>>(data) {
                            self.hosts_synced_map = map;
                        }
                    }
                    WorkerActionTag::ElevatedHostsSync => {
                        if let Ok(map) = serde_json::from_value::<BTreeMap<String, bool>>(data) {
                            self.hosts_synced_map = map;
                        }
                        if let Some(summary) = &mut self.quick_app_summary {
                            summary.hosts_retry = false;
                            summary.hosts_hint =
                                "Windows hosts updated and DNS cache flushed.".to_string();
                        }
                    }
                    WorkerActionTag::ElevatedTlsTrust => {
                        self.root_ca_trusted = true;
                        if !data.is_null() {
                            self.tls_status = Some(data);
                        }
                    }
                    WorkerActionTag::TunnelStart | WorkerActionTag::TunnelStop => {
                        self.qr_panel.sharing = false;
                        self.qr_panel.status = message.clone();
                        self.tunnel_prompt_project = None;
                        self.tunnel_installing_project = None;
                        self.tunnel_download_progress = None;
                        if let Ok(map) = serde_json::from_value::<BTreeMap<String, String>>(data) {
                            self.active_tunnels = map;
                        }
                    }
                    WorkerActionTag::LanPreview => {
                        if let Ok(map) = serde_json::from_value::<BTreeMap<String, String>>(data) {
                            self.active_lan_previews = map;
                        }
                        self.qr_panel.status = "LAN preview updated.".into();
                    }
                    WorkerActionTag::QrExport => {
                        self.qr_panel.exporting = false;
                        self.qr_panel.status =
                            format!("Saved {}", data.as_str().unwrap_or("QR card"));
                    }
                    WorkerActionTag::ProxyBypass => {}
                    WorkerActionTag::ProxyStatus => {
                        self.system_proxy_active = data.as_bool().unwrap_or(false);
                        if self.system_proxy_active
                            && !self.preferences.general.vpn_guide_seen
                            && self.modal == ActiveModal::None
                        {
                            self.vpn_guide_copied = false;
                            self.modal = ActiveModal::VpnGuide;
                        }
                    }
                    WorkerActionTag::LaragonInspect => {
                        if let Ok(report) = serde_json::from_value::<LaragonInspectReport>(data) {
                            self.laragon_selected.clear();
                            for proj in &report.projects {
                                self.laragon_selected.insert(proj.name.clone(), true);
                            }
                            self.laragon_inspect = Some(report);
                        }
                    }
                    WorkerActionTag::LaragonImport => {
                        if let Ok(report) = serde_json::from_value::<LaragonImportReport>(data) {
                            self.laragon_import_report = Some(report);
                        }
                    }
                    WorkerActionTag::McpAutoConnect => {
                        self.mcp_auto_connect_status = Some(message);
                    }
                    WorkerActionTag::Status
                    | WorkerActionTag::StartAll
                    | WorkerActionTag::StopAll
                    | WorkerActionTag::ServiceOp
                    | WorkerActionTag::DbInit
                    | WorkerActionTag::DbBackup
                    | WorkerActionTag::DbRestore
                    | WorkerActionTag::CloneProject
                    | WorkerActionTag::DeleteProject
                    | WorkerActionTag::OpenNotepadPp => {}
                }
            }
            WorkerMessage::Error { tag, code, message } => {
                if matches!(tag, WorkerActionTag::LanPreview | WorkerActionTag::QrExport) {
                    self.qr_panel.status = message.clone();
                    self.qr_panel.exporting = false;
                }
                if tag == WorkerActionTag::TunnelStart {
                    self.qr_panel.sharing = false;
                    self.qr_panel.status = message.clone();
                    self.tunnel_installing_project = None;
                    self.tunnel_download_progress = None;
                }
                if code == "E_CLOUDFLARED_MISSING" {
                    self.tunnel_prompt_project = Some(message.clone());
                    self.push_log(format!(
                        "INFO [{code}] ({tag:?}): cloudflared not found for '{message}'"
                    ));
                    return;
                }
                let display_text = if code == "E_SERVICE_NOT_FOUND" {
                    format!(
                        "{message} — click Install next to the service or set Bin Directory in Preferences."
                    )
                } else if code == "E_UNVERIFIED_CATALOG_ENTRY" {
                    format!(
                        "{message} (Official SHA-256 pin is pending verification; place binaries in Bin Directory or pin checksum in config/catalog.toml)."
                    )
                } else {
                    message.clone()
                };
                if tag == WorkerActionTag::ProjectCreate {
                    self.quick_app_progress = None;
                    self.quick_app_error = Some(display_text.clone());
                }
                self.banner = Some(BannerMessage {
                    kind: BannerKind::Error,
                    code: None,
                    text: display_text,
                });
                self.push_log(format!("ERROR [{code}] ({tag:?}): {message}"));
            }
        }
    }
}

fn row_from_config(
    cfg: &ServicePortConfig,
    live: &[ServiceSnapshot],
    scan: &ScanResult,
    prefs: &Preferences,
) -> ServiceRowView {
    let snap = live.iter().find(|s| s.id == cfg.id);
    let state = snap.map(|s| s.state).unwrap_or(ServiceState::Stopped);
    let last_error = snap.and_then(|s| s.last_error.clone());
    let discovered = scan.active(
        &cfg.id,
        prefs.active_versions.get(&cfg.id).map(String::as_str),
    );
    let label = discovered
        .map(|bin| bin.display_name.clone())
        .unwrap_or_else(|| cfg.label.clone());
    let installed = discovered.is_some() || snap.is_some();
    let ports_display = if cfg.ssl_supported && cfg.ssl_enabled {
        format!("{}/{}", cfg.port, cfg.ssl_port)
    } else if let Some(wp) = cfg.web_port {
        format!("{}/{}", cfg.port, wp)
    } else {
        cfg.port.to_string()
    };
    ServiceRowView {
        id: cfg.id.clone(),
        label,
        state,
        ports_display,
        is_web: cfg.ssl_supported,
        ssl_enabled: cfg.ssl_supported && cfg.ssl_enabled,
        is_mail: cfg.id == "mailpit",
        installed,
        last_error,
        readiness: snap
            .map(|s| s.readiness.clone())
            .unwrap_or_else(|| "not started".into()),
        adopted: snap.is_some_and(|s| s.adopted),
    }
}

// Password inputs must never be included in diagnostic state formatting.
impl std::fmt::Debug for DashboardState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DashboardState")
            .field("active_tab", &self.active_tab)
            .field("modal", &self.modal)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn legacy_automation_flags_are_unavailable_in_loaded_and_draft_state() {
        let root = std::env::temp_dir().join("marshal-auto-state");
        let prefs =
            Preferences::from_toml("[general]\nauto_backup = true\nauto_update = true\n", &root)
                .unwrap();
        let state = DashboardState::new_for_root(&root, prefs, "127.0.0.1".into());
        assert!(!state.preferences.general.auto_backup && !state.preferences.general.auto_update);
        assert!(
            !state.draft_preferences.general.auto_backup
                && !state.draft_preferences.general.auto_update
        );
    }

    #[test]
    fn start_all_stop_state_and_service_list_sync_from_preferences() {
        let root = PathBuf::from("C:\\marshal-test");
        let prefs = Preferences::defaults_for_root(&root);
        let mut state = DashboardState::new_for_root(&root, prefs, "127.0.0.1".into());

        // Default enabled services: Apache, MySQL, Mailpit
        let rows = state.enabled_service_rows();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].label, "Apache");
        assert_eq!(rows[0].ports_display, "80/443");
        assert!(!state.any_service_running());

        // Simulate Start All outcome -> any_service_running becomes true
        state.apply_worker_message(WorkerMessage::Outcome {
            tag: WorkerActionTag::StartAll,
            message: "started apache".into(),
            services: vec![ServiceSnapshot {
                id: "apache".into(),
                state: ServiceState::Running,
                revision: 1,
                pid: Some(4444),
                adopted: false,
                last_error: None,
                port: Some(80),
                readiness: "owned TCP listener".into(),
            }],
            events: Vec::new(),
            data: serde_json::Value::Null,
        });
        assert!(state.any_service_running());

        // Enabling Nginx in Services & Ports immediately updates center list after SavePreferences
        let mut updated = state.preferences.clone();
        if let Some(nginx) = updated.services.iter_mut().find(|s| s.id == "nginx") {
            nginx.enabled = true;
        }
        state.apply_worker_message(WorkerMessage::Outcome {
            tag: WorkerActionTag::SavePreferences,
            message: "preferences saved".into(),
            services: Vec::new(),
            events: Vec::new(),
            data: serde_json::to_value(&updated).unwrap(),
        });
        assert_eq!(state.enabled_service_rows().len(), 4);
    }

    #[test]
    fn share_naming_keeps_allocated_url_in_display_copy_and_qr_state() {
        let root = PathBuf::from("C:\\marshal-test");
        let prefs = Preferences::defaults_for_root(&root);
        let mut state = DashboardState::new_for_root(&root, prefs, "127.0.0.1".into());
        let url = "https://640c796f6d768f.app.lhr.life";
        state.apply_worker_message(WorkerMessage::Outcome {
            tag: WorkerActionTag::TunnelStart,
            message: format!("Shared my-test-site at {url}"),
            services: Vec::new(),
            events: Vec::new(),
            data: serde_json::json!({"my-test-site": url}),
        });
        // app.rs and qr_panel.rs read this same value for link, copy and QR.
        assert_eq!(
            state.active_tunnels.get("my-test-site").map(String::as_str),
            Some(url)
        );
        state.apply_worker_message(WorkerMessage::Outcome {
            tag: WorkerActionTag::TunnelStop,
            message: "Share stopped".into(),
            services: Vec::new(),
            events: Vec::new(),
            data: serde_json::json!({}),
        });
        assert!(state.active_tunnels.is_empty());
    }

    #[test]
    fn preferences_tab_switching_and_quick_app_validation() {
        let root = PathBuf::from("C:\\marshal-test");
        let prefs = Preferences::defaults_for_root(&root);
        let mut state = DashboardState::new_for_root(&root, prefs, "127.0.0.1".into());

        state.open_preferences(PreferencesTab::General);
        assert_eq!(
            state.modal,
            ActiveModal::Preferences(PreferencesTab::General)
        );
        state.switch_preferences_tab(PreferencesTab::ServicesAndPorts);
        assert_eq!(
            state.modal,
            ActiveModal::Preferences(PreferencesTab::ServicesAndPorts)
        );

        assert!(state.validate_quick_app_form().is_err());
        state.quick_app_name = "bad name".into();
        assert!(state.validate_quick_app_form().is_err());
        state.quick_app_name = "demo-site".into();
        assert!(state.validate_quick_app_form().is_ok());
    }

    #[test]
    fn mcp_client_presets_escape_windows_paths_with_spaces() {
        let exe = r"C:\Example Workspace\Marshal\bin\marshal.exe";
        let root = r"C:\Example Workspace\Marshal";

        for preset in [
            McpClientPreset::CursorClaudeCline,
            McpClientPreset::VsCode,
            McpClientPreset::OpenCode,
            McpClientPreset::Generic,
        ] {
            let text = format_mcp_snippet(preset, exe, root);
            let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
            let serialized = parsed.to_string();
            assert!(serialized.contains("Example Workspace"));
        }

        let codex = format_mcp_snippet(McpClientPreset::Codex, exe, root);
        assert!(codex.contains("[mcp_servers.marshal]"));
        assert!(codex.contains(&format!("command = '{exe}'")));
        assert!(codex.contains(&format!("args = ['mcp', '--root', '{root}']")));
        assert!(codex.contains(&format!(
            "codex mcp add marshal -- \"{exe}\" mcp --root \"{root}\""
        )));
    }
}

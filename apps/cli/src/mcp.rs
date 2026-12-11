use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

use marshal_commands::{dispatch, new_correlation_id, new_idempotency_key};
use marshal_core::{
    DataProtector, EngineCommand, IpcEndpoint, IpcRequest, IpcResponse, MarshalError, Preferences,
    SCHEMA_VERSION,
};
use marshal_packages::{parse_wp_db_name, BinScanner};
use marshal_platform::{
    hosts_contains_domain, is_root_ca_trusted, WindowsDataProtector, WindowsEnvironmentBuilder,
    WindowsNamedPipe, WindowsPathPolicy, WindowsPortInspector, WindowsSupervisor,
};
use marshal_services::Engine;
use marshal_sites::project::validate_project_name;
use marshal_sites::{
    inspect_project_cards, snapshot_create, snapshot_list, MysqlSnapshotContext, ProjectPins,
    TlsManager,
};
use serde_json::{json, Value};

const PROTOCOL_VERSION: &str = "2024-11-05";

pub fn run_stdio(root: &Path) -> Result<(), MarshalError> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line in stdin.lock().lines() {
        let line = line.map_err(|e| MarshalError::io("stdin", e))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<Value>(trimmed) {
            Ok(req) => handle_request(root, &req),
            Err(err) => Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": format!("Parse error: {err}") }
            })),
        };
        if let Some(resp) = response {
            let serialized = serde_json::to_string(&resp)
                .map_err(|e| MarshalError::InvalidInput(e.to_string()))?;
            writeln!(out, "{serialized}").map_err(|e| MarshalError::io("stdout", e))?;
            out.flush().map_err(|e| MarshalError::io("stdout", e))?;
        }
    }
    Ok(())
}

pub fn handle_request(root: &Path, req: &Value) -> Option<Value> {
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let id = req.get("id").cloned();

    if method == "notifications/initialized" || id.is_none() {
        return None;
    }
    let id = id.unwrap_or(Value::Null);

    let resp = match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "marshal-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        }),
        "ping" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tools": tool_definitions() }
        }),
        "tools/call" => handle_tool_call(root, id, req.get("params")),
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("Method not found: {method}") }
        }),
    };
    Some(resp)
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "marshal_status",
            "description": "Returns current Marshal service statuses and runtime summary.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "marshal_list_projects",
            "description": "Lists local web projects discovered in Marshal's document root.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "marshal_read_logs",
            "description": "Reads the tail of a Marshal or service log file.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "service": { "type": "string", "description": "Log name (e.g. marshal, apache, mysql). Defaults to marshal." },
                    "lines": { "type": "integer", "description": "Number of trailing lines to return (1-500). Defaults to 80." }
                }
            }
        },
        {
            "name": "marshal_snapshot_create",
            "description": "Creates a files + database snapshot (database failures are errors), or an explicit files-only snapshot. Auto-detects WordPress DB_NAME.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project": { "type": "string", "description": "Project folder name under www/." },
                    "label": { "type": "string", "description": "Optional human-readable snapshot label." },
                    "database": { "type": "string", "description": "Optional MySQL database name (auto-detected from wp-config.php if omitted)." },
                    "files_only": { "type": "boolean", "description": "Explicitly exclude the database. Defaults to false." }
                },
                "required": ["project"]
            }
        },
        {
            "name": "marshal_reload_service",
            "description": "Reloads a running Marshal-managed service (e.g. apache, nginx).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "service": { "type": "string", "description": "Service id (e.g. apache, nginx)." }
                },
                "required": ["service"]
            }
        },
        {
            "name": "marshal_list_snapshots",
            "description": "Lists Time-Machine snapshots available for a project.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project": { "type": "string", "description": "Project folder name under www/." }
                },
                "required": ["project"]
            }
        },
        {
            "name": "marshal_read_php_errors",
            "description": "Reads trailing lines from a project's wp-content/debug.log and Marshal PHP/Apache error logs.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project": { "type": "string", "description": "Project folder name under www/." },
                    "lines": { "type": "integer", "description": "Number of trailing lines per log (1-500). Defaults to 80." }
                },
                "required": ["project"]
            }
        },
        {
            "name": "marshal_toggle_wp_debug",
            "description": "Safely enables or disables WP_DEBUG and WP_DEBUG_LOG in wp-config.php (creating a .bak backup).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project": { "type": "string", "description": "WordPress project folder name under www/." },
                    "enabled": { "type": "boolean", "description": "Set true to enable WP_DEBUG + WP_DEBUG_LOG, false to disable." }
                },
                "required": ["project", "enabled"]
            }
        },
        {
            "name": "marshal_db_schema",
            "description": "Read-only inspection of tables and columns in a MySQL database (never returns row data or credentials).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "database": { "type": "string", "description": "MySQL database name." }
                },
                "required": ["database"]
            }
        },
        {
            "name": "marshal_site_health",
            "description": "Returns structured health diagnostics for a local project (directory, VHosts, hosts, TLS, PHP, WordPress).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project": { "type": "string", "description": "Project folder name under www/." }
                },
                "required": ["project"]
            }
        }
    ])
}

fn handle_tool_call(root: &Path, id: Value, params: Option<&Value>) -> Value {
    let name = params
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let args = params
        .and_then(|p| p.get("arguments"))
        .cloned()
        .unwrap_or_else(|| json!({}));

    if name == "marshal_snapshot_create" {
        let (payload, is_error) = match call_snapshot_create(root, &args) {
            Ok(payload) => (payload, false),
            Err(error) => (
                json!({"error": {
                    "code": error.code(),
                    "message": error.to_string(),
                    "retryable": error.retryable()
                }}),
                true,
            ),
        };
        return json!({
            "jsonrpc": "2.0", "id": id,
            "result": {
                "content": [{"type": "text", "text": payload.to_string()}],
                "structuredContent": payload,
                "isError": is_error
            }
        });
    }

    let result = match name {
        "marshal_status" => call_status(root),
        "marshal_list_projects" => call_list_projects(root),
        "marshal_read_logs" => call_read_logs(root, &args),
        "marshal_reload_service" => call_reload_service(root, &args),
        "marshal_list_snapshots" => call_list_snapshots(root, &args),
        "marshal_read_php_errors" => call_read_php_errors(root, &args),
        "marshal_toggle_wp_debug" => call_toggle_wp_debug(root, &args),
        "marshal_db_schema" => call_db_schema(root, &args),
        "marshal_site_health" => call_site_health(root, &args),
        _ => {
            return json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32602, "message": format!("Unknown tool: {name}") }
            });
        }
    };

    match result {
        Ok(payload) => {
            let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into());
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{ "type": "text", "text": text }],
                    "isError": false
                }
            })
        }
        Err(err) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "content": [{ "type": "text", "text": err }],
                "isError": true
            }
        }),
    }
}

fn load_prefs_and_doc_root(root: &Path) -> (Preferences, PathBuf) {
    let prefs =
        Preferences::load_for_root(root).unwrap_or_else(|_| Preferences::defaults_for_root(root));
    let doc_root = if prefs.general.document_root.as_os_str().is_empty() {
        root.join("www")
    } else {
        prefs.general.document_root.clone()
    };
    (prefs, doc_root)
}

fn dispatch_engine_command(
    root: &Path,
    command: EngineCommand,
    allow_local: bool,
) -> Result<(IpcResponse, bool), String> {
    let endpoint = WindowsNamedPipe::new();
    let request = IpcRequest {
        schema_version: SCHEMA_VERSION,
        token: String::new(),
        command: command.clone(),
    };
    match endpoint.call(root, &request) {
        Ok(resp) => Ok((resp, true)),
        Err(MarshalError::DaemonUnavailable) if allow_local => {
            let mut engine = Engine::new(
                root.to_path_buf(),
                Box::new(WindowsSupervisor::new()),
                Box::new(WindowsPortInspector::new()),
            )
            .map_err(|e| e.to_string())?
            .with_env_builder(Box::new(WindowsEnvironmentBuilder::new()))
            .with_data_protector(Box::new(WindowsDataProtector::new()))
            .with_trust_store(Box::new(marshal_platform::BrokerTrustStore::new(
                root.to_path_buf(),
            )))
            .with_path_policy(Box::new(WindowsPathPolicy::new()))
            .with_sqlite_database(std::sync::Arc::new(marshal_platform::WindowsSqliteDatabase));
            Ok((dispatch(&mut engine, command), false))
        }
        Err(err) => Err(err.to_string()),
    }
}

fn call_status(root: &Path) -> Result<Value, String> {
    let command = EngineCommand::Status {
        id: None,
        correlation_id: new_correlation_id(),
    };
    let (mut response, from_daemon) = dispatch_engine_command(root, command, true)?;
    if let IpcResponse::Ok(ref mut outcome) = response {
        outcome.status.daemon = from_daemon;
    }
    serde_json::to_value(response).map_err(|e| e.to_string())
}

fn call_list_projects(root: &Path) -> Result<Value, String> {
    let (_prefs, doc_root) = load_prefs_and_doc_root(root);
    let cards = inspect_project_cards(root, &doc_root, "test", &hosts_contains_domain)
        .map_err(|e| e.to_string())?;
    serde_json::to_value(cards).map_err(|e| e.to_string())
}

fn call_read_logs(root: &Path, args: &Value) -> Result<Value, String> {
    let service = args
        .get("service")
        .and_then(Value::as_str)
        .unwrap_or("marshal")
        .trim();
    if service.is_empty()
        || service.contains("..")
        || service.contains('/')
        || service.contains('\\')
        || !service
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!("invalid log service name '{service}'"));
    }
    let lines_count = args
        .get("lines")
        .and_then(Value::as_u64)
        .unwrap_or(80)
        .clamp(1, 500) as usize;

    let log_path = root.join("logs").join(format!("{service}.log"));
    let content = match fs::read_to_string(&log_path) {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => String::new(),
        Err(err) => return Err(format!("failed to read '{}': {err}", log_path.display())),
    };
    let all: Vec<&str> = content.lines().collect();
    let start = all.len().saturating_sub(lines_count);
    Ok(json!({
        "service": service,
        "path": log_path.display().to_string(),
        "lines": &all[start..]
    }))
}

pub fn resolve_snapshot_db_name(
    doc_root: &Path,
    project: &str,
    explicit_db: Option<&str>,
) -> String {
    if let Some(db) = explicit_db.map(str::trim).filter(|s| !s.is_empty()) {
        return db.to_string();
    }
    let wp_cfg = doc_root.join(project).join("wp-config.php");
    if wp_cfg.is_file() {
        if let Ok(content) = fs::read_to_string(&wp_cfg) {
            if let Some(db) = parse_wp_db_name(&content) {
                return db;
            }
        }
    }
    project.to_string()
}

fn call_snapshot_create(root: &Path, args: &Value) -> Result<Value, MarshalError> {
    let project = args
        .get("project")
        .and_then(Value::as_str)
        .ok_or_else(|| MarshalError::InvalidInput("missing required argument 'project'".into()))?;
    let project_name = validate_project_name(project)?;
    let project = project_name.as_str();
    let label = args.get("label").and_then(Value::as_str);
    let explicit_db = args.get("database").and_then(Value::as_str);
    let (prefs, doc_root) = load_prefs_and_doc_root(root);

    let db_name = resolve_snapshot_db_name(&doc_root, project, explicit_db);
    let scan = BinScanner::scan(&prefs.resolved_bin_dir(root)).ok();
    let mysql_dir = scan
        .as_ref()
        .and_then(|s| {
            s.active(
                "mysql",
                prefs.active_versions.get("mysql").map(String::as_str),
            )
        })
        .map(|b| b.root_dir.clone());
    let mysqldump_exe = mysql_dir.as_deref().and_then(|d| {
        [
            d.join("bin/mysqldump.exe"),
            d.join("mysqldump.exe"),
            d.join("bin/mariadb-dump.exe"),
            d.join("mariadb-dump.exe"),
        ]
        .into_iter()
        .find(|p| p.is_file())
    });
    let mysql_exe = mysql_dir.as_deref().and_then(|d| {
        [
            d.join("bin/mysql.exe"),
            d.join("mysql.exe"),
            d.join("bin/mariadb.exe"),
            d.join("mariadb.exe"),
        ]
        .into_iter()
        .find(|p| p.is_file())
    });
    let mysql_port = prefs
        .services
        .iter()
        .find(|s| s.id == "mysql")
        .map(|s| s.port)
        .unwrap_or(3306);
    let pwd = load_internal_mysql_password(root).unwrap_or_default();

    let mysql_ctx = if !args
        .get("files_only")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        Some(MysqlSnapshotContext {
            user: "root",
            mysqldump_exe: mysqldump_exe.as_deref(),
            mysql_exe: mysql_exe.as_deref(),
            port: mysql_port,
            root_password: &pwd,
            db_name: &db_name,
        })
    } else {
        None
    };

    let manifest = snapshot_create(root, &doc_root, project, label, mysql_ctx)?;
    serde_json::to_value(manifest).map_err(|e| MarshalError::InvalidInput(e.to_string()))
}

fn call_reload_service(root: &Path, args: &Value) -> Result<Value, String> {
    let service = args
        .get("service")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required argument 'service'".to_string())?
        .to_string();
    let command = EngineCommand::Restart {
        id: service,
        correlation_id: new_correlation_id(),
        idempotency_key: new_idempotency_key(),
    };
    let (response, _) = dispatch_engine_command(root, command, false)?;
    serde_json::to_value(response).map_err(|e| e.to_string())
}

fn call_list_snapshots(root: &Path, args: &Value) -> Result<Value, String> {
    let project = args
        .get("project")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required argument 'project'".to_string())?;
    let items = snapshot_list(root, project).map_err(|e| e.to_string())?;
    serde_json::to_value(items).map_err(|e| e.to_string())
}

fn tail_lines(path: &Path, count: usize) -> Vec<String> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let all: Vec<&str> = text.lines().collect();
    let start = all.len().saturating_sub(count);
    all[start..].iter().map(|s| (*s).to_string()).collect()
}

fn call_read_php_errors(root: &Path, args: &Value) -> Result<Value, String> {
    let raw_proj = args
        .get("project")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required argument 'project'".to_string())?;
    let project = validate_project_name(raw_proj).map_err(|e| e.to_string())?;
    let lines = args
        .get("lines")
        .and_then(Value::as_u64)
        .unwrap_or(80)
        .clamp(1, 500) as usize;
    let (_prefs, doc_root) = load_prefs_and_doc_root(root);

    let wp_debug_log = doc_root.join(&project).join("wp-content").join("debug.log");
    let apache_err_log = root.join("logs").join("apache_error.log");
    let php_err_log = root.join("logs").join("php_errors.log");

    Ok(json!({
        "project": project,
        "wp_debug_log_exists": wp_debug_log.is_file(),
        "wp_debug_log": tail_lines(&wp_debug_log, lines),
        "apache_error_log": tail_lines(&apache_err_log, lines),
        "php_error_log": tail_lines(&php_err_log, lines),
    }))
}

pub fn toggle_wp_debug_in_config(content: &str, enabled: bool) -> String {
    let val = if enabled { "true" } else { "false" };
    let mut has_debug = false;
    let mut has_log = false;
    let mut out_lines: Vec<String> = Vec::new();
    let mut inserted_before_marker = false;

    for raw in content.lines() {
        let trimmed = raw.trim();
        let is_comment =
            trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with('*');
        if !is_comment
            && trimmed.contains("WP_DEBUG_LOG")
            && trimmed.to_ascii_lowercase().contains("define")
        {
            out_lines.push(format!("define( 'WP_DEBUG_LOG', {val} );"));
            has_log = true;
            continue;
        }
        if !is_comment
            && trimmed.contains("WP_DEBUG")
            && !trimmed.contains("WP_DEBUG_")
            && trimmed.to_ascii_lowercase().contains("define")
        {
            out_lines.push(format!("define( 'WP_DEBUG', {val} );"));
            has_debug = true;
            continue;
        }
        if trimmed.contains("That's all, stop editing!") && !inserted_before_marker {
            if !has_debug {
                out_lines.push(format!("define( 'WP_DEBUG', {val} );"));
                has_debug = true;
            }
            if !has_log {
                out_lines.push(format!("define( 'WP_DEBUG_LOG', {val} );"));
                has_log = true;
            }
            inserted_before_marker = true;
        }
        out_lines.push(raw.to_string());
    }

    if !has_debug {
        out_lines.push(format!("define( 'WP_DEBUG', {val} );"));
    }
    if !has_log {
        out_lines.push(format!("define( 'WP_DEBUG_LOG', {val} );"));
    }

    let mut out = out_lines.join("\n");
    if content.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn call_toggle_wp_debug(root: &Path, args: &Value) -> Result<Value, String> {
    let raw_proj = args
        .get("project")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required argument 'project'".to_string())?;
    let enabled = args
        .get("enabled")
        .and_then(Value::as_bool)
        .ok_or_else(|| "missing required boolean argument 'enabled'".to_string())?;
    let project = validate_project_name(raw_proj).map_err(|e| e.to_string())?;
    let (_prefs, doc_root) = load_prefs_and_doc_root(root);

    let wp_cfg = doc_root.join(&project).join("wp-config.php");
    if !wp_cfg.is_file() {
        return Err(format!("wp-config.php not found for project '{project}'"));
    }
    let original =
        fs::read_to_string(&wp_cfg).map_err(|e| format!("failed to read wp-config.php: {e}"))?;
    let bak = wp_cfg.with_extension("php.bak");
    fs::write(&bak, original.as_bytes())
        .map_err(|e| format!("failed to write backup '{}': {e}", bak.display()))?;

    let updated = toggle_wp_debug_in_config(&original, enabled);
    let tmp = wp_cfg.with_extension("php.tmp");
    fs::write(&tmp, updated.as_bytes())
        .map_err(|e| format!("failed to write temp wp-config: {e}"))?;
    fs::rename(&tmp, &wp_cfg).map_err(|e| format!("failed to replace wp-config.php: {e}"))?;

    Ok(json!({
        "project": project,
        "wp_debug": enabled,
        "wp_debug_log": enabled,
        "backup": "wp-config.php.bak"
    }))
}

fn load_internal_mysql_password(root: &Path) -> Option<String> {
    let path = root
        .join("data")
        .join("secrets")
        .join("mysql")
        .join("root.dpapi");
    let cipher = fs::read(path).ok()?;
    let plain = WindowsDataProtector::new().unprotect(&cipher).ok()?;
    String::from_utf8(plain).ok()
}

fn call_db_schema(root: &Path, args: &Value) -> Result<Value, String> {
    let db = args
        .get("database")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required argument 'database'".to_string())?
        .trim();
    if db.is_empty() || db.len() > 64 || !db.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(format!("invalid database name '{db}'"));
    }

    let (prefs, _doc_root) = load_prefs_and_doc_root(root);
    let scan = BinScanner::scan(&prefs.resolved_bin_dir(root)).map_err(|e| e.to_string())?;
    let mysql_bin = scan
        .active(
            "mysql",
            prefs.active_versions.get("mysql").map(String::as_str),
        )
        .ok_or_else(|| "MySQL binary not found in bin directory".to_string())?;
    let mysql_exe = [
        mysql_bin.root_dir.join("bin").join("mysql.exe"),
        mysql_bin.root_dir.join("mysql.exe"),
    ]
    .into_iter()
    .find(|p| p.is_file())
    .ok_or_else(|| "mysql.exe not found".to_string())?;

    let port = prefs
        .services
        .iter()
        .find(|s| s.id == "mysql")
        .map(|s| s.port)
        .unwrap_or(3306);

    let sql = format!(
        "SELECT TABLE_NAME, COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COLUMN_KEY \
         FROM INFORMATION_SCHEMA.COLUMNS \
         WHERE TABLE_SCHEMA = '{db}' \
         ORDER BY TABLE_NAME, ORDINAL_POSITION;"
    );

    let mut cmd = Command::new(&mysql_exe);
    cmd.args([
        "-h",
        "127.0.0.1",
        "-P",
        &port.to_string(),
        "-u",
        "root",
        "--batch",
        "--raw",
        "-N",
        "-e",
        &sql,
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    if let Some(pwd) = load_internal_mysql_password(root).filter(|p| !p.is_empty()) {
        cmd.env("MYSQL_PWD", pwd);
    }
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let output = cmd
        .output()
        .map_err(|e| format!("failed to run mysql.exe: {e}"))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        return Err(format!("MySQL schema query failed: {}", err.trim()));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut tables: std::collections::BTreeMap<String, Vec<Value>> =
        std::collections::BTreeMap::new();
    for line in stdout.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 5 {
            continue;
        }
        tables.entry(cols[0].to_string()).or_default().push(json!({
            "column": cols[1],
            "type": cols[2],
            "nullable": cols[3] == "YES",
            "key": cols[4]
        }));
    }

    Ok(json!({
        "database": db,
        "table_count": tables.len(),
        "tables": tables
    }))
}

fn resolve_active_php(root: &Path, prefs: &Preferences, project: &str) -> Option<String> {
    if let Ok(pins) = ProjectPins::load_for_root(root) {
        if let Some(pinned) = pins.php.get(project).filter(|v| !v.trim().is_empty()) {
            return Some(pinned.clone());
        }
    }
    if let Some(global) = prefs
        .active_versions
        .get("php")
        .filter(|v| !v.trim().is_empty())
    {
        return Some(global.clone());
    }
    BinScanner::scan(&prefs.resolved_bin_dir(root))
        .ok()
        .and_then(|scan| scan.active("php", None).map(|b| b.version.clone()))
}

fn call_site_health(root: &Path, args: &Value) -> Result<Value, String> {
    call_site_health_with_trust_probe(root, args, is_root_ca_trusted)
}

fn call_site_health_with_trust_probe(
    root: &Path,
    args: &Value,
    probe: impl FnOnce(&Path) -> bool,
) -> Result<Value, String> {
    let raw_proj = args
        .get("project")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required argument 'project'".to_string())?;
    let project = validate_project_name(raw_proj).map_err(|e| e.to_string())?;
    let (prefs, doc_root) = load_prefs_and_doc_root(root);
    let tld = prefs
        .general
        .hostname_pattern
        .rsplit('.')
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('{'))
        .unwrap_or("test");
    let domain = format!("{project}.{tld}");
    let project_dir = doc_root.join(&project);
    let apache_vhost = root
        .join("etc")
        .join("apache2")
        .join("sites-enabled")
        .join(format!("{project}.conf"));
    let nginx_vhost = root
        .join("etc")
        .join("nginx")
        .join("sites-enabled")
        .join(format!("{project}.conf"));
    let cert_file = root
        .join("data")
        .join("certs")
        .join(format!("{domain}.crt"));
    let key_file = root
        .join("data")
        .join("certs")
        .join(format!("{domain}.key"));
    let ca_pem = TlsManager::new(root.to_path_buf()).ca_cert_path();

    Ok(json!({
        "project": project,
        "domain": domain,
        "dir_exists": project_dir.is_dir(),
        "vhost_apache_exists": apache_vhost.is_file(),
        "vhost_nginx_exists": nginx_vhost.is_file(),
        "hosts_entry_present": hosts_contains_domain(&domain),
        "ssl_cert_exists": cert_file.is_file() && key_file.is_file(),
        "root_ca_trusted": probe(&ca_pem),
        "active_php": resolve_active_php(root, &prefs, &project),
        "wp_config_exists": project_dir.join("wp-config.php").is_file(),
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn temp_root(suffix: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("marshal-mcp-{suffix}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("www").join("demo")).unwrap();
        fs::write(
            dir.join("www").join("demo").join("index.php"),
            b"<?php echo 1;",
        )
        .unwrap();
        dir
    }

    #[test]
    fn initialize_and_tools_list_return_expected_schema() {
        let root = temp_root("init");
        let init = handle_request(
            &root,
            &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
        )
        .unwrap();
        assert_eq!(init["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(init["result"]["serverInfo"]["name"], "marshal-mcp");

        let list = handle_request(
            &root,
            &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        )
        .unwrap();
        let names: Vec<&str> = list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            vec![
                "marshal_status",
                "marshal_list_projects",
                "marshal_read_logs",
                "marshal_snapshot_create",
                "marshal_reload_service",
                "marshal_list_snapshots",
                "marshal_read_php_errors",
                "marshal_toggle_wp_debug",
                "marshal_db_schema",
                "marshal_site_health",
            ]
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn toggle_wp_debug_updates_atomically_without_exposing_secrets() {
        let orig = "<?php\ndefine( 'DB_NAME', 'woocca' );\ndefine( 'WP_DEBUG', false );\n/* That's all, stop editing! Happy publishing. */\n";
        let enabled = toggle_wp_debug_in_config(orig, true);
        assert!(enabled.contains("define( 'WP_DEBUG', true );"));
        assert!(enabled.contains("define( 'WP_DEBUG_LOG', true );"));
        assert!(enabled.contains("define( 'DB_NAME', 'woocca' );"));

        let disabled = toggle_wp_debug_in_config(&enabled, false);
        assert!(disabled.contains("define( 'WP_DEBUG', false );"));
        assert!(disabled.contains("define( 'WP_DEBUG_LOG', false );"));

        let root = temp_root("wpdebug");
        fs::write(root.join("www/demo/wp-config.php"), orig).unwrap();
        let resp = handle_request(
            &root,
            &json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "marshal_toggle_wp_debug",
                    "arguments": { "project": "demo", "enabled": true }
                }
            }),
        )
        .unwrap();
        assert_eq!(resp["result"]["isError"], false);
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("\"wp_debug\": true"));
        assert!(!text.to_lowercase().contains("password"));
        assert!(!text.to_lowercase().contains("db_name"));
        assert!(root.join("www/demo/wp-config.php.bak").is_file());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn tools_call_status_and_projects_expose_no_secrets() {
        let root = temp_root("calls");
        let status = handle_request(
            &root,
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "marshal_status", "arguments": {} }
            }),
        )
        .unwrap();
        assert_eq!(status["result"]["isError"], false);
        let status_text = status["result"]["content"][0]["text"].as_str().unwrap();
        assert!(!status_text.to_lowercase().contains("password"));
        assert!(!status_text.to_lowercase().contains("secret"));

        let projects = handle_request(
            &root,
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "marshal_list_projects", "arguments": {} }
            }),
        )
        .unwrap();
        assert_eq!(projects["result"]["isError"], false);
        let proj_text = projects["result"]["content"][0]["text"].as_str().unwrap();
        assert!(proj_text.contains("demo"));
        assert!(!proj_text.to_lowercase().contains("password"));

        let unknown = handle_request(
            &root,
            &json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": { "name": "nonexistent_tool", "arguments": {} }
            }),
        )
        .unwrap();
        assert_eq!(unknown["error"]["code"], -32602);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn snapshot_files_only_is_explicit_and_missing_database_is_an_error() {
        let root = temp_root("snapshot-mode");
        fs::create_dir_all(root.join("www/demo")).unwrap();
        fs::write(root.join("www/demo/index.html"), b"fixture").unwrap();
        let files =
            call_snapshot_create(&root, &json!({"project":"demo", "files_only":true})).unwrap();
        assert_eq!(files["has_database"], false);
        assert!(call_snapshot_create(&root, &json!({"project":"demo"})).is_err());
        let response = handle_request(
            &root,
            &json!({
                "jsonrpc":"2.0", "id": 71, "method":"tools/call",
                "params":{"name":"marshal_snapshot_create", "arguments":{"project":"demo"}}
            }),
        )
        .unwrap();
        assert_eq!(response["result"]["isError"], true);
        assert_eq!(
            response["result"]["structuredContent"]["error"]["code"],
            "E_DATABASE"
        );
        assert_eq!(
            response["result"]["structuredContent"]["error"]["retryable"],
            false
        );
        assert_eq!(snapshot_list(&root, "demo").unwrap().len(), 1);
        assert!(
            call_snapshot_create(&root, &json!({"project":"../outside", "files_only":true}))
                .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn site_health_uses_authoritative_ca_path_and_trust_result() {
        let root = temp_root("ca-health");
        for trusted in [true, false] {
            let health =
                call_site_health_with_trust_probe(&root, &json!({"project": "demo"}), |path| {
                    assert_eq!(path, root.join("data/ca/ca.crt"));
                    trusted
                })
                .unwrap();
            assert_eq!(health["root_ca_trusted"], trusted);
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn site_health_resolves_active_php_from_pin_global_or_scanner() {
        let root = temp_root("health");
        let php_dir = root.join("bin/php/php-8.3.30-Win32-vs16-x64");
        fs::create_dir_all(&php_dir).unwrap();
        fs::write(php_dir.join("php.exe"), b"MZ").unwrap();

        let resp = handle_request(
            &root,
            &json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": { "name": "marshal_site_health", "arguments": { "project": "demo" } }
            }),
        )
        .unwrap();
        let body: Value =
            serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(body["active_php"], "php-8.3.30-Win32-vs16-x64");

        let mut prefs = Preferences::defaults_for_root(&root);
        prefs
            .active_versions
            .insert("php".into(), "php-8.2.0".into());
        prefs.save_for_root(&root).unwrap();
        let resp2 = handle_request(
            &root,
            &json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": { "name": "marshal_site_health", "arguments": { "project": "demo" } }
            }),
        )
        .unwrap();
        let body2: Value =
            serde_json::from_str(resp2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(body2["active_php"], "php-8.2.0");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn status_reports_daemon_false_when_no_ipc_server_is_running() {
        let root = temp_root("nodaemon");
        let resp = handle_request(
            &root,
            &json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": { "name": "marshal_status", "arguments": {} }
            }),
        )
        .unwrap();
        let body: Value =
            serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(body["Ok"]["status"]["daemon"], false);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn snapshot_db_name_auto_detects_from_wp_config() {
        let root = temp_root("snapdb");
        let doc_root = root.join("www");
        fs::write(
            doc_root.join("demo/wp-config.php"),
            b"<?php\ndefine( 'DB_NAME', 'woocca_prod' );\n",
        )
        .unwrap();

        assert_eq!(
            resolve_snapshot_db_name(&doc_root, "demo", None),
            "woocca_prod"
        );
        assert_eq!(
            resolve_snapshot_db_name(&doc_root, "demo", Some("override_db")),
            "override_db"
        );
        assert_eq!(resolve_snapshot_db_name(&doc_root, "other", None), "other");
        let _ = fs::remove_dir_all(&root);
    }
    #[test]
    fn status_keeps_live_adopted_process_inspect_only_without_listener_promotion() {
        use marshal_core::{EngineEvent, EventEnvelope, ProcessSupervisor, ServiceState};
        let root = std::env::temp_dir().join(format!("marshal-mcp-adopted-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("data")).unwrap();
        let identity = WindowsSupervisor::new()
            .identity(std::process::id())
            .unwrap();
        fs::write(root.join("services.json"),serde_json::to_vec(&serde_json::json!([{"id":"svc","program":identity.image_path,"args":[],"port":null,"grace_ms":8000}])).unwrap()).unwrap();
        let events = [
            EngineEvent::ServiceRegistered {
                id: "svc".into(),
                program: identity.image_path.clone(),
            },
            EngineEvent::StateChanged {
                id: "svc".into(),
                from: ServiceState::Stopped,
                to: ServiceState::Running,
                revision: 1,
                reason: "historical fixture".into(),
            },
            EngineEvent::ProcessStarted {
                id: "svc".into(),
                pid: identity.pid,
                key: 123,
                identity: Some(identity),
            },
        ];
        let mut bytes = Vec::new();
        for (i, event) in events.into_iter().enumerate() {
            bytes.extend(
                serde_json::to_vec(&EventEnvelope {
                    sequence: i as u64 + 1,
                    correlation_id: "fixture".into(),
                    event,
                })
                .unwrap(),
            );
            bytes.push(b'\n');
        }
        fs::write(root.join("data/journal.jsonl"), bytes).unwrap();
        let value = call_status(&root).unwrap();
        let service = &value["Ok"]["status"]["services"][0];
        assert_eq!(service["state"], "Degraded");
        assert_eq!(service["adopted"], true);
        assert!(service["readiness"]
            .as_str()
            .unwrap()
            .contains("inspect-only"));
    }
}

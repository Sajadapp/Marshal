//! `marshal` — CLI and daemon host for the Phase 2 proof of concept.

use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
#[cfg(debug_assertions)]
use std::process::Command as ProcessCommand;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
#[cfg(debug_assertions)]
use std::thread;
#[cfg(debug_assertions)]
use std::time::Duration;

use marshal_commands::{dispatch, new_correlation_id, new_idempotency_key, to_json, to_text};
use marshal_core::{
    discover_root, EngineCommand, IpcEndpoint, IpcRequest, IpcResponse, MarshalError, PathPolicy,
    SCHEMA_VERSION,
};
use marshal_platform::{
    WindowsDataProtector, WindowsEnvironmentBuilder, WindowsNamedPipe, WindowsPathPolicy,
    WindowsPortInspector, WindowsSupervisor,
};
use marshal_services::Engine;

mod mcp;

fn main() -> std::process::ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().is_some_and(|arg| arg == "pairing-review") {
        let result = run_pairing_review(&args);
        println!("{}", review_response(&result));
        return if result.is_ok() {
            std::process::ExitCode::SUCCESS
        } else {
            std::process::ExitCode::from(2)
        };
    }
    match run(&args) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("ERROR [{}] {error}", error.code());
            if args.iter().any(|arg| arg == "--json") {
                emit(
                    &IpcResponse::Err {
                        code: error.code().into(),
                        message: error.to_string(),
                        retryable: error.retryable(),
                        correlation_id: new_correlation_id(),
                    },
                    true,
                );
            }
            std::process::ExitCode::from(2)
        }
    }
}

fn review_response(result: &Result<serde_json::Value, MarshalError>) -> serde_json::Value {
    match result {
        Ok(value) => serde_json::json!({"schema_version":1,"ok":true,"data":value}),
        Err(error) => serde_json::json!({"schema_version":1,"ok":false,"error":{
            "code":error.code(),"message":error.to_string(),"retryable":error.retryable(),
            "operation":"public pairing review","correlation_id":new_correlation_id()}}),
    }
}

fn run_pairing_review(args: &[String]) -> Result<serde_json::Value, MarshalError> {
    marshal_platform::require_unprivileged_process()?;
    // Public-only review runs before root discovery. It never creates a root,
    // contacts a daemon, signs, or accepts a caller-selected trust store.
    let (dir, signed) = review_arguments(args)?;
    if signed {
        marshal_platform::review_signed_pairing_build(dir)
    } else {
        marshal_platform::review_pairing_build(dir)
    }
}
fn review_arguments(args: &[String]) -> Result<(&Path, bool), MarshalError> {
    let args = args.strip_suffix(&[String::from("--json")]).unwrap_or(args);
    let signed = args.len() == 4 && args[3] == "--verify-manifest";
    if (args.len() != 3 && !signed)
        || args[1] != "--build-dir"
        || args[2].starts_with("--")
        || args[2].is_empty()
    {
        return Err(MarshalError::InvalidInput("pairing-review requires exactly --build-dir <absolute local staging directory> [--verify-manifest] [--json]; trust overrides and signing inputs are unsupported".into()));
    }
    Ok((Path::new(&args[2]), signed))
}

fn run(args: &[String]) -> Result<std::process::ExitCode, MarshalError> {
    marshal_platform::require_unprivileged_process()?;
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("marshal {}", env!("CARGO_PKG_VERSION"));
        return Ok(std::process::ExitCode::SUCCESS);
    }
    let json = args.iter().any(|a| a == "--json");
    let root_index = args.iter().position(|a| a == "--root");
    let root_value_index = root_index.and_then(|i| args.get(i + 1).map(|_| i + 1));
    let explicit_root = root_index.and_then(|i| args.get(i + 1)).map(PathBuf::from);
    let env_root = env::var_os("MARSHAL_ROOT")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    let exe_dir = env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(Path::to_path_buf));
    let raw_root = discover_root(explicit_root, env_root, exe_dir)?;
    fs::create_dir_all(&raw_root)
        .map_err(|e| MarshalError::io(raw_root.display().to_string(), e))?;
    let root = WindowsPathPolicy::new().validate_root(&raw_root)?;
    let effective: Vec<String> = args
        .iter()
        .enumerate()
        .filter(|(index, _)| Some(*index) != root_value_index)
        .map(|(_, value)| value.clone())
        .collect();
    let positional: Vec<&String> = effective
        .iter()
        .filter(|value| !value.starts_with("--"))
        .collect();

    #[cfg(debug_assertions)]
    if positional.first().map(|value| value.as_str()) == Some("__child") {
        return child_mode(&positional).map(|()| std::process::ExitCode::SUCCESS);
    }
    let command_name = positional
        .first()
        .map(|value| value.as_str())
        .ok_or_else(|| MarshalError::InvalidInput("missing command".into()))?;
    if command_name == "daemon" {
        return daemon(&root).map(|()| std::process::ExitCode::SUCCESS);
    }
    if command_name == "mcp" {
        return mcp::run_stdio(&root).map(|()| std::process::ExitCode::SUCCESS);
    }

    let command_start = effective
        .iter()
        .position(|value| value == command_name)
        .unwrap_or(0);
    let command_args: Vec<&String> = effective.iter().skip(command_start).collect();
    let command = build_command(command_name, &command_args)?;
    let endpoint = WindowsNamedPipe::new();
    let request = IpcRequest {
        schema_version: SCHEMA_VERSION,
        token: String::new(),
        command: command.clone(),
    };
    let response = match endpoint.call(&root, &request) {
        Ok(response) => response,
        Err(MarshalError::DaemonUnavailable)
            if command.is_read_only() || is_local_in_process_allowed(&command) =>
        {
            let mut engine = Engine::new(
                root.clone(),
                Box::new(WindowsSupervisor::new()),
                Box::new(WindowsPortInspector::new()),
            )?
            .with_env_builder(Box::new(WindowsEnvironmentBuilder::new()))
            .with_data_protector(Box::new(WindowsDataProtector::new()))
            .with_trust_store(Box::new(marshal_platform::BrokerTrustStore::new(
                root.to_path_buf(),
            )))
            .with_path_policy(Box::new(WindowsPathPolicy::new()))
            .with_sqlite_database(std::sync::Arc::new(marshal_platform::WindowsSqliteDatabase));
            dispatch(&mut engine, command)
        }
        Err(error) => return Err(error),
    };
    let code = if matches!(response, IpcResponse::Err { .. }) {
        std::process::ExitCode::FAILURE
    } else {
        std::process::ExitCode::SUCCESS
    };
    emit(&response, json);
    Ok(code)
}

fn emit(response: &IpcResponse, json: bool) {
    if json {
        println!("{}", to_json(response));
    } else {
        println!("{}", to_text(response));
    }
}

fn build_command(name: &str, args: &[&String]) -> Result<EngineCommand, MarshalError> {
    let correlation_id = new_correlation_id();
    let idempotency_key = new_idempotency_key();
    let arg = |index: usize| -> Result<String, MarshalError> {
        args.get(index)
            .map(|value| (*value).clone())
            .ok_or_else(|| MarshalError::InvalidInput(format!("missing argument for {name}")))
    };
    let option = |flag: &str| -> Option<String> {
        args.iter()
            .position(|a| a.as_str() == flag)
            .and_then(|i| args.get(i + 1))
            .map(|value| (*value).clone())
    };
    match name {
        "register" => {
            let id = arg(1)?;
            let program = PathBuf::from(option("--program").ok_or_else(|| {
                MarshalError::InvalidInput("--program <path> is required".into())
            })?);
            let repeated: Vec<String> = args
                .iter()
                .enumerate()
                .filter_map(|(index, value)| {
                    if value.as_str() == "--arg" {
                        args.get(index + 1).map(|next| (*next).clone())
                    } else {
                        None
                    }
                })
                .collect();
            let port = option("--port")
                .map(|value| {
                    value
                        .parse::<u16>()
                        .map_err(|_| MarshalError::InvalidInput(format!("bad port {value}")))
                })
                .transpose()?;
            let grace_ms = option("--grace-ms")
                .map(|value| {
                    value
                        .parse::<u64>()
                        .map_err(|_| MarshalError::InvalidInput(format!("bad grace {value}")))
                })
                .transpose()?;
            Ok(EngineCommand::Register {
                id,
                program,
                args: repeated,
                port,
                grace_ms,
                correlation_id,
                idempotency_key,
            })
        }
        "start" | "stop" | "restart" | "clear" => {
            let id = arg(1)?;
            Ok(match name {
                "start" => EngineCommand::Start {
                    id,
                    correlation_id,
                    idempotency_key,
                },
                "stop" => EngineCommand::Stop {
                    id,
                    correlation_id,
                    idempotency_key,
                },
                "restart" => EngineCommand::Restart {
                    id,
                    correlation_id,
                    idempotency_key,
                },
                _ => EngineCommand::Clear {
                    id,
                    correlation_id,
                    idempotency_key,
                },
            })
        }
        "status" => Ok(EngineCommand::Status {
            id: args
                .get(1)
                .filter(|value| !value.starts_with("--"))
                .map(|value| (*value).clone()),
            correlation_id,
        }),
        "port-check" => Ok(EngineCommand::PortCheck {
            port: arg(1)?
                .parse::<u16>()
                .map_err(|_| MarshalError::InvalidInput("bad port".into()))?,
            correlation_id,
        }),
        "events" => Ok(EngineCommand::Events {
            limit: args
                .get(1)
                .filter(|value| !value.starts_with("--"))
                .map(|value| {
                    value
                        .parse::<usize>()
                        .map_err(|_| MarshalError::InvalidInput("bad limit".into()))
                })
                .transpose()?
                .unwrap_or(20),
            correlation_id,
        }),
        "shutdown" => Ok(EngineCommand::Shutdown { correlation_id }),
        "package" => {
            let sub = arg(1)?;
            match sub.as_str() {
                "verify" => Ok(EngineCommand::PackageVerify {
                    manifest: PathBuf::from(arg(2)?),
                    correlation_id,
                }),
                "install" => Ok(EngineCommand::PackageInstall {
                    manifest: PathBuf::from(arg(2)?),
                    correlation_id,
                }),
                "list" => Ok(EngineCommand::PackageList { correlation_id }),
                "remove" => Ok(EngineCommand::PackageRemove {
                    name: arg(2)?,
                    version: arg(3)?,
                    correlation_id,
                }),
                other => Err(MarshalError::InvalidInput(format!(
                    "unknown package subcommand {other}"
                ))),
            }
        }
        "runtime" => {
            let sub = arg(1)?;
            match sub.as_str() {
                "list" => Ok(EngineCommand::RuntimeList {
                    name: args
                        .get(2)
                        .filter(|value| !value.starts_with("--"))
                        .map(|value| (*value).clone()),
                    correlation_id,
                }),
                "use" => Ok(EngineCommand::RuntimeUse {
                    name: arg(2)?,
                    version: arg(3)?,
                    correlation_id,
                }),
                "pin" => {
                    let project = option("--project").map(PathBuf::from).unwrap_or_else(|| {
                        env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
                    });
                    Ok(EngineCommand::RuntimePin {
                        name: arg(2)?,
                        version: arg(3)?,
                        project,
                        correlation_id,
                    })
                }
                "which" => Ok(EngineCommand::RuntimeWhich {
                    name: arg(2)?,
                    project: option("--project").map(PathBuf::from),
                    correlation_id,
                }),
                other => Err(MarshalError::InvalidInput(format!(
                    "unknown runtime subcommand {other}"
                ))),
            }
        }
        "env" => {
            let sub = arg(1)?;
            match sub.as_str() {
                "print" => {
                    let project = option("--project").map(PathBuf::from).unwrap_or_else(|| {
                        env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
                    });
                    Ok(EngineCommand::EnvPrint {
                        project,
                        correlation_id,
                    })
                }
                other => Err(MarshalError::InvalidInput(format!(
                    "unknown env subcommand {other}"
                ))),
            }
        }
        "site" => {
            let sub = arg(1)?;
            match sub.as_str() {
                "list" => Ok(EngineCommand::SiteList { correlation_id }),
                "sync" => Ok(EngineCommand::SiteSync { correlation_id }),
                "inspect" => Ok(EngineCommand::SiteInspect {
                    name: arg(2)?,
                    correlation_id,
                }),
                other => Err(MarshalError::InvalidInput(format!(
                    "unknown site subcommand {other}"
                ))),
            }
        }
        "tls" => {
            let sub = arg(1)?;
            let confirm = args.iter().any(|a| a.as_str() == "--confirm");
            let dry_run = args.iter().any(|a| a.as_str() == "--dry-run");
            match sub.as_str() {
                "init" => Ok(EngineCommand::TlsInit { correlation_id }),
                "issue" => Ok(EngineCommand::TlsIssue {
                    domain: arg(2)?,
                    correlation_id,
                }),
                "status" => Ok(EngineCommand::TlsStatus { correlation_id }),
                "trust" => Ok(EngineCommand::TlsTrust {
                    confirm,
                    dry_run,
                    correlation_id,
                }),
                "untrust" => Ok(EngineCommand::TlsUntrust {
                    confirm,
                    dry_run,
                    correlation_id,
                }),
                other => Err(MarshalError::InvalidInput(format!(
                    "unknown tls subcommand {other}"
                ))),
            }
        }
        "db" => {
            let sub = arg(1)?;
            match sub.as_str() {
                "init" => {
                    let engine = arg(2)?;
                    let instance = option("--instance").unwrap_or_else(|| "default".to_string());
                    let port = option("--port")
                        .map(|v| {
                            v.parse::<u16>()
                                .map_err(|_| MarshalError::InvalidInput(format!("bad port {v}")))
                        })
                        .transpose()?;
                    Ok(EngineCommand::DbInit {
                        engine,
                        instance,
                        port,
                        correlation_id,
                    })
                }
                "list" => Ok(EngineCommand::DbList { correlation_id }),
                "status" => Ok(EngineCommand::DbStatus {
                    instance: option("--instance").or_else(|| {
                        args.get(2)
                            .filter(|v| !v.starts_with("--"))
                            .map(|v| (*v).clone())
                    }),
                    correlation_id,
                }),
                "backup" => {
                    let instance = arg(2)?;
                    let keep = option("--keep")
                        .map(|v| {
                            v.parse::<usize>()
                                .map_err(|_| MarshalError::InvalidInput(format!("bad keep {v}")))
                        })
                        .transpose()?;
                    Ok(EngineCommand::DbBackup {
                        instance,
                        keep,
                        correlation_id,
                    })
                }
                "backups" => Ok(EngineCommand::DbBackups {
                    instance: args
                        .get(2)
                        .filter(|v| !v.starts_with("--"))
                        .map(|v| (*v).clone()),
                    correlation_id,
                }),
                "restore" => {
                    let instance = arg(2)?;
                    let backup_id = option("--backup").ok_or_else(|| {
                        MarshalError::InvalidInput("--backup <id> is required".into())
                    })?;
                    let confirm = args.iter().any(|a| a.as_str() == "--confirm");
                    let dry_run = args.iter().any(|a| a.as_str() == "--dry-run");
                    Ok(EngineCommand::DbRestore {
                        instance,
                        backup_id,
                        confirm,
                        dry_run,
                        correlation_id,
                    })
                }
                other => Err(MarshalError::InvalidInput(format!(
                    "unknown db subcommand {other}"
                ))),
            }
        }
        "project" => {
            let sub = arg(1)?;
            match sub.as_str() {
                "templates" => Ok(EngineCommand::ProjectTemplates { correlation_id }),
                "create" => {
                    let template = arg(2)?;
                    let name = arg(3)?;
                    let https = args.iter().any(|a| a.as_str() == "--https");
                    let dry_run = args.iter().any(|a| a.as_str() == "--dry-run");
                    let db = option("--db");
                    Ok(EngineCommand::ProjectCreate {
                        template,
                        name,
                        https,
                        db,
                        dry_run,
                        correlation_id,
                    })
                }
                other => Err(MarshalError::InvalidInput(format!(
                    "unknown project subcommand {other}"
                ))),
            }
        }
        "scan" => {
            let bin_dir = option("--bin-dir").map(PathBuf::from);
            Ok(EngineCommand::Scan {
                bin_dir,
                correlation_id,
            })
        }
        "catalog" => {
            let sub = arg(1)?;
            let catalog = option("--catalog").map(PathBuf::from);
            match sub.as_str() {
                "list" => Ok(EngineCommand::CatalogList {
                    catalog,
                    correlation_id,
                }),
                "install" => {
                    let id = arg(2)?;
                    Ok(EngineCommand::CatalogInstall {
                        id,
                        catalog,
                        correlation_id,
                    })
                }
                other => Err(MarshalError::InvalidInput(format!(
                    "unknown catalog subcommand {other}"
                ))),
            }
        }
        "bootstrap" => {
            let service = arg(1)?;
            Ok(EngineCommand::Bootstrap {
                service,
                correlation_id,
            })
        }
        "snapshot" => {
            let sub = arg(1)?;
            let project = arg(2)?;
            match sub.as_str() {
                "create" => Ok(EngineCommand::SnapshotCreate {
                    files_only: args.iter().any(|a| a.as_str() == "--files-only"),
                    project,
                    label: option("--label"),
                    correlation_id,
                }),
                "list" => Ok(EngineCommand::SnapshotList {
                    project,
                    correlation_id,
                }),
                "restore" => Ok(EngineCommand::SnapshotRestore {
                    project,
                    snapshot_id: arg(3)?,
                    correlation_id,
                }),
                "delete" => Ok(EngineCommand::SnapshotDelete {
                    project,
                    snapshot_id: arg(3)?,
                    correlation_id,
                }),
                other => Err(MarshalError::InvalidInput(format!(
                    "unknown snapshot subcommand {other}"
                ))),
            }
        }
        other => Err(MarshalError::InvalidInput(format!(
            "unknown command {other}"
        ))),
    }
}

fn is_local_in_process_allowed(command: &EngineCommand) -> bool {
    matches!(
        command,
        EngineCommand::PackageInstall { .. }
            | EngineCommand::PackageRemove { .. }
            | EngineCommand::RuntimeUse { .. }
            | EngineCommand::RuntimePin { .. }
            | EngineCommand::SiteSync { .. }
            | EngineCommand::TlsInit { .. }
            | EngineCommand::TlsIssue { .. }
            | EngineCommand::TlsTrust { .. }
            | EngineCommand::TlsUntrust { .. }
            | EngineCommand::DbInit { .. }
            | EngineCommand::DbBackup { .. }
            | EngineCommand::DbRestore { .. }
            | EngineCommand::ProjectCreate { .. }
            | EngineCommand::Scan { .. }
            | EngineCommand::CatalogInstall { .. }
            | EngineCommand::Bootstrap { .. }
            | EngineCommand::SnapshotCreate { .. }
            | EngineCommand::SnapshotRestore { .. }
            | EngineCommand::SnapshotDelete { .. }
    )
}

fn daemon(root: &Path) -> Result<(), MarshalError> {
    let stop = Arc::new(AtomicBool::new(false));
    let engine = Arc::new(Mutex::new(
        Engine::new(
            root.to_path_buf(),
            Box::new(WindowsSupervisor::new()),
            Box::new(WindowsPortInspector::new()),
        )?
        .with_env_builder(Box::new(WindowsEnvironmentBuilder::new()))
        .with_data_protector(Box::new(WindowsDataProtector::new()))
        .with_trust_store(Box::new(marshal_platform::BrokerTrustStore::new(
            root.to_path_buf(),
        )))
        .with_path_policy(Box::new(WindowsPathPolicy::new()))
        .with_sqlite_database(std::sync::Arc::new(marshal_platform::WindowsSqliteDatabase)),
    ));
    let stop_handler = stop.clone();
    let handler = Arc::new(move |request: &IpcRequest| -> IpcResponse {
        let mut guard = match engine.lock() {
            Ok(guard) => guard,
            Err(_) => {
                return IpcResponse::Err {
                    code: "E_ENGINE_LOCK".into(),
                    message: "engine lock poisoned".into(),
                    retryable: false,
                    correlation_id: request.command.correlation_id().to_string(),
                }
            }
        };
        let response = marshal_services::handle_request(&mut guard, request);
        if matches!(&request.command, EngineCommand::Shutdown { .. })
            && matches!(&response, IpcResponse::Ok(_))
        {
            stop_handler.store(true, Ordering::Relaxed);
        }
        response
    });
    println!("marshal daemon ready at {}", root.display());
    let _ = io::stdout().flush();
    WindowsNamedPipe::new().serve(root, stop, handler)
}

/// Hidden modes used by the real Windows integration tests as fake services.
#[cfg(debug_assertions)]
fn child_mode(args: &[&String]) -> Result<(), MarshalError> {
    let mode = args.get(1).map(|value| value.as_str()).unwrap_or("");
    let dir = PathBuf::from(
        args.get(2)
            .ok_or_else(|| MarshalError::InvalidInput("missing dir".into()))?,
    );
    fs::create_dir_all(&dir).map_err(|e| MarshalError::io(dir.display().to_string(), e))?;

    if mode == "__crash" {
        eprintln!("CHILD_CRASH_SIMULATED");
        std::process::exit(1);
    }

    if mode == "__listener" {
        let port = args
            .get(3)
            .ok_or_else(|| MarshalError::InvalidInput("missing fixture port".into()))?
            .parse::<u16>()
            .map_err(|e| MarshalError::InvalidInput(format!("invalid fixture port: {e}")))?;
        thread::sleep(Duration::from_millis(200));
        let _listener = std::net::TcpListener::bind(("127.0.0.1", port))
            .map_err(|e| MarshalError::io("fixture TCP listener", e))?;
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while std::time::Instant::now() < deadline && !dir.join("stop.signal").exists() {
            thread::sleep(Duration::from_millis(10));
        }
        return Ok(());
    }

    if mode == "__grandchild" {
        let pid = std::process::id();
        fs::write(dir.join("grandchild.pid"), pid.to_string())
            .map_err(|e| MarshalError::io("grandchild.pid", e))?;
        park(30);
        return Ok(());
    }

    println!("CHILD_STDOUT_OK");
    let _ = io::stdout().flush();
    eprintln!("CHILD_STDERR_OK");
    let _ = io::stderr().flush();

    let executable = env::current_exe().map_err(|e| MarshalError::io("current_exe", e))?;
    let _grandchild = ProcessCommand::new(&executable)
        .arg("__child")
        .arg("__grandchild")
        .arg(&dir)
        .spawn()
        .map_err(|e| MarshalError::io("spawn grandchild", e))?;

    let pid = std::process::id();
    fs::write(dir.join("child.pid"), pid.to_string())
        .map_err(|e| MarshalError::io("child.pid", e))?;

    match mode {
        "coop" => {
            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            while std::time::Instant::now() < deadline {
                if dir.join("stop.signal").exists() {
                    return Ok(());
                }
                thread::sleep(Duration::from_millis(20));
            }
            Ok(())
        }
        "stubborn" => {
            park(30);
            Ok(())
        }
        other => Err(MarshalError::InvalidInput(format!(
            "unknown child mode {other}"
        ))),
    }
}

#[cfg(debug_assertions)]
fn park(seconds: u64) {
    thread::sleep(Duration::from_secs(seconds));
}

#[cfg(test)]
mod pairing_output_tests {
    #[test]
    fn review_modes_have_no_trust_or_output_override() {
        let parse = |extra: &[&str]| {
            let mut args = vec![
                "pairing-review".to_string(),
                "--build-dir".into(),
                r"C:\Stage".into(),
            ];
            args.extend(extra.iter().map(|v| v.to_string()));
            super::review_arguments(&args)
                .map(|(_, signed)| signed)
                .ok()
        };
        assert_eq!(parse(&[]), Some(false));
        assert_eq!(parse(&["--verify-manifest", "--json"]), Some(true));
        for flag in [
            "--store",
            "--key",
            "--approval",
            "--write",
            "--sign",
            "--now",
        ] {
            assert_eq!(parse(&[flag]), None);
        }
        assert_eq!(parse(&["--json", "--json"]), None);
    }
    #[test]
    fn success_and_failure_have_one_versioned_envelope() {
        let good = super::review_response(&Ok(serde_json::json!({"signed":false})));
        assert_eq!(good["schema_version"], 1);
        assert_eq!(good["ok"], true);
        assert_eq!(good["data"]["signed"], false);
        for error in [
            marshal_core::MarshalError::InvalidInput("invalid arguments".into()),
            marshal_core::MarshalError::PrivilegeBoundary("permission required".into()),
            marshal_core::MarshalError::Platform {
                operation: "read".into(),
                detail: "failed".into(),
            },
        ] {
            let code = error.code();
            let bad = super::review_response(&Err(error));
            assert_eq!(bad["schema_version"], 1);
            assert_eq!(bad["ok"], false);
            assert_eq!(bad["error"]["code"], code);
            assert!(bad["data"].is_null());
        }
    }
}

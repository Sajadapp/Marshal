//! Post-download setup using the existing process supervision boundary.
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use marshal_core::{
    display_clean_path, MarshalError, Preferences, ProcessSpec, ProcessSupervisor, StopStrategyKind,
};

use crate::{bootstrap_service, BinScanner, BootstrapAction, BootstrapOutcome, ScanResult};

/// Prepare a newly installed catalog payload before registering its services.
/// Database tools run in an owned Job, never as installed Windows services.
pub fn prepare_catalog_install(
    root: &Path,
    id: &str,
    prefs: &Preferences,
    supervisor: &dyn ProcessSupervisor,
) -> Result<BootstrapOutcome, MarshalError> {
    let bin_dir = prefs.resolved_bin_dir(root);
    let scan = BinScanner::scan(&bin_dir)?;
    let mut outcome = bootstrap_service(root, id, prefs, &scan)?;
    if matches!(id, "mysql" | "mariadb") {
        initialize_database(root, id, prefs, &scan, &outcome, supervisor)?;
        outcome.detail.push_str(" Local database initialized; root has no password, bind-address is loopback. Set a password before use.");
    }
    if id == "php" && scan.active("apache", None).is_some() {
        let apache = bootstrap_service(root, "apache", prefs, &scan)?;
        if apache.action == BootstrapAction::PreservedCustom {
            outcome.detail.push_str(
                " Custom Apache configuration preserved; enable the matching PHP module manually.",
            );
        }
    }
    Ok(outcome)
}

fn initialize_database(
    root: &Path,
    id: &str,
    prefs: &Preferences,
    scan: &ScanResult,
    outcome: &BootstrapOutcome,
    supervisor: &dyn ProcessSupervisor,
) -> Result<(), MarshalError> {
    let runtime = scan
        .active(id, prefs.active_versions.get(id).map(String::as_str))
        .ok_or_else(|| MarshalError::MissingRuntime(id.into()))?;
    crate::containment::component(&runtime.version)?;
    let data = root.join("data").join(id).join(&runtime.version);
    crate::containment::create_dirs(&data)?;
    let _lock = crate::containment::InstallLock::acquire(&root.join("data").join(id))?;
    // An existing database or partial initialization is never reinitialized.
    if fs::read_dir(&data)
        .map_err(|e| MarshalError::io(data.display().to_string(), e))?
        .next()
        .transpose()
        .map_err(|e| MarshalError::io(data.display().to_string(), e))?
        .is_some()
    {
        if data.join("mysql").is_dir() {
            return Ok(());
        }
        return Err(MarshalError::RecoveryRequired {
            resource: data.display().to_string(),
            detail: "nonempty database directory lacks system tables; inspect and preserve it before retrying installation".into(),
        });
    }
    if outcome.action == BootstrapAction::PreservedCustom {
        return Err(MarshalError::InvalidInput(format!(
            "custom {id} configuration preserved; initialize its database manually after checking its paths"
        )));
    }
    let config = outcome.config_path.as_ref().ok_or_else(|| {
        MarshalError::Package(format!(
            "{id} setup has no configuration; retry configuration setup"
        ))
    })?;
    let (program, args) = if id == "mysql" {
        (
            runtime.executable.clone(),
            vec![
                format!("--defaults-file={}", config.display()),
                "--initialize-insecure".into(),
            ],
        )
    } else {
        let program = ["mariadb-install-db.exe", "mysql_install_db.exe"]
            .iter()
            .map(|name| runtime.root_dir.join("bin").join(name))
            .find(|p| p.is_file())
            .ok_or_else(|| {
                MarshalError::Package(
                    "MariaDB initialization tool missing; reinstall the reviewed Windows ZIP"
                        .into(),
                )
            })?;
        (
            program,
            vec![
                format!("--datadir={}", display_clean_path(&data)),
                format!(
                    "--port={}",
                    prefs
                        .services
                        .iter()
                        .find(|s| s.id == id)
                        .map(|s| s.port)
                        .unwrap_or(3307)
                ),
            ],
        )
    };
    let logs = root.join("logs");
    crate::containment::create_dirs(&logs)?;
    let spec = ProcessSpec {
        id: format!("{id}-initialize"),
        program,
        args,
        working_dir: std::path::PathBuf::from(display_clean_path(&runtime.root_dir)),
        stdout_path: logs.join(format!("{id}-initialize.stdout.log")),
        stderr_path: logs.join(format!("{id}-initialize.stderr.log")),
        stop_signal_path: root.join("tmp").join(format!("{id}-initialize.stop")),
        grace: Duration::from_secs(8),
        port: None,
        stop_strategy: StopStrategyKind::ConsoleCtrlBreak,
        env: Vec::new(),
    };
    let handle = supervisor.spawn(&spec)?;
    let deadline = Instant::now() + Duration::from_secs(120);
    while supervisor.is_alive(&handle) {
        if Instant::now() >= deadline {
            supervisor.kill_tree(&handle)?;
            return Err(MarshalError::RecoveryRequired {
                resource: data.display().to_string(),
                detail: format!("{id} initialization exceeded 120 seconds; owned process tree stopped; inspect initialization logs and data before retrying"),
            });
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let output = supervisor.take_output(&handle)?;
    if output.exit_code != Some(0) || !data.join("mysql").is_dir() {
        return Err(MarshalError::RecoveryRequired {
            resource: data.display().to_string(),
            detail: format!("{id} initialization failed (exit {:?}); inspect {} and preserve partial data before retrying; {}", output.exit_code, spec.stderr_path.display(), output.stderr.trim()),
        });
    }
    Ok(())
}

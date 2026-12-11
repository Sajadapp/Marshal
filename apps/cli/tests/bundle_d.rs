#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Isolated real Windows lifecycle regressions; never touch installed services.
use marshal_core::{
    EngineCommand, GracefulStopStrategy, MarshalError, ProcessHandle, ProcessSpec,
    ProcessSupervisor, ServiceState, SignalOutcome, StopOutcome, StopStrategyKind,
};
use marshal_platform::{WindowsPortInspector, WindowsSupervisor};
use marshal_services::Engine;
use std::{
    fs,
    net::TcpListener,
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};
const BIN: &str = env!("CARGO_BIN_EXE_marshal");
fn root(label: &str) -> PathBuf {
    let path =
        std::env::temp_dir().join(format!("Marshal Bundle D {} {label}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}
fn start() -> EngineCommand {
    EngineCommand::Start {
        id: "svc".into(),
        correlation_id: "start".into(),
        idempotency_key: "start".into(),
    }
}
fn register(root: &std::path::Path, mode: &str, port: Option<u16>) -> EngineCommand {
    let mut args = vec![
        "__child".into(),
        mode.into(),
        root.join("logs/svc").to_string_lossy().into_owned(),
    ];
    if let Some(port) = port {
        args.push(port.to_string());
    }
    EngineCommand::Register {
        id: "svc".into(),
        program: BIN.into(),
        args,
        port,
        grace_ms: Some(350),
        correlation_id: "reg".into(),
        idempotency_key: "reg".into(),
    }
}
#[test]
fn engine_waits_for_owned_listener_reconciles_exit_and_restarts() {
    let root = root("listener");
    let free = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    let mut e = Engine::new(
        root.clone(),
        Box::new(WindowsSupervisor::new()),
        Box::new(WindowsPortInspector::new()),
    )
    .unwrap();
    e.apply(register(&root, "__listener", Some(port))).unwrap();
    let began = Instant::now();
    let result = e.apply(start()).unwrap();
    assert!(began.elapsed() >= Duration::from_millis(180));
    assert_eq!(result.status.services[0].state, ServiceState::Running);
    let pid = result.status.services[0].pid.unwrap();
    assert!(WindowsSupervisor::new().is_pid_alive(pid));
    // Simulate an unexpected cooperative exit outside the Engine command.
    fs::write(root.join("logs/svc/stop.signal"), b"stop").unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while WindowsSupervisor::new().is_pid_alive(pid) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    let status = e
        .apply(EngineCommand::Status {
            id: None,
            correlation_id: "status".into(),
        })
        .unwrap();
    assert_eq!(status.status.services[0].state, ServiceState::Failed);
    assert_eq!(status.status.services[0].pid, None);
    let restarted = e
        .apply(EngineCommand::Start {
            id: "svc".into(),
            correlation_id: "again".into(),
            idempotency_key: "again".into(),
        })
        .unwrap();
    assert_eq!(restarted.status.services[0].state, ServiceState::Running); // stale stop file removed
    let stop = e
        .apply(EngineCommand::Shutdown {
            correlation_id: "shutdown".into(),
        })
        .unwrap();
    assert_eq!(stop.status.services[0].state, ServiceState::Stopped);
    assert_eq!(stop.status.services[0].pid, None);
}
#[test]
fn early_exit_is_failure_not_running_and_pid_is_cleared() {
    let free = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    for expected_port in [None, Some(port)] {
        let root = root(&format!("early crash {expected_port:?}"));
        let mut e = Engine::new(
            root.clone(),
            Box::new(WindowsSupervisor::new()),
            Box::new(WindowsPortInspector::new()),
        )
        .unwrap();
        e.apply(register(&root, "__crash", expected_port)).unwrap();
        match e.apply(start()) {
            Err(error) => assert_eq!(error.code(), "E_PROCESS_EXITED"),
            Ok(result) => {
                // A no-port service has only a sampled initial liveness window.
                // Scheduling may postpone the fixture's deliberate exit beyond it.
                assert!(expected_port.is_none());
                assert_eq!(result.status.services[0].state, ServiceState::Degraded);
                let pid = result.status.services[0].pid.unwrap();
                let deadline = Instant::now() + Duration::from_secs(5);
                while WindowsSupervisor::new().is_pid_alive(pid) && Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(20));
                }
                assert!(!WindowsSupervisor::new().is_pid_alive(pid));
            }
        }
        let result = e
            .apply(EngineCommand::Status {
                id: None,
                correlation_id: "status".into(),
            })
            .unwrap();
        assert_eq!(result.status.services[0].state, ServiceState::Failed);
        assert_eq!(result.status.services[0].pid, None);
    }
}

struct Unsupported;
impl GracefulStopStrategy for Unsupported {
    fn signal(&self, _: &ProcessSpec, _: &ProcessHandle) -> Result<SignalOutcome, MarshalError> {
        Ok(SignalOutcome::NotSupported)
    }
}
#[test]
fn unsupported_signal_honors_grace_and_job_membership_includes_descendants_only() {
    let dir = root("job grace");
    let supervisor = WindowsSupervisor::with_strategy(Box::new(Unsupported));
    let spec = ProcessSpec {
        id: "svc".into(),
        program: BIN.into(),
        args: vec![
            "__child".into(),
            "stubborn".into(),
            dir.to_string_lossy().into_owned(),
        ],
        working_dir: dir.clone(),
        stdout_path: dir.join("stdout.log"),
        stderr_path: dir.join("stderr.log"),
        stop_signal_path: dir.join("stop.signal"),
        grace: Duration::from_millis(250),
        port: None,
        stop_strategy: StopStrategyKind::ConsoleCtrlBreak,
        env: vec![],
    };
    let h = supervisor.spawn(&spec).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !dir.join("grandchild.pid").exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    let grandchild = fs::read_to_string(dir.join("grandchild.pid"))
        .unwrap()
        .trim()
        .parse::<u32>()
        .unwrap();
    assert!(supervisor.owns_pid(&h, h.pid));
    assert!(supervisor.owns_pid(&h, grandchild));
    assert!(!supervisor.owns_pid(&h, std::process::id()));
    let began = Instant::now();
    assert_eq!(
        supervisor.request_stop(&h, spec.grace).unwrap(),
        StopOutcome::Forced
    );
    assert!(began.elapsed() >= spec.grace);
    let deadline = Instant::now() + Duration::from_secs(5);
    while supervisor.is_pid_alive(grandchild) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(!supervisor.is_pid_alive(h.pid));
    assert!(!supervisor.is_pid_alive(grandchild));
}

#[test]
fn absent_owned_listener_times_out_and_cleans_tree_instead_of_reporting_running() {
    let root = root("readiness timeout");
    let free = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    let mut e = Engine::new(
        root.clone(),
        Box::new(WindowsSupervisor::new()),
        Box::new(WindowsPortInspector::new()),
    )
    .unwrap();
    e.apply(register(&root, "coop", Some(port))).unwrap();
    let began = Instant::now();
    let error = e.apply(start()).unwrap_err();
    assert_eq!(error.code(), "E_PLATFORM");
    assert!(error.to_string().contains("no owned listener"));
    assert!(began.elapsed() >= Duration::from_secs(10));
    assert!(began.elapsed() < Duration::from_secs(20));
    let pid = fs::read_to_string(root.join("logs/svc/child.pid"))
        .unwrap()
        .parse::<u32>()
        .unwrap();
    assert!(!WindowsSupervisor::new().is_pid_alive(pid));
    let result = e
        .apply(EngineCommand::Status {
            id: None,
            correlation_id: "status".into(),
        })
        .unwrap();
    assert_eq!(result.status.services[0].state, ServiceState::Failed);
    assert_eq!(result.status.services[0].pid, None);
}

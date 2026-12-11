#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Real Windows integration tests for the Phase 2 acceptance criteria.
//! These launch actual processes, Job Objects, named pipes, and the CLI binary.

use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use marshal_core::{
    IpcResponse, PortInspector, ProcessSpec, ProcessSupervisor, StopOutcome, DEFAULT_GRACE_MS,
};
use marshal_platform::{read_capture, WindowsPortInspector, WindowsSupervisor};

const BIN: &str = env!("CARGO_BIN_EXE_marshal");

/// Always stops the daemon, including on assertion failure, so no child keeps
/// the test harness's stdout pipe open.
struct DaemonGuard {
    root: PathBuf,
    child: Option<Child>,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = Command::new(BIN)
            .arg("--root")
            .arg(&self.root)
            .args(["shutdown", "--json"])
            .output();
        if let Some(mut child) = self.child.take() {
            let _ = child.wait();
        }
    }
}

fn temp_root(label: &str) -> PathBuf {
    // Intentionally contains spaces: proves portable operation under such paths.
    let unique = format!("{}-{}-{}", std::process::id(), SystemTimeNanos, label);
    let path = std::env::temp_dir().join(format!("Marshal PoC {unique}"));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

struct SystemTimeNanos;
impl std::fmt::Display for SystemTimeNanos {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        write!(f, "{nanos}")
    }
}

fn wait_for_file(path: &Path, seconds: u64) -> bool {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    while Instant::now() < deadline {
        if path.exists() {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    false
}

fn read_pid(path: &Path) -> u32 {
    fs::read_to_string(path)
        .expect("pid file")
        .trim()
        .parse::<u32>()
        .expect("pid value")
}

fn child_spec(dir: &Path, mode: &str, grace: Duration) -> ProcessSpec {
    ProcessSpec {
        id: "child".into(),
        program: PathBuf::from(BIN),
        args: vec![
            "__child".into(),
            mode.into(),
            dir.to_string_lossy().to_string(),
        ],
        working_dir: dir.to_path_buf(),
        stdout_path: dir.join("stdout.log"),
        stderr_path: dir.join("stderr.log"),
        stop_signal_path: dir.join("stop.signal"),
        grace,
        port: None,
        stop_strategy: marshal_core::StopStrategyKind::StopSignalFile,
        env: Vec::new(),
    }
}

#[test]
fn job_object_cleans_up_whole_tree_on_graceful_stop_and_captures_output() {
    let dir = temp_root("graceful tree");
    let supervisor = WindowsSupervisor::new();
    let handle = supervisor
        .spawn(&child_spec(&dir, "coop", Duration::from_millis(1_000)))
        .expect("spawn child");

    assert!(
        wait_for_file(&dir.join("grandchild.pid"), 10),
        "grandchild pid file"
    );
    assert!(wait_for_file(&dir.join("child.pid"), 10), "child pid file");
    let child_pid = read_pid(&dir.join("child.pid"));
    let grandchild_pid = read_pid(&dir.join("grandchild.pid"));
    assert_ne!(child_pid, grandchild_pid);

    assert!(read_capture(&dir.join("stdout.log")).contains("CHILD_STDOUT_OK"));
    assert!(read_capture(&dir.join("stderr.log")).contains("CHILD_STDERR_OK"));

    let outcome = supervisor
        .request_stop(&handle, Duration::from_millis(1_000))
        .expect("graceful stop");
    assert_eq!(outcome, StopOutcome::Graceful);
    assert!(!supervisor.is_pid_alive(child_pid), "child still alive");
    assert!(
        !supervisor.is_pid_alive(grandchild_pid),
        "grandchild still alive"
    );
}

#[test]
fn job_object_force_kills_stubborn_tree_after_grace() {
    let dir = temp_root("forced tree");
    let supervisor = WindowsSupervisor::new();
    let handle = supervisor
        .spawn(&child_spec(&dir, "stubborn", Duration::from_millis(400)))
        .expect("spawn stubborn child");
    assert!(wait_for_file(&dir.join("grandchild.pid"), 10));
    let child_pid = read_pid(&dir.join("child.pid"));
    let grandchild_pid = read_pid(&dir.join("grandchild.pid"));

    let outcome = supervisor
        .request_stop(&handle, Duration::from_millis(400))
        .expect("forced stop");
    assert_eq!(outcome, StopOutcome::Forced);
    assert!(!supervisor.is_pid_alive(child_pid));
    assert!(!supervisor.is_pid_alive(grandchild_pid));
}

#[test]
fn port_conflict_is_detected_without_killing_the_owner() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let port = listener.local_addr().unwrap().port();
    let inspector = WindowsPortInspector::new();
    let occupied = inspector.check(port).expect("check occupied");
    assert_eq!(occupied.port, port);
    assert!(occupied.listening, "port should be reported as in use");
    drop(listener);
    let free = inspector.check(port).expect("check free");
    assert!(!free.listening, "released port should be free");
}

#[test]
fn default_graceful_stop_timeout_is_eight_seconds() {
    assert_eq!(DEFAULT_GRACE_MS, 8_000);
}

fn run_cli(root: &Path, args: &[&str]) -> std::process::Output {
    Command::new(BIN)
        .arg("--root")
        .arg(root)
        .args(args)
        .arg("--json")
        .output()
        .expect("run cli")
}

fn parse(output: &std::process::Output) -> IpcResponse {
    let response: IpcResponse =
        serde_json::from_slice(&output.stdout).expect("valid JSON response");
    assert_eq!(
        output.status.success(),
        matches!(response, IpcResponse::Ok(_)),
        "exit status must agree with JSON response: {response:?}"
    );
    response
}

#[test]
fn daemon_cli_lifecycle_json_events_and_portable_spaces_path() {
    let root = temp_root("daemon lifecycle");
    let log_dir = root.join("logs").join("svc");
    let daemon = Command::new(BIN)
        .arg("--root")
        .arg(&root)
        .arg("daemon")
        .stdout(Stdio::null())
        .spawn()
        .expect("start daemon");
    let mut guard = DaemonGuard {
        root: root.clone(),
        child: Some(daemon),
    };
    assert!(wait_for_file(&root.join("data").join("ipc.token"), 10));

    let register = run_cli(
        &root,
        &[
            "register",
            "svc",
            "--program",
            BIN,
            "--arg",
            "__child",
            "--arg",
            "coop",
            "--arg",
            &log_dir.to_string_lossy(),
            "--grace-ms",
            "500",
        ],
    );
    match parse(&register) {
        IpcResponse::Ok(outcome) => assert!(outcome.message.contains("registered")),
        other => panic!("register failed: {other:?}"),
    }

    let start = parse(&run_cli(&root, &["start", "svc"]));
    let IpcResponse::Ok(start_outcome) = start else {
        panic!("start failed")
    };
    assert_eq!(
        start_outcome.status.services[0].state,
        marshal_core::ServiceState::Degraded
    );

    let duplicate = parse(&run_cli(&root, &["start", "svc"]));
    let IpcResponse::Ok(duplicate_outcome) = duplicate else {
        panic!("duplicate start failed")
    };
    assert!(duplicate_outcome.message.contains("already Degraded"));

    let status = parse(&run_cli(&root, &["status"]));
    let IpcResponse::Ok(status_outcome) = status else {
        panic!("status failed")
    };
    assert_eq!(
        status_outcome.status.services[0].state,
        marshal_core::ServiceState::Degraded
    );

    let events = parse(&run_cli(&root, &["events", "50"]));
    let IpcResponse::Ok(event_outcome) = events else {
        panic!("events failed")
    };
    assert!(event_outcome.events.len() >= 4);
    let mut previous = 0;
    for event in event_outcome.events.iter().rev() {
        assert!(event.sequence > previous, "event sequence not monotonic");
        previous = event.sequence;
    }

    let stopped = parse(&run_cli(&root, &["stop", "svc"]));
    let IpcResponse::Ok(stopped_outcome) = stopped else {
        panic!("stop failed")
    };
    assert_eq!(
        stopped_outcome.status.services[0].state,
        marshal_core::ServiceState::Stopped
    );

    let _ = parse(&run_cli(&root, &["shutdown"]));
    if let Some(mut child) = guard.child.take() {
        let _ = child.wait();
    }
}

#[test]
fn read_only_in_process_fallback_works_and_mutating_commands_are_rejected_without_daemon() {
    let root = temp_root("fallback");
    let status = run_cli(&root, &["status"]);
    match parse(&status) {
        IpcResponse::Ok(outcome) => assert!(outcome.status.services.is_empty()),
        other => panic!("fallback status failed: {other:?}"),
    }
    let port_check = run_cli(&root, &["port-check", "65530"]);
    match parse(&port_check) {
        IpcResponse::Ok(outcome) => assert!(outcome.message.contains("port 65530")),
        other => panic!("fallback port-check failed: {other:?}"),
    }

    let attempt = Command::new(BIN)
        .arg("--root")
        .arg(&root)
        .args(["start", "svc", "--json"])
        .output()
        .expect("mutating command");
    assert!(!attempt.status.success());
    let stderr = String::from_utf8_lossy(&attempt.stderr);
    assert!(
        stderr.contains("E_DAEMON_UNAVAILABLE"),
        "unexpected error: {stderr}"
    );
}

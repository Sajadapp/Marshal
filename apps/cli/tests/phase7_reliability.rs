#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use marshal_core::{
    IpcResponse, ProcessSpec, ProcessSupervisor, ServiceState, StopOutcome, StopStrategyKind,
};
use marshal_platform::WindowsSupervisor;

const BIN: &str = env!("CARGO_BIN_EXE_marshal");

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
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn wait_for_file(path: &Path, timeout_secs: u64) -> bool {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    while Instant::now() < deadline {
        if path.is_file() {
            return true;
        }
        thread::sleep(Duration::from_millis(25));
    }
    false
}

fn read_pid(path: &Path) -> u32 {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(text) = fs::read_to_string(path) {
            if let Ok(pid) = text.trim().parse::<u32>() {
                return pid;
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("pid file {} did not appear", path.display());
}

fn wait_for_dead(supervisor: &WindowsSupervisor, pid: u32) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if !supervisor.is_pid_alive(pid) {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    false
}

#[test]
fn fifty_times_kill_tree_stress_leaves_zero_survivors() {
    let base = std::env::temp_dir().join(format!("Marshal Phase7 Stress {}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let supervisor = WindowsSupervisor::new();
    let total_start = Instant::now();

    for i in 0..50u32 {
        let dir = base.join(format!("iter-{i}"));
        fs::create_dir_all(&dir).unwrap();
        let spec = ProcessSpec {
            id: format!("stress-{i}"),
            program: PathBuf::from(BIN),
            args: vec![
                "__child".into(),
                "stubborn".into(),
                dir.to_string_lossy().to_string(),
            ],
            working_dir: dir.clone(),
            stdout_path: dir.join("stdout.log"),
            stderr_path: dir.join("stderr.log"),
            stop_signal_path: dir.join("stop.signal"),
            grace: Duration::from_millis(50),
            port: None,
            stop_strategy: StopStrategyKind::StopSignalFile,
            env: Vec::new(),
        };
        let handle = supervisor.spawn(&spec).unwrap();
        let child_pid = read_pid(&dir.join("child.pid"));
        let grandchild_pid = read_pid(&dir.join("grandchild.pid"));

        let outcome = supervisor.request_stop(&handle, spec.grace).unwrap();
        assert_eq!(outcome, StopOutcome::Forced);
        assert!(
            wait_for_dead(&supervisor, child_pid),
            "iter {i}: child {child_pid} survived"
        );
        assert!(
            wait_for_dead(&supervisor, grandchild_pid),
            "iter {i}: grandchild {grandchild_pid} survived"
        );
        let _ = supervisor.take_output(&handle);
    }

    let elapsed = total_start.elapsed();
    println!(
        "50x kill-tree stress: total={:.3}s avg={:.1}ms",
        elapsed.as_secs_f64(),
        elapsed.as_secs_f64() * 1000.0 / 50.0
    );
    let _ = fs::remove_dir_all(base);
}

#[test]
fn unexpected_child_crash_recovers_cleanly_without_wedging() {
    let base = std::env::temp_dir().join(format!("Marshal Phase7 Crash {}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let root = base.join("root");
    fs::create_dir_all(&root).unwrap();

    let supervisor = WindowsSupervisor::new();
    let dir = root.join("logs").join("crasher");
    fs::create_dir_all(&dir).unwrap();
    let spec = ProcessSpec {
        id: "crasher".into(),
        program: PathBuf::from(BIN),
        args: vec![
            "__child".into(),
            "__crash".into(),
            dir.to_string_lossy().to_string(),
        ],
        working_dir: root.clone(),
        stdout_path: dir.join("stdout.log"),
        stderr_path: dir.join("stderr.log"),
        stop_signal_path: dir.join("stop.signal"),
        grace: Duration::from_millis(100),
        port: None,
        stop_strategy: StopStrategyKind::StopSignalFile,
        env: Vec::new(),
    };
    let handle = supervisor.spawn(&spec).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && supervisor.is_alive(&handle) {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(!supervisor.is_alive(&handle));
    let out = supervisor.take_output(&handle).unwrap();
    assert_eq!(out.exit_code, Some(1));
    assert!(out.stderr.contains("CHILD_CRASH_SIMULATED"));
    let _ = fs::remove_dir_all(base);
}

#[test]
fn unexpected_daemon_exit_and_restart_replays_journal_safely() {
    let base = std::env::temp_dir().join(format!("Marshal Phase7 Replay {}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let root = base.join("root");
    fs::create_dir_all(&root).unwrap();

    let mut d1 = Command::new(BIN)
        .arg("--root")
        .arg(&root)
        .arg("daemon")
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    assert!(wait_for_file(&root.join("data").join("ipc.token"), 10));

    let reg = Command::new(BIN)
        .arg("--root")
        .arg(&root)
        .args([
            "register",
            "svc",
            "--program",
            BIN,
            "--arg",
            "__child",
            "--arg",
            "coop",
            "--arg",
            root.join("logs/svc").to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(reg.status.success());

    // Abruptly kill daemon
    let _ = d1.kill();
    let _ = d1.wait();

    // Restart daemon on same root -> journal replay must work cleanly
    let d2 = Command::new(BIN)
        .arg("--root")
        .arg(&root)
        .arg("daemon")
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let _guard = DaemonGuard {
        root: root.clone(),
        child: Some(d2),
    };
    thread::sleep(Duration::from_millis(200));

    let status_out = Command::new(BIN)
        .arg("--root")
        .arg(&root)
        .args(["status", "--json"])
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let resp: IpcResponse = serde_json::from_slice(&status_out.stdout).unwrap();
    match resp {
        IpcResponse::Ok(o) => {
            assert_eq!(o.status.services.len(), 1);
            assert_eq!(o.status.services[0].id, "svc");
            assert!(!o.status.services[0].adopted);
        }
        other => panic!("unexpected status after replay: {other:?}"),
    }

    drop(_guard);
    let _ = fs::remove_dir_all(base);
}

#[test]
fn concurrent_cli_requests_under_unicode_spaces_root() {
    let base =
        std::env::temp_dir().join(format!("Marshal Phase7 ünicode ✓ {}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let root = base.join("portable root");
    fs::create_dir_all(&root).unwrap();

    let daemon = Command::new(BIN)
        .arg("--root")
        .arg(&root)
        .arg("daemon")
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let _guard = DaemonGuard {
        root: root.clone(),
        child: Some(daemon),
    };
    assert!(wait_for_file(&root.join("data").join("ipc.token"), 10));
    thread::sleep(Duration::from_millis(100));

    let handles: Vec<_> = (0..4)
        .map(|_| {
            let r = root.clone();
            thread::spawn(move || {
                for _ in 0..2 {
                    let out = Command::new(BIN)
                        .arg("--root")
                        .arg(&r)
                        .args(["status", "--json"])
                        .output()
                        .unwrap();
                    assert!(
                        out.status.success(),
                        "concurrent status failed: {}",
                        String::from_utf8_lossy(&out.stderr)
                    );
                    let resp: IpcResponse = serde_json::from_slice(&out.stdout).unwrap();
                    assert!(matches!(resp, IpcResponse::Ok(_)));
                }
            })
        })
        .collect();

    for h in handles {
        h.join().unwrap();
    }
    drop(_guard);
    let _ = fs::remove_dir_all(base);
}

#[test]
fn exhaustive_invariant_tests_no_panics() {
    let states = [
        ServiceState::NotInstalled,
        ServiceState::Installed,
        ServiceState::Starting,
        ServiceState::Running,
        ServiceState::Stopping,
        ServiceState::Stopped,
        ServiceState::Failed,
        ServiceState::Degraded,
    ];
    for from in states {
        for to in states {
            let _ = ServiceState::validate_transition(from, to);
        }
    }

    let bad_inputs = [
        "",
        " ",
        "\n",
        "\r\n",
        "\0",
        "..",
        "../evil",
        "..\\evil",
        "/etc/passwd",
        "C:\\Windows\\System32",
        "a/b",
        "a\\b",
        "semi;colon",
        "pipe|char",
        "amp&char",
        "-leading",
        "trailing-",
        "a..b.test",
        &"a".repeat(300),
    ];
    let staging = Path::new("C:\\stage");
    for input in bad_inputs {
        let _ = marshal_sites::validate_domain(input);
        let _ = marshal_db::validate_instance_name(input);
        let _ = marshal_packages::safe_target(staging, input);
    }
}

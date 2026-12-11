#![allow(clippy::unwrap_used, clippy::expect_used)]
use marshal_core::{
    EngineCommand, IpcEndpoint, IpcRequest, IpcResponse, ProcessSpec, ProcessSupervisor,
    StopStrategyKind, SCHEMA_VERSION,
};
use marshal_platform::{WindowsNamedPipe, WindowsSupervisor};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
const BIN: &str = env!("CARGO_BIN_EXE_marshal");
struct Fixture {
    child: Child,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
fn request() -> IpcRequest {
    IpcRequest {
        schema_version: SCHEMA_VERSION,
        token: String::new(),
        command: EngineCommand::Status {
            id: None,
            correlation_id: "ownership".into(),
        },
    }
}
fn start(root: &Path) -> Fixture {
    Fixture {
        child: Command::new(BIN)
            .arg("--root")
            .arg(root)
            .arg("daemon")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    }
}
fn ready(root: &Path, child: &mut Child) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if WindowsNamedPipe::new().call(root, &request()).is_ok() {
            return;
        }
        assert!(
            child.try_wait().unwrap().is_none(),
            "fixture exited before readiness"
        );
        assert!(Instant::now() < deadline, "fixture readiness timeout");
        std::thread::sleep(Duration::from_millis(10));
    }
}
#[test]
fn simultaneous_daemons_have_one_owner_and_abrupt_exit_releases_root() {
    let root = std::env::temp_dir().join(format!("Marshal Engine Owner ü {}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let mut a = start(&root);
    let mut b = start(&root);
    let deadline = Instant::now() + Duration::from_secs(5);
    let owner = loop {
        let ae = a.child.try_wait().unwrap();
        let be = b.child.try_wait().unwrap();
        match (ae, be) {
            (Some(status), None) => {
                assert!(!status.success());
                break &mut b.child;
            }
            (None, Some(status)) => {
                assert!(!status.success());
                break &mut a.child;
            }
            (Some(_), Some(_)) => panic!("both daemon startups failed"),
            _ => {
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    };
    ready(&root, owner);
    let token = fs::read(root.join("data/ipc.token")).unwrap();
    let competing = Command::new(BIN)
        .arg("--root")
        .arg(&root)
        .args(["daemon", "--json"])
        .output()
        .unwrap();
    assert!(!competing.status.success());
    assert!(String::from_utf8_lossy(&competing.stdout).contains("E_ENGINE_OWNED"));
    assert_eq!(fs::read(root.join("data/ipc.token")).unwrap(), token);
    owner.kill().unwrap();
    owner.wait().unwrap();
    assert!(root.join("data/engine.lock").exists());
    let mut restarted = start(&root);
    ready(&root, &mut restarted.child);
    assert_ne!(fs::read(root.join("data/ipc.token")).unwrap(), token);
    let stopped = WindowsNamedPipe::new()
        .call(
            &root,
            &IpcRequest {
                command: EngineCommand::Shutdown {
                    correlation_id: "stop".into(),
                },
                ..request()
            },
        )
        .unwrap();
    assert!(matches!(stopped, IpcResponse::Ok(_)));
    let deadline = Instant::now() + Duration::from_secs(3);
    while restarted.child.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    drop(restarted);
    drop(a);
    drop(b);
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn ownership_is_exclusive_before_ipc_and_journal_recovery() {
    let root = std::env::temp_dir().join(format!("marshal-owner-no-pipe-{}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let supervisor = WindowsSupervisor::new();
    let lease = supervisor.acquire_engine_ownership(&root).unwrap();
    fs::write(
        root.join("data/journal.jsonl"),
        b"invalid fixture journal\n",
    )
    .unwrap();
    fs::write(root.join("data/ipc.token"), b"keep-uncertain-token").unwrap();
    let spec = ProcessSpec {
        id: "ownership-probe".into(),
        program: PathBuf::from(BIN),
        args: vec![
            "--root".into(),
            root.to_string_lossy().into(),
            "status".into(),
            "--json".into(),
        ],
        working_dir: root.clone(),
        stdout_path: root.join("stdout"),
        stderr_path: root.join("stderr"),
        stop_signal_path: root.join("stop"),
        grace: Duration::from_millis(50),
        port: None,
        stop_strategy: StopStrategyKind::StopSignalFile,
        env: vec![],
    };
    let child = supervisor.spawn(&spec).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while supervisor.is_alive(&child) {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = supervisor.take_output(&child).unwrap();
    assert!(output.stdout.contains("E_ENGINE_OWNED"));
    assert_eq!(
        fs::read(root.join("data/journal.jsonl")).unwrap(),
        b"invalid fixture journal\n"
    );
    assert_eq!(
        fs::read(root.join("data/ipc.token")).unwrap(),
        b"keep-uncertain-token"
    );
    drop(lease);
    fs::remove_dir_all(root).unwrap();
}

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::Path;
use std::process::Command;

use marshal_core::IpcResponse;

const BIN: &str = env!("CARGO_BIN_EXE_marshal");

fn run_json(root: &Path, args: &[&str]) -> IpcResponse {
    let output = Command::new(BIN)
        .arg("--root")
        .arg(root)
        .args(args)
        .arg("--json")
        .output()
        .expect("run marshal");
    let response: IpcResponse =
        serde_json::from_slice(&output.stdout).expect("valid JSON IpcResponse");
    assert_eq!(
        output.status.success(),
        matches!(response, IpcResponse::Ok(_)),
        "exit status must agree with JSON response: {response:?}"
    );
    response
}

fn touch(path: &Path) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, b"").unwrap();
}

#[test]
fn scan_auto_discovers_and_registers_services() {
    let base = std::env::temp_dir().join(format!("Marshal Scan {}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let root = base.join("root");
    let custom_bin = base.join("external_bin");
    fs::create_dir_all(&root).unwrap();

    touch(&custom_bin.join("apache/httpd-2.4.66-win64-VS17/bin/httpd.exe"));
    touch(&custom_bin.join("apache/httpd-2.4.66-win64-VS17/conf/httpd.conf"));
    touch(&custom_bin.join("mysql/mysql-8.4.3-winx64/bin/mysqld.exe"));
    touch(&custom_bin.join("mailpit/mailpit.exe"));
    touch(&custom_bin.join("php/php-8.3.30-Win32-vs16-x64/php.exe"));

    let bin_str = custom_bin.to_string_lossy().to_string();
    match run_json(&root, &["scan", "--bin-dir", &bin_str]) {
        IpcResponse::Ok(o) => {
            let registered = o.data["registered_services"].as_array().unwrap();
            let ids: Vec<&str> = registered.iter().filter_map(|v| v["id"].as_str()).collect();
            assert!(ids.contains(&"apache"));
            assert!(ids.contains(&"mysql"));
            assert!(ids.contains(&"mailpit"));
            assert_eq!(o.status.services.len(), 3);
        }
        other => panic!("unexpected scan response: {other:?}"),
    }

    // Verify `marshal status --json` sees the auto-registered services.
    match run_json(&root, &["status"]) {
        IpcResponse::Ok(o) => {
            assert_eq!(o.status.services.len(), 3);
        }
        other => panic!("unexpected status response: {other:?}"),
    }

    let _ = fs::remove_dir_all(&base);
}

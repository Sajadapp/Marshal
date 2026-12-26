//! Process output tests use disposable workspace fixtures and invalid arguments.
//! No real approval store, key provider, certificate store or privileged effect.
#![allow(clippy::unwrap_used)]
use std::{fs, process::Command};

#[test]
fn pairing_argument_errors_emit_exactly_one_json_document() {
    for args in [
        vec!["pairing-review"],
        vec!["pairing-review", "--json"],
        vec!["pairing-review", "--private-key", "do-not-echo"],
        vec!["pairing-review", "--build-dir"],
        vec![
            "pairing-review",
            "--build-dir",
            "ignored",
            "--unknown",
            "--json",
        ],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_marshal"))
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(response["schema_version"], 1);
        assert_eq!(response["ok"], false);
        assert_eq!(
            response["error"]["code"], "E_INVALID_INPUT",
            "argument validation branch not reached: {response}"
        );
        assert!(response["error"]["message"]
            .as_str()
            .unwrap()
            .contains("requires exactly --build-dir"));
        assert!(response["error"]["correlation_id"].is_string());
        assert!(!String::from_utf8_lossy(&output.stdout).contains("do-not-echo"));
        assert!(output.stderr.is_empty());
    }
}

#[test]
fn ipc_command_failure_has_nonzero_exit_and_existing_json_schema() {
    let root = std::env::temp_dir().join(format!("marshal-pairing-cli-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_marshal"))
        .arg("--root")
        .arg(&root)
        .args(["package", "verify"])
        .arg(root.join("missing.json"))
        .arg("--json")
        .output()
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    // Early prerequisite failure must fail this test, never count as branch coverage.
    assert_eq!(
        output.status.code(),
        Some(1),
        "returned-command branch not reached: {value}"
    );
    let code = value["Err"]["code"].as_str().unwrap();
    assert_eq!(code, "E_IO", "missing-manifest branch not reached: {value}");
    assert!(value["Err"]["message"]
        .as_str()
        .unwrap()
        .contains("missing.json"));
    println!(
        "verified command failure exit={:?}, code={code}",
        output.status.code()
    );
    fs::remove_dir_all(root).unwrap();
}

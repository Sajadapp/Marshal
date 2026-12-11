#![allow(clippy::unwrap_used)]
use std::{fs, process::Command};

#[test]
fn confirmed_core_trust_routes_return_boundary_error_without_ca_or_store_writes() {
    let root = std::env::temp_dir().join(format!("marshal-mission01-cli-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    for operation in ["trust", "untrust"] {
        let output = Command::new(env!("CARGO_BIN_EXE_marshal"))
            .arg("--root")
            .arg(&root)
            .args(["tls", operation, "--confirm", "--json"])
            .output()
            .unwrap();
        let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        // CLI emits the Engine's structured IPC response.
        assert!(
            response.to_string().contains("E_PRIVILEGE_BOUNDARY"),
            "{response}"
        );
        assert!(!root.join("data/ca").exists());
        assert!(!root.join("data/system-helper-audit.jsonl").exists());
    }
    fs::remove_dir_all(root).unwrap();
}

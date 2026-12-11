#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};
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

#[test]
fn quick_app_project_create_with_https_and_sqlite_and_conflict_rejection() {
    let base = std::env::temp_dir().join(format!("Marshal Phase6 Spaces {}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let root = base.join("portable root");
    fs::create_dir_all(&root).unwrap();

    // 1. `marshal project templates --json`
    match run_json(&root, &["project", "templates"]) {
        IpcResponse::Ok(o) => {
            let list = o.data.as_array().unwrap();
            assert!(list.len() >= 5);
        }
        other => panic!("unexpected templates response: {other:?}"),
    }

    // 2. `marshal project create php demo --https --db sqlite --json`
    match run_json(
        &root,
        &[
            "project", "create", "php", "demo", "--https", "--db", "sqlite",
        ],
    ) {
        IpcResponse::Ok(o) => {
            assert_eq!(o.data["domain"], "demo.test");
            assert_eq!(o.data["url"], "https://demo.test");
            assert!(PathBuf::from(o.data["path"].as_str().unwrap())
                .join("public/index.php")
                .is_file());
            assert_eq!(o.data["vhosts"].as_array().unwrap().len(), 2);
            assert!(PathBuf::from(o.data["tls"]["cert_path"].as_str().unwrap()).is_file());
            assert_eq!(o.data["database"]["instance"]["engine"], "sqlite");
            assert_eq!(o.data["database"]["instance"]["instance"], "demo");
        }
        other => panic!("unexpected project create response: {other:?}"),
    }

    // A missing database/tool is an error, not an implicit files-only snapshot.
    match run_json(&root, &["snapshot", "create", "demo"]) {
        IpcResponse::Err { code, .. } => assert_eq!(code, "E_DATABASE"),
        other => panic!("expected explicit database failure, got {other:?}"),
    }
    match run_json(&root, &["snapshot", "create", "demo", "--files-only"]) {
        IpcResponse::Ok(outcome) => {
            assert_eq!(outcome.data["has_database"], false);
            assert_eq!(outcome.data["manifest_version"], 2);
            assert!(outcome.message.contains("files-only"));
        }
        other => panic!("explicit files-only snapshot failed: {other:?}"),
    }

    // 3. Second create with same name -> E_PROJECT_EXISTS
    match run_json(&root, &["project", "create", "php", "demo"]) {
        IpcResponse::Err { code, .. } => assert_eq!(code, "E_PROJECT_EXISTS"),
        other => panic!("expected E_PROJECT_EXISTS, got: {other:?}"),
    }

    let _ = fs::remove_dir_all(base);
}

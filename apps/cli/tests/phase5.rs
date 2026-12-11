#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use marshal_core::{IpcResponse, SqliteDatabase};
use marshal_platform::WindowsSqliteDatabase;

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
fn sqlite_init_backup_dry_run_unconfirmed_rejection_and_confirmed_restore() {
    let base = std::env::temp_dir().join(format!("Marshal Phase5 Spaces {}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let root = base.join("portable root");
    fs::create_dir_all(&root).unwrap();

    // 1. `marshal db init sqlite --instance app --json`
    let data_dir = match run_json(&root, &["db", "init", "sqlite", "--instance", "app"]) {
        IpcResponse::Ok(o) => {
            assert_eq!(o.data["instance"]["engine"], "sqlite");
            assert_eq!(o.data["instance"]["instance"], "app");
            PathBuf::from(o.data["instance"]["data_dir"].as_str().unwrap())
        }
        other => panic!("unexpected db init response: {other:?}"),
    };

    let db_file = data_dir.join("app.sqlite3");
    assert!(db_file.is_file());
    let sqlite = WindowsSqliteDatabase;
    sqlite.verify(&db_file).unwrap();
    sqlite.execute(&db_file, "CREATE TABLE records(value TEXT); INSERT INTO records VALUES('important-production-rows');").unwrap();
    let original_value = "important-production-rows";

    // 2. `marshal db list` and `marshal db status`
    match run_json(&root, &["db", "list"]) {
        IpcResponse::Ok(o) => assert_eq!(o.data.as_array().unwrap().len(), 1),
        other => panic!("unexpected db list response: {other:?}"),
    }
    match run_json(&root, &["db", "status", "--instance", "app"]) {
        IpcResponse::Ok(o) => {
            assert_eq!(o.data.as_array().unwrap()[0]["data_exists"], true);
        }
        other => panic!("unexpected db status response: {other:?}"),
    }

    // 3. `marshal db backup app --json`
    let backup_id = match run_json(&root, &["db", "backup", "app"]) {
        IpcResponse::Ok(o) => o.data["manifest"]["id"].as_str().unwrap().to_string(),
        other => panic!("unexpected db backup response: {other:?}"),
    };
    match run_json(&root, &["db", "backups", "app"]) {
        IpcResponse::Ok(o) => {
            let list = o.data.as_array().unwrap();
            assert_eq!(list.len(), 1);
            assert_eq!(list[0]["verified"], true);
        }
        other => panic!("unexpected db backups response: {other:?}"),
    }

    // 4. Mutate live database
    let mutated_value = "mutated-rows";
    sqlite
        .execute(&db_file, "UPDATE records SET value='mutated-rows';")
        .unwrap();

    // 5. Dry-run restore leaves live data untouched
    match run_json(
        &root,
        &["db", "restore", "app", "--backup", &backup_id, "--dry-run"],
    ) {
        IpcResponse::Ok(o) => assert_eq!(o.data["dry_run"], true),
        other => panic!("unexpected dry-run restore response: {other:?}"),
    }
    assert_eq!(
        sqlite
            .query(&db_file, "SELECT value FROM records;")
            .unwrap(),
        mutated_value
    );

    // 6. Unconfirmed restore fails with E_CONFIRMATION_REQUIRED
    match run_json(&root, &["db", "restore", "app", "--backup", &backup_id]) {
        IpcResponse::Err { code, .. } => assert_eq!(code, "E_CONFIRMATION_REQUIRED"),
        other => panic!("expected E_CONFIRMATION_REQUIRED, got: {other:?}"),
    }
    assert_eq!(
        sqlite
            .query(&db_file, "SELECT value FROM records;")
            .unwrap(),
        mutated_value
    );

    // 7. Confirmed restore restores 100% of original data
    match run_json(
        &root,
        &["db", "restore", "app", "--backup", &backup_id, "--confirm"],
    ) {
        IpcResponse::Ok(o) => assert_eq!(o.data["dry_run"], false),
        other => panic!("unexpected confirmed restore response: {other:?}"),
    }
    assert_eq!(
        sqlite
            .query(&db_file, "SELECT value FROM records;")
            .unwrap(),
        original_value
    );

    let _ = fs::remove_dir_all(base);
}

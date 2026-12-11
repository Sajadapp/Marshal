#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use marshal_core::IpcResponse;

const BIN: &str = env!("CARGO_BIN_EXE_marshal");

fn system_helper_bin() -> PathBuf {
    PathBuf::from(BIN).with_file_name("marshal-system.exe")
}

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
fn site_sync_vhost_preservation_tls_and_system_helper_hosts_sync() {
    let base = std::env::temp_dir().join(format!("Marshal Phase4 Spaces {}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let root = base.join("portable root");
    fs::create_dir_all(root.join("www").join("app1")).unwrap();
    fs::create_dir_all(root.join("www").join("blog")).unwrap();

    // 1. `marshal site sync --json`
    match run_json(&root, &["site", "sync"]) {
        IpcResponse::Ok(o) => {
            assert_eq!(o.data["sites"].as_array().unwrap().len(), 2);
            assert_eq!(o.data["vhosts"].as_array().unwrap().len(), 4);
            let block = o.data["planned_hosts_block"].as_str().unwrap();
            assert!(block.contains("127.0.0.1 app1.test"));
            assert!(block.contains("127.0.0.1 blog.test"));
        }
        other => panic!("unexpected site sync response: {other:?}"),
    }

    // 2. Customize app1 Apache vhost and re-sync -> custom file MUST be preserved
    let app1_apache = root.join("etc/apache2/sites-enabled/app1.conf");
    let custom = "# User custom vhost\n<VirtualHost *:80>\nServerName app1.test\n</VirtualHost>\n";
    fs::write(&app1_apache, custom).unwrap();

    match run_json(&root, &["site", "sync"]) {
        IpcResponse::Ok(o) => {
            assert_eq!(o.data["warnings"].as_array().unwrap().len(), 1);
            assert_eq!(fs::read_to_string(&app1_apache).unwrap(), custom);
        }
        other => panic!("unexpected second site sync response: {other:?}"),
    }

    // 3. `marshal site inspect app1 --json`
    match run_json(&root, &["site", "inspect", "app1"]) {
        IpcResponse::Ok(o) => {
            assert_eq!(o.data["apache"]["state"], "custom");
            assert_eq!(o.data["nginx"]["state"], "managed");
        }
        other => panic!("unexpected site inspect response: {other:?}"),
    }

    // 4. `marshal tls init --json` & `marshal tls issue app1.test --json` & `marshal tls status --json`
    match run_json(&root, &["tls", "init"]) {
        IpcResponse::Ok(o) => {
            let key_path = PathBuf::from(o.data["protected_key_path"].as_str().unwrap());
            let key_bytes = fs::read(key_path).unwrap();
            assert!(!String::from_utf8_lossy(&key_bytes).contains("BEGIN PRIVATE KEY"));
        }
        other => panic!("unexpected tls init response: {other:?}"),
    }
    match run_json(&root, &["tls", "issue", "app1.test"]) {
        IpcResponse::Ok(o) => {
            assert_eq!(o.data["domain"], "app1.test");
            assert!(PathBuf::from(o.data["cert_path"].as_str().unwrap()).is_file());
        }
        other => panic!("unexpected tls issue response: {other:?}"),
    }
    match run_json(&root, &["tls", "status"]) {
        IpcResponse::Ok(o) => {
            assert_eq!(o.data["certificates"].as_array().unwrap().len(), 1);
            assert_eq!(o.data["ca_expired"], false);
        }
        other => panic!("unexpected tls status response: {other:?}"),
    }

    // 5. `marshal tls trust --dry-run --json` succeeds; without `--confirm` fails with E_CONFIRMATION_REQUIRED
    match run_json(&root, &["tls", "trust", "--dry-run"]) {
        IpcResponse::Ok(o) => assert_eq!(o.data["dry_run"], true),
        other => panic!("unexpected tls trust dry-run: {other:?}"),
    }
    match run_json(&root, &["tls", "trust"]) {
        IpcResponse::Err { code, .. } => assert_eq!(code, "E_CONFIRMATION_REQUIRED"),
        other => panic!("expected E_CONFIRMATION_REQUIRED, got: {other:?}"),
    }

    // 6. `marshal-system hosts-sync` against a temp hosts fixture
    let helper = system_helper_bin();
    assert!(
        helper.is_file(),
        "expected helper binary at {}",
        helper.display()
    );
    let temp_hosts = base.join("hosts");
    fs::write(&temp_hosts, "127.0.0.1 localhost\n").unwrap();

    let helper_out = Command::new(&helper)
        .args([
            "hosts-sync",
            "--root",
            root.to_str().unwrap(),
            "--hosts-path",
            temp_hosts.to_str().unwrap(),
            "--confirm",
        ])
        .output()
        .expect("run marshal-system");
    assert!(!helper_out.status.success());
    let helper_json: serde_json::Value = serde_json::from_slice(&helper_out.stdout).unwrap();
    assert_eq!(helper_json["code"], "E_INVALID_INPUT");
    assert_eq!(
        fs::read_to_string(&temp_hosts).unwrap(),
        "127.0.0.1 localhost\n"
    );
    // Test hosts rendering against an unprivileged fixture directly; production
    // helper deliberately exposes no arbitrary privileged target override.
    marshal_sites::sync_hosts_file(&temp_hosts, &["app1.test".into(), "blog.test".into()]).unwrap();

    let hosts_text = fs::read_to_string(&temp_hosts).unwrap();
    assert!(hosts_text.contains("127.0.0.1 localhost"));
    assert!(hosts_text.contains("127.0.0.1 app1.test"));
    assert!(hosts_text.contains("127.0.0.1 blog.test"));

    // 7. Reject unallowlisted operation
    let bad_out = Command::new(&helper)
        .args(["rm-rf", "--root", root.to_str().unwrap()])
        .output()
        .expect("run marshal-system bad op");
    assert!(!bad_out.status.success());
    let bad_json: serde_json::Value = serde_json::from_slice(&bad_out.stdout).unwrap();
    assert_eq!(bad_json["code"], "E_INVALID_INPUT");

    let _ = fs::remove_dir_all(base);
}

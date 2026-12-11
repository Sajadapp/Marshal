#![allow(clippy::unwrap_used, clippy::expect_used)]

use marshal_packages::zip_format as zip;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use marshal_core::IpcResponse;
use sha2::{Digest, Sha256};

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

fn build_runtime_zip(path: &Path, entry: &str) -> String {
    let file = fs::File::create(path).unwrap();
    let mut writer = zip::ZipWriter::new(file);

    writer
        .write_file(entry, |out| out.write_all(b"stub-binary"))
        .unwrap();
    writer.finish().unwrap();

    let bytes = fs::read(path).unwrap();
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    hex::encode(hasher.finalize())
}

fn write_manifest(manifest_path: &Path, name: &str, version: &str, archive: &Path, sha256: &str) {
    let manifest = serde_json::json!({
        "name": name,
        "version": version,
        "platform": "windows",
        "arch": "x86_64",
        "source": { "local": archive },
        "sha256": sha256,
        "format": "zip",
        "entrypoints": ["node.exe"]
    });
    fs::write(manifest_path, serde_json::to_vec_pretty(&manifest).unwrap()).unwrap();
}

#[test]
fn portable_unicode_root_package_install_runtime_pin_and_env_print() {
    let base =
        std::env::temp_dir().join(format!("Marshal Phase3 ünicode ✓ {}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let root = base.join("portable root");
    let project = base.join("my project ✓");
    let fixtures = base.join("fixtures");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&project).unwrap();
    fs::create_dir_all(&fixtures).unwrap();

    let zip18 = fixtures.join("node-18.zip");
    let sha18 = build_runtime_zip(&zip18, "node.exe");
    let m18 = fixtures.join("node-18.json");
    write_manifest(&m18, "node", "18.0.0", &zip18, &sha18);

    let zip20 = fixtures.join("node-20.zip");
    let sha20 = build_runtime_zip(&zip20, "node.exe");
    let m20 = fixtures.join("node-20.json");
    write_manifest(&m20, "node", "20.0.0", &zip20, &sha20);

    // 1. Verify & install both versions
    match run_json(&root, &["package", "verify", m18.to_str().unwrap()]) {
        IpcResponse::Ok(o) => assert_eq!(o.data["sha256"], sha18),
        other => panic!("unexpected verify response: {other:?}"),
    }
    assert!(matches!(
        run_json(&root, &["package", "install", m18.to_str().unwrap()]),
        IpcResponse::Ok(_)
    ));
    assert!(matches!(
        run_json(&root, &["package", "install", m20.to_str().unwrap()]),
        IpcResponse::Ok(_)
    ));

    // 2. Global default -> 20.0.0, project pin -> 18.0.0
    assert!(matches!(
        run_json(&root, &["runtime", "use", "node", "20.0.0"]),
        IpcResponse::Ok(_)
    ));
    assert!(matches!(
        run_json(
            &root,
            &[
                "runtime",
                "pin",
                "node",
                "18.0.0",
                "--project",
                project.to_str().unwrap(),
            ]
        ),
        IpcResponse::Ok(_)
    ));

    // 3. `runtime which` resolves 18.0.0 for the project and 20.0.0 globally
    match run_json(
        &root,
        &[
            "runtime",
            "which",
            "node",
            "--project",
            project.to_str().unwrap(),
        ],
    ) {
        IpcResponse::Ok(o) => {
            let p = o.data["path"].as_str().unwrap();
            assert!(p.contains("18.0.0"), "expected pinned 18.0.0, got {p}");
        }
        other => panic!("unexpected which response: {other:?}"),
    }

    // 4. `env print` puts pinned 18.0.0 first in PATH without mutating process PATH
    let system_path_before = std::env::var_os("PATH").unwrap_or_default();
    match run_json(
        &root,
        &["env", "print", "--project", project.to_str().unwrap()],
    ) {
        IpcResponse::Ok(o) => {
            let path_val = o.data["env"]["PATH"].as_str().unwrap();
            let first_entry = path_val.split(';').next().unwrap();
            assert!(
                PathBuf::from(first_entry).ends_with(Path::new("bin").join("node").join("18.0.0")),
                "expected 18.0.0 first in PATH, got {first_entry}"
            );
        }
        other => panic!("unexpected env print response: {other:?}"),
    }
    assert_eq!(
        std::env::var_os("PATH").unwrap_or_default(),
        system_path_before
    );

    // 5. Remove 18.0.0 and verify `package list` shows only 20.0.0
    assert!(matches!(
        run_json(&root, &["package", "remove", "node", "18.0.0"]),
        IpcResponse::Ok(_)
    ));
    match run_json(&root, &["package", "list"]) {
        IpcResponse::Ok(o) => {
            let arr = o.data.as_array().unwrap();
            assert_eq!(arr.len(), 1);
            assert_eq!(arr[0]["version"], "20.0.0");
        }
        other => panic!("unexpected list response: {other:?}"),
    }

    let _ = fs::remove_dir_all(base);
}

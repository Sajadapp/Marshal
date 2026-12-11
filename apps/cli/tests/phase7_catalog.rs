#![allow(clippy::unwrap_used, clippy::expect_used)]

use marshal_packages::zip_format as zip;
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::thread;

use marshal_core::IpcResponse;
use marshal_packages::sha256_hex;

const BIN: &str = env!("CARGO_BIN_EXE_marshal");

fn run_raw(root: &Path, args: &[&str]) -> IpcResponse {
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

fn make_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cursor = std::io::Cursor::new(Vec::new());
    let mut writer = zip::ZipWriter::new(&mut cursor);
    for (name, bytes) in files {
        writer.write_file(name, |out| out.write_all(bytes)).unwrap();
    }
    writer.finish().unwrap();
    cursor.into_inner()
}

fn start_fixture_server(routes: HashMap<String, Vec<u8>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("/");
            if let Some(payload) = routes.get(path) {
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(payload);
            } else {
                let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
            }
            let _ = stream.flush();
        }
    });
    format!("http://{addr}")
}

#[test]
fn loopback_catalog_install_auto_bootstrap_and_rejection_gates() {
    let base = std::env::temp_dir().join(format!("Marshal Phase75 {}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let root = base.join("portable root");
    fs::create_dir_all(&root).unwrap();

    let apache_zip = make_zip(&[
        ("bin/httpd.exe", b"MZ-apache"),
        ("conf/httpd.conf", b"Listen 80\n"),
    ]);
    let php_zip = make_zip(&[
        ("php.exe", b"MZ-php"),
        ("php.ini-development", b"[PHP]\nshort_open_tag = Off\n"),
        ("ext/php_curl.dll", b"MZ-curl"),
    ]);
    let mailpit_zip = make_zip(&[("mailpit.exe", b"MZ-mailpit")]);
    let tampered_zip = make_zip(&[("nginx.exe", b"TAMPERED-BYTES")]);

    let apache_sha = sha256_hex(&apache_zip);
    let php_sha = sha256_hex(&php_zip);
    let mailpit_sha = sha256_hex(&mailpit_zip);
    let wrong_sha = "0".repeat(64);

    let mut routes = HashMap::new();
    routes.insert("/apache.zip".to_string(), apache_zip);
    routes.insert("/php.zip".to_string(), php_zip);
    routes.insert("/mailpit.zip".to_string(), mailpit_zip);
    routes.insert("/nginx-tampered.zip".to_string(), tampered_zip);
    let base_url = start_fixture_server(routes);

    let catalog_path = base.join("catalog.toml");
    let catalog_toml = format!(
        r#"
[[entry]]
id = "apache"
display_name = "Apache HTTP Server"
version = "2.4.66"
target_subdir = "apache/httpd-2.4.66"
download_url = "{base_url}/apache.zip"
sha256 = "{apache_sha}"
checksum_status = "verified"
archive_format = "zip"
entrypoint = "bin/httpd.exe"

[[entry]]
id = "php"
display_name = "PHP"
version = "8.3.30"
target_subdir = "php/php-8.3.30"
download_url = "{base_url}/php.zip"
sha256 = "{php_sha}"
checksum_status = "verified"
archive_format = "zip"
entrypoint = "php.exe"

[[entry]]
id = "mailpit"
display_name = "Mailpit"
version = "1.22.3"
target_subdir = "mailpit/mailpit-1.22.3"
download_url = "{base_url}/mailpit.zip"
sha256 = "{mailpit_sha}"
checksum_status = "verified"
archive_format = "zip"
entrypoint = "mailpit.exe"

[[entry]]
id = "nginx"
display_name = "Nginx"
version = "1.26.2"
target_subdir = "nginx/nginx-1.26.2"
download_url = "{base_url}/nginx-tampered.zip"
sha256 = "{wrong_sha}"
checksum_status = "verified"
archive_format = "zip"
entrypoint = "nginx.exe"

[[entry]]
id = "mysql"
display_name = "MySQL"
version = "8.4.3"
target_subdir = "mysql/mysql-8.4.3"
download_url = "{base_url}/mysql.zip"
sha256 = ""
checksum_status = "pending_verification"
archive_format = "zip"
entrypoint = "bin/mysqld.exe"
"#
    );
    fs::write(&catalog_path, catalog_toml).unwrap();
    let cat_str = catalog_path.to_string_lossy().to_string();

    // 1. Install Apache, PHP, and Mailpit over real HTTP
    for id in ["apache", "php", "mailpit"] {
        match run_raw(&root, &["catalog", "install", id, "--catalog", &cat_str]) {
            IpcResponse::Ok(o) => {
                assert!(o.data["install"]["entrypoint"].as_str().is_some());
            }
            other => panic!("unexpected install outcome for {id}: {other:?}"),
        }
    }

    // 2. Verify Auto-Bootstrap outputs
    let httpd_conf = fs::read_to_string(root.join("etc/apache2/httpd.conf")).unwrap();
    assert!(httpd_conf.contains("Define SRVROOT"));
    assert!(httpd_conf.contains("httpd-2.4.66"));
    assert!(httpd_conf.contains("DocumentRoot"));

    let php_ini = fs::read_to_string(root.join("bin/php/php-8.3.30/php.ini")).unwrap();
    assert!(php_ini.contains("/php/php-8.3.30/ext\""));
    assert!(php_ini.contains("php_errors.log"));

    // 3. Verify `marshal status --json` sees auto-registered services
    match run_raw(&root, &["status"]) {
        IpcResponse::Ok(o) => {
            let ids: Vec<&str> = o.status.services.iter().map(|s| s.id.as_str()).collect();
            assert!(ids.contains(&"apache"));
            assert!(ids.contains(&"mailpit"));
        }
        other => panic!("unexpected status: {other:?}"),
    }

    // 4. Tampered download fails with E_CHECKSUM_MISMATCH and leaves zero files in bin/nginx
    match run_raw(
        &root,
        &["catalog", "install", "nginx", "--catalog", &cat_str],
    ) {
        IpcResponse::Err { code, .. } => assert_eq!(code, "E_CHECKSUM_MISMATCH"),
        other => panic!("expected E_CHECKSUM_MISMATCH, got {other:?}"),
    }
    assert!(!root.join("bin/nginx/nginx-1.26.2").exists());

    // 5. Pending-verification entry fails with E_UNVERIFIED_CATALOG_ENTRY
    match run_raw(
        &root,
        &["catalog", "install", "mysql", "--catalog", &cat_str],
    ) {
        IpcResponse::Err { code, .. } => assert_eq!(code, "E_UNVERIFIED_CATALOG_ENTRY"),
        other => panic!("expected E_UNVERIFIED_CATALOG_ENTRY, got {other:?}"),
    }

    // 6. `marshal bootstrap apache --json` preserves custom edits
    fs::write(root.join("etc/apache2/httpd.conf"), "# custom\nListen 80\n").unwrap();
    match run_raw(&root, &["bootstrap", "apache"]) {
        IpcResponse::Ok(o) => {
            assert_eq!(o.data["action"], "preserved_custom");
        }
        other => panic!("unexpected bootstrap response: {other:?}"),
    }

    let _ = fs::remove_dir_all(&base);
}

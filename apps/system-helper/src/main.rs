//! `marshal-system` — narrow, auditable, explicit-consent elevated helper (ADR-0004).
//!
//! Allowlisted operations ONLY:
//!   - `hosts-sync`
//!   - `ca-trust`
//!   - `ca-untrust`

use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use marshal_core::{MarshalError, PathPolicy, TrustStore};
use marshal_platform::{WindowsPathPolicy, WindowsTrustStore};
use marshal_sites::{
    discover_sites, render_managed_block, sync_hosts_file, validate_domain, TlsManager,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

fn checked_ca_der(tls: &TlsManager, expected: &str) -> Result<Vec<u8>, MarshalError> {
    let der = tls.ca_der()?;
    let actual = hex::encode(Sha256::digest(&der));
    if actual != expected {
        return Err(MarshalError::ChecksumMismatch {
            resource: tls.ca_cert_path().display().to_string(),
            expected: expected.into(),
            actual,
        });
    }
    Ok(der)
}

#[derive(Serialize)]
struct HelperSuccess {
    ok: bool,
    operation: &'static str,
    dry_run: bool,
    data: serde_json::Value,
}

#[derive(Serialize)]
struct HelperError {
    ok: bool,
    code: &'static str,
    message: String,
}

fn main() {
    match run() {
        Ok(success) => {
            if let Ok(json) = serde_json::to_string_pretty(&success) {
                println!("{json}");
            }
        }
        Err(error) => {
            let payload = HelperError {
                ok: false,
                code: error.code(),
                message: error.to_string(),
            };
            if let Ok(json) = serde_json::to_string_pretty(&payload) {
                println!("{json}");
            }
            std::process::exit(2);
        }
    }
}

fn option_value(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn multi_option(args: &[String], flag: &str) -> Vec<String> {
    args.iter()
        .enumerate()
        .filter_map(|(i, a)| {
            if a == flag {
                args.get(i + 1).cloned()
            } else {
                None
            }
        })
        .collect()
}

fn append_audit(
    root: &Path,
    operation: &str,
    detail: &serde_json::Value,
) -> Result<(), MarshalError> {
    let audit_path = root.join("data").join("system-helper-audit.jsonl");
    WindowsPathPolicy::new()
        .resolve_under_root(root, Path::new("data/system-helper-audit.jsonl"))?;
    if let Some(parent) = audit_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| MarshalError::io(parent.display().to_string(), e))?;
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let record = serde_json::json!({
        "timestamp_unix": ts,
        "operation": operation,
        "pid": std::process::id(),
        "detail": detail,
    });
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&audit_path)
        .map_err(|e| MarshalError::io(audit_path.display().to_string(), e))?;
    let mut bytes = serde_json::to_vec(&record)
        .map_err(|e| MarshalError::Journal(format!("serialize helper audit: {e}")))?;
    bytes.push(b'\n');
    file.write_all(&bytes).and_then(|_| file.sync_all()).map_err(|e| MarshalError::RecoveryRequired { resource: audit_path.display().to_string(), detail: format!("audit write/sync failed: {e}; operation may already have changed system state; inspect before retrying") })
}

fn validate_args(args: &[String]) -> Result<(), MarshalError> {
    let command = args.first().map(String::as_str).unwrap_or("");
    if !matches!(command, "hosts-sync" | "ca-trust" | "ca-untrust") {
        return Err(MarshalError::InvalidInput(format!(
            "operation '{command}' is not in the marshal-system allowlist"
        )));
    }
    let mut seen = std::collections::HashSet::new();
    let mut index = 1;
    while index < args.len() {
        let flag = args[index].as_str();
        if flag != "--domain" && !seen.insert(flag) {
            return Err(MarshalError::InvalidInput(format!(
                "duplicate helper argument {flag}"
            )));
        }
        match flag {
            "--confirm" | "--dry-run" => index += 1,
            "--root" | "--domain" | "--tld" if flag == "--root" || command == "hosts-sync" => {
                let value = args
                    .get(index + 1)
                    .filter(|v| !v.is_empty() && !v.starts_with('-'))
                    .ok_or_else(|| {
                        MarshalError::InvalidInput(format!("{flag} requires a value"))
                    })?;
                if flag == "--domain" {
                    validate_domain(value)?;
                }
                if flag == "--tld" {
                    validate_domain(&format!("site.{value}"))?;
                }
                index += 2;
            }
            _ => {
                return Err(MarshalError::InvalidInput(format!(
                    "unauthorized helper argument '{flag}'; only fixed system targets are allowed"
                )))
            }
        }
    }
    if !seen.contains("--root") {
        return Err(MarshalError::InvalidInput(
            "--root <path> is required".into(),
        ));
    }
    if !seen.contains("--confirm") && !seen.contains("--dry-run") {
        return Err(MarshalError::ElevationConfirmationRequired(format!(
            "{command} requires explicit --confirm; use --dry-run to inspect"
        )));
    }
    Ok(())
}

fn run() -> Result<HelperSuccess, MarshalError> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().is_some_and(|arg| arg == "--broker") {
        if args.len() != 3 {
            return Err(MarshalError::PrivilegeBoundary(
                "broker requires exact channel and operation binding".into(),
            ));
        }
        marshal_platform::serve_system_operation(&args[1], &args[2])?;
        return Ok(HelperSuccess {
            ok: true,
            operation: "broker",
            dry_run: false,
            data: serde_json::Value::Null,
        });
    }
    run_with_args(&args)
}
fn run_with_args(args: &[String]) -> Result<HelperSuccess, MarshalError> {
    validate_args(args)?;
    let command = args
        .first()
        .map(String::as_str)
        .ok_or_else(|| MarshalError::InvalidInput("missing helper operation".into()))?;
    let confirm = args.iter().any(|a| a == "--confirm");
    let dry_run = args.iter().any(|a| a == "--dry-run");
    let root_raw = option_value(args, "--root")
        .map(PathBuf::from)
        .ok_or_else(|| MarshalError::InvalidInput("--root <path> is required".into()))?;
    if !dry_run {
        return Err(MarshalError::PrivilegeBoundary("helper requester identity and binary pairing cannot be authenticated; mutation refused before root/audit/system writes; --confirm is not authorization".into()));
    }
    let root = WindowsPathPolicy::new().validate_root(&root_raw)?;
    // Never follow caller-controlled redirected certificate/audit ancestors when elevated.
    for relative in [
        "data/ca/ca.crt",
        "data/ca/ca.json",
        "data/certs",
        "data/system-helper-audit.jsonl",
    ] {
        WindowsPathPolicy::new().resolve_under_root(&root, Path::new(relative))?;
    }

    match command {
        "hosts-sync" => {
            let hosts_path = marshal_platform::system_hosts_path()?;
            let explicit_domains = multi_option(args, "--domain");
            let domains = if explicit_domains.is_empty() {
                let tld = option_value(args, "--tld").unwrap_or_else(|| "test".to_string());
                discover_sites(&root.join("www"), &tld)?
                    .into_iter()
                    .map(|s| s.domain)
                    .collect()
            } else {
                explicit_domains
                    .into_iter()
                    .map(|d| validate_domain(&d))
                    .collect::<Result<Vec<_>, _>>()?
            };

            let planned_block = render_managed_block(&domains)?;
            if dry_run {
                return Ok(HelperSuccess {
                    ok: true,
                    operation: "hosts-sync",
                    dry_run: true,
                    data: serde_json::json!({
                        "hosts_path": hosts_path,
                        "domains": domains,
                        "planned_block": planned_block,
                    }),
                });
            }
            if !confirm {
                return Err(MarshalError::ElevationConfirmationRequired(
                    "hosts-sync requires explicit --confirm".into(),
                ));
            }
            append_audit(
                &root,
                "hosts-sync-intent",
                &serde_json::json!({"domains": domains}),
            )?;
            let result = sync_hosts_file(&hosts_path, &domains)?;
            let data = serde_json::to_value(&result)
                .map_err(|e| MarshalError::Package(format!("serialize hosts result: {e}")))?;
            append_audit(&root, "hosts-sync", &data)?;
            Ok(HelperSuccess {
                ok: true,
                operation: "hosts-sync",
                dry_run: false,
                data,
            })
        }
        "ca-trust" => {
            let tls = TlsManager::new(root.clone());
            let status = tls.status(None)?;
            let ca = status.ca.ok_or_else(|| {
                MarshalError::CaNotInitialized("run `marshal tls init` before trusting CA".into())
            })?;
            if dry_run {
                return Ok(HelperSuccess {
                    ok: true,
                    operation: "ca-trust",
                    dry_run: true,
                    data: serde_json::json!({
                        "subject": ca.subject,
                        "fingerprint_sha256": ca.fingerprint_sha256,
                        "store": "LocalMachine\\ROOT",
                    }),
                });
            }
            if !confirm {
                return Err(MarshalError::ElevationConfirmationRequired(format!(
                    "ca-trust for fingerprint {} requires explicit --confirm",
                    ca.fingerprint_sha256
                )));
            }
            let der = checked_ca_der(&tls, &ca.fingerprint_sha256)?;
            append_audit(
                &root,
                "ca-trust-intent",
                &serde_json::json!({"fingerprint_sha256": ca.fingerprint_sha256}),
            )?;
            let installed_fp = WindowsTrustStore::new().install_ca(&der)?;
            let data = serde_json::json!({
                "subject": ca.subject,
                "fingerprint_sha256": installed_fp,
                "trusted": true,
            });
            append_audit(&root, "ca-trust", &data)?;
            Ok(HelperSuccess {
                ok: true,
                operation: "ca-trust",
                dry_run: false,
                data,
            })
        }
        "ca-untrust" => {
            let tls = TlsManager::new(root.clone());
            let status = tls.status(None)?;
            let ca = status.ca.ok_or_else(|| {
                MarshalError::CaNotInitialized("no local CA found to untrust".into())
            })?;
            if dry_run {
                return Ok(HelperSuccess {
                    ok: true,
                    operation: "ca-untrust",
                    dry_run: true,
                    data: serde_json::json!({
                        "subject": ca.subject,
                        "fingerprint_sha256": ca.fingerprint_sha256,
                        "store": "LocalMachine\\ROOT",
                    }),
                });
            }
            if !confirm {
                return Err(MarshalError::ElevationConfirmationRequired(format!(
                    "ca-untrust for fingerprint {} requires explicit --confirm",
                    ca.fingerprint_sha256
                )));
            }
            checked_ca_der(&tls, &ca.fingerprint_sha256)?;
            append_audit(
                &root,
                "ca-untrust-intent",
                &serde_json::json!({"fingerprint_sha256": ca.fingerprint_sha256}),
            )?;
            WindowsTrustStore::new().remove_ca(&ca.fingerprint_sha256)?;
            let data = serde_json::json!({
                "subject": ca.subject,
                "fingerprint_sha256": ca.fingerprint_sha256,
                "trusted": false,
            });
            append_audit(&root, "ca-untrust", &data)?;
            Ok(HelperSuccess {
                ok: true,
                operation: "ca-untrust",
                dry_run: false,
                data,
            })
        }
        other => Err(MarshalError::InvalidInput(format!(
            "operation '{other}' is not in the marshal-system allowlist"
        ))),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| v.to_string()).collect()
    }
    #[test]
    fn confirmed_operations_refuse_before_root_or_audit_writes() {
        let root = std::env::temp_dir().join(format!("marshal-unpaired-{}", std::process::id()));
        assert!(!root.exists());
        for operation in ["hosts-sync", "ca-trust", "ca-untrust"] {
            let error = run_with_args(&args(&[
                operation,
                "--root",
                root.to_str().unwrap(),
                "--confirm",
            ]))
            .err()
            .unwrap();
            assert_eq!(error.code(), "E_PRIVILEGE_BOUNDARY");
            assert!(!root.exists());
        }
    }
    #[test]
    fn strict_arguments_consent_and_fixed_target() {
        for bad in [
            "--hosts-path",
            "--hosts-path=..\\hosts",
            "--HOSTS-PATH",
            "--confirm=true",
            "--unknown",
            "..\\hosts",
            "C:\\Windows\\hosts",
            "\\\\?\\C:\\hosts",
        ] {
            let a = args(&["hosts-sync", "--root", "C:\\fixture", "--confirm", bad]);
            assert_eq!(
                validate_args(&a).unwrap_err().code(),
                "E_INVALID_INPUT",
                "{bad}"
            );
        }
        for op in ["rm-rf", "tls-trust", "HOSTS-SYNC", ""] {
            assert_eq!(
                validate_args(&args(&[op, "--root", "x", "--confirm"]))
                    .unwrap_err()
                    .code(),
                "E_INVALID_INPUT"
            );
        }
        assert_eq!(
            validate_args(&args(&["hosts-sync", "--root", "x"]))
                .unwrap_err()
                .code(),
            "E_CONFIRMATION_REQUIRED"
        );
        for a in [
            args(&["hosts-sync", "--root", "--confirm"]),
            args(&["hosts-sync", "--root", "x", "--confirm", "--confirm"]),
            args(&["ca-trust", "--root", "x", "--confirm", "--domain", "a.test"]),
        ] {
            assert!(validate_args(&a).is_err());
        }
        assert!(validate_args(&args(&[
            "hosts-sync",
            "--root",
            "x",
            "--domain",
            "a.test",
            "--dry-run"
        ]))
        .is_ok());
        assert!(validate_args(&args(&["ca-trust", "--root", "x", "--confirm"])).is_ok());
        assert!(validate_args(&args(&[
            "hosts-sync",
            "--root",
            "x",
            "--domain",
            "../bad",
            "--confirm"
        ]))
        .is_err());
        assert!(marshal_platform::system_hosts_path()
            .unwrap()
            .ends_with("drivers/etc/hosts"));
    }
    #[test]
    fn audit_failure_prevents_success_and_preserves_fixture() {
        let root =
            std::env::temp_dir().join(format!("marshal-helper-audit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("data")).unwrap();
        let path = root.join("data/system-helper-audit.jsonl");
        fs::create_dir(&path).unwrap();
        assert!(append_audit(&root, "test", &serde_json::Value::Null).is_err());
        fs::remove_dir(&path).unwrap();
        append_audit(&root, "test", &serde_json::json!({"ok":true})).unwrap();
        let text = fs::read_to_string(path).unwrap();
        let value: serde_json::Value = serde_json::from_str(text.trim()).unwrap();
        assert_eq!(value["operation"], "test");
    }
    #[test]
    fn ca_fingerprint_must_match_root_certificate_before_system_mutation() {
        let root = std::env::temp_dir().join(format!("marshal-helper-cert-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("data/ca")).unwrap();
        fs::write(
            root.join("data/ca/ca.crt"),
            "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let tls = TlsManager::new(root);
        let expected = hex::encode(Sha256::digest([1, 2, 3]));
        assert_eq!(checked_ca_der(&tls, &expected).unwrap(), [1, 2, 3]);
        assert_eq!(
            checked_ca_der(&tls, "tampered-metadata")
                .unwrap_err()
                .code(),
            "E_CHECKSUM_MISMATCH"
        );
    }
}

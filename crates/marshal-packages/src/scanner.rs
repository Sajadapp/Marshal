//! Deterministic `bin/` directory scanner for portable services and runtimes.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use marshal_core::{display_clean_path, MarshalError, Preferences};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredBinary {
    pub kind: String,
    pub version: String,
    pub display_name: String,
    pub root_dir: PathBuf,
    pub executable: PathBuf,
    pub config_file: Option<PathBuf>,
    pub extensions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredServiceSpec {
    pub id: String,
    pub version: String,
    pub display_name: String,
    pub program: PathBuf,
    pub args: Vec<String>,
    pub port: Option<u16>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanResult {
    pub bin_dir: PathBuf,
    pub items: BTreeMap<String, Vec<DiscoveredBinary>>,
}

impl ScanResult {
    pub fn list(&self, kind: &str) -> &[DiscoveredBinary] {
        self.items.get(kind).map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn active<'a>(
        &'a self,
        kind: &str,
        selected: Option<&str>,
    ) -> Option<&'a DiscoveredBinary> {
        let entries = self.list(kind);
        if let Some(sel) = selected.filter(|s| !s.trim().is_empty()) {
            if let Some(found) = entries.iter().find(|item| item.version == sel) {
                return Some(found);
            }
        }
        entries.first()
    }

    pub fn build_service_registrations(
        &self,
        prefs: &Preferences,
        root: &Path,
    ) -> Vec<DiscoveredServiceSpec> {
        let mut specs = Vec::new();
        for kind in ["apache", "mysql", "mariadb", "nginx", "mailpit"] {
            let selected = prefs.active_versions.get(kind).map(String::as_str);
            let Some(bin) = self.active(kind, selected) else {
                continue;
            };
            let svc_cfg = prefs.services.iter().find(|s| s.id == kind);
            let port = svc_cfg.map(|s| s.port);
            let args = match kind {
                "apache" => {
                    let managed_conf = root.join("etc").join("apache2").join("httpd.conf");
                    if managed_conf.is_file() {
                        vec![
                            "-d".into(),
                            display_clean_path(&bin.root_dir),
                            "-f".into(),
                            display_clean_path(&managed_conf),
                        ]
                    } else if let Some(conf) = &bin.config_file {
                        vec![
                            "-d".into(),
                            display_clean_path(&bin.root_dir),
                            "-f".into(),
                            display_clean_path(conf),
                        ]
                    } else {
                        vec!["-d".into(), display_clean_path(&bin.root_dir)]
                    }
                }
                "mysql" | "mariadb" => {
                    let managed_ini = root
                        .join("data")
                        .join("db")
                        .join(kind)
                        .join("default")
                        .join("my.ini");
                    if managed_ini.is_file() {
                        vec![
                            format!("--defaults-file={}", display_clean_path(&managed_ini)),
                            "--console".into(),
                        ]
                    } else if let Some(conf) = &bin.config_file {
                        vec![
                            format!("--defaults-file={}", display_clean_path(conf)),
                            "--console".into(),
                        ]
                    } else {
                        vec!["--console".into()]
                    }
                }
                "nginx" => {
                    let mut args = vec!["-p".into(), display_clean_path(&bin.root_dir)];
                    let managed_conf = root.join("etc").join("nginx").join("nginx.conf");
                    if managed_conf.is_file() {
                        args.extend(["-c".into(), display_clean_path(&managed_conf)]);
                    }
                    args
                }
                "mailpit" => {
                    let smtp_port = port.unwrap_or(1025);
                    let ui_port = svc_cfg.and_then(|s| s.web_port).unwrap_or(8025);
                    vec![
                        "--smtp".into(),
                        format!("127.0.0.1:{smtp_port}"),
                        "--listen".into(),
                        format!("127.0.0.1:{ui_port}"),
                    ]
                }
                _ => Vec::new(),
            };
            specs.push(DiscoveredServiceSpec {
                id: kind.to_string(),
                version: bin.version.clone(),
                display_name: bin.display_name.clone(),
                program: bin.executable.clone(),
                args,
                port,
            });
        }
        specs
    }
}

pub struct BinScanner;

impl BinScanner {
    pub fn scan(bin_dir: &Path) -> Result<ScanResult, MarshalError> {
        let mut result = ScanResult {
            bin_dir: bin_dir.to_path_buf(),
            items: BTreeMap::new(),
        };
        if !bin_dir.is_dir() {
            return Ok(result);
        }

        for kind in [
            "apache", "mysql", "mariadb", "nginx", "mailpit", "php", "nodejs", "python", "wprs",
        ] {
            let mut found = scan_kind(bin_dir, kind)?;
            if kind == "wprs" {
                found.extend(scan_prefixed_wprs(bin_dir)?);
            }
            if !found.is_empty() {
                result.items.insert(kind.to_string(), found);
            }
        }
        Ok(result)
    }
}

fn scan_kind(bin_dir: &Path, kind: &str) -> Result<Vec<DiscoveredBinary>, MarshalError> {
    let kind_dir = bin_dir.join(kind);
    if !kind_dir.is_dir() {
        return Ok(Vec::new());
    }

    let mut entries = Vec::new();

    // Support flat `<bin_dir>/mailpit/mailpit.exe` as well as versioned subdirectories.
    if kind == "mailpit" {
        let flat_exe = kind_dir.join("mailpit.exe");
        if flat_exe.is_file() {
            entries.push(DiscoveredBinary {
                kind: kind.to_string(),
                version: "default".to_string(),
                display_name: "Mailpit".to_string(),
                root_dir: kind_dir.clone(),
                executable: flat_exe,
                config_file: None,
                extensions: Vec::new(),
            });
        }
    }

    let read_dir =
        fs::read_dir(&kind_dir).map_err(|e| MarshalError::io(kind_dir.display().to_string(), e))?;
    let mut subdirs: Vec<PathBuf> = read_dir
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    subdirs.sort();
    subdirs.reverse();

    for dir in subdirs {
        let Some(folder_name) = dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(exe) = find_executable(&dir, kind) else {
            continue;
        };
        let config_file = find_config_file(&dir, kind);
        let extensions = if kind == "php" {
            discover_php_extensions(&dir)
        } else {
            Vec::new()
        };
        entries.push(DiscoveredBinary {
            kind: kind.to_string(),
            version: folder_name.to_string(),
            display_name: format_display_name(kind, folder_name),
            root_dir: dir,
            executable: exe,
            config_file,
            extensions,
        });
    }

    Ok(entries)
}

fn find_executable(dir: &Path, kind: &str) -> Option<PathBuf> {
    let candidates: &[&str] = match kind {
        "apache" => &["bin/httpd.exe", "httpd.exe"],
        "mysql" => &["bin/mysqld.exe", "mysqld.exe"],
        "mariadb" => &["bin/mariadbd.exe", "bin/mysqld.exe"],
        "nginx" => &["nginx.exe", "bin/nginx.exe"],
        "mailpit" => &["mailpit.exe", "bin/mailpit.exe"],
        "php" => &["php.exe"],
        "nodejs" => &["node.exe"],
        "python" => &["python.exe"],
        "wprs" => &["wprs.exe", "bin/wprs.exe"],
        _ => &[],
    };
    for rel in candidates {
        let path = dir.join(rel);
        if path.is_file() {
            return Some(path);
        }
    }
    None
}

fn find_config_file(dir: &Path, kind: &str) -> Option<PathBuf> {
    let candidates: &[&str] = match kind {
        "apache" => &["conf/httpd.conf", "httpd.conf"],
        "mysql" | "mariadb" => &["my.ini", "bin/my.ini"],
        "nginx" => &["conf/nginx.conf", "nginx.conf"],
        "php" => &["php.ini"],
        _ => &[],
    };
    for rel in candidates {
        let path = dir.join(rel);
        if path.is_file() {
            return Some(path);
        }
    }
    None
}

fn discover_php_extensions(dir: &Path) -> Vec<String> {
    let ext_dir = dir.join("ext");
    let Ok(rd) = fs::read_dir(ext_dir) else {
        return Vec::new();
    };
    let mut exts: Vec<String> = rd
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("dll"))
        })
        .filter_map(|p| {
            p.file_stem()
                .and_then(|s| s.to_str())
                .map(|s| s.strip_prefix("php_").unwrap_or(s).to_string())
        })
        .collect();
    exts.sort();
    exts.dedup();
    exts
}

fn format_display_name(kind: &str, folder_name: &str) -> String {
    let ver = extract_version_token(folder_name);
    match kind {
        "apache" => ver
            .map(|v| format!("Apache {v}"))
            .unwrap_or_else(|| format!("Apache ({folder_name})")),
        "mysql" => ver
            .map(|v| format!("MySQL {v}"))
            .unwrap_or_else(|| format!("MySQL ({folder_name})")),
        "nginx" => ver
            .map(|v| format!("Nginx {v}"))
            .unwrap_or_else(|| format!("Nginx ({folder_name})")),
        "mailpit" => ver
            .map(|v| format!("Mailpit {v}"))
            .unwrap_or_else(|| format!("Mailpit ({folder_name})")),
        "php" => ver
            .map(|v| format!("php-{v}"))
            .unwrap_or_else(|| folder_name.to_string()),
        "nodejs" => ver
            .map(|v| format!("Node.js {v}"))
            .unwrap_or_else(|| format!("Node.js ({folder_name})")),
        "python" => ver
            .map(|v| format!("Python {v}"))
            .unwrap_or_else(|| format!("Python ({folder_name})")),
        "wprs" => ver
            .map(|v| format!("WPRS {v}"))
            .unwrap_or_else(|| format!("WPRS ({folder_name})")),
        _ => folder_name.to_string(),
    }
}

fn scan_prefixed_wprs(bin_dir: &Path) -> Result<Vec<DiscoveredBinary>, MarshalError> {
    let read_dir =
        fs::read_dir(bin_dir).map_err(|e| MarshalError::io(bin_dir.display().to_string(), e))?;
    let mut dirs: Vec<PathBuf> = read_dir
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    let lower = n.to_ascii_lowercase();
                    lower.starts_with("wprs") && lower != "wprs"
                })
        })
        .collect();
    dirs.sort();
    dirs.reverse();

    let mut entries = Vec::new();
    for dir in dirs {
        let Some(folder_name) = dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(exe) = find_executable(&dir, "wprs") else {
            continue;
        };
        entries.push(DiscoveredBinary {
            kind: "wprs".to_string(),
            version: folder_name.to_string(),
            display_name: format_display_name("wprs", folder_name),
            root_dir: dir,
            executable: exe,
            config_file: None,
            extensions: Vec::new(),
        });
    }
    Ok(entries)
}

fn extract_version_token(folder: &str) -> Option<String> {
    for part in folder.split(['-', '_', ' ']) {
        let trimmed = part.trim_start_matches('v');
        if trimmed.chars().next().is_some_and(|c| c.is_ascii_digit())
            && trimmed.contains('.')
            && trimmed.chars().all(|c| c.is_ascii_digit() || c == '.')
        {
            return Some(trimmed.to_string());
        }
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn touch(path: &Path) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, b"").unwrap();
    }

    #[test]
    fn scans_versioned_services_and_runtimes_and_builds_specs() {
        let tmp = std::env::temp_dir().join(format!("marshal-scan-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let bin = tmp.join("bin");

        touch(&bin.join("apache/httpd-2.4.66-win64-VS17/bin/httpd.exe"));
        touch(&bin.join("apache/httpd-2.4.66-win64-VS17/conf/httpd.conf"));
        touch(&bin.join("mysql/mysql-8.4.3-winx64/bin/mysqld.exe"));
        touch(&bin.join("mysql/mysql-8.4.3-winx64/my.ini"));
        touch(&bin.join("mailpit/mailpit-1.22.3/mailpit.exe"));
        touch(&bin.join("php/php-8.3.30-Win32-vs16-x64/php.exe"));
        touch(&bin.join("php/php-8.3.30-Win32-vs16-x64/php.ini"));
        touch(&bin.join("php/php-8.3.30-Win32-vs16-x64/ext/php_curl.dll"));
        touch(&bin.join("php/php-8.3.30-Win32-vs16-x64/ext/php_mbstring.dll"));
        touch(&bin.join("nodejs/node-v22.11.0-win-x64/node.exe"));
        touch(&bin.join("python/python-3.12.7-amd64/python.exe"));

        let scan = BinScanner::scan(&bin).unwrap();
        assert_eq!(scan.list("apache")[0].display_name, "Apache 2.4.66");
        assert_eq!(scan.list("mysql")[0].display_name, "MySQL 8.4.3");
        assert_eq!(scan.list("mailpit")[0].display_name, "Mailpit 1.22.3");
        assert_eq!(scan.list("php")[0].display_name, "php-8.3.30");
        assert_eq!(
            scan.list("php")[0].extensions,
            vec!["curl".to_string(), "mbstring".to_string()]
        );
        assert_eq!(scan.list("nodejs")[0].display_name, "Node.js 22.11.0");
        assert_eq!(scan.list("python")[0].display_name, "Python 3.12.7");

        let prefs = Preferences::defaults_for_root(&tmp);
        let specs = scan.build_service_registrations(&prefs, &tmp);
        assert_eq!(specs.len(), 3);
        assert_eq!(specs[0].id, "apache");
        assert!(specs[0].args.contains(&"-f".to_string()));
        assert!(specs[0].args.iter().all(|a| !a.starts_with(r"\\?\")));
        assert_eq!(specs[1].id, "mysql");
        assert!(specs[1].args[0].starts_with("--defaults-file="));
        assert_eq!(specs[2].id, "mailpit");
        assert_eq!(
            specs[2].args,
            vec!["--smtp", "127.0.0.1:1025", "--listen", "127.0.0.1:8025"]
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn nginx_registration_uses_managed_config_and_preserves_upstream_fallback() {
        let root = std::env::temp_dir().join(format!("marshal-nginx-spec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        touch(&root.join("bin/nginx/nginx-test/nginx.exe"));
        let scan = BinScanner::scan(&root.join("bin")).unwrap();
        let prefs = Preferences::defaults_for_root(&root);
        let fallback = scan.build_service_registrations(&prefs, &root);
        assert_eq!(fallback[0].args.len(), 2);
        let config = root.join("etc").join("nginx").join("nginx.conf");
        touch(&config);
        let managed = scan.build_service_registrations(&prefs, &root);
        assert_eq!(managed[0].args[2], "-c");
        assert_eq!(managed[0].args[3], display_clean_path(&config));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn scans_optional_wprs_only_when_present_without_changing_defaults() {
        let tmp = std::env::temp_dir().join(format!("marshal-wprs-scan-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let bin = tmp.join("bin");
        touch(&bin.join("apache/httpd-2.4.66-win64/bin/httpd.exe"));

        let without_wprs = BinScanner::scan(&bin).unwrap();
        assert!(without_wprs.list("wprs").is_empty());

        touch(&bin.join("wprs-0.9.1/wprs.exe"));
        let with_wprs = BinScanner::scan(&bin).unwrap();
        assert_eq!(with_wprs.list("wprs").len(), 1);
        assert_eq!(with_wprs.list("wprs")[0].display_name, "WPRS 0.9.1");

        let prefs = Preferences::defaults_for_root(&tmp);
        let specs = with_wprs.build_service_registrations(&prefs, &tmp);
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].id, "apache");

        let _ = fs::remove_dir_all(&tmp);
    }
}

//! Safe, read-only Laragon discovery and copy/export migration into Marshal.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use marshal_core::{display_clean_path, MarshalError, Preferences};
use serde::{Deserialize, Serialize};

use crate::migration::migrate_legacy_folder;

const SKIP_WWW_DIRS: &[&str] = &["phpmyadmin", "adminer", "laragon", "vendor", "node_modules"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaragonProjectInfo {
    pub name: String,
    pub path: PathBuf,
    pub is_wordpress: bool,
    pub db_name: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaragonInspectReport {
    pub laragon_root: PathBuf,
    pub projects: Vec<LaragonProjectInfo>,
    pub runtimes: BTreeMap<String, Vec<PathBuf>>,
    pub mysqldump_exe: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct LaragonImportRequest {
    pub laragon_root: PathBuf,
    pub selected_projects: Vec<String>,
    pub overwrite_existing: bool,
    pub copy_runtimes: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaragonImportReport {
    pub imported_projects: Vec<String>,
    pub skipped_projects: Vec<String>,
    pub imported_dbs: Vec<String>,
    pub database_candidates: Vec<String>,
    pub db_notes: Vec<String>,
    pub copied_runtimes: Vec<String>,
}

pub struct LaragonScanner;

impl LaragonScanner {
    /// Inspects a Laragon installation read-only for projects (`www/`) and runtimes (`bin/`).
    pub fn inspect(laragon_root: &Path) -> Result<LaragonInspectReport, MarshalError> {
        if !laragon_root.is_dir() {
            return Err(MarshalError::io(
                laragon_root.display().to_string(),
                std::io::Error::new(std::io::ErrorKind::NotFound, "Laragon folder not found"),
            ));
        }

        let mut projects = Vec::new();
        let www_dir = laragon_root.join("www");
        if www_dir.is_dir() {
            let rd = fs::read_dir(&www_dir)
                .map_err(|e| MarshalError::io(www_dir.display().to_string(), e))?;
            for entry in rd.filter_map(Result::ok) {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                if name.starts_with('.')
                    || SKIP_WWW_DIRS
                        .iter()
                        .any(|skip| name.eq_ignore_ascii_case(skip))
                {
                    continue;
                }
                let wp_cfg = path.join("wp-config.php");
                let is_wordpress = wp_cfg.is_file() || path.join("wp-admin").is_dir();
                let db_name = if wp_cfg.is_file() {
                    fs::read_to_string(&wp_cfg)
                        .ok()
                        .and_then(|c| parse_wp_db_name(&c))
                } else {
                    None
                };
                projects.push(LaragonProjectInfo {
                    name,
                    path,
                    is_wordpress,
                    db_name,
                });
            }
            projects.sort_by_key(|a| a.name.to_lowercase());
        }

        let mut runtimes = BTreeMap::new();
        let mut mysqldump_exe = None;
        let bin_dir = laragon_root.join("bin");
        if bin_dir.is_dir() {
            for kind in ["apache", "nginx", "mysql", "php", "mailpit", "cloudflared"] {
                let kind_dir = bin_dir.join(kind);
                if !kind_dir.is_dir() {
                    continue;
                }
                let mut found = Vec::new();
                if kind == "cloudflared" && kind_dir.join("cloudflared.exe").is_file() {
                    found.push(kind_dir.clone());
                }
                if let Ok(rd) = fs::read_dir(&kind_dir) {
                    for entry in rd.filter_map(Result::ok) {
                        let p = entry.path();
                        if p.is_dir() {
                            if kind == "mysql" && mysqldump_exe.is_none() {
                                let cand = p.join("bin").join("mysqldump.exe");
                                if cand.is_file() {
                                    mysqldump_exe = Some(cand);
                                }
                            }
                            found.push(p);
                        }
                    }
                }
                found.sort();
                if !found.is_empty() {
                    runtimes.insert(kind.to_string(), found);
                }
            }
        }

        Ok(LaragonInspectReport {
            laragon_root: laragon_root.to_path_buf(),
            projects,
            runtimes,
            mysqldump_exe,
        })
    }
}

/// Extracts `DB_NAME` from `wp-config.php` (`define('DB_NAME', '...')` or double quotes).
pub fn parse_wp_db_name(wp_config: &str) -> Option<String> {
    for raw in wp_config.lines() {
        let line = raw.trim();
        if line.starts_with("//") || line.starts_with('#') || line.starts_with('*') {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        let Some(pos) = lower.find("define") else {
            continue;
        };
        let rest = &line[pos + "define".len()..];
        let Some(open_paren) = rest.find('(') else {
            continue;
        };
        let inside = &rest[open_paren + 1..];
        let Some((first, after_comma)) = inside.split_once(',') else {
            continue;
        };
        let key = unquote_php_string(first)?;
        if key != "DB_NAME" {
            continue;
        }
        if let Some(val) = unquote_php_string(after_comma) {
            if !val.is_empty() {
                return Some(val);
            }
        }
    }
    None
}

fn unquote_php_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let quote = trimmed.chars().next()?;
    if quote != '\'' && quote != '"' {
        return None;
    }
    let rest = &trimmed[1..];
    let end = rest.find(quote)?;
    Some(rest[..end].to_string())
}

/// Copies selected projects and optional runtimes from Laragon into Marshal (read-only on Laragon).
pub fn import_from_laragon(
    marshal_root: &Path,
    req: &LaragonImportRequest,
) -> Result<LaragonImportReport, MarshalError> {
    let inspect = LaragonScanner::inspect(&req.laragon_root)?;
    let mut prefs = Preferences::load_for_root(marshal_root)
        .unwrap_or_else(|_| Preferences::defaults_for_root(marshal_root));
    let doc_root = if prefs.general.document_root.as_os_str().is_empty() {
        marshal_root.join("www")
    } else {
        prefs.general.document_root.clone()
    };
    crate::containment::create_dirs(&doc_root)?;

    let mut report = LaragonImportReport::default();
    let mut candidate_dbs: Vec<String> = Vec::new();

    for proj in &inspect.projects {
        if !req.selected_projects.iter().any(|s| s == &proj.name) {
            continue;
        }
        let dst = crate::archive::safe_target(&doc_root, &proj.name)?;
        if dst.exists() && !req.overwrite_existing {
            report.skipped_projects.push(proj.name.clone());
            continue;
        }
        if dst.exists() && req.overwrite_existing {
            copy_dir_overwrite(&proj.path, &dst)?;
        } else {
            migrate_legacy_folder(&proj.path, &dst)?;
        }
        report.imported_projects.push(proj.name.clone());
        let db = proj.db_name.clone().unwrap_or_else(|| proj.name.clone());
        if !candidate_dbs.contains(&db) {
            candidate_dbs.push(db);
        }
    }

    if req.copy_runtimes {
        let target_bin = marshal_root.join("bin");
        crate::containment::create_dirs(&target_bin)?;
        for (kind, dirs) in &inspect.runtimes {
            for src_dir in dirs {
                let Some(ver_name) = src_dir.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                crate::containment::component(kind)?;
                crate::containment::component(ver_name)?;
                let dst_dir = if ver_name.eq_ignore_ascii_case(kind) {
                    target_bin.join(kind)
                } else {
                    target_bin.join(kind).join(ver_name)
                };
                if dst_dir.exists() {
                    continue;
                }
                migrate_legacy_folder(src_dir, &dst_dir)?;
                let label = if ver_name.eq_ignore_ascii_case(kind) {
                    kind.clone()
                } else {
                    format!("{kind}/{ver_name}")
                };
                report.copied_runtimes.push(label);
            }
        }
        prefs.general.bin_dir = display_clean_path(&target_bin);
        prefs.save_for_root(marshal_root)?;
    }

    report.database_candidates = candidate_dbs;
    Ok(report)
}

fn copy_dir_overwrite(src: &Path, dst: &Path) -> Result<(), MarshalError> {
    crate::containment::reject_redirects(src)?;
    crate::containment::create_dirs(dst)?;
    let rd = fs::read_dir(src).map_err(|e| MarshalError::io(src.display().to_string(), e))?;
    for entry in rd {
        let entry = entry.map_err(|e| MarshalError::io(src.display().to_string(), e))?;
        let ft = entry
            .file_type()
            .map_err(|e| MarshalError::io(entry.path().display().to_string(), e))?;
        if ft.is_symlink() {
            continue;
        }
        let from = entry.path();
        let to = dst.join(entry.file_name());
        crate::containment::reject_redirects(&from)?;
        crate::containment::reject_redirects(&to)?;
        if ft.is_dir() {
            copy_dir_overwrite(&from, &to)?;
        } else if ft.is_file() {
            fs::copy(&from, &to).map_err(|e| MarshalError::io(to.display().to_string(), e))?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn inspects_laragon_projects_wp_db_and_skips_system_dirs() {
        let base = std::env::temp_dir().join(format!("marshal-laragon-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let laragon = base.join("laragon");
        let marshal = base.join("marshal");
        fs::create_dir_all(laragon.join("www").join("woocca")).unwrap();
        fs::create_dir_all(laragon.join("www").join("phpmyadmin")).unwrap();
        fs::create_dir_all(laragon.join("www").join(".git")).unwrap();
        fs::write(laragon.join("www").join("index.php"), b"<?php").unwrap();
        fs::write(
            laragon.join("www").join("woocca").join("wp-config.php"),
            b"<?php\ndefine( 'DB_NAME', 'woocca_db' );\ndefine(\"DB_USER\", \"root\");\n",
        )
        .unwrap();
        fs::create_dir_all(laragon.join("bin").join("php").join("php-8.3.30")).unwrap();
        fs::write(
            laragon
                .join("bin")
                .join("php")
                .join("php-8.3.30")
                .join("php.exe"),
            b"MZ",
        )
        .unwrap();
        fs::create_dir_all(laragon.join("bin").join("nginx").join("nginx-1.26.2")).unwrap();
        fs::write(
            laragon
                .join("bin")
                .join("nginx")
                .join("nginx-1.26.2")
                .join("nginx.exe"),
            b"MZ",
        )
        .unwrap();
        fs::create_dir_all(laragon.join("bin").join("cloudflared")).unwrap();
        fs::write(
            laragon
                .join("bin")
                .join("cloudflared")
                .join("cloudflared.exe"),
            b"MZ",
        )
        .unwrap();

        let report = LaragonScanner::inspect(&laragon).unwrap();
        assert_eq!(report.projects.len(), 1);
        assert_eq!(report.projects[0].name, "woocca");
        assert!(report.projects[0].is_wordpress);
        assert_eq!(report.projects[0].db_name.as_deref(), Some("woocca_db"));
        assert!(report.runtimes.contains_key("php"));
        assert!(report.runtimes.contains_key("nginx"));
        assert!(report.runtimes.contains_key("cloudflared"));

        let imported = import_from_laragon(
            &marshal,
            &LaragonImportRequest {
                laragon_root: laragon.clone(),
                selected_projects: vec!["woocca".into()],
                overwrite_existing: false,
                copy_runtimes: true,
            },
        )
        .unwrap();
        assert_eq!(imported.imported_projects, vec!["woocca".to_string()]);
        assert!(imported
            .copied_runtimes
            .contains(&"php/php-8.3.30".to_string()));
        assert!(imported
            .copied_runtimes
            .contains(&"nginx/nginx-1.26.2".to_string()));
        assert!(imported
            .copied_runtimes
            .contains(&"cloudflared".to_string()));
        assert!(marshal.join("www/woocca/wp-config.php").is_file());
        assert!(marshal.join("bin/php/php-8.3.30/php.exe").is_file());
        assert!(marshal.join("bin/nginx/nginx-1.26.2/nginx.exe").is_file());
        assert!(marshal.join("bin/cloudflared/cloudflared.exe").is_file());
        // Source Laragon folder must remain untouched
        assert!(laragon.join("www/woocca/wp-config.php").is_file());

        let loaded_prefs = Preferences::load_for_root(&marshal).unwrap();
        assert_eq!(loaded_prefs.resolved_bin_dir(&marshal), marshal.join("bin"));

        let _ = fs::remove_dir_all(&base);
    }
}

//! Project-centric card metadata, type auto-detection, and per-project PHP pins (`config/projects.toml`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use marshal_core::{display_clean_path, MarshalError};
use serde::{Deserialize, Serialize};

use crate::domain::discover_sites;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProjectKind {
    WordPress,
    Laravel,
    Node,
    Python,
    Php,
    Static,
}

impl ProjectKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::WordPress => "WordPress",
            Self::Laravel => "Laravel",
            Self::Node => "Node",
            Self::Python => "Python",
            Self::Php => "PHP",
            Self::Static => "Static",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectCardInfo {
    pub name: String,
    pub domain: String,
    pub url: String,
    pub path: PathBuf,
    pub clean_path: String,
    pub kind: ProjectKind,
    pub has_https: bool,
    pub hosts_synced: bool,
    pub pinned_php: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectPins {
    pub php: BTreeMap<String, String>,
}

impl ProjectPins {
    pub fn config_path(root: &Path) -> PathBuf {
        root.join("config").join("projects.toml")
    }

    pub fn load_for_root(root: &Path) -> Result<Self, MarshalError> {
        let path = Self::config_path(root);
        let text = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(MarshalError::io(path.display().to_string(), e)),
        };
        let mut pins = Self::default();
        let mut section = String::new();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim().to_string();
                continue;
            }
            if section == "php" {
                if let Some((k, v)) = line.split_once('=') {
                    let key = k.trim().to_string();
                    let val = v
                        .trim()
                        .strip_prefix('"')
                        .and_then(|s| s.strip_suffix('"'))
                        .unwrap_or(v.trim())
                        .replace("\\\"", "\"")
                        .replace("\\\\", "\\");
                    if !key.is_empty() && !val.is_empty() {
                        pins.php.insert(key, val);
                    }
                }
            }
        }
        Ok(pins)
    }

    pub fn save_for_root(&self, root: &Path) -> Result<(), MarshalError> {
        let path = Self::config_path(root);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| MarshalError::io(parent.display().to_string(), e))?;
        }
        let mut out = String::from("[php]\n");
        for (project, ver) in &self.php {
            let esc = ver.replace('\\', "\\\\").replace('"', "\\\"");
            out.push_str(&format!("{project} = \"{esc}\"\n"));
        }
        let tmp = path.with_extension("toml.tmp");
        fs::write(&tmp, out.as_bytes())
            .map_err(|e| MarshalError::io(tmp.display().to_string(), e))?;
        fs::rename(&tmp, &path).map_err(|e| MarshalError::io(path.display().to_string(), e))
    }
}

pub fn detect_project_kind(dir: &Path) -> ProjectKind {
    if dir.join("wp-config.php").is_file() || dir.join("wp-admin").is_dir() {
        return ProjectKind::WordPress;
    }
    if dir.join("artisan").is_file() {
        return ProjectKind::Laravel;
    }
    if dir.join("package.json").is_file() {
        return ProjectKind::Node;
    }
    if dir.join("pyproject.toml").is_file()
        || dir.join("manage.py").is_file()
        || dir.join("app.py").is_file()
    {
        return ProjectKind::Python;
    }
    if dir.join("index.php").is_file() || dir.join("public").join("index.php").is_file() {
        return ProjectKind::Php;
    }
    ProjectKind::Static
}

pub fn inspect_project_cards(
    root: &Path,
    doc_root: &Path,
    tld: &str,
    hosts_check: &dyn Fn(&str) -> bool,
) -> Result<Vec<ProjectCardInfo>, MarshalError> {
    let sites = discover_sites(doc_root, tld)?;
    let pins = ProjectPins::load_for_root(root)?;
    let certs_dir = root.join("data").join("certs");
    let mut cards = Vec::with_capacity(sites.len());

    for site in sites {
        let project_dir = doc_root.join(&site.name);
        let kind = detect_project_kind(&project_dir);
        let cert = certs_dir.join(format!("{}.crt", site.domain));
        let key = certs_dir.join(format!("{}.key", site.domain));
        let has_https = cert.is_file() && key.is_file();
        let scheme = if has_https { "https" } else { "http" };
        let url = format!("{scheme}://{}", site.domain);
        let hosts_synced = hosts_check(&site.domain);
        let pinned_php = pins.php.get(&site.name).cloned();
        cards.push(ProjectCardInfo {
            name: site.name.clone(),
            domain: site.domain,
            url,
            clean_path: display_clean_path(&project_dir),
            path: project_dir,
            kind,
            has_https,
            hosts_synced,
            pinned_php,
        });
    }
    Ok(cards)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn detects_project_kinds_and_persists_per_project_php_pins() {
        let tmp = std::env::temp_dir().join(format!("marshal-cards-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let www = tmp.join("www");

        fs::create_dir_all(www.join("blog")).unwrap();
        fs::write(www.join("blog/wp-config.php"), b"<?php").unwrap();

        fs::create_dir_all(www.join("api")).unwrap();
        fs::write(www.join("api/artisan"), b"").unwrap();

        fs::create_dir_all(www.join("phpapp")).unwrap();
        fs::write(www.join("phpapp/index.php"), b"<?php").unwrap();

        fs::create_dir_all(www.join("nodeapp")).unwrap();
        fs::write(www.join("nodeapp/package.json"), b"{}").unwrap();

        fs::create_dir_all(www.join("landing")).unwrap();
        fs::write(www.join("landing/index.html"), b"<h1>Hi</h1>").unwrap();

        let mut pins = ProjectPins::default();
        pins.php.insert("blog".into(), "php-8.3.30".into());
        pins.save_for_root(&tmp).unwrap();
        let reloaded = ProjectPins::load_for_root(&tmp).unwrap();
        assert_eq!(
            reloaded.php.get("blog").map(String::as_str),
            Some("php-8.3.30")
        );

        let cards = inspect_project_cards(&tmp, &www, "test", &|d| d == "blog.test").unwrap();
        assert_eq!(cards.len(), 5);
        let by_name = |n: &str| cards.iter().find(|c| c.name == n).unwrap().clone();
        assert_eq!(by_name("blog").kind, ProjectKind::WordPress);
        assert!(by_name("blog").hosts_synced);
        assert_eq!(by_name("blog").pinned_php.as_deref(), Some("php-8.3.30"));
        assert_eq!(by_name("api").kind, ProjectKind::Laravel);
        assert_eq!(by_name("phpapp").kind, ProjectKind::Php);
        assert_eq!(by_name("nodeapp").kind, ProjectKind::Node);
        assert_eq!(by_name("landing").kind, ProjectKind::Static);

        let _ = fs::remove_dir_all(&tmp);
    }
}

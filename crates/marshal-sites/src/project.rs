//! Quick App project factory for offline starter templates and vhost provisioning.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use marshal_core::MarshalError;
use serde::{Deserialize, Serialize};

use crate::domain::validate_domain;
use crate::vhost::{sync_sites, VhostWriteOutcome};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProjectTemplate {
    Php,
    Node,
    Python,
    LaravelSkeleton,
    WordpressSkeleton,
    SymfonySkeleton,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateInfo {
    pub id: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub entrypoint: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectFilesOutcome {
    pub template: ProjectTemplate,
    pub name: String,
    pub domain: String,
    pub path: PathBuf,
    pub files_created: Vec<String>,
    pub vhosts: Vec<VhostWriteOutcome>,
    pub dry_run: bool,
}

impl ProjectTemplate {
    pub fn parse(raw: &str) -> Result<Self, MarshalError> {
        match raw.to_ascii_lowercase().as_str() {
            "php" => Ok(Self::Php),
            "node" | "nodejs" => Ok(Self::Node),
            "python" => Ok(Self::Python),
            "laravel-skeleton" | "laravel" => Ok(Self::LaravelSkeleton),
            "wordpress-skeleton" | "wordpress" => Ok(Self::WordpressSkeleton),
            "symfony-skeleton" | "symfony" => Ok(Self::SymfonySkeleton),
            other => Err(MarshalError::InvalidInput(format!(
                "unknown project template '{other}'"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Php => "php",
            Self::Node => "node",
            Self::Python => "python",
            Self::LaravelSkeleton => "laravel-skeleton",
            Self::WordpressSkeleton => "wordpress-skeleton",
            Self::SymfonySkeleton => "symfony-skeleton",
        }
    }

    pub fn all() -> Vec<TemplateInfo> {
        vec![
            TemplateInfo {
                id: "php",
                label: "Plain PHP",
                description: "Minimal PHP starter with public/index.php",
                entrypoint: "public/index.php",
            },
            TemplateInfo {
                id: "node",
                label: "Node.js HTTP",
                description: "Zero-dependency Node.js HTTP server starter",
                entrypoint: "index.js",
            },
            TemplateInfo {
                id: "python",
                label: "Python HTTP",
                description: "Stdlib Python 3 HTTP server starter",
                entrypoint: "app.py",
            },
            TemplateInfo {
                id: "laravel-skeleton",
                label: "Laravel Skeleton",
                description: "Offline Laravel-style directory scaffold and manifest",
                entrypoint: "public/index.php",
            },
            TemplateInfo {
                id: "wordpress-skeleton",
                label: "WordPress Skeleton",
                description: "Offline WordPress-style scaffold and wp-config-sample",
                entrypoint: "index.php",
            },
            TemplateInfo {
                id: "symfony-skeleton",
                label: "Symfony Skeleton",
                description: "Offline Symfony-style directory scaffold and composer.json",
                entrypoint: "public/index.php",
            },
        ]
    }
}

/// Strictly validate a Quick App project name.
pub fn validate_project_name(raw: &str) -> Result<String, MarshalError> {
    if raw.is_empty() || raw.len() > 63 {
        return Err(MarshalError::InvalidProjectName(format!(
            "project name length out of range: '{raw}'"
        )));
    }
    if raw.contains("..")
        || raw.contains('/')
        || raw.contains('\\')
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(MarshalError::InvalidProjectName(format!(
            "project name contains illegal characters: '{raw}'"
        )));
    }
    if raw.starts_with('-') || raw.ends_with('-') {
        return Err(MarshalError::InvalidProjectName(format!(
            "project name cannot start or end with '-': '{raw}'"
        )));
    }
    if !raw.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err(MarshalError::InvalidProjectName(format!(
            "project name must be alphanumeric or '-': '{raw}'"
        )));
    }
    let clean = raw.to_ascii_lowercase();
    let _ = validate_domain(&format!("{clean}.test"))?;
    Ok(clean)
}

fn template_files(template: ProjectTemplate, name: &str) -> Vec<(&'static str, String)> {
    match template {
        ProjectTemplate::Php => vec![
            (
                "public/index.php",
                format!("<?php\necho 'Hello from Marshal PHP project: {name}';\n"),
            ),
            (
                "README.md",
                format!("# {name}\n\nCreated with Marshal (`php` template).\n"),
            ),
        ],
        ProjectTemplate::Node => vec![
            (
                "package.json",
                format!(
                    "{{\n  \"name\": \"{name}\",\n  \"version\": \"0.1.0\",\n  \"private\": true,\n  \"main\": \"index.js\",\n  \"scripts\": {{ \"start\": \"node index.js\" }}\n}}\n"
                ),
            ),
            (
                "index.js",
                format!(
                    "const http = require('http');\nconst port = process.env.PORT || 3000;\nhttp.createServer((_, res) => res.end('Hello from {name}')).listen(port);\n"
                ),
            ),
        ],
        ProjectTemplate::Python => vec![
            (
                "app.py",
                format!(
                    "from http.server import BaseHTTPRequestHandler, HTTPServer\n\nclass Handler(BaseHTTPRequestHandler):\n    def do_GET(self):\n        self.send_response(200)\n        self.end_headers()\n        self.wfile.write(b'Hello from {name}')\n\nif __name__ == '__main__':\n    HTTPServer(('127.0.0.1', 8000), Handler).serve_forever()\n"
                ),
            ),
            ("requirements.txt", String::new()),
        ],
        ProjectTemplate::LaravelSkeleton => vec![
            (
                "public/index.php",
                format!("<?php\n// Laravel-style entrypoint for {name}\necho 'Laravel skeleton: {name}';\n"),
            ),
            (
                "composer.json",
                format!(
                    "{{\n  \"name\": \"marshal/{name}\",\n  \"type\": \"project\",\n  \"require\": {{ \"php\": \"^8.2\" }}\n}}\n"
                ),
            ),
            (".env.example", format!("APP_NAME={name}\nAPP_URL=https://{name}.test\n")),
        ],
        ProjectTemplate::WordpressSkeleton => vec![
            (
                "index.php",
                format!("<?php\n// WordPress-style entrypoint for {name}\necho 'WordPress skeleton: {name}';\n"),
            ),
            (
                "wp-config-sample.php",
                format!("<?php\ndefine('DB_NAME', '{name}');\ndefine('WP_HOME', 'https://{name}.test');\n"),
            ),
        ],
        ProjectTemplate::SymfonySkeleton => vec![
            (
                "public/index.php",
                format!("<?php\n// Symfony-style front controller for {name}\necho 'Symfony skeleton: {name}';\n"),
            ),
            (
                "composer.json",
                format!(
                    "{{\n  \"name\": \"marshal/{name}\",\n  \"type\": \"project\",\n  \"require\": {{ \"php\": \">=8.2\", \"symfony/framework-bundle\": \"^7.0\" }}\n}}\n"
                ),
            ),
        ],
    }
}

pub fn create_project_files(
    root: &Path,
    template: ProjectTemplate,
    raw_name: &str,
    dry_run: bool,
) -> Result<ProjectFilesOutcome, MarshalError> {
    let name = validate_project_name(raw_name)?;
    let domain = validate_domain(&format!("{name}.test"))?;
    let www_dir = root.join("www");
    let dest = www_dir.join(&name);

    if dest.exists() {
        return Err(MarshalError::ProjectExists(dest.display().to_string()));
    }

    let files = template_files(template, &name);
    let file_names: Vec<String> = files.iter().map(|(rel, _)| (*rel).to_string()).collect();

    if dry_run {
        return Ok(ProjectFilesOutcome {
            template,
            name,
            domain,
            path: dest,
            files_created: file_names,
            vhosts: Vec::new(),
            dry_run: true,
        });
    }

    let tmp_root = root.join("tmp");
    fs::create_dir_all(&tmp_root)
        .map_err(|e| MarshalError::io(tmp_root.display().to_string(), e))?;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let staging = tmp_root.join(format!("project-stage-{name}-{ts}"));
    fs::create_dir_all(&staging).map_err(|e| MarshalError::io(staging.display().to_string(), e))?;

    let write_res: Result<(), MarshalError> = (|| {
        for (rel, body) in &files {
            let target = staging.join(rel);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| MarshalError::io(parent.display().to_string(), e))?;
            }
            fs::write(&target, body.as_bytes())
                .map_err(|e| MarshalError::io(target.display().to_string(), e))?;
        }
        fs::create_dir_all(&www_dir)
            .map_err(|e| MarshalError::io(www_dir.display().to_string(), e))?;
        fs::rename(&staging, &dest).map_err(|e| MarshalError::io(dest.display().to_string(), e))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_dir_all(&staging);
        return Err(err);
    }

    let sync_report = sync_sites(root, "test")?;
    let vhosts = sync_report
        .vhosts
        .into_iter()
        .filter(|v| v.path.file_stem().and_then(|s| s.to_str()) == Some(name.as_str()))
        .collect();

    Ok(ProjectFilesOutcome {
        template,
        name,
        domain,
        path: dest,
        files_created: file_names,
        vhosts,
        dry_run: false,
    })
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), MarshalError> {
    fs::create_dir_all(dst).map_err(|e| MarshalError::io(dst.display().to_string(), e))?;
    for entry in fs::read_dir(src).map_err(|e| MarshalError::io(src.display().to_string(), e))? {
        let entry = entry.map_err(|e| MarshalError::io(src.display().to_string(), e))?;
        let s = entry.path();
        let d = dst.join(entry.file_name());
        if s.is_dir() {
            copy_dir_recursive(&s, &d)?;
        } else if s.is_file() {
            fs::copy(&s, &d).map_err(|e| MarshalError::io(d.display().to_string(), e))?;
        }
    }
    Ok(())
}

pub fn clone_project(
    root: &Path,
    source_raw: &str,
    target_raw: &str,
) -> Result<ProjectFilesOutcome, MarshalError> {
    let source = validate_project_name(source_raw)?;
    let target = validate_project_name(target_raw)?;
    let www = root.join("www");
    let src_dir = www.join(&source);
    let dst_dir = www.join(&target);
    if !src_dir.is_dir() {
        return Err(MarshalError::InvalidInput(format!(
            "source project '{}' does not exist",
            src_dir.display()
        )));
    }
    if dst_dir.exists() {
        return Err(MarshalError::ProjectExists(dst_dir.display().to_string()));
    }
    let tmp_root = root.join("tmp");
    fs::create_dir_all(&tmp_root)
        .map_err(|e| MarshalError::io(tmp_root.display().to_string(), e))?;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let staging = tmp_root.join(format!("clone-stage-{target}-{ts}"));
    if let Err(err) = copy_dir_recursive(&src_dir, &staging).and_then(|_| {
        fs::rename(&staging, &dst_dir)
            .map_err(|e| MarshalError::io(dst_dir.display().to_string(), e))
    }) {
        let _ = fs::remove_dir_all(&staging);
        return Err(err);
    }
    let domain = validate_domain(&format!("{target}.test"))?;
    let sync_report = sync_sites(root, "test")?;
    let vhosts = sync_report
        .vhosts
        .into_iter()
        .filter(|v| v.path.file_stem().and_then(|s| s.to_str()) == Some(target.as_str()))
        .collect();
    Ok(ProjectFilesOutcome {
        template: ProjectTemplate::Php,
        name: target,
        domain,
        path: dst_dir,
        files_created: Vec::new(),
        vhosts,
        dry_run: false,
    })
}

pub fn delete_project(root: &Path, raw_name: &str, confirm: bool) -> Result<(), MarshalError> {
    let name = validate_project_name(raw_name)?;
    if !confirm {
        return Err(MarshalError::ElevationConfirmationRequired(format!(
            "deleting project '{name}' requires explicit confirmation"
        )));
    }
    let target = root.join("www").join(&name);
    if !target.exists() {
        return Err(MarshalError::InvalidInput(format!(
            "project '{}' does not exist",
            target.display()
        )));
    }
    fs::remove_dir_all(&target).map_err(|e| MarshalError::io(target.display().to_string(), e))?;
    for engine in ["apache", "nginx"] {
        let conf = root
            .join("etc")
            .join(engine)
            .join("sites")
            .join(format!("{name}.conf"));
        if conf.is_file() {
            if let Ok(text) = fs::read_to_string(&conf) {
                if crate::vhost::is_unmodified_managed(&text) {
                    let _ = fs::remove_file(&conf);
                }
            }
        }
    }
    let _ = sync_sites(root, "test")?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_project_names() {
        for bad in [
            "",
            "../evil",
            "bad space",
            "a/b",
            "a\\b",
            "-lead",
            "trail-",
            "a_b",
        ] {
            let err = validate_project_name(bad).unwrap_err();
            assert_eq!(err.code(), "E_INVALID_PROJECT_NAME", "for {bad:?}");
        }
    }

    #[test]
    fn refuses_to_overwrite_existing_project_directory() {
        let root = std::env::temp_dir().join(format!("marshal-proj-exists-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let existing = root.join("www").join("demo");
        fs::create_dir_all(&existing).unwrap();
        let sentinel = existing.join("keep.txt");
        fs::write(&sentinel, b"important").unwrap();

        let err = create_project_files(&root, ProjectTemplate::Php, "demo", false).unwrap_err();
        assert_eq!(err.code(), "E_PROJECT_EXISTS");
        assert_eq!(fs::read(&sentinel).unwrap(), b"important");

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn creates_php_node_and_python_projects_with_vhosts() {
        let root = std::env::temp_dir().join(format!("marshal-proj-ok-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let php = create_project_files(&root, ProjectTemplate::Php, "phpapp", false).unwrap();
        assert!(php.path.join("public/index.php").is_file());
        assert_eq!(php.vhosts.len(), 2);

        let node = create_project_files(&root, ProjectTemplate::Node, "nodeapp", false).unwrap();
        assert!(node.path.join("package.json").is_file());
        assert!(node.path.join("index.js").is_file());

        let py = create_project_files(&root, ProjectTemplate::Python, "pyapp", false).unwrap();
        assert!(py.path.join("app.py").is_file());

        let sym =
            create_project_files(&root, ProjectTemplate::SymfonySkeleton, "symapp", false).unwrap();
        assert!(sym.path.join("public/index.php").is_file());
        assert!(sym.path.join("composer.json").is_file());

        // Delete requires explicit confirmation
        assert_eq!(
            delete_project(&root, "symapp", false).unwrap_err().code(),
            "E_CONFIRMATION_REQUIRED"
        );
        assert!(sym.path.is_dir());
        delete_project(&root, "symapp", true).unwrap();
        assert!(!sym.path.exists());

        let _ = fs::remove_dir_all(root);
    }
}

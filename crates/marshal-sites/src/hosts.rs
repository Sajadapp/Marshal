//! Idempotent managed-block hosts-file planner and editor.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use marshal_core::MarshalError;
use serde::{Deserialize, Serialize};

use crate::domain::validate_domain;

pub const BEGIN_MARKER: &str = "# BEGIN MARSHAL MANAGED";
pub const END_MARKER: &str = "# END MARSHAL MANAGED";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostsSyncResult {
    pub path: PathBuf,
    pub changed: bool,
    pub backup_path: Option<PathBuf>,
    pub entries: Vec<String>,
}

pub fn render_managed_block(domains: &[String]) -> Result<String, MarshalError> {
    let mut unique = BTreeSet::new();
    for domain in domains {
        unique.insert(validate_domain(domain)?);
    }
    if unique.is_empty() {
        return Ok(String::new());
    }
    let mut lines = Vec::with_capacity(unique.len() * 2 + 2);
    lines.push(BEGIN_MARKER.to_string());
    for domain in unique {
        lines.push(format!("127.0.0.1 {domain}"));
        lines.push(format!("::1 {domain}"));
    }
    lines.push(END_MARKER.to_string());
    Ok(lines.join("\n"))
}

pub fn apply_managed_block(existing: &str, domains: &[String]) -> Result<String, MarshalError> {
    let block = render_managed_block(domains)?;
    let line_ending = if existing.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };

    let mut preserved: Vec<&str> = Vec::new();
    let mut inside_block = false;
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed == BEGIN_MARKER {
            inside_block = true;
            continue;
        }
        if trimmed == END_MARKER {
            inside_block = false;
            continue;
        }
        if !inside_block {
            preserved.push(line);
        }
    }

    while preserved.last().is_some_and(|l| l.trim().is_empty()) {
        preserved.pop();
    }

    let mut out = preserved.join(line_ending);
    if !block.is_empty() {
        if !out.is_empty() {
            out.push_str(line_ending);
        }
        let block_with_le = block.replace('\n', line_ending);
        out.push_str(&block_with_le);
    }
    if !out.is_empty() {
        out.push_str(line_ending);
    }
    Ok(out)
}

pub fn sync_hosts_file(
    hosts_path: &Path,
    domains: &[String],
) -> Result<HostsSyncResult, MarshalError> {
    let existing = match fs::read_to_string(hosts_path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(MarshalError::io(hosts_path.display().to_string(), error)),
    };
    let updated = apply_managed_block(&existing, domains)?;
    let mut unique = BTreeSet::new();
    for d in domains {
        unique.insert(validate_domain(d)?);
    }
    let entries: Vec<String> = unique.into_iter().collect();

    if updated == existing {
        return Ok(HostsSyncResult {
            path: hosts_path.to_path_buf(),
            changed: false,
            backup_path: None,
            entries,
        });
    }

    if let Some(parent) = hosts_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| MarshalError::io(parent.display().to_string(), e))?;
    }
    let backup_path = if hosts_path.exists() {
        let bak = hosts_path.with_extension("marshal.bak");
        fs::copy(hosts_path, &bak).map_err(|e| MarshalError::io(bak.display().to_string(), e))?;
        Some(bak)
    } else {
        None
    };

    let tmp = hosts_path.with_extension("marshal.tmp");
    fs::write(&tmp, updated.as_bytes())
        .map_err(|e| MarshalError::io(tmp.display().to_string(), e))?;
    fs::rename(&tmp, hosts_path)
        .map_err(|e| MarshalError::io(hosts_path.display().to_string(), e))?;

    Ok(HostsSyncResult {
        path: hosts_path.to_path_buf(),
        changed: true,
        backup_path,
        entries,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn managed_block_preserves_user_lines_is_idempotent_and_cleans_on_remove() {
        let dir = std::env::temp_dir().join(format!("marshal-hosts-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let hosts = dir.join("hosts");
        let initial = "# User header\n127.0.0.1 localhost\n# User footer\n";
        fs::write(&hosts, initial).unwrap();

        let domains = vec!["app.test".to_string(), "blog.test".to_string()];
        let first = sync_hosts_file(&hosts, &domains).unwrap();
        assert!(first.changed);
        assert!(first.backup_path.is_some());
        let content = fs::read_to_string(&hosts).unwrap();
        assert!(content.contains("# User header"));
        assert!(content.contains("127.0.0.1 localhost"));
        assert!(content.contains("# User footer"));
        assert!(content.contains("127.0.0.1 app.test"));
        assert!(content.contains("::1 app.test"));
        assert!(content.contains("127.0.0.1 blog.test"));
        assert!(content.contains("::1 blog.test"));

        // Second sync with same domains is a no-op
        let second = sync_hosts_file(&hosts, &domains).unwrap();
        assert!(!second.changed);

        // Removing all domains removes only the Marshal block
        let removed = sync_hosts_file(&hosts, &[]).unwrap();
        assert!(removed.changed);
        let cleaned = fs::read_to_string(&hosts).unwrap();
        assert_eq!(cleaned, initial);

        let _ = fs::remove_dir_all(dir);
    }
}

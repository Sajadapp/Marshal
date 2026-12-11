//! Domain validation and `www/` project discovery.

use std::fs;
use std::path::{Path, PathBuf};

use marshal_core::MarshalError;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteEntry {
    pub name: String,
    pub domain: String,
    pub doc_root: PathBuf,
}

/// Strictly validate a DNS hostname to prevent hosts-file and vhost-template injection.
pub fn validate_domain(raw: &str) -> Result<String, MarshalError> {
    if raw.is_empty() || raw.len() > 253 {
        return Err(MarshalError::InvalidDomain(format!(
            "domain length out of range: '{raw}'"
        )));
    }
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(MarshalError::InvalidDomain(format!(
            "domain contains whitespace or control characters: '{raw}'"
        )));
    }
    if raw.contains('/') || raw.contains('\\') || raw.contains("..") {
        return Err(MarshalError::InvalidDomain(format!(
            "domain contains illegal path sequence: '{raw}'"
        )));
    }
    let labels: Vec<&str> = raw.split('.').collect();
    if labels.len() < 2 {
        return Err(MarshalError::InvalidDomain(format!(
            "domain must have at least two labels: '{raw}'"
        )));
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(MarshalError::InvalidDomain(format!(
                "invalid DNS label '{label}' in '{raw}'"
            )));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(MarshalError::InvalidDomain(format!(
                "DNS label cannot start or end with '-': '{label}'"
            )));
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(MarshalError::InvalidDomain(format!(
                "DNS label contains non-hostname characters: '{label}'"
            )));
        }
    }
    Ok(raw.to_ascii_lowercase())
}

pub fn discover_sites(www_dir: &Path, tld: &str) -> Result<Vec<SiteEntry>, MarshalError> {
    if !www_dir.exists() {
        return Ok(Vec::new());
    }
    let clean_tld = tld.trim_start_matches('.');
    let mut sites = Vec::new();
    let entries =
        fs::read_dir(www_dir).map_err(|e| MarshalError::io(www_dir.display().to_string(), e))?;
    for entry in entries {
        let entry = entry.map_err(|e| MarshalError::io(www_dir.display().to_string(), e))?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let candidate = format!("{name}.{clean_tld}");
        let domain = validate_domain(&candidate)?;
        sites.push(SiteEntry {
            name,
            domain,
            doc_root: path,
        });
    }
    sites.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(sites)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn rejects_injection_and_malformed_domains() {
        for bad in [
            "",
            "localhost",
            "evil.test\n127.0.0.1 bank.com",
            "bad space.test",
            "../escape.test",
            "a/b.test",
            "a\\b.test",
            "semi;colon.test",
            "-leading.test",
            "trailing-.test",
            "two..dots.test",
        ] {
            let err = validate_domain(bad).unwrap_err();
            assert_eq!(
                err.code(),
                "E_INVALID_DOMAIN",
                "expected reject for {bad:?}"
            );
        }
    }

    #[test]
    fn accepts_valid_domains_and_lowercases() {
        assert_eq!(validate_domain("MyApp.TEST").unwrap(), "myapp.test");
        assert_eq!(
            validate_domain("api-v2.local.test").unwrap(),
            "api-v2.local.test"
        );
    }
}

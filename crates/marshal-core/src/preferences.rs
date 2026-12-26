//! Persisted desktop & environment preferences (`<root>/config/preferences.toml`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{MarshalError, PathPolicy};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServicePortConfig {
    pub id: String,
    pub label: String,
    pub enabled: bool,
    pub port: u16,
    #[serde(default)]
    pub advanced: bool,
    pub ssl_supported: bool,
    pub ssl_enabled: bool,
    pub ssl_port: u16,
    pub web_port: Option<u16>,
}

/// Strip Windows extended-length verbatim path prefix (`\\?\`) for clean display.
pub fn display_clean_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneralPreferences {
    pub run_at_startup: bool,
    pub run_minimized: bool,
    pub start_all_automatically: bool,
    pub language: String,
    pub document_root: PathBuf,
    pub data_directory: PathBuf,
    #[serde(default)]
    pub bin_dir: String,
    pub auto_create_vhosts: bool,
    pub hostname_pattern: String,
    pub auto_backup: bool,
    pub backup_interval_hours: u32,
    pub auto_update: bool,
    #[serde(default)]
    pub onboarding_completed: bool,
    #[serde(default)]
    pub vpn_guide_seen: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_height: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Preferences {
    pub general: GeneralPreferences,
    pub services: Vec<ServicePortConfig>,
    #[serde(default)]
    pub active_versions: BTreeMap<String, String>,
}

/// User-level startup registration boundary (implemented in `marshal-platform`).
pub trait StartupRegistry: Send + Sync {
    fn is_enabled(&self) -> Result<bool, MarshalError>;
    fn set_enabled(&self, executable: &Path, enabled: bool) -> Result<(), MarshalError>;
}

impl Preferences {
    pub fn defaults_for_root(root: &Path) -> Self {
        Self {
            general: GeneralPreferences {
                run_at_startup: false,
                run_minimized: false,
                start_all_automatically: false,
                language: "English".to_string(),
                document_root: root.join("www"),
                data_directory: root.join("data"),
                bin_dir: display_clean_path(&root.join("bin")),
                auto_create_vhosts: true,
                hostname_pattern: "{name}.test".to_string(),
                auto_backup: false,
                backup_interval_hours: 8,
                auto_update: false,
                onboarding_completed: false,
                vpn_guide_seen: false,
                window_width: None,
                window_height: None,
            },
            services: vec![
                ServicePortConfig {
                    id: "apache".to_string(),
                    label: "Apache".to_string(),
                    enabled: true,
                    port: 80,
                    advanced: false,
                    ssl_supported: true,
                    ssl_enabled: true,
                    ssl_port: 443,
                    web_port: None,
                },
                ServicePortConfig {
                    id: "mysql".to_string(),
                    label: "MySQL".to_string(),
                    enabled: true,
                    port: 3306,
                    advanced: false,
                    ssl_supported: false,
                    ssl_enabled: false,
                    ssl_port: 0,
                    web_port: None,
                },
                ServicePortConfig {
                    id: "postgresql".to_string(),
                    label: "PostgreSQL".to_string(),
                    enabled: false,
                    port: 5432,
                    advanced: true,
                    ssl_supported: false,
                    ssl_enabled: false,
                    ssl_port: 0,
                    web_port: None,
                },
                ServicePortConfig {
                    id: "nginx".to_string(),
                    label: "Nginx".to_string(),
                    enabled: false,
                    port: 8080,
                    advanced: true,
                    ssl_supported: true,
                    ssl_enabled: false,
                    ssl_port: 8443,
                    web_port: None,
                },
                ServicePortConfig {
                    id: "memcached".to_string(),
                    label: "Memcached".to_string(),
                    enabled: false,
                    port: 11211,
                    advanced: true,
                    ssl_supported: false,
                    ssl_enabled: false,
                    ssl_port: 0,
                    web_port: None,
                },
                ServicePortConfig {
                    id: "redis".to_string(),
                    label: "Redis".to_string(),
                    enabled: false,
                    port: 6379,
                    advanced: true,
                    ssl_supported: false,
                    ssl_enabled: false,
                    ssl_port: 0,
                    web_port: None,
                },
                ServicePortConfig {
                    id: "mongodb".to_string(),
                    label: "MongoDB".to_string(),
                    enabled: false,
                    port: 27017,
                    advanced: true,
                    ssl_supported: false,
                    ssl_enabled: false,
                    ssl_port: 0,
                    web_port: None,
                },
                ServicePortConfig {
                    id: "mailpit".to_string(),
                    label: "Mailpit".to_string(),
                    enabled: true,
                    port: 1025,
                    advanced: true,
                    ssl_supported: false,
                    ssl_enabled: false,
                    ssl_port: 0,
                    web_port: Some(8025),
                },
                ServicePortConfig {
                    id: "mariadb".to_string(),
                    label: "MariaDB".to_string(),
                    enabled: false,
                    port: 3307,
                    advanced: true,
                    ssl_supported: false,
                    ssl_enabled: false,
                    ssl_port: 0,
                    web_port: None,
                },
            ],
            active_versions: BTreeMap::new(),
        }
    }

    pub fn resolved_bin_dir(&self, root: &Path) -> PathBuf {
        let trimmed = self.general.bin_dir.trim();
        if trimmed.is_empty() {
            root.join("bin")
        } else {
            PathBuf::from(trimmed)
        }
    }

    pub fn validate(&self) -> Result<(), MarshalError> {
        if self.general.auto_backup || self.general.auto_update {
            return Err(MarshalError::InvalidInput(
                "automatic backup/update are unavailable; use manual actions".into(),
            ));
        }
        let pattern = self.general.hostname_pattern.trim();
        if pattern.is_empty()
            || pattern.chars().any(|c| c.is_whitespace() || c.is_control())
            || pattern.contains('/')
            || pattern.contains('\\')
        {
            return Err(MarshalError::InvalidInput(format!(
                "invalid hostname pattern: '{}'",
                self.general.hostname_pattern
            )));
        }
        if self.general.backup_interval_hours == 0 {
            return Err(MarshalError::InvalidInput(
                "backup interval must be at least 1 hour".into(),
            ));
        }
        if self.general.bin_dir.chars().any(char::is_control) {
            return Err(MarshalError::InvalidInput(
                "bin_dir contains invalid control characters".into(),
            ));
        }
        for svc in &self.services {
            if svc.enabled && svc.port == 0 {
                return Err(MarshalError::InvalidInput(format!(
                    "service '{}' port must be between 1 and 65535",
                    svc.label
                )));
            }
            if svc.enabled && svc.ssl_supported && svc.ssl_enabled && svc.ssl_port == 0 {
                return Err(MarshalError::InvalidInput(format!(
                    "service '{}' SSL port must be between 1 and 65535",
                    svc.label
                )));
            }
        }
        Ok(())
    }

    pub fn config_path(root: &Path) -> PathBuf {
        root.join("config").join("preferences.toml")
    }

    pub fn load_for_root(root: &Path) -> Result<Self, MarshalError> {
        let path = Self::config_path(root);
        let text = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::defaults_for_root(root))
            }
            Err(e) => return Err(MarshalError::io(path.display().to_string(), e)),
        };
        let parsed = Self::from_toml(&text, root)?;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn save_for_root(&self, root: &Path) -> Result<(), MarshalError> {
        self.validate()?;
        let path = Self::config_path(root);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| MarshalError::io(parent.display().to_string(), e))?;
        }
        let tmp = path.with_extension("toml.tmp");
        fs::write(&tmp, self.to_toml().as_bytes())
            .map_err(|e| MarshalError::io(tmp.display().to_string(), e))?;
        fs::rename(&tmp, &path).map_err(|e| MarshalError::io(path.display().to_string(), e))
    }

    /// Validate the root and both output paths before the first preference write.
    /// The platform adapter supplies OS-specific path checks.
    pub fn save_for_root_checked(
        &self,
        root: &Path,
        policy: &dyn PathPolicy,
    ) -> Result<(), MarshalError> {
        let root = policy.validate_root(root)?;
        policy.resolve_under_root(&root, Path::new("config/preferences.toml"))?;
        policy.resolve_under_root(&root, Path::new("config/preferences.toml.tmp"))?;
        self.save_for_root(&root)
    }

    pub fn to_toml(&self) -> String {
        let g = &self.general;
        let esc = |p: &Path| {
            p.to_string_lossy()
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
        };
        let esc_s = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
        let mut out = format!(
            "[general]\n\
             run_at_startup = {}\n\
             run_minimized = {}\n\
             start_all_automatically = {}\n\
             language = \"{}\"\n\
             document_root = \"{}\"\n\
             data_directory = \"{}\"\n\
             bin_dir = \"{}\"\n\
             auto_create_vhosts = {}\n\
             hostname_pattern = \"{}\"\n\
             auto_backup = {}\n\
             backup_interval_hours = {}\n\
             auto_update = {}\n\
             onboarding_completed = {}\n\
             vpn_guide_seen = {}\n",
            g.run_at_startup,
            g.run_minimized,
            g.start_all_automatically,
            esc_s(&g.language),
            esc(&g.document_root),
            esc(&g.data_directory),
            esc_s(&g.bin_dir),
            g.auto_create_vhosts,
            esc_s(&g.hostname_pattern),
            false,
            g.backup_interval_hours,
            false,
            g.onboarding_completed,
            g.vpn_guide_seen,
        );
        if let Some(w) = g.window_width {
            out.push_str(&format!("window_width = {w}\n"));
        }
        if let Some(h) = g.window_height {
            out.push_str(&format!("window_height = {h}\n"));
        }
        for svc in &self.services {
            out.push_str(&format!(
                "\n[services.{}]\n\
                 enabled = {}\n\
                 port = {}\n\
                 ssl_enabled = {}\n\
                 ssl_port = {}\n",
                svc.id, svc.enabled, svc.port, svc.ssl_enabled, svc.ssl_port
            ));
            if let Some(wp) = svc.web_port {
                out.push_str(&format!("web_port = {wp}\n"));
            }
        }
        if !self.active_versions.is_empty() {
            out.push_str("\n[active_versions]\n");
            for (kind, ver) in &self.active_versions {
                out.push_str(&format!("{kind} = \"{}\"\n", esc_s(ver)));
            }
        }
        out
    }

    pub fn from_toml(text: &str, root: &Path) -> Result<Self, MarshalError> {
        let mut prefs = Self::defaults_for_root(root);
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
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            if section == "general" {
                match key {
                    "run_at_startup" => prefs.general.run_at_startup = parse_bool(val)?,
                    "run_minimized" => prefs.general.run_minimized = parse_bool(val)?,
                    "start_all_automatically" => {
                        prefs.general.start_all_automatically = parse_bool(val)?
                    }
                    "language" => prefs.general.language = unquote(val),
                    "document_root" => prefs.general.document_root = PathBuf::from(unquote(val)),
                    "data_directory" => prefs.general.data_directory = PathBuf::from(unquote(val)),
                    "bin_dir" => {
                        let parsed = unquote(val);
                        if !parsed.trim().is_empty() {
                            prefs.general.bin_dir = parsed;
                        }
                    }
                    "auto_create_vhosts" => prefs.general.auto_create_vhosts = parse_bool(val)?,
                    "hostname_pattern" => prefs.general.hostname_pattern = unquote(val),
                    "auto_backup" => prefs.general.auto_backup = parse_bool(val)?,
                    "backup_interval_hours" => {
                        prefs.general.backup_interval_hours = val.parse::<u32>().map_err(|_| {
                            MarshalError::InvalidInput(format!("bad backup_interval_hours: {val}"))
                        })?
                    }
                    "auto_update" => prefs.general.auto_update = parse_bool(val)?,
                    "onboarding_completed" => prefs.general.onboarding_completed = parse_bool(val)?,
                    "vpn_guide_seen" => prefs.general.vpn_guide_seen = parse_bool(val)?,
                    "window_width" => {
                        prefs.general.window_width =
                            val.trim().parse::<u32>().ok().filter(|&v| v > 0);
                    }
                    "window_height" => {
                        prefs.general.window_height =
                            val.trim().parse::<u32>().ok().filter(|&v| v > 0);
                    }
                    _ => {}
                }
            } else if let Some(id) = section.strip_prefix("services.") {
                if let Some(svc) = prefs.services.iter_mut().find(|s| s.id == id) {
                    match key {
                        "enabled" => svc.enabled = parse_bool(val)?,
                        "port" => {
                            svc.port = val.parse::<u16>().map_err(|_| {
                                MarshalError::InvalidInput(format!("bad port for {id}: {val}"))
                            })?
                        }
                        "ssl_enabled" => svc.ssl_enabled = parse_bool(val)?,
                        "ssl_port" => {
                            svc.ssl_port = val.parse::<u16>().map_err(|_| {
                                MarshalError::InvalidInput(format!("bad ssl_port for {id}: {val}"))
                            })?
                        }
                        "web_port" => {
                            svc.web_port = Some(val.parse::<u16>().map_err(|_| {
                                MarshalError::InvalidInput(format!("bad web_port for {id}: {val}"))
                            })?)
                        }
                        _ => {}
                    }
                }
            } else if section == "active_versions" {
                let ver = unquote(val);
                if !ver.is_empty() {
                    prefs.active_versions.insert(key.to_string(), ver);
                }
            }
        }
        prefs.general.auto_backup = false;
        prefs.general.auto_update = false;
        Ok(prefs)
    }
}

fn parse_bool(raw: &str) -> Result<bool, MarshalError> {
    match raw {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(MarshalError::InvalidInput(format!(
            "expected bool, got '{other}'"
        ))),
    }
}

fn unquote(raw: &str) -> String {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed);
    inner.replace("\\\"", "\"").replace("\\\\", "\\")
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn unsupported_automation_legacy_flags_normalize_and_programmatic_enable_is_rejected() {
        let root = std::env::temp_dir().join("marshal-no-automation");
        let parsed = Preferences::from_toml(
            "[general]\nauto_backup = true\nauto_update = true\nbackup_interval_hours = 12\n",
            &root,
        )
        .unwrap();
        assert!(!parsed.general.auto_backup && !parsed.general.auto_update);
        assert_eq!(parsed.general.backup_interval_hours, 12);
        let mut direct = parsed;
        direct.general.auto_backup = true;
        assert!(direct.validate().is_err());
        assert!(direct.to_toml().contains("auto_backup = false"));
        direct.general.auto_backup = false;
        direct.general.auto_update = true;
        assert!(direct.validate().is_err());
        assert!(direct.to_toml().contains("auto_update = false"));
    }

    #[test]
    fn preferences_round_trip_and_validation() {
        let root = std::env::temp_dir().join(format!("marshal-prefs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let mut prefs = Preferences::defaults_for_root(&root);
        assert!(!prefs.general.onboarding_completed);
        prefs.general.run_minimized = true;
        prefs.general.onboarding_completed = true;
        prefs.general.vpn_guide_seen = true;
        prefs.general.window_width = Some(920);
        prefs.general.window_height = Some(640);
        prefs.general.backup_interval_hours = 12;
        prefs.general.bin_dir = r"C:\custom\bin".to_string();
        prefs
            .active_versions
            .insert("php".into(), "php-8.3.30".into());
        prefs.services[3].enabled = true; // enable Nginx
        prefs.save_for_root(&root).unwrap();

        let loaded = Preferences::load_for_root(&root).unwrap();
        assert_eq!(loaded, prefs);
        assert_eq!(loaded.services.len(), 9);
        assert_eq!(
            loaded.resolved_bin_dir(&root),
            PathBuf::from(r"C:\custom\bin")
        );
        assert_eq!(
            loaded.active_versions.get("php").map(String::as_str),
            Some("php-8.3.30")
        );

        // Legacy TOML without onboarding_completed or window size defaults safely
        let legacy = "[general]\nlanguage = \"English\"\n";
        let legacy_parsed = Preferences::from_toml(legacy, &root).unwrap();
        assert!(!legacy_parsed.general.onboarding_completed);
        assert!(!legacy_parsed.general.vpn_guide_seen);
        assert_eq!(legacy_parsed.general.window_width, None);
        assert_eq!(legacy_parsed.general.window_height, None);
        assert_eq!(
            display_clean_path(Path::new(r"\\?\C:\Example Workspace\Marshal")),
            r"C:\Example Workspace\Marshal"
        );

        // Invalid port 0 rejected
        let mut bad_port = prefs.clone();
        bad_port.services[0].port = 0;
        assert_eq!(bad_port.validate().unwrap_err().code(), "E_INVALID_INPUT");

        // Empty hostname pattern rejected
        let mut bad_host = prefs;
        bad_host.general.hostname_pattern = "  ".into();
        assert_eq!(bad_host.validate().unwrap_err().code(), "E_INVALID_INPUT");

        let _ = fs::remove_dir_all(root);
    }
}

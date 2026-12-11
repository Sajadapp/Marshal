//! Database engine adapters, instance validation, and integrity-checked configs.

use std::fs;
use std::path::{Path, PathBuf};

use marshal_core::{MarshalError, PathPolicy, PortInspector};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MANAGED_PREFIX: &str = "# MARSHAL-MANAGED sha256:";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DatabaseEngine {
    MySql,
    MariaDb,
    Postgres,
    Sqlite,
    Redis,
}

impl DatabaseEngine {
    pub fn parse(raw: &str) -> Result<Self, MarshalError> {
        match raw.to_ascii_lowercase().as_str() {
            "mysql" => Ok(Self::MySql),
            "mariadb" => Ok(Self::MariaDb),
            "postgres" | "postgresql" => Ok(Self::Postgres),
            "sqlite" | "sqlite3" => Ok(Self::Sqlite),
            "redis" => Ok(Self::Redis),
            other => Err(MarshalError::InvalidInput(format!(
                "unsupported database engine '{other}'"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::MySql => "mysql",
            Self::MariaDb => "mariadb",
            Self::Postgres => "postgres",
            Self::Sqlite => "sqlite",
            Self::Redis => "redis",
        }
    }

    pub fn default_port(self) -> Option<u16> {
        match self {
            Self::MySql | Self::MariaDb => Some(3306),
            Self::Postgres => Some(5432),
            Self::Sqlite => None,
            Self::Redis => Some(6379),
        }
    }

    pub fn config_filename(self) -> Option<&'static str> {
        match self {
            Self::MySql | Self::MariaDb => Some("my.ini"),
            Self::Postgres => Some("postgresql.conf"),
            Self::Sqlite => None,
            Self::Redis => Some("redis.conf"),
        }
    }
}

/// Strictly validate a database instance name to prevent path traversal.
pub fn validate_instance_name(raw: &str) -> Result<String, MarshalError> {
    if raw.is_empty() || raw.len() > 64 {
        return Err(MarshalError::InvalidDbInstance(format!(
            "instance name length out of range: '{raw}'"
        )));
    }
    if raw.contains("..") || raw.contains('/') || raw.contains('\\') {
        return Err(MarshalError::InvalidDbInstance(format!(
            "instance name contains path traversal or separator: '{raw}'"
        )));
    }
    if !raw
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(MarshalError::InvalidDbInstance(format!(
            "instance name contains invalid characters: '{raw}'"
        )));
    }
    Ok(raw.to_ascii_lowercase())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigAction {
    Created,
    Updated,
    Unchanged,
    PreservedCustom,
    NotApplicable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigWriteOutcome {
    pub path: Option<PathBuf>,
    pub action: ConfigAction,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseInstance {
    pub engine: DatabaseEngine,
    pub instance: String,
    pub port: Option<u16>,
    pub data_dir: PathBuf,
    pub config_path: Option<PathBuf>,
    pub connection_summary: String,
}

pub trait DatabaseAdapter: Send + Sync {
    fn engine(&self) -> DatabaseEngine;

    fn data_dir(
        &self,
        root: &Path,
        instance: &str,
        policy: &dyn PathPolicy,
    ) -> Result<PathBuf, MarshalError> {
        let valid = validate_instance_name(instance)?;
        let rel = Path::new("data")
            .join("db")
            .join(self.engine().as_str())
            .join(valid);
        policy.resolve_under_root(root, &rel)
    }

    fn config_path(
        &self,
        root: &Path,
        instance: &str,
        policy: &dyn PathPolicy,
    ) -> Result<Option<PathBuf>, MarshalError> {
        let Some(filename) = self.engine().config_filename() else {
            return Ok(None);
        };
        let valid = validate_instance_name(instance)?;
        let rel = Path::new("etc")
            .join("db")
            .join(self.engine().as_str())
            .join(valid)
            .join(filename);
        Ok(Some(policy.resolve_under_root(root, &rel)?))
    }

    fn render_config(&self, instance: &str, data_dir: &Path, port: Option<u16>) -> Option<String>;

    fn connection_summary(&self, instance: &str, data_dir: &Path, port: Option<u16>) -> String;
}

pub struct StandardDatabaseAdapter {
    engine: DatabaseEngine,
}

impl StandardDatabaseAdapter {
    pub fn new(engine: DatabaseEngine) -> Self {
        Self { engine }
    }
}

fn slash_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

impl DatabaseAdapter for StandardDatabaseAdapter {
    fn engine(&self) -> DatabaseEngine {
        self.engine
    }

    fn render_config(&self, instance: &str, data_dir: &Path, port: Option<u16>) -> Option<String> {
        let data = slash_path(data_dir);
        let p = port.or_else(|| self.engine.default_port()).unwrap_or(0);
        let body = match self.engine {
            DatabaseEngine::MySql | DatabaseEngine::MariaDb => format!(
                "[mysqld]\n\
                 port = {p}\n\
                 bind-address = 127.0.0.1\n\
                 datadir = \"{data}\"\n\
                 character-set-server = utf8mb4\n"
            ),
            DatabaseEngine::Postgres => format!(
                "# Instance: {instance}\n\
                 listen_addresses = '127.0.0.1'\n\
                 port = {p}\n\
                 data_directory = '{data}'\n"
            ),
            DatabaseEngine::Redis => format!(
                "# Instance: {instance}\n\
                 bind 127.0.0.1\n\
                 port {p}\n\
                 dir \"{data}\"\n\
                 appendonly yes\n"
            ),
            DatabaseEngine::Sqlite => return None,
        };
        Some(wrap_managed(&body))
    }

    fn connection_summary(&self, instance: &str, data_dir: &Path, port: Option<u16>) -> String {
        let p = port.or_else(|| self.engine.default_port());
        match self.engine {
            DatabaseEngine::Sqlite => format!(
                "sqlite:///{}",
                slash_path(&data_dir.join(format!("{instance}.sqlite3")))
            ),
            DatabaseEngine::MySql | DatabaseEngine::MariaDb => format!(
                "{}://user:[REDACTED]@127.0.0.1:{}/{}",
                self.engine.as_str(),
                p.unwrap_or(3306),
                instance
            ),
            DatabaseEngine::Postgres => format!(
                "postgres://user:[REDACTED]@127.0.0.1:{}/{}",
                p.unwrap_or(5432),
                instance
            ),
            DatabaseEngine::Redis => format!("redis://127.0.0.1:{}/0", p.unwrap_or(6379)),
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn wrap_managed(body: &str) -> String {
    let hash = sha256_hex(body.as_bytes());
    format!("{MANAGED_PREFIX}{hash}\n{body}")
}

pub fn is_unmodified_managed(content: &str) -> bool {
    let Some((first_line, body)) = content.split_once('\n') else {
        return false;
    };
    let Some(expected) = first_line.trim().strip_prefix(MANAGED_PREFIX) else {
        return false;
    };
    sha256_hex(body.as_bytes()).eq_ignore_ascii_case(expected.trim())
}

pub fn ensure_managed_config(
    path: Option<&Path>,
    rendered: Option<&str>,
) -> Result<ConfigWriteOutcome, MarshalError> {
    let (Some(path), Some(rendered)) = (path, rendered) else {
        return Ok(ConfigWriteOutcome {
            path: None,
            action: ConfigAction::NotApplicable,
            warning: None,
        });
    };
    if path.exists() {
        let existing = fs::read_to_string(path)
            .map_err(|e| MarshalError::io(path.display().to_string(), e))?;
        if !is_unmodified_managed(&existing) {
            return Ok(ConfigWriteOutcome {
                path: Some(path.to_path_buf()),
                action: ConfigAction::PreservedCustom,
                warning: Some(format!(
                    "preserved custom database config '{}' (modified or missing # MARSHAL-MANAGED marker)",
                    path.display()
                )),
            });
        }
        if existing == rendered {
            return Ok(ConfigWriteOutcome {
                path: Some(path.to_path_buf()),
                action: ConfigAction::Unchanged,
                warning: None,
            });
        }
        atomic_write(path, rendered)?;
        return Ok(ConfigWriteOutcome {
            path: Some(path.to_path_buf()),
            action: ConfigAction::Updated,
            warning: None,
        });
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| MarshalError::io(parent.display().to_string(), e))?;
    }
    atomic_write(path, rendered)?;
    Ok(ConfigWriteOutcome {
        path: Some(path.to_path_buf()),
        action: ConfigAction::Created,
        warning: None,
    })
}

pub fn check_port_available(
    ports: &dyn PortInspector,
    port: Option<u16>,
) -> Result<(), MarshalError> {
    if let Some(p) = port {
        let status = ports.check(p)?;
        if status.listening {
            return Err(MarshalError::PortConflict {
                port: p,
                owner_pid: status.owner_pid,
            });
        }
    }
    Ok(())
}

fn atomic_write(path: &Path, content: &str) -> Result<(), MarshalError> {
    let tmp = path.with_extension("conf.tmp");
    fs::write(&tmp, content.as_bytes())
        .map_err(|e| MarshalError::io(tmp.display().to_string(), e))?;
    fs::rename(&tmp, path).map_err(|e| MarshalError::io(path.display().to_string(), e))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn instance_name_rejects_traversal_and_bad_chars() {
        for bad in ["", "../evil", "a/b", "a\\b", "bad name", "semi;colon"] {
            let err = validate_instance_name(bad).unwrap_err();
            assert_eq!(err.code(), "E_INVALID_DB_INSTANCE");
        }
        assert_eq!(
            validate_instance_name("App_Main-01").unwrap(),
            "app_main-01"
        );
    }

    #[test]
    fn config_generation_and_custom_edit_preservation() {
        let root = std::env::temp_dir().join(format!("marshal-db-cfg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        for engine in [
            DatabaseEngine::MySql,
            DatabaseEngine::MariaDb,
            DatabaseEngine::Postgres,
            DatabaseEngine::Redis,
        ] {
            let adapter = StandardDatabaseAdapter::new(engine);
            let data_dir = root.join("data").join(engine.as_str());
            let cfg_path = root
                .join("etc")
                .join(engine.as_str())
                .join(engine.config_filename().unwrap());
            let rendered = adapter.render_config("main", &data_dir, None).unwrap();
            let first = ensure_managed_config(Some(&cfg_path), Some(&rendered)).unwrap();
            assert_eq!(first.action, ConfigAction::Created);

            // Manual edit must NEVER be overwritten
            let custom = "# User customized config\nport = 9999\n";
            fs::write(&cfg_path, custom).unwrap();
            let second = ensure_managed_config(Some(&cfg_path), Some(&rendered)).unwrap();
            assert_eq!(second.action, ConfigAction::PreservedCustom);
            assert!(second.warning.is_some());
            assert_eq!(fs::read_to_string(&cfg_path).unwrap(), custom);
        }

        let _ = fs::remove_dir_all(root);
    }
}

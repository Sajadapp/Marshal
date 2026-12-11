//! Database instance registry and lifecycle coordination.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use crate::mysql::MysqlSnapshotContext;
use marshal_core::{MarshalError, PathPolicy, PortInspector, SqliteDatabase};
use serde::{Deserialize, Serialize};

use crate::adapter::{
    check_port_available, ensure_managed_config, is_unmodified_managed, validate_instance_name,
    ConfigWriteOutcome, DatabaseAdapter, DatabaseEngine, DatabaseInstance, StandardDatabaseAdapter,
};
use crate::backup::{
    create_backup, list_backups_for_instance, restore_with_hook, BackupOutcome, BackupSummary,
    RestoreOutcome,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbInitOutcome {
    pub instance: DatabaseInstance,
    pub config: ConfigWriteOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseInstanceStatus {
    pub instance: DatabaseInstance,
    pub data_exists: bool,
    pub port_listening: bool,
    pub config_state: &'static str,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct InstanceRegistry {
    instances: BTreeMap<String, DatabaseInstance>,
}

pub struct DatabaseManager {
    root: PathBuf,
    sqlite: Option<Arc<dyn SqliteDatabase>>,
}

impl DatabaseManager {
    pub fn new(root: PathBuf) -> Self {
        Self { root, sqlite: None }
    }

    pub fn with_sqlite(mut self, backend: Arc<dyn SqliteDatabase>) -> Self {
        self.sqlite = Some(backend);
        self
    }

    fn registry_path(&self) -> PathBuf {
        self.root.join("data").join("db").join("instances.json")
    }

    fn load_registry(&self) -> Result<InstanceRegistry, MarshalError> {
        let path = self.registry_path();
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(InstanceRegistry::default())
            }
            Err(e) => return Err(MarshalError::io(path.display().to_string(), e)),
        };
        serde_json::from_slice(&bytes)
            .map_err(|e| MarshalError::Package(format!("corrupt db registry: {e}")))
    }

    fn save_registry(&self, reg: &InstanceRegistry) -> Result<(), MarshalError> {
        let path = self.registry_path();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| MarshalError::io(parent.display().to_string(), e))?;
        }
        let tmp = path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(reg)
            .map_err(|e| MarshalError::Package(format!("serialize db registry: {e}")))?;
        fs::write(&tmp, bytes).map_err(|e| MarshalError::io(tmp.display().to_string(), e))?;
        fs::rename(&tmp, &path).map_err(|e| MarshalError::io(path.display().to_string(), e))
    }

    pub fn init(
        &self,
        engine: DatabaseEngine,
        instance_raw: &str,
        port: Option<u16>,
        policy: &dyn PathPolicy,
        ports: &dyn PortInspector,
    ) -> Result<DbInitOutcome, MarshalError> {
        let instance = validate_instance_name(instance_raw)?;
        let effective_port = port.or_else(|| engine.default_port());
        check_port_available(ports, effective_port)?;

        let adapter = StandardDatabaseAdapter::new(engine);
        let data_dir = adapter.data_dir(&self.root, &instance, policy)?;
        fs::create_dir_all(&data_dir)
            .map_err(|e| MarshalError::io(data_dir.display().to_string(), e))?;

        if engine == DatabaseEngine::Sqlite {
            let db_file = data_dir.join(format!("{instance}.sqlite3"));
            if !db_file.exists() {
                self.sqlite
                    .as_deref()
                    .ok_or_else(|| {
                        MarshalError::InvalidInput(
                            "SQLite maintenance backend is not configured".into(),
                        )
                    })?
                    .initialize(&db_file)?;
            }
        }

        let config_path = adapter.config_path(&self.root, &instance, policy)?;
        let rendered = adapter.render_config(&instance, &data_dir, effective_port);
        let config = ensure_managed_config(config_path.as_deref(), rendered.as_deref())?;
        let summary = adapter.connection_summary(&instance, &data_dir, effective_port);

        let record = DatabaseInstance {
            engine,
            instance: instance.clone(),
            port: effective_port,
            data_dir,
            config_path,
            connection_summary: summary,
        };
        let mut reg = self.load_registry()?;
        reg.instances.insert(instance, record.clone());
        self.save_registry(&reg)?;
        Ok(DbInitOutcome {
            instance: record,
            config,
        })
    }

    pub fn list(&self) -> Result<Vec<DatabaseInstance>, MarshalError> {
        let reg = self.load_registry()?;
        Ok(reg.instances.into_values().collect())
    }

    pub fn status(
        &self,
        instance: Option<&str>,
        ports: &dyn PortInspector,
    ) -> Result<Vec<DatabaseInstanceStatus>, MarshalError> {
        let reg = self.load_registry()?;
        let filter = instance.map(validate_instance_name).transpose()?;
        let mut out = Vec::new();
        for inst in reg.instances.into_values() {
            if let Some(ref target) = filter {
                if &inst.instance != target {
                    continue;
                }
            }
            let port_listening = match inst.port {
                Some(p) => ports.check(p)?.listening,
                None => false,
            };
            let config_state = match &inst.config_path {
                None => "n/a",
                Some(path) => match fs::read_to_string(path) {
                    Ok(text) if is_unmodified_managed(&text) => "managed",
                    Ok(_) => "custom",
                    Err(_) => "missing",
                },
            };
            out.push(DatabaseInstanceStatus {
                data_exists: inst.data_dir.is_dir(),
                port_listening,
                config_state,
                instance: inst,
            });
        }
        if let Some(target) = filter {
            if out.is_empty() {
                return Err(MarshalError::DbNotFound(target));
            }
        }
        Ok(out)
    }

    fn find_instance(&self, instance_raw: &str) -> Result<DatabaseInstance, MarshalError> {
        let name = validate_instance_name(instance_raw)?;
        let reg = self.load_registry()?;
        reg.instances
            .get(&name)
            .cloned()
            .ok_or(MarshalError::DbNotFound(name))
    }

    pub fn backup(
        &self,
        instance: &str,
        keep: Option<usize>,
    ) -> Result<BackupOutcome, MarshalError> {
        let inst = self.find_instance(instance)?;
        create_backup(&self.root, &inst, keep, self.sqlite.as_deref(), None)
    }

    pub fn backup_with_mysql(
        &self,
        instance: &str,
        keep: Option<usize>,
        context: &MysqlSnapshotContext<'_>,
    ) -> Result<BackupOutcome, MarshalError> {
        let inst = self.find_instance(instance)?;
        create_backup(
            &self.root,
            &inst,
            keep,
            self.sqlite.as_deref(),
            Some(context),
        )
    }

    pub fn backups(&self, instance: Option<&str>) -> Result<Vec<BackupSummary>, MarshalError> {
        let reg = self.load_registry()?;
        let filter = instance.map(validate_instance_name).transpose()?;
        let mut all = Vec::new();
        for inst in reg.instances.into_values() {
            if let Some(ref target) = filter {
                if &inst.instance != target {
                    continue;
                }
            }
            all.extend(list_backups_for_instance(
                &self.root,
                inst.engine,
                &inst.instance,
            )?);
        }
        if let Some(target) = filter {
            if !self.load_registry()?.instances.contains_key(&target) {
                return Err(MarshalError::DbNotFound(target));
            }
        }
        all.sort_by(|a, b| b.manifest.id.cmp(&a.manifest.id));
        Ok(all)
    }

    pub fn restore(
        &self,
        instance: &str,
        backup_id: &str,
        confirm: bool,
        dry_run: bool,
    ) -> Result<RestoreOutcome, MarshalError> {
        let inst = self.find_instance(instance)?;
        restore_with_hook(
            &self.root,
            &inst,
            backup_id,
            confirm,
            dry_run,
            self.sqlite.as_deref(),
            None,
            &|_| Ok(()),
        )
    }

    pub fn restore_with_mysql(
        &self,
        instance: &str,
        backup_id: &str,
        confirm: bool,
        dry_run: bool,
        context: &MysqlSnapshotContext<'_>,
    ) -> Result<RestoreOutcome, MarshalError> {
        let inst = self.find_instance(instance)?;
        restore_with_hook(
            &self.root,
            &inst,
            backup_id,
            confirm,
            dry_run,
            self.sqlite.as_deref(),
            Some(context),
            &|_| Ok(()),
        )
    }
}

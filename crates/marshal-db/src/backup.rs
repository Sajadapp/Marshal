//! Backup creation, SHA-256 verification, retention pruning, and atomic restore.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::mysql::{
    canonical_dump, validate_dump, MysqlExecutor, MysqlMaintenanceLock, MysqlSnapshotContext,
    NativeMysql,
};
use marshal_core::{MarshalError, SqliteDatabase};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::adapter::{DatabaseEngine, DatabaseInstance};

static BACKUP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreStage {
    Verified,
    SnapshotTaken,
    Staged,
    Swapped,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupFormat {
    #[default]
    LegacyRaw,
    SqliteOnline,
    MysqlSql,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    #[serde(default)]
    pub format: BackupFormat,
    pub id: String,
    pub engine: DatabaseEngine,
    pub instance: String,
    pub created_unix: u64,
    pub source_path: PathBuf,
    pub payload_name: String,
    pub is_file: bool,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupSummary {
    pub manifest: BackupManifest,
    pub verified: bool,
    /// False for legacy raw copies: byte integrity alone does not establish consistency.
    #[serde(default)]
    pub consistency_verified: bool,
    pub verification_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupOutcome {
    pub manifest: BackupManifest,
    pub pruned: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreOutcome {
    pub backup_id: String,
    pub instance: String,
    pub dry_run: bool,
    pub restored_to: PathBuf,
    pub safety_snapshot_cleaned: bool,
}

struct MaintenanceLock {
    path: PathBuf,
    retain: bool,
}
impl MaintenanceLock {
    fn acquire(parent: &Path) -> Result<Self, MarshalError> {
        fs::create_dir_all(parent)
            .map_err(|e| MarshalError::io(parent.display().to_string(), e))?;
        let path = parent.join(".maintenance.lock");
        let mut file=std::fs::File::create_new(&path).map_err(|e|MarshalError::RecoveryRequired {resource:path.display().to_string(),detail:format!("database maintenance lock unavailable: {e}; inspect recovery records before removing a stale lock")})?;
        use std::io::Write;
        file.write_all(b"Database maintenance in progress. Review retained recovery records before clearing a stale lock.\n").map_err(|e|MarshalError::io(path.display().to_string(),e))?;
        file.sync_all()
            .map_err(|e| MarshalError::io(path.display().to_string(), e))?;
        Ok(Self {
            path,
            retain: false,
        })
    }
}
impl Drop for MaintenanceLock {
    fn drop(&mut self) {
        if !self.retain {
            let _ = fs::remove_file(&self.path);
        }
    }
}
fn state_record(
    recovery: &Path,
    state: &str,
    safety: Option<&(String, u64)>,
) -> Result<(), MarshalError> {
    use std::io::Write;
    let path = recovery.join("state.json");
    let json=serde_json::to_vec_pretty(&serde_json::json!({"state":state,"safety_sha256":safety.map(|s|&s.0),"safety_size_bytes":safety.map(|s|s.1)})).map_err(|e|MarshalError::RestoreFailed(e.to_string()))?;
    let mut file = std::fs::File::create(&path)
        .map_err(|e| MarshalError::io(path.display().to_string(), e))?;
    file.write_all(&json)
        .map_err(|e| MarshalError::io(path.display().to_string(), e))?;
    file.sync_all()
        .map_err(|e| MarshalError::io(path.display().to_string(), e))
}

fn next_backup_id() -> (String, u64) {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let seq = BACKUP_SEQ.fetch_add(1, Ordering::Relaxed) % 10_000;
    (format!("{}-{:04}", dur.as_millis(), seq), dur.as_secs())
}

fn backups_dir(root: &Path, engine: DatabaseEngine, instance: &str) -> PathBuf {
    root.join("backups")
        .join("db")
        .join(engine.as_str())
        .join(instance)
}

fn sqlite_db_file(instance: &DatabaseInstance) -> PathBuf {
    instance
        .data_dir
        .join(format!("{}.sqlite3", instance.instance))
}

fn hash_file(path: &Path) -> Result<(String, u64), MarshalError> {
    let bytes = fs::read(path).map_err(|e| MarshalError::io(path.display().to_string(), e))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok((hex::encode(hasher.finalize()), bytes.len() as u64))
}

fn collect_files(
    root: &Path,
    current: &Path,
    out: &mut BTreeMap<String, PathBuf>,
) -> Result<(), MarshalError> {
    if !current.exists() {
        return Ok(());
    }
    for entry in
        fs::read_dir(current).map_err(|e| MarshalError::io(current.display().to_string(), e))?
    {
        let entry = entry.map_err(|e| MarshalError::io(current.display().to_string(), e))?;
        let path = entry.path();
        if path.is_dir() {
            collect_files(root, &path, out)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| MarshalError::Package(format!("strip_prefix: {e}")))?
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel, path);
        }
    }
    Ok(())
}

fn hash_directory(dir: &Path) -> Result<(String, u64), MarshalError> {
    let mut files = BTreeMap::new();
    collect_files(dir, dir, &mut files)?;
    let mut hasher = Sha256::new();
    let mut total_bytes = 0u64;
    for (rel, path) in files {
        hasher.update(rel.as_bytes());
        hasher.update([0u8]);
        let bytes = fs::read(&path).map_err(|e| MarshalError::io(path.display().to_string(), e))?;
        total_bytes += bytes.len() as u64;
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(&bytes);
    }
    Ok((hex::encode(hasher.finalize()), total_bytes))
}

pub fn create_backup(
    root: &Path,
    inst: &DatabaseInstance,
    keep: Option<usize>,
    sqlite: Option<&dyn SqliteDatabase>,
    mysql: Option<&MysqlSnapshotContext<'_>>,
) -> Result<BackupOutcome, MarshalError> {
    if keep == Some(0) {
        return Err(MarshalError::InvalidInput(
            "backup retention must keep at least one backup".into(),
        ));
    }
    let format = match inst.engine {
        DatabaseEngine::Sqlite if sqlite.is_some() => BackupFormat::SqliteOnline,
        DatabaseEngine::MySql | DatabaseEngine::MariaDb if mysql.is_some() => BackupFormat::MysqlSql,
        _ => return Err(MarshalError::Database { operation:"consistent backup".into(), resource:inst.instance.clone(), detail:format!("no configured consistent {} backend; raw live directory copying is disabled. Configure native dump tools or use an engine-native backup; no service was stopped",inst.engine.as_str()) }),
    };
    if let Some(context) = mysql.filter(|_| format == BackupFormat::MysqlSql) {
        NativeMysql.preflight(context, false)?;
    }
    let _maintenance = MaintenanceLock::acquire(&backups_dir(root, inst.engine, &inst.instance))?;
    let _database_lock = mysql
        .map(|context| MysqlMaintenanceLock::acquire(root, context))
        .transpose()?;
    let (id, created_unix) = next_backup_id();
    let parent = backups_dir(root, inst.engine, &inst.instance);
    fs::create_dir_all(&parent).map_err(|e| MarshalError::io(parent.display().to_string(), e))?;
    let staging = parent.join(format!(".pending-{id}"));
    fs::create_dir(&staging).map_err(|e| MarshalError::io(staging.display().to_string(), e))?;
    let result = (|| {
        let (source_path, payload_name) = match format {
            BackupFormat::SqliteOnline => {
                let source = sqlite_db_file(inst);
                let name = format!("{}.sqlite3", inst.instance);
                sqlite
                    .ok_or_else(|| MarshalError::InvalidInput("SQLite backend missing".into()))?
                    .backup(&source, &staging.join(&name))?;
                (source, name)
            }
            BackupFormat::MysqlSql => {
                let context = mysql
                    .ok_or_else(|| MarshalError::InvalidInput("MySQL backend missing".into()))?;
                if context.db_name != inst.instance {
                    return Err(MarshalError::InvalidInput(
                        "backup database identity differs from instance".into(),
                    ));
                }
                NativeMysql.verify_server_datadir(
                    context,
                    &inst.data_dir,
                    &staging.join("server-check.txt"),
                )?;
                NativeMysql.dump(context, &staging.join("database.sql"))?;
                (inst.data_dir.clone(), "database.sql".into())
            }
            BackupFormat::LegacyRaw => {
                return Err(MarshalError::InvalidInput(
                    "raw backup creation disabled".into(),
                ))
            }
        };
        let (sha256, size_bytes) = hash_file(&staging.join(&payload_name))?;
        let manifest = BackupManifest {
            format,
            id: id.clone(),
            engine: inst.engine,
            instance: inst.instance.clone(),
            created_unix,
            source_path,
            payload_name,
            is_file: true,
            size_bytes,
            sha256,
        };
        let path = staging.join("manifest.json");
        let bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| MarshalError::BackupCorrupt(e.to_string()))?;
        fs::write(&path, bytes).map_err(|e| MarshalError::io(path.display().to_string(), e))?;
        std::fs::File::options()
            .write(true)
            .open(&path)
            .and_then(|f| f.sync_all())
            .map_err(|e| MarshalError::io(path.display().to_string(), e))?;
        verify_backup_dir(&staging)?;
        fs::rename(&staging, parent.join(&id))
            .map_err(|e| MarshalError::io(staging.display().to_string(), e))?;
        Ok(manifest)
    })();
    match result {
        Ok(manifest) => {
            let pruned = match keep {
                Some(n) => prune_backups_locked(root, inst.engine, &inst.instance, n)?,
                None => Vec::new(),
            };
            Ok(BackupOutcome { manifest, pruned })
        }
        Err(error) => {
            if let Err(cleanup) = fs::remove_dir_all(&staging) {
                return Err(MarshalError::RecoveryRequired {
                    resource: staging.display().to_string(),
                    detail: format!(
                        "backup failed: {error}; incomplete staging cleanup failed: {cleanup}"
                    ),
                });
            }
            Err(error)
        }
    }
}

pub fn verify_backup_dir(backup_dir: &Path) -> Result<BackupManifest, MarshalError> {
    let manifest_path = backup_dir.join("manifest.json");
    let bytes = fs::read(&manifest_path).map_err(|_| {
        MarshalError::BackupCorrupt(format!("missing '{}'", manifest_path.display()))
    })?;
    let manifest: BackupManifest = serde_json::from_slice(&bytes)
        .map_err(|e| MarshalError::BackupCorrupt(format!("invalid manifest: {e}")))?;
    crate::adapter::validate_instance_name(&manifest.instance)?;
    if manifest.payload_name.is_empty()
        || manifest.payload_name.contains(['/', '\\', ':'])
        || matches!(manifest.payload_name.as_str(), "." | "..")
    {
        return Err(MarshalError::BackupCorrupt(
            "invalid payload filename".into(),
        ));
    }
    if std::fs::symlink_metadata(backup_dir.join(&manifest.payload_name))
        .map_err(|e| MarshalError::BackupCorrupt(e.to_string()))?
        .file_type()
        .is_symlink()
    {
        return Err(MarshalError::BackupCorrupt(
            "linked backup payload rejected".into(),
        ));
    }
    let payload_path = backup_dir.join(&manifest.payload_name);
    let (actual_sha, actual_size) = if manifest.is_file {
        if !payload_path.is_file() {
            return Err(MarshalError::BackupCorrupt(format!(
                "missing backup payload '{}'",
                payload_path.display()
            )));
        }
        hash_file(&payload_path)?
    } else {
        if !payload_path.is_dir() {
            return Err(MarshalError::BackupCorrupt(format!(
                "missing backup directory '{}'",
                payload_path.display()
            )));
        }
        hash_directory(&payload_path)?
    };
    if actual_size != manifest.size_bytes || !actual_sha.eq_ignore_ascii_case(&manifest.sha256) {
        return Err(MarshalError::BackupCorrupt(format!(
            "checksum mismatch for backup '{}': expected {}, got {}",
            manifest.id, manifest.sha256, actual_sha
        )));
    }
    Ok(manifest)
}

pub fn list_backups_for_instance(
    root: &Path,
    engine: DatabaseEngine,
    instance: &str,
) -> Result<Vec<BackupSummary>, MarshalError> {
    let dir = backups_dir(root, engine, instance);
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut results = Vec::new();
    for entry in fs::read_dir(&dir).map_err(|e| MarshalError::io(dir.display().to_string(), e))? {
        let entry = entry.map_err(|e| MarshalError::io(dir.display().to_string(), e))?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let manifest_path = path.join("manifest.json");
        let Ok(bytes) = fs::read(&manifest_path) else {
            continue;
        };
        let Ok(manifest) = serde_json::from_slice::<BackupManifest>(&bytes) else {
            continue;
        };
        match verify_backup_dir(&path) {
            Ok(_) => results.push(BackupSummary {
                consistency_verified: manifest.format != BackupFormat::LegacyRaw,
                manifest,
                verified: true,
                verification_error: None,
            }),
            Err(error) => results.push(BackupSummary {
                consistency_verified: false,
                manifest,
                verified: false,
                verification_error: Some(error.to_string()),
            }),
        }
    }
    results.sort_by(|a, b| b.manifest.id.cmp(&a.manifest.id));
    Ok(results)
}

pub fn prune_backups(
    root: &Path,
    engine: DatabaseEngine,
    instance: &str,
    keep: usize,
) -> Result<Vec<String>, MarshalError> {
    crate::adapter::validate_instance_name(instance)?;
    if keep == 0 {
        return Err(MarshalError::InvalidInput(
            "backup retention must keep at least one backup".into(),
        ));
    }
    let _maintenance = MaintenanceLock::acquire(&backups_dir(root, engine, instance))?;
    prune_backups_locked(root, engine, instance, keep)
}

// Caller holds the instance maintenance lock through publication and retention.
fn prune_backups_locked(
    root: &Path,
    engine: DatabaseEngine,
    instance: &str,
    keep: usize,
) -> Result<Vec<String>, MarshalError> {
    let dir = backups_dir(root, engine, instance);
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut ids = Vec::new();
    for entry in fs::read_dir(&dir).map_err(|e| MarshalError::io(dir.display().to_string(), e))? {
        let entry = entry.map_err(|e| MarshalError::io(dir.display().to_string(), e))?;
        let id = entry.file_name().to_string_lossy().to_string();
        if entry.path().is_dir() && !id.starts_with('.') {
            // Preserve incomplete, corrupt, foreign, or manually retained material.
            if let Ok(manifest) = verify_backup_dir(&entry.path()) {
                if manifest.id == id && manifest.engine == engine && manifest.instance == instance {
                    ids.push(id);
                }
            }
        }
    }
    ids.sort_by(|a, b| b.cmp(a));
    let mut pruned = Vec::new();
    for old_id in ids.into_iter().skip(keep) {
        let target = dir.join(&old_id);
        fs::remove_dir_all(&target)
            .map_err(|e| MarshalError::io(target.display().to_string(), e))?;
        pruned.push(old_id);
    }
    Ok(pruned)
}

// Keep the explicit confirmation/dry-run and fault hook at this maintenance boundary.
#[allow(clippy::too_many_arguments)]
pub fn restore_with_hook<F>(
    root: &Path,
    inst: &DatabaseInstance,
    backup_id: &str,
    confirm: bool,
    dry_run: bool,
    sqlite: Option<&dyn SqliteDatabase>,
    mysql: Option<&MysqlSnapshotContext<'_>>,
    hook: &F,
) -> Result<RestoreOutcome, MarshalError>
where
    F: Fn(RestoreStage) -> Result<(), MarshalError>,
{
    if backup_id.is_empty()
        || !backup_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(MarshalError::InvalidInput("invalid backup id".into()));
    }
    crate::adapter::validate_instance_name(&inst.instance)?;
    // Exclude publication/pruning before reading artifacts and until recovery completes.
    let mut maintenance = if confirm && !dry_run {
        Some(MaintenanceLock::acquire(&backups_dir(
            root,
            inst.engine,
            &inst.instance,
        ))?)
    } else {
        None
    };
    let backup_dir = backups_dir(root, inst.engine, &inst.instance).join(backup_id);
    let manifest = verify_backup_dir(&backup_dir)?;
    if manifest.id != backup_id
        || manifest.engine != inst.engine
        || manifest.instance != inst.instance
    {
        return Err(MarshalError::BackupCorrupt(
            "backup/instance identity mismatch".into(),
        ));
    }
    let payload = backup_dir.join(&manifest.payload_name);
    let live = sqlite_db_file(inst);
    let sql=match (inst.engine,manifest.format,manifest.is_file) {
        (DatabaseEngine::Sqlite,BackupFormat::SqliteOnline | BackupFormat::LegacyRaw,true)=>{
            sqlite.ok_or_else(||MarshalError::InvalidInput("SQLite backend not configured".into()))?.verify(&payload)?; None
        }
        (DatabaseEngine::MySql | DatabaseEngine::MariaDb,BackupFormat::MysqlSql,true)=>{
            let context=mysql.ok_or_else(||MarshalError::InvalidInput("MySQL native clients not configured".into()))?;
            if context.db_name!=inst.instance || context.mysql_exe.is_none() || context.mysqldump_exe.is_none() {return Err(MarshalError::InvalidInput("matching MySQL dump/import clients required".into()));}
            let bytes=fs::read(&payload).map_err(|e|MarshalError::io(payload.display().to_string(),e))?;
            validate_dump(&bytes,context.db_name)?;Some(bytes)
        }
        _=>return Err(MarshalError::RestoreFailed("legacy raw server backup is inspectable but automatic restore is disabled; restore offline with engine-native tools after verifying consistency".into())),
    };
    hook(RestoreStage::Verified)?;
    if let Some(context) = mysql.filter(|_| sql.is_some()) {
        NativeMysql.preflight(context, true)?;
    }
    let restored_to = if sql.is_some() {
        inst.data_dir.clone()
    } else {
        live.clone()
    };
    if dry_run {
        return Ok(RestoreOutcome {
            backup_id: manifest.id,
            instance: inst.instance.clone(),
            dry_run: true,
            restored_to,
            safety_snapshot_cleaned: true,
        });
    }
    if !confirm {
        return Err(MarshalError::ElevationConfirmationRequired(
            "database restore requires --confirm; pause application writers first".into(),
        ));
    }
    // Unique, never-reused recovery directory. Crashed/failed transactions are never auto-deleted.
    let (unique, _) = next_backup_id();
    let recovery = root
        .join("backups/db-recovery")
        .join(format!("{}-{unique}", inst.instance));
    fs::create_dir_all(&recovery)
        .map_err(|e| MarshalError::io(recovery.display().to_string(), e))?;
    let mut database_lock = mysql
        .filter(|_| sql.is_some())
        .map(|context| MysqlMaintenanceLock::acquire(root, context))
        .transpose()?;
    let safety = recovery.join(if sql.is_some() {
        "database-before.sql"
    } else {
        "database-before.sqlite3"
    });
    let had_live = if sql.is_some() { true } else { live.exists() };
    let mut dirty = false;
    let mut safety_digest = None;
    let result = (|| {
        if let Some(context) = mysql.filter(|_| sql.is_some()) {
            NativeMysql.verify_server_datadir(
                context,
                &inst.data_dir,
                &recovery.join("server-check.txt"),
            )?;
            NativeMysql.dump(context, &safety)?;
        } else if had_live {
            sqlite
                .ok_or_else(|| MarshalError::InvalidInput("SQLite backend missing".into()))?
                .backup(&live, &safety)?;
        }
        if had_live {
            safety_digest = Some(hash_file(&safety)?);
        }
        hook(RestoreStage::SnapshotTaken)?;
        hook(RestoreStage::Staged)?;
        state_record(&recovery, "mutation-started", safety_digest.as_ref())?;
        dirty = true;
        if let (Some(context), Some(bytes)) = (mysql, sql.as_ref()) {
            NativeMysql.import(context, bytes)?;
            let check = recovery.join("verify-import.sql");
            NativeMysql.dump(context, &check)?;
            if canonical_dump(bytes)
                != canonical_dump(
                    &fs::read(&check)
                        .map_err(|e| MarshalError::io(check.display().to_string(), e))?,
                )
            {
                return Err(MarshalError::RestoreFailed(
                    "SQL restore verification differs".into(),
                ));
            }
        } else {
            let backend = sqlite
                .ok_or_else(|| MarshalError::InvalidInput("SQLite backend missing".into()))?;
            backend.restore(&payload, &live)?;
            let check = recovery.join("verify-restored.sqlite3");
            backend.backup(&live, &check)?;
            if sqlite_content_hash(&payload)? != sqlite_content_hash(&check)? {
                return Err(MarshalError::RestoreFailed(
                    "SQLite restore verification differs".into(),
                ));
            }
        }
        hook(RestoreStage::Swapped)?;
        Ok(())
    })();
    if let Err(error) = result {
        let recovery_result: Result<(), MarshalError> = (|| {
            if dirty {
                if had_live && safety_digest.as_ref() != Some(&hash_file(&safety)?) {
                    return Err(MarshalError::BackupCorrupt(
                        "recovery artifact digest mismatch".into(),
                    ));
                }
                if let Some(context) = mysql.filter(|_| sql.is_some()) {
                    let bytes = fs::read(&safety)
                        .map_err(|e| MarshalError::io(safety.display().to_string(), e))?;
                    NativeMysql.import(context, &bytes)?;
                    let check = recovery.join("verify-recovery.sql");
                    NativeMysql.dump(context, &check)?;
                    if canonical_dump(&bytes)
                        != canonical_dump(
                            &fs::read(&check)
                                .map_err(|e| MarshalError::io(check.display().to_string(), e))?,
                        )
                    {
                        return Err(MarshalError::RestoreFailed(
                            "SQL recovery verification differs".into(),
                        ));
                    }
                } else if had_live {
                    let backend = sqlite.ok_or_else(|| {
                        MarshalError::InvalidInput("SQLite backend missing".into())
                    })?;
                    backend.restore(&safety, &live)?;
                    backend.verify(&live)?;
                    let check = recovery.join("verify-recovery.sqlite3");
                    backend.backup(&live, &check)?;
                    if sqlite_content_hash(&safety)? != sqlite_content_hash(&check)? {
                        return Err(MarshalError::RestoreFailed(
                            "SQLite recovery verification differs".into(),
                        ));
                    }
                } else {
                    return Err(MarshalError::RestoreFailed("restore target did not previously exist; retain the new database for manual recovery".into()));
                }
            }
            Ok(())
        })();
        if let Err(recovery_error) = recovery_result {
            if let Some(maintenance) = maintenance.as_mut() {
                maintenance.retain = true;
            }
            if let Some(database_lock) = database_lock.as_mut() {
                database_lock.retain();
            }
            return Err(MarshalError::RecoveryRequired {resource:recovery.display().to_string(),detail:format!("restore failed: {error}; recovery not verified: {recovery_error}; retain safety data and restore lock")});
        }
        if let Err(record_error) =
            state_record(&recovery, "recovery-verified", safety_digest.as_ref())
        {
            if let Some(maintenance) = maintenance.as_mut() {
                maintenance.retain = true;
            }
            if let Some(database_lock) = database_lock.as_mut() {
                database_lock.retain();
            }
            return Err(MarshalError::RecoveryRequired {resource:recovery.display().to_string(),detail:format!("recovery verified after {error}, but recording its result failed: {record_error}; retain recovery material")});
        }
        return Err(MarshalError::RestoreFailed(format!(
            "restore failed: {error}; recovery verified; retained safety data at '{}'",
            recovery.display()
        )));
    }
    if let Err(error) = state_record(&recovery, "committed", safety_digest.as_ref()) {
        if let Some(maintenance) = maintenance.as_mut() {
            maintenance.retain = true;
        }
        if let Some(database_lock) = database_lock.as_mut() {
            database_lock.retain();
        }
        return Err(MarshalError::RecoveryRequired {resource:recovery.display().to_string(),detail:format!("restore applied and verified but commit recording failed: {error}; retain all recovery material and do not repeat restore")});
    }
    if let Err(error) = fs::remove_dir_all(&recovery) {
        if let Some(maintenance) = maintenance.as_mut() {
            maintenance.retain = true;
        }
        if let Some(database_lock) = database_lock.as_mut() {
            database_lock.retain();
        }
        return Err(MarshalError::RecoveryRequired {
            resource: recovery.display().to_string(),
            detail: format!("restore committed; cleanup failed: {error}; do not repeat restore"),
        });
    }
    Ok(RestoreOutcome {
        backup_id: manifest.id,
        instance: inst.instance.clone(),
        dry_run: false,
        restored_to,
        safety_snapshot_cleaned: true,
    })
}

// SQLite rewrites change counters/version fields during a backup; compare all other pages.
fn sqlite_content_hash(path: &Path) -> Result<String, MarshalError> {
    let mut bytes = fs::read(path).map_err(|e| MarshalError::io(path.display().to_string(), e))?;
    if bytes.len() < 100 {
        return Err(MarshalError::BackupCorrupt(
            "truncated SQLite database".into(),
        ));
    }
    bytes[24..28].fill(0);
    bytes[92..100].fill(0);
    Ok(hex::encode(Sha256::digest(bytes)))
}

#[cfg(test)]
#[path = "backup_tests.rs"]
mod tests;

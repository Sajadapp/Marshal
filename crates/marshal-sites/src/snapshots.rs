//! Integrity-checked project snapshots with recoverable file/database restore.
use crate::project::validate_project_name;
use marshal_core::MarshalError;
pub use marshal_db::mysql::MysqlSnapshotContext;
use marshal_db::mysql::{
    canonical_dump, validate_database_name, validate_dump, MysqlExecutor, MysqlMaintenanceLock,
    NativeMysql,
};
use marshal_packages::zip_format as zip;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
#[path = "snapshot_policy.rs"]
mod policy;
use policy::{Budget, Limits};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

fn legacy_version() -> u32 {
    1
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotManifest {
    #[serde(default = "legacy_version")]
    pub manifest_version: u32,
    pub id: String,
    pub project: String,
    pub created_at: u64,
    pub label: String,
    pub files_sha256: String,
    pub files_size_bytes: u64,
    pub has_database: bool,
    pub database_name: Option<String>,
    #[serde(default)]
    pub database_sha256: Option<String>,
    #[serde(default)]
    pub database_size_bytes: Option<u64>,
}

static SEQUENCE: AtomicU64 = AtomicU64::new(0);
fn unique() -> String {
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!(
        "{}-{time}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}
fn validate_snapshot_id(id: &str) -> Result<(), MarshalError> {
    if id.is_empty()
        || id.len() > 80
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(MarshalError::InvalidInput(
            "invalid snapshot id; use a listed snapshot id".into(),
        ));
    }
    Ok(())
}
fn snapshot_project_dir(root: &Path, project: &str) -> PathBuf {
    root.join("backups/snapshots").join(project)
}
fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn io(path: &Path, error: std::io::Error) -> MarshalError {
    MarshalError::io(path.display().to_string(), error)
}
fn fail(message: impl Into<String>) -> MarshalError {
    MarshalError::RestoreFailed(message.into())
}
fn reject_link(path: &Path) -> Result<(), MarshalError> {
    if fs::symlink_metadata(path)
        .map_err(|e| io(path, e))?
        .file_type()
        .is_symlink()
    {
        return Err(MarshalError::ZipSlip(format!(
            "link rejected at '{}'; use an ordinary directory/file",
            path.display()
        )));
    }
    Ok(())
}
fn write_synced(path: &Path, bytes: &[u8]) -> Result<(), MarshalError> {
    let mut file = File::create(path).map_err(|e| io(path, e))?;
    file.write_all(bytes).map_err(|e| io(path, e))?;
    file.sync_all().map_err(|e| io(path, e))
}
struct OperationLock {
    path: PathBuf,
    retain: bool,
}
impl OperationLock {
    fn acquire(root: &Path, project: &str) -> Result<Self, MarshalError> {
        let dir = snapshot_project_dir(root, project);
        fs::create_dir_all(&dir).map_err(|e| io(&dir, e))?;
        let path = dir.join(".operation.lock");
        let mut file = File::create_new(&path).map_err(|e| MarshalError::RecoveryRequired {
            resource: path.display().to_string(), detail: format!("cannot acquire project snapshot lock: {e}; inspect any retained recovery record before removing a stale lock")
        })?;
        file.write_all(
            b"Snapshot operation in progress. Do not remove without checking recovery records.\n",
        )
        .map_err(|e| io(&path, e))?;
        file.sync_all().map_err(|e| io(&path, e))?;
        Ok(Self {
            path,
            retain: false,
        })
    }
}
impl Drop for OperationLock {
    fn drop(&mut self) {
        if !self.retain {
            let _ = fs::remove_file(&self.path);
        }
    }
}
fn safe_extract_target(base: &Path, name: &str) -> Result<PathBuf, MarshalError> {
    Ok(base.join(policy::relative(name)?))
}
fn add_dir_to_zip(
    writer: &mut zip::ZipWriter<File>,
    root: &Path,
    current: &Path,
    budget: &mut Budget,
) -> Result<(), MarshalError> {
    reject_link(current)?;
    let mut entries = fs::read_dir(current)
        .map_err(|e| io(current, e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| io(current, e))?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        reject_link(&path)?;
        let kind = entry.file_type().map_err(|e| io(&path, e))?;
        let rel = path
            .strip_prefix(root)
            .map_err(|e| fail(e.to_string()))?
            .to_string_lossy()
            .replace('\\', "/");
        budget.entry(&rel, kind.is_dir())?;
        if kind.is_dir() {
            writer
                .add_directory(&format!("{rel}/"))
                .map_err(|e| fail(format!("archive directory: {e}")))?;
            add_dir_to_zip(writer, root, &path, budget)?;
        } else if kind.is_file() {
            let mut file = File::open(&path).map_err(|e| io(&path, e))?;
            writer
                .write_file(&rel, |mut output| {
                    policy::copy(&mut file, &mut output, budget)
                        .map(|_| ())
                        .map_err(std::io::Error::other)
                })
                .map_err(|e| fail(format!("archive file '{rel}': {e}")))?;
        } else {
            return Err(fail(format!(
                "unsupported project entry '{}'",
                path.display()
            )));
        }
    }
    Ok(())
}

fn preflight_tree(root: &Path, current: &Path, budget: &mut Budget) -> Result<(), MarshalError> {
    reject_link(current)?;
    for entry in fs::read_dir(current).map_err(|e| io(current, e))? {
        let path = entry.map_err(|e| io(current, e))?.path();
        reject_link(&path)?;
        let metadata = fs::metadata(&path).map_err(|e| io(&path, e))?;
        let relative = path
            .strip_prefix(root)
            .map_err(|e| fail(e.to_string()))?
            .to_str()
            .ok_or_else(|| fail("non-Unicode snapshot path"))?
            .replace('\\', "/");
        budget.entry(&relative, metadata.is_dir())?;
        if metadata.is_dir() {
            preflight_tree(root, &path, budget)?;
        } else if metadata.is_file() {
            budget.bytes(metadata.len())?;
        } else {
            return Err(fail("unsupported snapshot entry"));
        }
    }
    Ok(())
}

pub fn snapshot_create(
    root: &Path,
    doc_root: &Path,
    project: &str,
    label: Option<&str>,
    mysql: Option<MysqlSnapshotContext<'_>>,
) -> Result<SnapshotManifest, MarshalError> {
    snapshot_create_with_executor(root, doc_root, project, label, mysql, &NativeMysql)
}
fn snapshot_create_with_executor(
    root: &Path,
    doc_root: &Path,
    project: &str,
    label: Option<&str>,
    mysql: Option<MysqlSnapshotContext<'_>>,
    executor: &dyn MysqlExecutor,
) -> Result<SnapshotManifest, MarshalError> {
    snapshot_create_limited(
        root,
        doc_root,
        project,
        label,
        mysql,
        executor,
        Limits::default(),
    )
}
#[allow(clippy::too_many_arguments)]
fn snapshot_create_limited(
    root: &Path,
    doc_root: &Path,
    project: &str,
    label: Option<&str>,
    mysql: Option<MysqlSnapshotContext<'_>>,
    executor: &dyn MysqlExecutor,
    limits: Limits,
) -> Result<SnapshotManifest, MarshalError> {
    let project = validate_project_name(project)?;
    let source = doc_root.join(&project);
    reject_link(&source)?;
    preflight_tree(&source, &source, &mut Budget::new(limits))?;
    if let Some(context) = mysql.as_ref() {
        executor.preflight(context, false)?;
    }
    let _lock = OperationLock::acquire(root, &project)?;
    let _database_lock = mysql
        .as_ref()
        .map(|context| MysqlMaintenanceLock::acquire(root, context))
        .transpose()?;
    let parent = snapshot_project_dir(root, &project);
    let id = format!("snap-{}", unique());
    let staging = parent.join(format!(".pending-{id}"));
    fs::create_dir(&staging).map_err(|e| io(&staging, e))?;
    let result = (|| {
        let zip_path = staging.join("files.zip");
        let mut writer =
            zip::ZipWriter::new(File::create_new(&zip_path).map_err(|e| io(&zip_path, e))?);
        add_dir_to_zip(&mut writer, &source, &source, &mut Budget::new(limits))?;
        writer
            .finish()
            .map_err(|e| fail(format!("finish archive: {e}")))?
            .sync_all()
            .map_err(|e| io(&zip_path, e))?;
        let bytes = fs::read(&zip_path).map_err(|e| io(&zip_path, e))?;
        validate_archive(&bytes, limits)?;
        let (database_name, database_sha256, database_size_bytes) = if let Some(context) = mysql {
            let sql_path = staging.join("database.sql");
            executor.dump(&context, &sql_path)?;
            let sql = fs::read(&sql_path).map_err(|e| io(&sql_path, e))?;
            validate_dump(&sql, context.db_name)?;
            (
                Some(context.db_name.to_owned()),
                Some(sha256_hex(&sql)),
                Some(sql.len() as u64),
            )
        } else {
            (None, None, None)
        };
        let manifest = SnapshotManifest {
            manifest_version: 2,
            id: id.clone(),
            project: project.clone(),
            created_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            label: label.unwrap_or("").trim().into(),
            files_sha256: sha256_hex(&bytes),
            files_size_bytes: bytes.len() as u64,
            has_database: database_name.is_some(),
            database_name,
            database_sha256,
            database_size_bytes,
        };
        let json = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| fail(format!("serialize manifest: {e}")))?;
        write_synced(&staging.join("manifest.json"), &json)?;
        fs::rename(&staging, parent.join(&id)).map_err(|e| io(&staging, e))?;
        Ok(manifest)
    })();
    if result.is_err() {
        if let Err(error) = fs::remove_dir_all(&staging) {
            return Err(MarshalError::RecoveryRequired { resource: staging.display().to_string(), detail: format!("snapshot creation failed and staging cleanup failed: {error}; incomplete snapshot was not published") });
        }
    }
    result
}

pub fn snapshot_list(root: &Path, project: &str) -> Result<Vec<SnapshotManifest>, MarshalError> {
    let project = validate_project_name(project)?;
    let dir = snapshot_project_dir(root, &project);
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    for entry in fs::read_dir(&dir).map_err(|e| io(&dir, e))? {
        let entry = entry.map_err(|e| io(&dir, e))?;
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        let path = entry.path().join("manifest.json");
        if let Ok(bytes) = fs::read(&path) {
            if let Ok(manifest) = serde_json::from_slice::<SnapshotManifest>(&bytes) {
                items.push(manifest);
            }
        }
    }
    items.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| b.id.cmp(&a.id))
    });
    Ok(items)
}
fn artifact(path: &Path, digest: &str, size: u64) -> Result<Vec<u8>, MarshalError> {
    reject_link(path)?;
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(fail(
            "invalid artifact digest; restore rejected before mutation",
        ));
    }
    let bytes = fs::read(path).map_err(|e| io(path, e))?;
    let actual = sha256_hex(&bytes);
    if !actual.eq_ignore_ascii_case(digest) {
        return Err(MarshalError::ChecksumMismatch {
            resource: path.display().to_string(),
            expected: digest.into(),
            actual,
        });
    }
    if bytes.len() as u64 != size {
        return Err(fail(format!(
            "artifact length mismatch at '{}'",
            path.display()
        )));
    }
    Ok(bytes)
}
fn validate_archive(bytes: &[u8], limits: Limits) -> Result<(), MarshalError> {
    let zip = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| fail(format!("invalid files archive: {e}")))?;
    if zip.len() as u64 > limits.entries {
        return Err(fail("snapshot contains too many entries"));
    }
    let mut budget = Budget::new(limits);
    for i in 0..zip.len() {
        let mut entry = zip
            .by_index(i)
            .map_err(|e| fail(format!("archive entry: {e}")))?;
        let kind = entry.unix_mode().unwrap_or(0) & 0o170_000;
        if !matches!(kind, 0 | 0o100_000 | 0o040_000) {
            return Err(fail("snapshot contains a link/special entry"));
        }
        budget.entry(entry.name(), entry.is_dir())?;
        if !entry.is_dir() {
            let declared = entry.size();
            let copied = policy::copy(&mut entry, &mut std::io::sink(), &mut budget)?;
            if declared != copied {
                return Err(fail("snapshot entry length differs"));
            }
        }
    }
    Ok(())
}
fn extract(bytes: &[u8], destination: &Path) -> Result<(), MarshalError> {
    validate_archive(bytes, Limits::default())?;
    let zip = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| fail(format!("invalid files archive: {e}")))?;
    let mut budget = Budget::new(Limits::default());
    for i in 0..zip.len() {
        let mut entry = zip
            .by_index(i)
            .map_err(|e| fail(format!("archive entry: {e}")))?;
        budget.entry(entry.name(), entry.is_dir())?;
        let target = safe_extract_target(destination, entry.name())?;
        if entry.is_dir() {
            fs::create_dir_all(&target).map_err(|e| io(&target, e))?;
        } else {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|e| io(parent, e))?;
            }
            let mut file = File::create_new(&target).map_err(|e| io(&target, e))?;
            let declared = entry.size();
            let copied = policy::copy(&mut entry, &mut file, &mut budget)?;
            if copied != declared {
                return Err(fail("snapshot entry length differs"));
            }
            file.sync_all().map_err(|e| io(&target, e))?;
        }
    }
    Ok(())
}
fn tree_digest(root: &Path) -> Result<String, MarshalError> {
    fn walk(root: &Path, path: &Path, hash: &mut Sha256) -> Result<(), MarshalError> {
        reject_link(path)?;
        let mut entries = fs::read_dir(path)
            .map_err(|e| io(path, e))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| io(path, e))?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            reject_link(&path)?;
            let rel = path
                .strip_prefix(root)
                .map_err(|e| fail(e.to_string()))?
                .to_string_lossy()
                .replace('\\', "/");
            hash.update((rel.len() as u64).to_le_bytes());
            hash.update(rel.as_bytes());
            if path.is_dir() {
                hash.update([0]);
                walk(root, &path, hash)?;
            } else {
                let bytes = fs::read(&path).map_err(|e| io(&path, e))?;
                hash.update([1]);
                hash.update((bytes.len() as u64).to_le_bytes());
                hash.update(bytes);
            }
        }
        Ok(())
    }
    let mut hash = Sha256::new();
    walk(root, root, &mut hash)?;
    Ok(hex::encode(hash.finalize()))
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RestoreStage {
    Verified,
    Staged,
    SafetySaved,
    DatabaseImported,
    FilesSwapped,
    RecoverDatabase,
    RecoverFiles,
}
fn record(
    work: &Path,
    project: &str,
    snapshot: &str,
    state: &str,
    safety_hash: Option<&str>,
) -> Result<(), MarshalError> {
    let bytes = serde_json::to_vec_pretty(&serde_json::json!({"project":project,"snapshot":snapshot,"state":state,"database_safety_sha256":safety_hash,"writers_must_be_paused":true})).map_err(|e| fail(e.to_string()))?;
    write_synced(&work.join("transaction.json"), &bytes)
}

pub fn snapshot_restore(
    root: &Path,
    doc_root: &Path,
    project: &str,
    id: &str,
    mysql: Option<MysqlSnapshotContext<'_>>,
) -> Result<SnapshotManifest, MarshalError> {
    snapshot_restore_with_executor(
        root,
        doc_root,
        project,
        id,
        mysql,
        &NativeMysql,
        &|_| Ok(()),
    )
}
fn snapshot_restore_with_executor(
    root: &Path,
    doc_root: &Path,
    project: &str,
    id: &str,
    mysql: Option<MysqlSnapshotContext<'_>>,
    executor: &dyn MysqlExecutor,
    hook: &dyn Fn(RestoreStage) -> Result<(), MarshalError>,
) -> Result<SnapshotManifest, MarshalError> {
    let project = validate_project_name(project)?;
    validate_snapshot_id(id)?;
    let mut lock = OperationLock::acquire(root, &project)?;
    let snapshot = snapshot_project_dir(root, &project).join(id);
    let manifest_path = snapshot.join("manifest.json");
    reject_link(&manifest_path)?;
    let manifest: SnapshotManifest =
        serde_json::from_slice(&fs::read(&manifest_path).map_err(|e| io(&manifest_path, e))?)
            .map_err(|e| fail(format!("invalid manifest: {e}")))?;
    if !matches!(manifest.manifest_version, 1 | 2)
        || manifest.id != id
        || manifest.project != project
    {
        return Err(fail("snapshot identity/version mismatch; restore rejected"));
    }
    let zip = artifact(
        &snapshot.join("files.zip"),
        &manifest.files_sha256,
        manifest.files_size_bytes,
    )?;
    let sql = if manifest.has_database {
        let name = manifest
            .database_name
            .as_deref()
            .ok_or_else(|| fail("database name missing"))?;
        validate_database_name(name)?;
        let digest = manifest.database_sha256.as_deref().ok_or_else(|| fail("legacy snapshot has no SQL digest; inspect or export it manually in an isolated database; automatic SQL restore is rejected"))?;
        let size = manifest
            .database_size_bytes
            .ok_or_else(|| fail("database length missing"))?;
        let sql = artifact(&snapshot.join("database.sql"), digest, size)?;
        validate_dump(&sql, name)?;
        let context = mysql.as_ref().ok_or_else(|| {
            fail("database snapshot requires a configured MySQL/MariaDB dump and import client")
        })?;
        executor.preflight(context, true)?;
        if context.db_name != name || context.mysql_exe.is_none() || context.mysqldump_exe.is_none()
        {
            return Err(fail("database identity/tools do not match snapshot; select the original database and install both native clients"));
        }
        Some(sql)
    } else {
        if manifest.database_name.is_some()
            || manifest.database_sha256.is_some()
            || manifest.database_size_bytes.is_some()
            || snapshot.join("database.sql").exists()
        {
            return Err(fail(
                "files-only manifest has unexpected database metadata/artifact",
            ));
        }
        None
    };
    hook(RestoreStage::Verified)?;
    let mut database_lock = mysql
        .as_ref()
        .filter(|_| sql.is_some())
        .map(|context| MysqlMaintenanceLock::acquire(root, context))
        .transpose()?;
    let live = doc_root.join(&project);
    let had_live = live.exists();
    if had_live {
        reject_link(&live)?;
    }
    let work = doc_root.join(format!(".marshal-recovery-{project}-{}", unique()));
    fs::create_dir(&work).map_err(|e| io(&work, e))?;
    write_synced(&lock.path, work.to_string_lossy().as_bytes())?;
    let staged = work.join("staged-files");
    let original = work.join("original-files");
    fs::create_dir(&staged).map_err(|e| io(&staged, e))?;
    let safety = work.join("database-before.sql");
    let mut db_dirty = false;
    let mut files_moved = false;
    let mut new_files = false;
    let mut original_hash = None;
    let mut safety_sql: Option<Vec<u8>> = None;
    let result = (|| {
        record(&work, &project, id, "validating", None)?;
        extract(&zip, &staged)?;
        let staged_hash = tree_digest(&staged)?;
        hook(RestoreStage::Staged)?;
        if let Some(context) = mysql.as_ref().filter(|_| sql.is_some()) {
            executor.dump(context, &safety)?;
            let bytes = fs::read(&safety).map_err(|e| io(&safety, e))?;
            validate_dump(&bytes, context.db_name)?;
            safety_sql = Some(bytes);
        }
        if had_live {
            original_hash = Some(tree_digest(&live)?);
        }
        let safety_hash = safety_sql.as_ref().map(|b| sha256_hex(b));
        record(&work, &project, id, "safety-saved", safety_hash.as_deref())?;
        hook(RestoreStage::SafetySaved)?;
        if let (Some(context), Some(sql)) = (mysql.as_ref(), sql.as_ref()) {
            record(
                &work,
                &project,
                id,
                "database-import-started",
                safety_hash.as_deref(),
            )?;
            db_dirty = true;
            executor.import(context, sql)?;
            let verify = work.join("database-restored-check.sql");
            executor.dump(context, &verify)?;
            let current = fs::read(&verify).map_err(|e| io(&verify, e))?;
            validate_dump(&current, context.db_name)?;
            if canonical_dump(sql) != canonical_dump(&current) {
                return Err(fail("database import returned success but verification differs; attempting recovery"));
            }
            hook(RestoreStage::DatabaseImported)?;
        }
        record(
            &work,
            &project,
            id,
            "file-swap-started",
            safety_hash.as_deref(),
        )?;
        if had_live {
            fs::rename(&live, &original).map_err(|e| io(&live, e))?;
            files_moved = true;
        }
        fs::rename(&staged, &live).map_err(|e| io(&live, e))?;
        new_files = true;
        if staged_hash != tree_digest(&live)? {
            return Err(fail("restored file verification differs"));
        }
        hook(RestoreStage::FilesSwapped)?;
        record(&work, &project, id, "committed", safety_hash.as_deref())?;
        Ok(())
    })();
    if let Err(error) = result {
        let db_recovery: Result<(), MarshalError> = (|| {
            if db_dirty {
                hook(RestoreStage::RecoverDatabase)?;
                let context = mysql
                    .as_ref()
                    .ok_or_else(|| fail("recovery context missing"))?;
                let bytes = safety_sql
                    .as_ref()
                    .ok_or_else(|| fail("recovery dump missing"))?;
                executor.import(context, bytes)?;
                let verify = work.join("database-recovery-check.sql");
                executor.dump(context, &verify)?;
                let current = fs::read(&verify).map_err(|e| io(&verify, e))?;
                validate_dump(&current, context.db_name)?;
                if canonical_dump(bytes) != canonical_dump(&current) {
                    return Err(fail("database recovery verification differs"));
                }
            }
            Ok(())
        })();
        let files_recovery: Result<(), MarshalError> = (|| {
            hook(RestoreStage::RecoverFiles)?;
            if new_files {
                fs::rename(&live, work.join("failed-restored-files")).map_err(|e| io(&live, e))?;
            }
            if files_moved {
                fs::rename(&original, &live).map_err(|e| io(&original, e))?;
            }
            if let Some(hash) = original_hash.as_ref() {
                if tree_digest(&live)? != *hash {
                    return Err(fail("original file recovery verification differs"));
                }
            }
            if !had_live && live.exists() {
                return Err(fail("unexpected files remain after recovery"));
            }
            Ok(())
        })();
        let recovered = db_recovery.is_ok() && files_recovery.is_ok();
        let record_result = record(
            &work,
            &project,
            id,
            if recovered {
                "recovery-verified"
            } else {
                "recovery-required"
            },
            safety_sql.as_ref().map(|b| sha256_hex(b)).as_deref(),
        );
        if !recovered || record_result.is_err() {
            lock.retain = true;
            if let Some(database_lock) = database_lock.as_mut() {
                database_lock.retain();
            }
            return Err(MarshalError::RecoveryRequired { resource:work.display().to_string(), detail:format!("restore failed: {error}; database recovery verified={}; file recovery verified={}; recovery errors: {:?}; {:?}; record error: {:?}. Keep all artifacts and pause writers before manual recovery",db_recovery.is_ok(),files_recovery.is_ok(),db_recovery.err(),files_recovery.err(),record_result.err()) });
        }
        // Retain verified safety artifacts too; no subsequent operation reuses/deletes this unique directory.
        return Err(fail(format!(
            "restore failed: {error}; recovery verified; safety artifacts retained at '{}'",
            work.display()
        )));
    }
    // Commit is complete. Failure to clean up is reported distinctly; do not repeat the restore.
    if let Err(error) = fs::remove_dir_all(&work) {
        lock.retain = true;
        if let Some(database_lock) = database_lock.as_mut() {
            database_lock.retain();
        }
        return Err(MarshalError::RecoveryRequired { resource:work.display().to_string(),detail:format!("restore committed successfully but cleanup failed: {error}; do not repeat restore; inspect committed transaction record and remove only reviewed recovery material") });
    }
    Ok(manifest)
}

pub fn snapshot_delete(root: &Path, project: &str, id: &str) -> Result<(), MarshalError> {
    let project = validate_project_name(project)?;
    validate_snapshot_id(id)?;
    let _lock = OperationLock::acquire(root, &project)?;
    let path = snapshot_project_dir(root, &project).join(id);
    reject_link(&path)?;
    fs::remove_dir_all(&path).map_err(|e| io(&path, e))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_create_restore_and_tamper_rejection() {
        let tmp = std::env::temp_dir().join(format!("marshal-snap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let www = tmp.join("www");
        let proj = www.join("demo");
        fs::create_dir_all(proj.join("sub")).unwrap();
        fs::write(proj.join("index.php"), b"<?php echo 'v1';").unwrap();
        fs::write(proj.join("sub/data.txt"), b"hello").unwrap();

        let manifest = snapshot_create(&tmp, &www, "demo", Some("before-upgrade"), None).unwrap();
        assert_eq!(manifest.project, "demo");
        assert_eq!(manifest.label, "before-upgrade");
        assert!(!manifest.has_database);

        let list = snapshot_list(&tmp, "demo").unwrap();
        assert_eq!(list.len(), 1);

        // Corrupt/modify live project files
        fs::write(proj.join("index.php"), b"BROKEN").unwrap();
        fs::remove_file(proj.join("sub/data.txt")).unwrap();
        fs::write(proj.join("extra.txt"), b"unwanted").unwrap();

        // Restore recovers exact snapshot state
        snapshot_restore(&tmp, &www, "demo", &manifest.id, None).unwrap();
        assert_eq!(
            fs::read_to_string(proj.join("index.php")).unwrap(),
            "<?php echo 'v1';"
        );
        assert_eq!(
            fs::read_to_string(proj.join("sub/data.txt")).unwrap(),
            "hello"
        );
        assert!(!proj.join("extra.txt").exists());

        // Tamper files.zip -> E_CHECKSUM_MISMATCH and live files remain intact
        let snap_zip = tmp
            .join("backups/snapshots/demo")
            .join(&manifest.id)
            .join("files.zip");
        fs::write(&snap_zip, b"tampered-zip").unwrap();
        let err = snapshot_restore(&tmp, &www, "demo", &manifest.id, None).unwrap_err();
        assert_eq!(err.code(), "E_CHECKSUM_MISMATCH");
        assert_eq!(
            fs::read_to_string(proj.join("index.php")).unwrap(),
            "<?php echo 'v1';"
        );

        snapshot_delete(&tmp, "demo", &manifest.id).unwrap();
        assert!(snapshot_list(&tmp, "demo").unwrap().is_empty());

        let _ = fs::remove_dir_all(&tmp);
    }
}

#[cfg(test)]
#[path = "snapshots_tests.rs"]
mod failure_tests;

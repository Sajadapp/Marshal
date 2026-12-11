//! Two-server migration. All recovery material is retained under the portable root.
use crate::mysql::{
    canonical_dump, command, wait, MysqlExecutor, MysqlMaintenanceLock, MysqlSnapshotContext,
    NativeMysql,
};
use marshal_core::MarshalError;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone)]
pub struct MigrationEndpoint {
    pub port: u16,
    pub user: String,
    pub password: String,
    pub mysql_exe: PathBuf,
    pub mysqldump_exe: PathBuf,
    pub expected_datadir: PathBuf,
}
impl std::fmt::Debug for MigrationEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MigrationEndpoint")
            .field("port", &self.port)
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}
impl MigrationEndpoint {
    pub fn context<'a>(&'a self, database: &'a str) -> MysqlSnapshotContext<'a> {
        MysqlSnapshotContext {
            user: &self.user,
            port: self.port,
            root_password: &self.password,
            db_name: database,
            mysql_exe: Some(&self.mysql_exe),
            mysqldump_exe: Some(&self.mysqldump_exe),
        }
    }
}
pub trait MigrationExecutor: MysqlExecutor {
    fn identity(
        &self,
        endpoint: &MigrationEndpoint,
        database: &str,
        scratch: &Path,
    ) -> Result<PathBuf, MarshalError>;
    fn exists(
        &self,
        context: &MysqlSnapshotContext<'_>,
        scratch: &Path,
    ) -> Result<bool, MarshalError>;
    fn remove_new(
        &self,
        context: &MysqlSnapshotContext<'_>,
        scratch: &Path,
    ) -> Result<(), MarshalError>;
}
fn failure(db: &str, detail: impl Into<String>) -> MarshalError {
    MarshalError::Database {
        operation: "migrate Laragon database".into(),
        resource: db.into(),
        detail: detail.into(),
    }
}
fn query(
    context: &MysqlSnapshotContext<'_>,
    sql: &str,
    scratch: &Path,
) -> Result<String, MarshalError> {
    let exe = context
        .mysql_exe
        .ok_or_else(|| failure(context.db_name, "select a mysql executable"))?;
    let file = File::create_new(scratch)
        .map_err(|e| MarshalError::io(scratch.display().to_string(), e))?;
    let mut cmd = command(exe, context)?;
    cmd.args([
        "--connect-timeout=5",
        "--skip-reconnect",
        "-N",
        "-B",
        "--execute",
        sql,
    ])
    .stdout(Stdio::from(file));
    let mut child = cmd.spawn().map_err(|e| {
        failure(
            context.db_name,
            format!("cannot launch identity/query client: {e}; select the correct runtime"),
        )
    })?;
    wait(&mut child, "migration identity/query", context.db_name)?;
    let mut output = String::new();
    File::open(scratch)
        .and_then(|f| f.take(8193).read_to_string(&mut output))
        .map_err(|e| MarshalError::io(scratch.display().to_string(), e))?;
    if output.len() > 8192 {
        return Err(failure(
            context.db_name,
            "identity output exceeds 8 KiB; inspect configured client",
        ));
    }
    Ok(output)
}
fn validate_migration_server(version: &str) -> Result<(), MarshalError> {
    let fields: Vec<_> = version.trim().split('\t').collect();
    if fields.len() != 2
        || fields[0] != "8.4.3"
        || !fields[1].contains("MySQL")
        || fields[1].contains("MariaDB")
    {
        return Err(failure("migration compatibility","unsupported migration server; verified matrix is MySQL 8.4.3 to MySQL 8.4.3 only; MariaDB and mixed versions are not supported"));
    }
    Ok(())
}
impl MigrationExecutor for NativeMysql {
    fn identity(
        &self,
        endpoint: &MigrationEndpoint,
        database: &str,
        scratch: &Path,
    ) -> Result<PathBuf, MarshalError> {
        let context = endpoint.context(database);
        self.preflight(&context, true)?;
        let version = query(
            &context,
            "SELECT @@version, @@version_comment;",
            &scratch.with_extension("version"),
        )?;
        validate_migration_server(&version)?;
        for (index, tool) in [
            endpoint.mysql_exe.as_path(),
            endpoint.mysqldump_exe.as_path(),
        ]
        .iter()
        .enumerate()
        {
            let output = scratch.with_extension(format!("tool-{index}"));
            let file = File::create_new(&output)
                .map_err(|e| MarshalError::io("migration tool version", e))?;
            let mut child = std::process::Command::new(tool)
                .args(["--no-defaults", "--version"])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .stdout(Stdio::from(file))
                .spawn()
                .map_err(|e| {
                    failure(
                        database,
                        format!(
                            "cannot query selected client version: {e}; select MySQL 8.4.3 tools"
                        ),
                    )
                })?;
            wait(&mut child, "migration tool version", database)?;
            let mut version = String::new();
            File::open(&output)
                .and_then(|f| f.take(8193).read_to_string(&mut version))
                .map_err(|e| MarshalError::io("migration tool version", e))?;
            if version.len() > 8192
                || !version.split_whitespace().any(|v| v == "8.4.3")
                || !version.contains("MySQL")
                || version.contains("MariaDB")
            {
                return Err(failure(database,"unsupported migration client; both mysql and mysqldump must be MySQL 8.4.3; no database mutation authorized"));
            }
        }
        let reported = query(&context, "SELECT @@datadir;", scratch)?;
        let actual = fs::canonicalize(reported.trim()).map_err(|e| {
            failure(
                database,
                format!("resolve reported datadir: {e}; check endpoint"),
            )
        })?;
        let expected = fs::canonicalize(&endpoint.expected_datadir)
            .map_err(|e| MarshalError::io(endpoint.expected_datadir.display().to_string(), e))?;
        if actual != expected {
            return Err(failure(
                database,
                "server datadir differs from explicit endpoint identity; no mutation authorized",
            ));
        }
        Ok(actual)
    }
    fn exists(
        &self,
        context: &MysqlSnapshotContext<'_>,
        scratch: &Path,
    ) -> Result<bool, MarshalError> {
        crate::mysql::validate_database_name(context.db_name)?;
        let result = query(
            context,
            &format!(
                "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='{}';",
                context.db_name
            ),
            scratch,
        )?;
        match result.trim() {
            "0" => Ok(false),
            "1" => Ok(true),
            _ => Err(failure(
                context.db_name,
                "unexpected schema query result; check SELECT privileges",
            )),
        }
    }
    fn remove_new(
        &self,
        context: &MysqlSnapshotContext<'_>,
        scratch: &Path,
    ) -> Result<(), MarshalError> {
        crate::mysql::validate_database_name(context.db_name)?;
        query(
            context,
            &format!("DROP DATABASE IF EXISTS `{}`;", context.db_name),
            scratch,
        )
        .map(|_| ())
    }
}
fn synced(path: &Path, bytes: &[u8]) -> Result<(), MarshalError> {
    let mut file =
        File::create_new(path).map_err(|e| MarshalError::io(path.display().to_string(), e))?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| MarshalError::io(path.display().to_string(), e))
}
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Returns retained evidence directory. Callers must quiesce application writers.
/// No automatic retry/resume after interruption; the maintenance lock fences it.
pub fn migrate_database(
    root: &Path,
    source: &MigrationEndpoint,
    destination: &MigrationEndpoint,
    database: &str,
    overwrite: bool,
) -> Result<PathBuf, MarshalError> {
    migrate_with(root, source, destination, database, overwrite, &NativeMysql)
}
pub fn migrate_with(
    root: &Path,
    source: &MigrationEndpoint,
    destination: &MigrationEndpoint,
    database: &str,
    overwrite: bool,
    executor: &dyn MigrationExecutor,
) -> Result<PathBuf, MarshalError> {
    crate::mysql::validate_database_name(database)?;
    if source.port == 0 || destination.port == 0 || source.port == destination.port {
        return Err(failure(
            database,
            "source and destination must use distinct nonzero loopback ports",
        ));
    }
    for endpoint in [source, destination] {
        if !endpoint.mysql_exe.is_absolute()
            || !endpoint.mysqldump_exe.is_absolute()
            || !endpoint.expected_datadir.is_absolute()
        {
            return Err(failure(
                database,
                "select absolute client executable and expected datadir paths for each endpoint",
            ));
        }
        if endpoint.user.is_empty() || endpoint.user.chars().any(char::is_control) {
            return Err(failure(database, "specify a valid separate endpoint user"));
        }
    }
    let src = source.context(database);
    let dst = destination.context(database);
    executor.preflight(&src, true)?;
    executor.preflight(&dst, true)?;
    for path in [
        root.join("backups/database-locks"),
        root.join("backups/laragon-migrations"),
    ] {
        reject_redirected_ancestors(&path)?;
    }
    let mut lock = MysqlMaintenanceLock::acquire(root, &dst)?;
    let parent = root.join("backups/laragon-migrations");
    fs::create_dir_all(&parent).map_err(|e| MarshalError::io(parent.display().to_string(), e))?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| failure(database, "system clock precedes epoch; correct clock"))?
        .as_nanos();
    let work = parent.join(format!(
        "{}-{stamp}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&work).map_err(|e| MarshalError::io(work.display().to_string(), e))?;
    let source_identity = executor.identity(source, database, &work.join("source-identity.txt"))?;
    let destination_identity = executor.identity(
        destination,
        database,
        &work.join("destination-identity.txt"),
    )?;
    if source_identity == destination_identity {
        return Err(failure(
            database,
            "both endpoints identify the same server datadir; no mutation authorized",
        ));
    }
    if !executor.exists(&src, &work.join("source-exists.txt"))? {
        return Err(failure(
            database,
            "source schema does not exist; select correct database",
        ));
    }
    let existed = executor.exists(&dst, &work.join("destination-exists.txt"))?;
    if existed && !overwrite {
        return Err(failure(
            database,
            "destination schema exists; explicit database overwrite consent is required",
        ));
    }
    let source_sql = work.join("source.sql");
    executor.dump(&src, &source_sql)?;
    let sql = crate::mysql::read_sql(&source_sql)?;
    crate::mysql::validate_dump(&sql, database)?;
    let before = work.join("destination-before.sql");
    if existed {
        executor.dump(&dst, &before)?;
        executor.dump(&dst, &work.join("destination-safety-check.sql"))?;
        compare(
            &before,
            &work.join("destination-safety-check.sql"),
            database,
        )?;
    }
    let safety_sha256 = if existed {
        let safety = crate::mysql::read_sql(&before)?;
        crate::mysql::validate_dump(&safety, database)?;
        Some(hex::encode(Sha256::digest(&safety)))
    } else {
        None
    };
    // Persist intent before the first possibly partial server mutation.
    synced(&work.join("intent.json"), &serde_json::to_vec(&serde_json::json!({"database": database, "source_sha256":hex::encode(Sha256::digest(&sql)),"destination_before_sha256":safety_sha256.clone(),"source_port":source.port,"destination_port":destination.port,"destination_existed":existed,"source_datadir":source_identity,"destination_datadir":destination_identity,"recovery":"Inspect datadirs and SQL; restore destination-before.sql, or drop only the newly created schema; verify before clearing maintenance lock."})).map_err(|e| failure(database, e.to_string()))?)?;
    lock.retain();
    let attempt = (|| {
        if crate::mysql::read_sql(&source_sql)? != sql {
            return Err(failure(database, "staged source SQL changed before import"));
        }
        executor.identity(destination, database, &work.join("destination-recheck.txt"))?;
        executor.import_file(&dst, &source_sql)?;
        executor.dump(&dst, &work.join("destination-imported.sql"))?;
        compare(
            &source_sql,
            &work.join("destination-imported.sql"),
            database,
        )?;
        executor.identity(source, database, &work.join("source-recheck.txt"))?;
        executor.dump(&src, &work.join("source-after.sql"))?;
        compare(&source_sql, &work.join("source-after.sql"), database)?;
        synced(
            &work.join("committed"),
            b"Import and source/destination content verification succeeded.\n",
        )
    })();
    if let Err(error) = attempt {
        if error.code() == "E_RECOVERY_REQUIRED" {
            return Err(MarshalError::RecoveryRequired { resource: work.display().to_string(), detail: format!("{error}; retained intent, SQL and maintenance lock; verify server sessions are idle before inspect-and-recover; automatic recovery was not attempted") });
        }
        let recovery = (|| {
            executor.identity(destination, database, &work.join("recovery-identity.txt"))?;
            if existed {
                let safety = crate::mysql::read_sql(&before)?;
                if Some(hex::encode(Sha256::digest(&safety))) != safety_sha256 {
                    return Err(failure(
                        database,
                        "safety artifact digest changed; manual recovery required",
                    ));
                }
                executor.import_file(&dst, &before)?;
                executor.dump(&dst, &work.join("recovered.sql"))?;
                compare(&before, &work.join("recovered.sql"), database)?;
            } else {
                executor.remove_new(&dst, &work.join("drop-new.txt"))?;
                if executor.exists(&dst, &work.join("recovered-absent.txt"))? {
                    return Err(failure(
                        database,
                        "new destination still exists after recovery",
                    ));
                }
            }
            synced(&work.join("recovered"), b"Destination recovery verified.\n")
        })();
        if let Err(recovery) = recovery {
            return Err(MarshalError::RecoveryRequired { resource: work.display().to_string(), detail: format!("import failed: {error}; recovery failed: {recovery}; retained SQL, intent and lock require manual review; do not retry") });
        }
        lock.release_after_verification();
        return Err(failure(
            database,
            format!(
                "{error}; destination recovery verified; retained evidence: {}",
                work.display()
            ),
        ));
    }
    lock.release_after_verification();
    Ok(work)
}
fn compare(expected: &Path, actual: &Path, database: &str) -> Result<(), MarshalError> {
    let read = crate::mysql::read_sql;
    if canonical_dump(&read(expected)?) != canonical_dump(&read(actual)?) {
        return Err(failure(database, "controlled re-dump differs; destination must be recovered; keep application writers stopped"));
    }
    Ok(())
}

#[cfg(test)]
#[path = "migration_tests.rs"]
mod tests;

fn reject_redirected_ancestors(path: &Path) -> Result<(), MarshalError> {
    for ancestor in path.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(metadata) => {
                #[cfg(windows)]
                let redirected = {
                    use std::os::windows::fs::MetadataExt;
                    metadata.file_attributes() & 0x400 != 0
                };
                #[cfg(not(windows))]
                let redirected = metadata.file_type().is_symlink();
                if redirected {
                    return Err(failure("migration recovery", format!("redirected recovery ancestor '{}'; select an ordinary private portable root", ancestor.display())));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(MarshalError::io(ancestor.display().to_string(), error)),
        }
    }
    Ok(())
}

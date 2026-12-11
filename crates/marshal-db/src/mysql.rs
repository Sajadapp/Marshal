//! Checked native MySQL/MariaDB dump/import. SQL is never included in errors.
use marshal_core::MarshalError;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub struct MysqlSnapshotContext<'a> {
    pub user: &'a str,
    pub mysqldump_exe: Option<&'a Path>,
    pub mysql_exe: Option<&'a Path>,
    pub port: u16,
    pub root_password: &'a str,
    pub db_name: &'a str,
}

pub fn validate_database_name(name: &str) -> Result<(), MarshalError> {
    if name.is_empty()
        || name.starts_with('-')
        || matches!(
            name.to_ascii_lowercase().as_str(),
            "mysql" | "sys" | "information_schema" | "performance_schema"
        )
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(MarshalError::InvalidInput(
            "database name must contain 1-64 ASCII letters, digits, underscores or hyphens".into(),
        ));
    }
    Ok(())
}

fn failure(operation: &str, database: &str, detail: impl Into<String>) -> MarshalError {
    MarshalError::Database {
        operation: operation.into(),
        resource: database.into(),
        detail: detail.into(),
    }
}

pub trait MysqlExecutor {
    fn preflight(
        &self,
        context: &MysqlSnapshotContext<'_>,
        restore: bool,
    ) -> Result<(), MarshalError> {
        validate_database_name(context.db_name)?;
        if context.mysqldump_exe.is_none() || (restore && context.mysql_exe.is_none()) {
            return Err(failure("validate database tools",context.db_name,"required native client is missing; install/select dump and import tools or explicitly choose files-only"));
        }
        Ok(())
    }
    fn dump(
        &self,
        context: &MysqlSnapshotContext<'_>,
        destination: &Path,
    ) -> Result<(), MarshalError>;
    fn import(&self, context: &MysqlSnapshotContext<'_>, sql: &[u8]) -> Result<(), MarshalError>;
    fn import_file(
        &self,
        context: &MysqlSnapshotContext<'_>,
        path: &Path,
    ) -> Result<(), MarshalError> {
        self.import(context, &read_sql(path)?)
    }
}

pub struct NativeMysql;

impl NativeMysql {
    /// Generic instance operations must not target an unrelated server on a reused port.
    pub fn verify_server_datadir(
        &self,
        context: &MysqlSnapshotContext<'_>,
        expected: &Path,
        scratch: &Path,
    ) -> Result<(), MarshalError> {
        self.preflight(context, true)?;
        let exe = context.mysql_exe.ok_or_else(|| {
            failure(
                "verify database owner",
                context.db_name,
                "mysql client missing",
            )
        })?;
        let file = File::create_new(scratch)
            .map_err(|e| MarshalError::io(scratch.display().to_string(), e))?;
        let mut cmd = command(exe, context)?;
        cmd.args([
            "--connect-timeout=5",
            "-N",
            "-B",
            "--execute",
            "SELECT @@datadir;",
        ])
        .stdout(Stdio::from(file));
        let mut child = cmd.spawn().map_err(|e| {
            failure(
                "verify database owner",
                context.db_name,
                format!("cannot launch configured client: {e}"),
            )
        })?;
        wait(&mut child, "verify database owner", context.db_name)?;
        let reported = fs::read_to_string(scratch)
            .map_err(|e| MarshalError::io(scratch.display().to_string(), e))?;
        let actual = fs::canonicalize(reported.trim()).map_err(|e| {
            failure(
                "verify database owner",
                context.db_name,
                format!("cannot resolve server data directory: {e}"),
            )
        })?;
        let expected = fs::canonicalize(expected)
            .map_err(|e| MarshalError::io(expected.display().to_string(), e))?;
        if actual != expected {
            return Err(failure("verify database owner",context.db_name,"server data directory differs from the registered instance; select its correct port/runtime; no import was attempted"));
        }
        Ok(())
    }
}

/// Cross-process exclusion for Marshal operations against one database/port.
/// A crashed operation leaves the lock for review rather than guessing it is safe.
pub struct MysqlMaintenanceLock {
    path: std::path::PathBuf,
    retain: bool,
}
impl MysqlMaintenanceLock {
    pub fn acquire(root: &Path, context: &MysqlSnapshotContext<'_>) -> Result<Self, MarshalError> {
        validate_database_name(context.db_name)?;
        let dir = root.join("backups/database-locks");
        fs::create_dir_all(&dir).map_err(|e| MarshalError::io(dir.display().to_string(), e))?;
        let path = dir.join(format!("mysql-{}-{}.lock", context.port, context.db_name));
        let mut file = File::create_new(&path).map_err(|e| MarshalError::RecoveryRequired { resource:path.display().to_string(), detail:format!("database maintenance lock unavailable: {e}; review retained recovery records before clearing a stale lock") })?;
        file.write_all(
            b"Database maintenance in progress; review recovery records after interruption.\n",
        )
        .map_err(|e| MarshalError::io(path.display().to_string(), e))?;
        file.sync_all()
            .map_err(|e| MarshalError::io(path.display().to_string(), e))?;
        Ok(Self {
            path,
            retain: false,
        })
    }
    pub fn retain(&mut self) {
        self.retain = true;
    }
    pub fn release_after_verification(&mut self) {
        self.retain = false;
    }
}
impl Drop for MysqlMaintenanceLock {
    fn drop(&mut self) {
        if !self.retain {
            let _ = fs::remove_file(&self.path);
        }
    }
}
pub(crate) fn command(
    exe: &Path,
    context: &MysqlSnapshotContext<'_>,
) -> Result<Command, MarshalError> {
    validate_database_name(context.db_name)?;
    let mut cmd = Command::new(exe);
    cmd.args(["--no-defaults", "--protocol=TCP", "--host=127.0.0.1"])
        .arg(format!("--user={}", context.user))
        .arg(format!("--port={}", context.port))
        .env_remove("MYSQL_PWD")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if !context.root_password.is_empty() {
        cmd.env("MYSQL_PWD", context.root_password);
    }
    Ok(cmd)
}

pub(crate) fn wait(child: &mut Child, operation: &str, db: &str) -> Result<(), MarshalError> {
    wait_bounded(child, operation, db, None)
}
pub const MAX_SQL_BYTES: u64 = 64 * 1024 * 1024;
pub(crate) fn read_sql(path: &Path) -> Result<Vec<u8>, MarshalError> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|f| f.take(MAX_SQL_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| MarshalError::io(path.display().to_string(), e))?;
    if bytes.len() as u64 > MAX_SQL_BYTES {
        return Err(failure(
            "read SQL",
            &path.display().to_string(),
            "SQL exceeds 64 MiB; split database before retrying",
        ));
    }
    Ok(bytes)
}
fn wait_bounded(
    child: &mut Child,
    operation: &str,
    db: &str,
    output: Option<&Path>,
) -> Result<(), MarshalError> {
    wait_with_budget(child, operation, db, output, Duration::from_secs(120))
}
pub(crate) fn wait_with_budget(
    child: &mut Child,
    operation: &str,
    db: &str,
    output: Option<&Path>,
    budget: Duration,
) -> Result<(), MarshalError> {
    let deadline = Instant::now() + budget;
    loop {
        if output.is_some_and(|p| {
            fs::metadata(p)
                .map(|m| m.len() > MAX_SQL_BYTES)
                .unwrap_or(true)
        }) {
            terminate_bounded(child, db)?;
            return Err(failure(
                operation,
                db,
                "native output exceeded 64 MiB; retained artifact must be reviewed",
            ));
        }
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(status)) => return Err(failure(operation, db, format!("native tool exited with {status}; check credentials, server availability and privileges; retry only after reviewing recovery status"))),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            other => {
                terminate_bounded(child, db)?;
                let detail = match other { Err(e) => format!("cannot wait for native tool: {e}"), _ => "native tool exceeded execution budget; reduce backup size or investigate server load".into() };
                if operation == "import database" {
                    return Err(MarshalError::RecoveryRequired { resource: db.into(), detail: format!("{detail}; client terminated, but server-side writes may still be active; inspect server sessions and retained migration intent before manual recovery; do not retry") });
                }
                return Err(failure(operation, db, detail));
            }
        }
    }
}

fn terminate_bounded(child: &mut Child, database: &str) -> Result<(), MarshalError> {
    let recovery = |detail: String| MarshalError::RecoveryRequired {
        resource: database.into(),
        detail,
    };
    if child
        .try_wait()
        .map_err(|e| {
            recovery(format!(
                "cannot query native child: {e}; inspect PID {} before recovery",
                child.id()
            ))
        })?
        .is_some()
    {
        return Ok(());
    }
    child.kill().map_err(|e|recovery(format!("cannot terminate native child PID {}: {e}; do not recover or retry while it may be running",child.id())))?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(_))=>return Ok(()),
            Ok(None) if Instant::now()<deadline=>std::thread::sleep(Duration::from_millis(10)),
            other=>return Err(recovery(format!("native child PID {} termination could not be verified: {other:?}; inspect it before recovery",child.id()))),
        }
    }
}

pub fn validate_dump(sql: &[u8], database: &str) -> Result<(), MarshalError> {
    validate_database_name(database)?;
    let text = std::str::from_utf8(sql).map_err(|_| {
        failure(
            "validate SQL dump",
            database,
            "dump is not UTF-8; recreate using the native UTF-8 dump backend",
        )
    })?;
    let complete = text
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .is_some_and(|line| line.starts_with("-- Dump completed"));
    if !complete
        || !text.contains(&format!("USE `{database}`;"))
        || !text.contains("CREATE DATABASE")
        || !text.contains("DROP DATABASE")
    {
        return Err(failure("validate SQL dump", database, "missing database identity/drop-create statements or completion footer; incomplete dumps cannot be restored"));
    }
    Ok(())
}

pub fn canonical_dump(sql: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(sql);
    let mut lines: Vec<_> = text.lines().collect();
    while lines.last().is_some_and(|line| line.trim().is_empty()) {
        lines.pop();
    }
    if lines
        .last()
        .is_some_and(|line| line.starts_with("-- Dump completed"))
    {
        lines.pop();
    }
    // Only the final generated completion timestamp is volatile. Do not discard
    // interior comments/blank lines: they can be literal data inside a stored routine.
    lines.join("\n").into_bytes()
}

impl MysqlExecutor for NativeMysql {
    fn import_file(
        &self,
        context: &MysqlSnapshotContext<'_>,
        path: &Path,
    ) -> Result<(), MarshalError> {
        validate_dump(&read_sql(path)?, context.db_name)?;
        let file = File::open(path).map_err(|e| MarshalError::io(path.display().to_string(), e))?;
        let exe = context.mysql_exe.ok_or_else(|| {
            failure(
                "import database",
                context.db_name,
                "select mysql client before import",
            )
        })?;
        let mut cmd = command(exe, context)?;
        cmd.args([
            "--binary-mode",
            "--batch",
            "--skip-reconnect",
            "--default-character-set=utf8mb4",
        ])
        .stdin(Stdio::from(file));
        let mut child = cmd.spawn().map_err(|e| {
            failure(
                "spawn mysql import",
                context.db_name,
                format!("{e}; check configured client"),
            )
        })?;
        // File input cannot block the coordinator on a pipe writer, including after timeout.
        wait(&mut child, "import database", context.db_name)
    }
    fn preflight(
        &self,
        context: &MysqlSnapshotContext<'_>,
        restore: bool,
    ) -> Result<(), MarshalError> {
        validate_database_name(context.db_name)?;
        if !context.mysqldump_exe.is_some_and(Path::is_file)
            || (restore && !context.mysql_exe.is_some_and(Path::is_file))
        {
            return Err(failure("validate database tools",context.db_name,"required native executable is missing; install/select dump and import clients or explicitly choose files-only"));
        }
        Ok(())
    }
    fn dump(
        &self,
        context: &MysqlSnapshotContext<'_>,
        destination: &Path,
    ) -> Result<(), MarshalError> {
        let exe = context.mysqldump_exe.ok_or_else(|| failure("dump database", context.db_name, "mysqldump is missing; install/select a MySQL or MariaDB runtime or explicitly choose files-only"))?;
        let file = File::create_new(destination)
            .map_err(|e| MarshalError::io(destination.display().to_string(), e))?;
        let mut cmd = command(exe, context)?;
        cmd.args([
            "--lock-all-tables",
            "--add-drop-database",
            "--routines",
            "--events",
            "--triggers",
            "--hex-blob",
            "--order-by-primary",
            "--skip-extended-insert",
            "--comments",
            "--dump-date",
            "--default-character-set=utf8mb4",
            "--databases",
        ])
        .arg(context.db_name)
        .stdout(Stdio::from(file));
        let mut child = cmd.spawn().map_err(|e| {
            failure(
                "spawn mysqldump",
                context.db_name,
                format!("{e}; check the configured executable"),
            )
        })?;
        wait_bounded(
            &mut child,
            "dump database",
            context.db_name,
            Some(destination),
        )?;
        if fs::metadata(destination)
            .map_err(|e| MarshalError::io(destination.display().to_string(), e))?
            .len()
            > MAX_SQL_BYTES
        {
            return Err(failure(
                "dump database",
                context.db_name,
                "native output exceeded 64 MiB",
            ));
        }
        let sql = read_sql(destination)?;
        validate_dump(&sql, context.db_name)?;
        File::options()
            .write(true)
            .open(destination)
            .and_then(|file| file.sync_all())
            .map_err(|e| MarshalError::io(destination.display().to_string(), e))
    }
    fn import(&self, context: &MysqlSnapshotContext<'_>, sql: &[u8]) -> Result<(), MarshalError> {
        if sql.len() > MAX_SQL_BYTES as usize {
            return Err(failure("import database", context.db_name, "SQL exceeds 64 MiB migration/backend memory limit; split the database before retrying"));
        }
        validate_dump(sql, context.db_name)?;
        let exe = context.mysql_exe.ok_or_else(|| {
            failure(
                "import database",
                context.db_name,
                "mysql client is missing; install/select the matching runtime before restore",
            )
        })?;
        let mut cmd = command(exe, context)?;
        cmd.args([
            "--binary-mode",
            "--batch",
            "--skip-reconnect",
            "--default-character-set=utf8mb4",
        ])
        .stdin(Stdio::piped());
        let mut child = cmd.spawn().map_err(|e| {
            failure(
                "spawn mysql import",
                context.db_name,
                format!("{e}; check the configured executable"),
            )
        })?;
        let Some(mut stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(failure(
                "open SQL input",
                context.db_name,
                "native tool input pipe is unavailable",
            ));
        };
        // Write on another thread so a client that stops reading cannot block the timeout.
        let input = sql.to_vec();
        let writer = std::thread::spawn(move || stdin.write_all(&input));
        let result = wait(&mut child, "import database", context.db_name);
        let write = writer
            .join()
            .map_err(|_| failure("write SQL input", context.db_name, "input worker failed"))?;
        write.map_err(|e| {
            failure(
                "write SQL input",
                context.db_name,
                format!("{e}; import did not receive all SQL"),
            )
        })?;
        result
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    fn root() -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "marshal-mysql-tool-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        root
    }
    fn sql() -> Vec<u8> {
        b"DROP DATABASE IF EXISTS `demo`;\nCREATE DATABASE `demo`;\nUSE `demo`;\n-- Dump completed on fixture\n".to_vec()
    }
    fn context(exe: &Path) -> MysqlSnapshotContext<'_> {
        MysqlSnapshotContext {
            user: "root",
            mysqldump_exe: Some(exe),
            mysql_exe: Some(exe),
            port: 1,
            root_password: "",
            db_name: "demo",
        }
    }
    #[test]
    fn native_spawn_failure_and_missing_tools_are_actionable() {
        let root = root();
        let missing = root.join("missing.exe");
        let ctx = context(&missing);
        assert!(NativeMysql
            .import(&ctx, &sql())
            .unwrap_err()
            .to_string()
            .contains("spawn mysql import"));
        assert!(NativeMysql
            .dump(&ctx, &root.join("spawn.sql"))
            .unwrap_err()
            .to_string()
            .contains("spawn mysqldump"));
        let mut ctx = ctx;
        ctx.mysqldump_exe = None;
        assert!(NativeMysql
            .dump(&ctx, &root.join("missing.sql"))
            .unwrap_err()
            .to_string()
            .contains("mysqldump is missing"));
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn native_nonzero_exit_empty_truncated_and_failed_input_are_errors() {
        let root = root();
        let exe = root.join("tool.cmd");
        fs::write(&exe, "@echo off\r\nexit /b 7\r\n").unwrap();
        assert!(NativeMysql
            .dump(&context(&exe), &root.join("nonzero.sql"))
            .is_err());
        assert!(NativeMysql.import(&context(&exe), &sql()).is_err());
        fs::write(&exe, "@echo off\r\nexit /b 0\r\n").unwrap();
        assert!(NativeMysql
            .dump(&context(&exe), &root.join("empty.sql"))
            .is_err());
        let mut large = sql();
        let footer = large.split_off(large.len() - "-- Dump completed on fixture\n".len());
        large.extend(vec![b' '; 2 * 1024 * 1024]);
        large.push(b'\n');
        large.extend(footer);
        let error = NativeMysql.import(&context(&exe), &large).unwrap_err();
        assert!(error.to_string().contains("write SQL input"));
        fs::write(
            &exe,
            "@echo off\r\necho CREATE DATABASE demo;\r\nexit /b 0\r\n",
        )
        .unwrap();
        assert!(NativeMysql
            .dump(&context(&exe), &root.join("truncated.sql"))
            .is_err());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn native_timeout_and_output_limit_kill_and_reap_tool() {
        let root = root();
        let output = root.join("too-large.sql");
        File::create_new(&output)
            .unwrap()
            .set_len(MAX_SQL_BYTES + 1)
            .unwrap();
        for limit in [false, true] {
            let ping = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
                .join("System32/ping.exe");
            let mut child = Command::new(ping)
                .args(["-n", "30", "127.0.0.1"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let start = Instant::now();
            assert!(wait_with_budget(
                &mut child,
                "fixture",
                "demo",
                limit.then_some(output.as_path()),
                Duration::from_millis(50)
            )
            .is_err());
            assert!(start.elapsed() < Duration::from_secs(5));
            assert!(child.try_wait().unwrap().is_some());
        }
        assert!(read_sql(&output).is_err());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn database_names_cannot_be_native_tool_options_or_sql_fragments() {
        for name in [
            "--all-databases",
            "mysql",
            "demo;DROP DATABASE other",
            "demo`",
            "",
            "../demo",
        ] {
            assert!(validate_database_name(name).is_err());
        }
        assert!(validate_dump(&sql(), "demo").is_ok());
        assert!(validate_dump(&sql(), "other").is_err());
    }

    #[test]
    fn verification_preserves_interior_comment_like_data() {
        assert_ne!(
            canonical_dump(b"SELECT 'text\n-- meaningful\n';\n-- Dump completed on 1\n"),
            canonical_dump(b"SELECT 'text\n-- changed\n';\n-- Dump completed on 2\n")
        );
        assert_eq!(
            canonical_dump(b"SELECT 1;\r\n-- Dump completed on 1\r\n"),
            canonical_dump(b"SELECT 1;\n-- Dump completed on 2\n")
        );
    }
}

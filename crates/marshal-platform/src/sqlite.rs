//! Narrow safe adapter to Windows' SQLite online backup API.
use marshal_core::{MarshalError, SqliteDatabase};
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::path::Path;
use std::time::{Duration, Instant};

#[link(name = "winsqlite3")]
extern "C" {
    fn sqlite3_open_v2(
        name: *const c_char,
        db: *mut *mut c_void,
        flags: c_int,
        vfs: *const c_char,
    ) -> c_int;
    fn sqlite3_close(db: *mut c_void) -> c_int;
    fn sqlite3_busy_timeout(db: *mut c_void, ms: c_int) -> c_int;
    fn sqlite3_exec(
        db: *mut c_void,
        sql: *const c_char,
        callback: *const c_void,
        arg: *mut c_void,
        error: *mut *mut c_char,
    ) -> c_int;
    fn sqlite3_prepare_v2(
        db: *mut c_void,
        sql: *const c_char,
        n: c_int,
        stmt: *mut *mut c_void,
        tail: *mut *const c_char,
    ) -> c_int;
    fn sqlite3_step(stmt: *mut c_void) -> c_int;
    fn sqlite3_column_text(stmt: *mut c_void, column: c_int) -> *const u8;
    fn sqlite3_finalize(stmt: *mut c_void) -> c_int;
    fn sqlite3_backup_init(
        dest: *mut c_void,
        dest_name: *const c_char,
        src: *mut c_void,
        src_name: *const c_char,
    ) -> *mut c_void;
    fn sqlite3_backup_step(backup: *mut c_void, pages: c_int) -> c_int;
    fn sqlite3_backup_finish(backup: *mut c_void) -> c_int;
}

fn error(operation: &str, path: &Path, code: i32) -> MarshalError {
    MarshalError::Database {
        operation: operation.into(),
        resource: path.display().to_string(),
        detail: format!(
            "SQLite status {code}; close conflicting writers or check database integrity and retry"
        ),
    }
}

fn cstring(value: &str, path: &Path) -> Result<CString, MarshalError> {
    CString::new(value).map_err(|_| error("encode SQLite input", path, 21))
}

struct Connection {
    raw: *mut c_void,
}
impl Drop for Connection {
    fn drop(&mut self) {
        // SAFETY: raw is owned, non-null, and all statements/backups finish before connection drop.
        unsafe { sqlite3_close(self.raw) };
    }
}
impl Connection {
    fn open(path: &Path, flags: i32) -> Result<Self, MarshalError> {
        let name = path
            .to_str()
            .ok_or_else(|| error("encode SQLite path", path, 21))?;
        let name = cstring(name, path)?;
        let mut raw = std::ptr::null_mut();
        // SAFETY: name is NUL-terminated and raw is a writable output; no custom VFS.
        let code = unsafe { sqlite3_open_v2(name.as_ptr(), &mut raw, flags, std::ptr::null()) };
        if raw.is_null() {
            return Err(error("open SQLite", path, code));
        }
        let connection = Self { raw };
        if code != 0 {
            return Err(error("open SQLite", path, code));
        }
        // SAFETY: raw is a successfully opened connection, used only on this thread.
        let code = unsafe { sqlite3_busy_timeout(raw, 250) };
        if code != 0 {
            return Err(error("set SQLite busy timeout", path, code));
        }
        Ok(connection)
    }
    fn execute(&self, path: &Path, sql: &str) -> Result<(), MarshalError> {
        let sql = cstring(sql, path)?;
        // SAFETY: live connection and NUL-terminated SQL; null callback/error buffers are supported.
        let code = unsafe {
            sqlite3_exec(
                self.raw,
                sql.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if code != 0 {
            return Err(error("execute SQLite maintenance", path, code));
        }
        Ok(())
    }
    fn query(&self, path: &Path, sql: &str) -> Result<String, MarshalError> {
        let sql = cstring(sql, path)?;
        let mut raw = std::ptr::null_mut();
        // SAFETY: SQL is NUL-terminated; raw receives an owned prepared statement.
        let code = unsafe {
            sqlite3_prepare_v2(self.raw, sql.as_ptr(), -1, &mut raw, std::ptr::null_mut())
        };
        struct Statement(*mut c_void);
        impl Drop for Statement {
            fn drop(&mut self) {
                // SAFETY: statement is owned and its connection remains alive.
                unsafe { sqlite3_finalize(self.0) };
            }
        }
        if raw.is_null() {
            return Err(error("prepare SQLite verification", path, code));
        }
        let statement = Statement(raw);
        if code != 0 {
            return Err(error("prepare SQLite verification", path, code));
        }
        // SAFETY: prepared statement remains valid and unstepped.
        let code = unsafe { sqlite3_step(statement.0) };
        if code != 100 {
            return Err(error("read SQLite verification", path, code));
        }
        // SAFETY: current row has column zero; pointer is valid until finalize/next step.
        let value = unsafe { sqlite3_column_text(statement.0, 0) };
        if value.is_null() {
            return Err(error("read SQLite verification", path, 20));
        }
        // SAFETY: SQLite text values are NUL-terminated; statement remains alive for conversion.
        Ok(unsafe { CStr::from_ptr(value.cast()) }
            .to_string_lossy()
            .into_owned())
    }
}

pub struct WindowsSqliteDatabase;
impl WindowsSqliteDatabase {
    /// Executes SQL using a scoped connection (also used by isolated maintenance tests).
    pub fn execute(&self, path: &Path, sql: &str) -> Result<(), MarshalError> {
        Connection::open(path, 2)?.execute(path, sql)
    }
    pub fn query(&self, path: &Path, sql: &str) -> Result<String, MarshalError> {
        Connection::open(path, 1)?.query(path, sql)
    }
    fn copy(&self, source: &Path, destination: &Path) -> Result<(), MarshalError> {
        self.verify(source)?;
        let src = Connection::open(source, 1)?;
        let dest = Connection::open(destination, 2 | 4)?;
        let main = cstring("main", source)?;
        // SAFETY: distinct live source/destination connections, valid database names.
        let raw = unsafe { sqlite3_backup_init(dest.raw, main.as_ptr(), src.raw, main.as_ptr()) };
        if raw.is_null() {
            return Err(error("start SQLite backup", destination, 5));
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        let result = loop {
            // SAFETY: raw is a live backup handle; neither connection is accessed until finish.
            let code = unsafe { sqlite3_backup_step(raw, 128) };
            if code == 101 {
                break Ok(());
            }
            if !matches!(code, 0 | 5 | 6) || Instant::now() >= deadline {
                break Err(error("copy SQLite snapshot", destination, code));
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        // SAFETY: raw is owned, finished exactly once; incomplete backup transaction rolls back.
        let finish = unsafe { sqlite3_backup_finish(raw) };
        result?;
        if finish != 0 {
            return Err(error("finish SQLite backup", destination, finish));
        }
        drop(dest);
        self.verify(destination)
    }
}
impl SqliteDatabase for WindowsSqliteDatabase {
    fn initialize(&self, path: &Path) -> Result<(), MarshalError> {
        let connection = Connection::open(path, 2 | 4)?;
        connection.execute(path, "PRAGMA user_version=0;")?;
        self.verify(path)
    }
    fn backup(&self, source: &Path, destination: &Path) -> Result<(), MarshalError> {
        if destination.exists() {
            return Err(error("backup destination already exists", destination, 21));
        }
        self.copy(source, destination)
    }
    fn restore(&self, source: &Path, destination: &Path) -> Result<(), MarshalError> {
        if source == destination {
            return Err(error("restore source equals destination", source, 21));
        }
        self.copy(source, destination)
    }
    fn verify(&self, path: &Path) -> Result<(), MarshalError> {
        if self.query(path, "PRAGMA integrity_check;")? != "ok" {
            return Err(error("verify SQLite integrity", path, 11));
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    #[test]
    fn online_backup_includes_committed_wal_and_excludes_active_transaction() {
        let root = std::env::temp_dir().join(format!("marshal-sqlite-live-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let source = root.join("live.sqlite3");
        let backup = root.join("backup.sqlite3");
        let backend = WindowsSqliteDatabase;
        backend.initialize(&source).unwrap();
        let writer = Connection::open(&source, 2).unwrap();
        writer.execute(&source, "PRAGMA journal_mode=WAL; CREATE TABLE records(value INTEGER); INSERT INTO records VALUES(1); BEGIN IMMEDIATE; INSERT INTO records VALUES(2);").unwrap();
        backend.backup(&source, &backup).unwrap();
        assert_eq!(
            backend
                .query(&backup, "SELECT count(*) FROM records;")
                .unwrap(),
            "1"
        );
        writer.execute(&source, "COMMIT;").unwrap();
        backend.restore(&backup, &source).unwrap();
        assert_eq!(
            writer
                .query(&source, "SELECT count(*) FROM records;")
                .unwrap(),
            "1"
        );
        drop(writer);
        std::fs::remove_dir_all(root).unwrap();
    }
}

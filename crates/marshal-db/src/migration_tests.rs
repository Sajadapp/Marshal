#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic_in_result_fn)]
use super::*;
use std::cell::{Cell, RefCell};
fn sql(value: &str) -> Vec<u8> {
    format!("DROP DATABASE IF EXISTS `demo`;\nCREATE DATABASE `demo`;\nUSE `demo`;\nINSERT INTO records VALUES('{value}');\n-- Dump completed on fixture\n").into_bytes()
}
fn endpoint(port: u16) -> MigrationEndpoint {
    MigrationEndpoint {
        port,
        user: format!("user{port}"),
        password: format!("secret{port}"),
        mysql_exe: std::env::temp_dir().join("mysql.exe"),
        mysqldump_exe: std::env::temp_dir().join("mysqldump.exe"),
        expected_datadir: std::env::temp_dir().join(format!("data{port}")),
    }
}
fn root() -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "marshal-migration-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&p).unwrap();
    p
}
struct Fake {
    destination: RefCell<Option<Vec<u8>>>,
    imports: Cell<usize>,
    fail: bool,
    uncertain: bool,
    fail_recovery: bool,
    mismatch: bool,
    identities: Cell<usize>,
    identity_fail: bool,
    source_changed: bool,
    source_dumps: Cell<usize>,
}
impl Fake {
    fn new(exists: bool) -> Self {
        Self {
            destination: RefCell::new(exists.then(|| sql("old"))),
            imports: Cell::new(0),
            fail: false,
            uncertain: false,
            fail_recovery: false,
            mismatch: false,
            identities: Cell::new(0),
            identity_fail: false,
            source_changed: false,
            source_dumps: Cell::new(0),
        }
    }
}
impl MysqlExecutor for Fake {
    fn dump(&self, c: &MysqlSnapshotContext<'_>, p: &Path) -> Result<(), MarshalError> {
        assert_eq!(c.user, format!("user{}", c.port));
        assert_eq!(c.root_password, format!("secret{}", c.port));
        let bytes = if c.port == 1 {
            let n = self.source_dumps.get();
            self.source_dumps.set(n + 1);
            if self.source_changed && n > 0 {
                sql("changed")
            } else {
                sql("source")
            }
        } else {
            self.destination.borrow().clone().unwrap()
        };
        synced(p, &bytes)
    }
    fn import(&self, _: &MysqlSnapshotContext<'_>, sql: &[u8]) -> Result<(), MarshalError> {
        self.imports.set(self.imports.get() + 1);
        if self.uncertain {
            self.destination.replace(Some(b"in-flight".to_vec()));
            return Err(MarshalError::RecoveryRequired {
                resource: "demo".into(),
                detail: "injected uncertain server-side timeout".into(),
            });
        }
        if (self.fail && self.imports.get() == 1) || (self.fail_recovery && self.imports.get() == 2)
        {
            self.destination.replace(Some(b"partial".to_vec()));
            return Err(failure("demo", "injected partial import"));
        }
        self.destination
            .replace(Some(if self.mismatch && self.imports.get() == 1 {
                super::tests::sql("wrong")
            } else {
                sql.to_vec()
            }));
        Ok(())
    }
}
impl MigrationExecutor for Fake {
    fn identity(&self, e: &MigrationEndpoint, _: &str, _: &Path) -> Result<PathBuf, MarshalError> {
        self.identities.set(self.identities.get() + 1);
        if self.identity_fail && self.identities.get() > 2 {
            return Err(failure("demo", "identity changed"));
        }
        Ok(e.expected_datadir.clone())
    }
    fn exists(&self, c: &MysqlSnapshotContext<'_>, _: &Path) -> Result<bool, MarshalError> {
        Ok(c.port == 1 || self.destination.borrow().is_some())
    }
    fn remove_new(&self, _: &MysqlSnapshotContext<'_>, _: &Path) -> Result<(), MarshalError> {
        self.destination.replace(None);
        Ok(())
    }
}
#[test]
fn distinct_identity_credentials_and_verified_success() {
    let root = root();
    let f = Fake::new(true);
    let work = migrate_with(&root, &endpoint(1), &endpoint(2), "demo", true, &f).unwrap();
    assert_eq!(*f.destination.borrow(), Some(sql("source")));
    assert!(work.join("committed").is_file());
    assert!(work.join("destination-before.sql").is_file());
    assert!(!format!("{:?}", endpoint(1)).contains("secret1"));
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn same_port_same_datadir_and_unconsented_overwrite_refused_before_import() {
    for same in 0..3 {
        let root = root();
        let f = Fake::new(true);
        let a = endpoint(1);
        let mut b = endpoint(2);
        if same == 0 {
            b.port = 1;
        }
        if same == 1 {
            b.expected_datadir = a.expected_datadir.clone();
        }
        assert!(migrate_with(&root, &a, &b, "demo", false, &f).is_err());
        assert_eq!(f.imports.get(), 0);
        assert_eq!(*f.destination.borrow(), Some(sql("old")));
        fs::remove_dir_all(root).unwrap();
    }
}
#[test]
fn partial_import_and_verification_mismatch_recover_existing_or_remove_new() {
    for exists in [true, false] {
        for mismatch in [true, false] {
            let root = root();
            let mut f = Fake::new(exists);
            f.fail = !mismatch;
            f.mismatch = mismatch;
            let error =
                migrate_with(&root, &endpoint(1), &endpoint(2), "demo", true, &f).unwrap_err();
            assert!(error.to_string().contains("recovery verified"));
            assert_eq!(*f.destination.borrow(), exists.then(|| sql("old")));
            assert_eq!(
                fs::read_dir(root.join("backups/database-locks"))
                    .unwrap()
                    .count(),
                0
            );
            fs::remove_dir_all(root).unwrap();
        }
    }
}
#[test]
fn failed_recovery_or_identity_change_retains_lock_and_prevents_retry() {
    for changed in [true, false] {
        let root = root();
        let mut f = Fake::new(true);
        f.fail = true;
        f.fail_recovery = !changed;
        f.identity_fail = changed;
        assert_eq!(
            migrate_with(&root, &endpoint(1), &endpoint(2), "demo", true, &f)
                .unwrap_err()
                .code(),
            "E_RECOVERY_REQUIRED"
        );
        assert_eq!(
            migrate_with(&root, &endpoint(1), &endpoint(2), "demo", true, &f)
                .unwrap_err()
                .code(),
            "E_RECOVERY_REQUIRED"
        );
        let work = fs::read_dir(root.join("backups/laragon-migrations"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert!(work.join("intent.json").is_file());
        assert!(work.join("destination-before.sql").is_file());
        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
#[ignore = "requires MARSHAL_TEST_MYSQL_BIN; creates two isolated temporary servers only"]
fn native_two_server_migration_and_partial_failure_recovery() {
    use marshal_core::{ProcessHandle, ProcessSpec, ProcessSupervisor, StopStrategyKind};
    use marshal_platform::WindowsSupervisor;
    use std::process::Command;
    use std::time::{Duration, Instant};
    struct Server {
        supervisor: WindowsSupervisor,
        handle: ProcessHandle,
        endpoint: MigrationEndpoint,
    }
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.supervisor.kill_tree(&self.handle);
        }
    }
    fn launch(root: &Path, bin: &Path, label: &str) -> Server {
        let dir = root.join(label);
        fs::create_dir(&dir).unwrap();
        let data = dir.join("data");
        fs::create_dir(&data).unwrap();
        assert!(Command::new(bin.join("mysqld.exe"))
            .args(["--no-defaults", "--initialize-insecure"])
            .arg(format!("--basedir={}", bin.parent().unwrap().display()))
            .arg(format!("--datadir={}", data.display()))
            .arg(format!("--log-error={}", dir.join("server.log").display()))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success());
        let reservation = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = reservation.local_addr().unwrap().port();
        drop(reservation);
        let supervisor = WindowsSupervisor::new();
        let handle = supervisor
            .spawn(&ProcessSpec {
                id: label.into(),
                program: bin.join("mysqld.exe"),
                args: vec![
                    "--no-defaults".into(),
                    format!("--basedir={}", bin.parent().unwrap().display()),
                    format!("--datadir={}", data.display()),
                    format!("--port={port}"),
                    "--bind-address=127.0.0.1".into(),
                    "--mysqlx=OFF".into(),
                    "--skip-log-bin".into(),
                    "--event-scheduler=OFF".into(),
                ],
                working_dir: dir.clone(),
                stdout_path: dir.join("stdout.log"),
                stderr_path: dir.join("stderr.log"),
                stop_signal_path: dir.join("stop"),
                grace: Duration::from_secs(1),
                port: Some(port),
                stop_strategy: StopStrategyKind::StopSignalFile,
                env: vec![],
            })
            .unwrap();
        let e = MigrationEndpoint {
            port,
            user: "root".into(),
            password: String::new(),
            mysql_exe: bin.join("mysql.exe"),
            mysqldump_exe: bin.join("mysqldump.exe"),
            expected_datadir: data.clone(),
        };
        let server = Server {
            supervisor,
            handle,
            endpoint: e,
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let scratch = dir.join(format!(
                "probe-{}",
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            if NativeMysql
                .identity(&server.endpoint, "demo", &scratch)
                .is_ok()
            {
                break;
            }
            assert!(Instant::now() < deadline, "server startup timeout");
            std::thread::sleep(Duration::from_millis(50));
        }
        server
    }
    fn q(root: &Path, e: &MigrationEndpoint, sql: &str) -> String {
        query(
            &e.context("demo"),
            sql,
            &root.join(format!("q-{}", SEQUENCE.fetch_add(1, Ordering::Relaxed))),
        )
        .unwrap()
    }
    type SourceChange<'a> = Option<(&'a Path, &'a MigrationEndpoint)>;
    struct Fault<'a>(&'a NativeMysql, Cell<bool>, bool, SourceChange<'a>);
    impl MysqlExecutor for Fault<'_> {
        fn preflight(&self, c: &MysqlSnapshotContext<'_>, r: bool) -> Result<(), MarshalError> {
            self.0.preflight(c, r)
        }
        fn dump(&self, c: &MysqlSnapshotContext<'_>, p: &Path) -> Result<(), MarshalError> {
            self.0.dump(c, p)
        }
        fn import(&self, c: &MysqlSnapshotContext<'_>, s: &[u8]) -> Result<(), MarshalError> {
            if !self.1.replace(true) {
                if let Some((root, source)) = self.3 {
                    self.0.import(c, s)?;
                    query(
                        &source.context("demo"),
                        "UPDATE demo.records SET value=44;",
                        &root.join("source-changed-native.txt"),
                    )?;
                    return Ok(());
                }
                let text = String::from_utf8(s.to_vec()).unwrap();
                let broken = if self.2 {
                    text.replacen("INSERT INTO", "BROKEN_INSERT INTO", 1)
                } else {
                    text.replacen("VALUES (11)", "VALUES (999)", 1)
                };
                assert_ne!(text, broken);
                self.0.import(c, broken.as_bytes())
            } else {
                self.0.import(c, s)
            }
        }
    }
    impl MigrationExecutor for Fault<'_> {
        fn identity(
            &self,
            e: &MigrationEndpoint,
            d: &str,
            p: &Path,
        ) -> Result<PathBuf, MarshalError> {
            self.0.identity(e, d, p)
        }
        fn exists(&self, c: &MysqlSnapshotContext<'_>, p: &Path) -> Result<bool, MarshalError> {
            self.0.exists(c, p)
        }
        fn remove_new(&self, c: &MysqlSnapshotContext<'_>, p: &Path) -> Result<(), MarshalError> {
            self.0.remove_new(c, p)
        }
    }
    let bin = PathBuf::from(std::env::var_os("MARSHAL_TEST_MYSQL_BIN").unwrap());
    let root = root();
    let mut source = launch(&root, &bin, "source");
    let mut destination = launch(&root, &bin, "destination");
    for (s, user, password) in [
        (&mut source, "migration_source", "source-test-password"),
        (
            &mut destination,
            "migration_destination",
            "destination-test-password",
        ),
    ] {
        q(&root,&s.endpoint,&format!("CREATE USER '{user}'@'127.0.0.1' IDENTIFIED BY '{password}'; GRANT ALL PRIVILEGES ON *.* TO '{user}'@'127.0.0.1';"));
        s.endpoint.user = user.into();
        s.endpoint.password = password.into();
    }
    let src = &source.endpoint;
    let dst = &destination.endpoint;
    q(&root,src,"CREATE DATABASE demo; CREATE TABLE demo.records(value INT PRIMARY KEY) ENGINE=InnoDB; INSERT INTO demo.records VALUES(11); CREATE TABLE demo.legacy(value INT) ENGINE=MyISAM; INSERT INTO demo.legacy VALUES(12); CREATE VIEW demo.saved_view AS SELECT value FROM demo.records; CREATE PROCEDURE demo.saved_routine() SELECT 17; CREATE TRIGGER demo.saved_trigger BEFORE INSERT ON demo.records FOR EACH ROW SET NEW.value=NEW.value; CREATE EVENT demo.saved_event ON SCHEDULE EVERY 1 DAY DO SET @fixture=1;");
    q(&root,dst,"CREATE DATABASE unrelated; CREATE TABLE unrelated.keep_me(value INT); INSERT INTO unrelated.keep_me VALUES(7);");
    let mut wrong = src.clone();
    wrong.expected_datadir = dst.expected_datadir.clone();
    assert!(migrate_database(&root, &wrong, dst, "demo", false).is_err());
    let mut credentials = src.clone();
    credentials.password = "incorrect".into();
    assert!(migrate_database(&root, &credentials, dst, "demo", false).is_err());
    let work = migrate_database(&root, src, dst, "demo", false).unwrap();
    assert!(work.join("committed").is_file());
    assert_eq!(q(&root,dst,"SELECT value FROM demo.records; SELECT value FROM demo.legacy; SELECT value FROM unrelated.keep_me;").replace("\r\n","\n"),"11\n12\n7\n");
    assert!(migrate_database(&root, src, dst, "demo", false).is_err());
    q(&root, dst, "UPDATE demo.records SET value=22;");
    for partial in [true, false] {
        let fault = Fault(&NativeMysql, Cell::new(false), partial, None);
        let error = migrate_with(&root, src, dst, "demo", true, &fault).unwrap_err();
        assert!(error.to_string().contains("recovery verified"), "{error}");
        assert_eq!(
            q(&root, dst, "SELECT value FROM demo.records;").trim(),
            "22"
        );
    }
    let error = migrate_with(
        &root,
        src,
        dst,
        "demo",
        true,
        &Fault(&NativeMysql, Cell::new(false), false, Some((&root, src))),
    )
    .unwrap_err();
    assert!(error.to_string().contains("recovery verified"));
    assert_eq!(
        q(&root, dst, "SELECT value FROM demo.records;").trim(),
        "22"
    );
    assert_eq!(
        q(&root, src, "SELECT value FROM demo.records;").trim(),
        "44"
    );
    q(&root, src, "UPDATE demo.records SET value=11;");
    q(&root, dst, "DROP DATABASE demo;");
    let error = migrate_with(
        &root,
        src,
        dst,
        "demo",
        false,
        &Fault(&NativeMysql, Cell::new(false), true, None),
    )
    .unwrap_err();
    assert!(error.to_string().contains("recovery verified"), "{error}");
    assert_eq!(
        q(
            &root,
            dst,
            "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='demo';"
        )
        .trim(),
        "0"
    );
    assert_eq!(
        q(
            &root,
            src,
            "SELECT value FROM demo.records; SELECT value FROM demo.legacy;"
        )
        .replace("\r\n", "\n"),
        "11\n12\n"
    );
    assert_eq!(
        q(&root, dst, "SELECT value FROM unrelated.keep_me;").trim(),
        "7"
    );
    // Actual native client timeout: isolated server only, read-only SLEEP statement.
    // A killed client does not prove server-side completion; operation remains uncertain.
    let mut client = command(&dst.mysql_exe, &dst.context("demo"))
        .unwrap()
        .args(["--execute", "SELECT SLEEP(10);"])
        .spawn()
        .unwrap();
    let error = crate::mysql::wait_with_budget(
        &mut client,
        "import database",
        "demo",
        None,
        Duration::from_millis(100),
    )
    .unwrap_err();
    assert_eq!(error.code(), "E_RECOVERY_REQUIRED");
    assert!(client.try_wait().unwrap().is_some());
    let a = source.handle.pid;
    let b = destination.handle.pid;
    source.supervisor.kill_tree(&source.handle).unwrap();
    destination
        .supervisor
        .kill_tree(&destination.handle)
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while (source.supervisor.is_pid_alive(a) || destination.supervisor.is_pid_alive(b))
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!source.supervisor.is_pid_alive(a) && !destination.supervisor.is_pid_alive(b));
    drop(source);
    drop(destination);
    for attempt in 0..50 {
        match fs::remove_dir_all(&root) {
            Ok(()) => break,
            Err(error) if attempt == 49 => panic!("isolated fixture cleanup failed: {error}"),
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

#[test]
fn uncertain_native_writes_never_race_automatic_recovery() {
    let root = root();
    let mut executor = Fake::new(true);
    executor.uncertain = true;
    let error =
        migrate_with(&root, &endpoint(1), &endpoint(2), "demo", true, &executor).unwrap_err();
    assert_eq!(error.code(), "E_RECOVERY_REQUIRED");
    assert_eq!(executor.imports.get(), 1);
    assert!(error
        .to_string()
        .contains("automatic recovery was not attempted"));
    assert_eq!(
        fs::read_dir(root.join("backups/database-locks"))
            .unwrap()
            .count(),
        1
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn source_changes_are_not_success_and_destination_is_recovered() {
    let root = root();
    let mut executor = Fake::new(true);
    executor.source_changed = true;
    let error =
        migrate_with(&root, &endpoint(1), &endpoint(2), "demo", true, &executor).unwrap_err();
    assert!(error.to_string().contains("recovery verified"));
    assert_eq!(*executor.destination.borrow(), Some(sql("old")));
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn migration_matrix_rejects_mariadb_mixed_and_unknown_versions() {
    validate_migration_server("8.4.3\tMySQL Community Server - GPL\n").unwrap();
    for version in [
        "11.4.0-MariaDB\tMariaDB",
        "8.0.40\tMySQL",
        "8.4.4\tMySQL",
        "8.4.3\tunknown",
        "8.4.3",
    ] {
        assert!(validate_migration_server(version).is_err());
    }
}

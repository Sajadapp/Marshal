#![allow(clippy::unwrap_used)]
use super::*;
use std::cell::{Cell, RefCell};

fn sql(value: &str) -> Vec<u8> {
    format!("-- fixture\nDROP DATABASE IF EXISTS `demo`;\nCREATE DATABASE `demo`;\nUSE `demo`;\nCREATE TABLE records(value TEXT);\nINSERT INTO records VALUES('{value}');\n-- Dump completed on fixture\n").into_bytes()
}
struct FakeMysql {
    state: RefCell<Vec<u8>>,
    dumps: Cell<usize>,
    imports: Cell<usize>,
    fail_dump: Cell<Option<usize>>,
    fail_import: Cell<Option<usize>>,
    corrupt_dump: Cell<Option<usize>>,
}
impl FakeMysql {
    fn new() -> Self {
        Self {
            state: RefCell::new(sql("snapshot")),
            dumps: Cell::new(0),
            imports: Cell::new(0),
            fail_dump: Cell::new(None),
            fail_import: Cell::new(None),
            corrupt_dump: Cell::new(None),
        }
    }
}
impl MysqlExecutor for FakeMysql {
    fn dump(&self, _: &MysqlSnapshotContext<'_>, path: &Path) -> Result<(), MarshalError> {
        let call = self.dumps.get() + 1;
        self.dumps.set(call);
        if self.fail_dump.get() == Some(call) {
            return Err(fail("injected dump failure"));
        }
        let bytes = if self.corrupt_dump.get() == Some(call) {
            Vec::new()
        } else {
            self.state.borrow().clone()
        };
        fs::write(path, bytes).map_err(|e| io(path, e))
    }
    fn import(&self, _: &MysqlSnapshotContext<'_>, bytes: &[u8]) -> Result<(), MarshalError> {
        let call = self.imports.get() + 1;
        self.imports.set(call);
        if self.fail_import.get() == Some(call) {
            *self.state.borrow_mut() = sql("partially-mutated");
            return Err(fail("injected SQL write/import failure"));
        }
        *self.state.borrow_mut() = bytes.to_vec();
        Ok(())
    }
}
fn context() -> MysqlSnapshotContext<'static> {
    MysqlSnapshotContext {
        user: "root",
        mysqldump_exe: Some(Path::new("fake-dump")),
        mysql_exe: Some(Path::new("fake-client")),
        port: 1,
        root_password: "",
        db_name: "demo",
    }
}
fn fixture() -> (PathBuf, PathBuf, FakeMysql) {
    let root = std::env::temp_dir().join(format!("marshal-snapshot-b-{}", unique()));
    let doc = root.join("www");
    fs::create_dir_all(doc.join("demo/empty")).unwrap();
    fs::write(doc.join("demo/content.txt"), b"snapshot-files").unwrap();
    (root, doc, FakeMysql::new())
}
fn full(root: &Path, doc: &Path, mysql: &FakeMysql) -> SnapshotManifest {
    snapshot_create_with_executor(root, doc, "demo", None, Some(context()), mysql).unwrap()
}
fn mutate(doc: &Path, mysql: &FakeMysql) {
    fs::write(doc.join("demo/content.txt"), b"live-files").unwrap();
    *mysql.state.borrow_mut() = sql("live-database");
}
fn restore(
    root: &Path,
    doc: &Path,
    id: &str,
    mysql: &FakeMysql,
    hook: &dyn Fn(RestoreStage) -> Result<(), MarshalError>,
) -> Result<SnapshotManifest, MarshalError> {
    snapshot_restore_with_executor(root, doc, "demo", id, Some(context()), mysql, hook)
}
fn assert_original(doc: &Path, mysql: &FakeMysql) {
    assert_eq!(
        fs::read(doc.join("demo/content.txt")).unwrap(),
        b"live-files"
    );
    assert_eq!(*mysql.state.borrow(), sql("live-database"));
}

#[test]
fn full_creation_dump_failure_or_empty_artifact_never_publishes_files_only() {
    for empty in [false, true] {
        let (root, doc, mysql) = fixture();
        if empty {
            mysql.corrupt_dump.set(Some(1));
        } else {
            mysql.fail_dump.set(Some(1));
        }
        assert!(
            snapshot_create_with_executor(&root, &doc, "demo", None, Some(context()), &mysql)
                .is_err()
        );
        assert!(snapshot_list(&root, "demo").unwrap().is_empty());
        assert_eq!(
            fs::read_dir(snapshot_project_dir(&root, "demo"))
                .unwrap()
                .count(),
            0
        );
        assert_eq!(
            fs::read(doc.join("demo/content.txt")).unwrap(),
            b"snapshot-files"
        );
        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn explicit_files_only_and_legacy_files_only_restore_without_database() {
    let (root, doc, mysql) = fixture();
    let manifest = snapshot_create(&root, &doc, "demo", None, None).unwrap();
    assert!(!manifest.has_database);
    assert_eq!(manifest.database_sha256, None);
    let path = snapshot_project_dir(&root, "demo")
        .join(&manifest.id)
        .join("manifest.json");
    let mut json: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    for field in ["manifest_version", "database_sha256", "database_size_bytes"] {
        json.as_object_mut().unwrap().remove(field);
    }
    fs::write(&path, serde_json::to_vec(&json).unwrap()).unwrap();
    mutate(&doc, &mysql);
    let legacy = snapshot_restore(&root, &doc, "demo", &manifest.id, None).unwrap();
    assert_eq!(legacy.manifest_version, 1);
    assert_eq!(
        fs::read(doc.join("demo/content.txt")).unwrap(),
        b"snapshot-files"
    );
    assert!(doc.join("demo/empty").is_dir());
    assert_eq!(mysql.imports.get(), 0);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn missing_corrupt_and_legacy_sql_are_rejected_before_live_mutation() {
    for mode in [
        "missing", "digest", "empty", "legacy", "identity", "version",
    ] {
        let (root, doc, mysql) = fixture();
        let manifest = full(&root, &doc, &mysql);
        mutate(&doc, &mysql);
        let dir = snapshot_project_dir(&root, "demo").join(&manifest.id);
        match mode {
            "missing" => fs::remove_file(dir.join("database.sql")).unwrap(),
            "digest" => fs::write(dir.join("database.sql"), sql("tampered")).unwrap(),
            other => {
                let mut changed = manifest.clone();
                match other {
                    "legacy" => {
                        changed.manifest_version = 1;
                        changed.database_sha256 = None;
                        changed.database_size_bytes = None;
                    }
                    "identity" => changed.project = "other".into(),
                    "version" => changed.manifest_version = 99,
                    _ => {
                        fs::write(dir.join("database.sql"), []).unwrap();
                        changed.database_sha256 = Some(sha256_hex(&[]));
                        changed.database_size_bytes = Some(0);
                    }
                }
                fs::write(
                    dir.join("manifest.json"),
                    serde_json::to_vec(&changed).unwrap(),
                )
                .unwrap();
            }
        }
        assert!(
            restore(&root, &doc, &manifest.id, &mysql, &|_| Ok(())).is_err(),
            "mode {mode}"
        );
        assert_original(&doc, &mysql);
        assert_eq!(mysql.imports.get(), 0);
        assert_eq!(snapshot_list(&root, "demo").unwrap().len(), 1);
        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn missing_native_import_executable_is_rejected_before_mutation() {
    let (root, doc, mysql) = fixture();
    let manifest = full(&root, &doc, &mysql);
    mutate(&doc, &mysql);
    let missing = root.join("missing-client.exe");
    let mut context = context();
    context.mysql_exe = Some(&missing);
    let error = snapshot_restore(&root, &doc, "demo", &manifest.id, Some(context)).unwrap_err();
    assert_eq!(error.code(), "E_DATABASE");
    assert_original(&doc, &mysql);
    assert!(!snapshot_project_dir(&root, "demo")
        .join(".operation.lock")
        .exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn unsafe_restore_paths_fail_before_database_or_file_mutation() {
    for name in [
        "../escape",
        ".. /escape",
        "CON",
        "sub/NUL.txt",
        "trailing./file",
        "file.php:stream",
    ] {
        assert!(
            safe_extract_target(Path::new("C:/isolated-stage"), name).is_err(),
            "{name}"
        );
    }
    let (root, doc, mysql) = fixture();
    let mut manifest = full(&root, &doc, &mysql);
    mutate(&doc, &mysql);
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    zip.write_file("xx/escape", |out| out.write_all(b"escape"))
        .unwrap();
    let mut bytes = zip.finish().unwrap().into_inner();
    // Inject the hostile path after writing so writer validation/normalization
    // cannot silently turn this into a safe archive. Patch both header names.
    let offsets: Vec<_> = bytes
        .windows(9)
        .enumerate()
        .filter_map(|(i, value)| (value == b"xx/escape").then_some(i))
        .collect();
    assert_eq!(offsets.len(), 2);
    for offset in offsets {
        bytes[offset..offset + 9].copy_from_slice(b"../escape");
    }
    manifest.files_sha256 = sha256_hex(&bytes);
    manifest.files_size_bytes = bytes.len() as u64;
    let snapshot = snapshot_project_dir(&root, "demo").join(&manifest.id);
    fs::write(snapshot.join("files.zip"), bytes).unwrap();
    fs::write(
        snapshot.join("manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    assert!(restore(&root, &doc, &manifest.id, &mysql, &|_| Ok(())).is_err());
    assert_original(&doc, &mysql);
    assert_eq!(mysql.imports.get(), 0);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn failures_before_commit_and_after_mutation_verify_recovery() {
    for stage in [
        RestoreStage::Staged,
        RestoreStage::SafetySaved,
        RestoreStage::DatabaseImported,
        RestoreStage::FilesSwapped,
    ] {
        let (root, doc, mysql) = fixture();
        let manifest = full(&root, &doc, &mysql);
        mutate(&doc, &mysql);
        let error = restore(&root, &doc, &manifest.id, &mysql, &|current| {
            if current == stage {
                Err(fail("injected transaction failure"))
            } else {
                Ok(())
            }
        })
        .unwrap_err();
        assert_eq!(error.code(), "E_RESTORE_FAILED");
        assert!(error.to_string().contains("recovery verified"));
        assert_original(&doc, &mysql);
        assert!(!snapshot_project_dir(&root, "demo")
            .join(".operation.lock")
            .exists());
        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn partial_sql_import_failure_recovers_original_database_and_files() {
    let (root, doc, mysql) = fixture();
    let manifest = full(&root, &doc, &mysql);
    mutate(&doc, &mysql);
    mysql.fail_import.set(Some(1));
    let error = restore(&root, &doc, &manifest.id, &mysql, &|_| Ok(())).unwrap_err();
    assert!(error.to_string().contains("recovery verified"));
    assert_eq!(mysql.imports.get(), 2);
    assert_original(&doc, &mysql);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn failed_database_or_file_recovery_retains_artifacts_and_blocks_next_operation() {
    for fail_database in [true, false] {
        let (root, doc, mysql) = fixture();
        let manifest = full(&root, &doc, &mysql);
        mutate(&doc, &mysql);
        if fail_database {
            mysql.fail_import.set(Some(2));
        }
        let error = restore(&root, &doc, &manifest.id, &mysql, &|stage| {
            if stage == RestoreStage::FilesSwapped
                || (!fail_database && stage == RestoreStage::RecoverFiles)
            {
                Err(fail("injected recovery failure"))
            } else {
                Ok(())
            }
        })
        .unwrap_err();
        assert_eq!(error.code(), "E_RECOVERY_REQUIRED");
        let work = fs::read_dir(&doc)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(".marshal-recovery-")
            })
            .unwrap();
        assert!(work.join("database-before.sql").is_file());
        assert!(work.join("transaction.json").is_file());
        if !fail_database {
            assert_eq!(
                fs::read(work.join("original-files/content.txt")).unwrap(),
                b"live-files"
            );
        }
        assert_eq!(
            snapshot_create(&root, &doc, "demo", None, None)
                .unwrap_err()
                .code(),
            "E_RECOVERY_REQUIRED"
        );
        assert!(work.exists());
        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn successful_full_restore_verifies_both_resources_then_cleans_recovery() {
    let (root, doc, mysql) = fixture();
    let manifest = full(&root, &doc, &mysql);
    assert!(manifest.database_sha256.is_some());
    assert!(manifest.database_size_bytes.unwrap() > 0);
    mutate(&doc, &mysql);
    restore(&root, &doc, &manifest.id, &mysql, &|_| Ok(())).unwrap();
    assert_eq!(*mysql.state.borrow(), sql("snapshot"));
    assert_eq!(
        fs::read(doc.join("demo/content.txt")).unwrap(),
        b"snapshot-files"
    );
    assert_eq!(fs::read_dir(&doc).unwrap().count(), 1);
    fs::remove_dir_all(root).unwrap();
}

#[test]
#[ignore = "requires MARSHAL_TEST_MYSQL_BIN; starts only an isolated temporary MySQL instance"]
fn isolated_mysql_mixed_engines_snapshot_and_generic_backup_recover_real_data() {
    use marshal_core::{ProcessHandle, ProcessSpec, ProcessSupervisor, StopStrategyKind};
    use marshal_platform::WindowsSupervisor;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    struct Server {
        supervisor: WindowsSupervisor,
        handle: ProcessHandle,
    }
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.supervisor.kill_tree(&self.handle);
        }
    }
    let bin = PathBuf::from(std::env::var_os("MARSHAL_TEST_MYSQL_BIN").unwrap());
    let (root, doc, _) = fixture();
    let data = root.join("isolated-mysql");
    fs::create_dir(&data).unwrap();
    let error_log = root.join("isolated-mysql.log");
    let base = bin.parent().unwrap();
    let initialized = Command::new(bin.join("mysqld.exe"))
        .arg("--no-defaults")
        .arg("--initialize-insecure")
        .arg(format!("--basedir={}", base.display()))
        .arg(format!("--datadir={}", data.display()))
        .arg(format!("--log-error={}", error_log.display()))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(
        initialized.success(),
        "isolated initialization failed; inspect {}",
        error_log.display()
    );
    let reservation = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = reservation.local_addr().unwrap().port();
    drop(reservation);
    let spec = ProcessSpec {
        id: "isolated-mysql".into(),
        program: bin.join("mysqld.exe"),
        args: vec![
            "--no-defaults".into(),
            format!("--basedir={}", base.display()),
            format!("--datadir={}", data.display()),
            format!("--log-error={}", error_log.display()),
            format!("--pid-file={}", root.join("mysql.pid").display()),
            "--bind-address=127.0.0.1".into(),
            "--mysqlx=OFF".into(),
            "--skip-log-bin".into(),
            "--event-scheduler=OFF".into(),
            format!("--port={port}"),
        ],
        working_dir: root.clone(),
        stdout_path: root.join("server-stdout.log"),
        stderr_path: root.join("server-stderr.log"),
        stop_signal_path: root.join("stop.signal"),
        grace: Duration::from_secs(1),
        port: Some(port),
        stop_strategy: StopStrategyKind::StopSignalFile,
        env: Vec::new(),
    };
    let supervisor = WindowsSupervisor::new();
    let handle = supervisor.spawn(&spec).unwrap();
    let server = Server { supervisor, handle };
    let query = |sql: &str| {
        Command::new(bin.join("mysql.exe"))
            .args([
                "--no-defaults",
                "--protocol=TCP",
                "--host=127.0.0.1",
                "--user=root",
                "--connect-timeout=1",
                "-N",
                "-B",
            ])
            .arg(format!("--port={port}"))
            .arg("--execute")
            .arg(sql)
            .env_remove("MYSQL_PWD")
            .output()
            .unwrap()
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        assert!(
            server.supervisor.is_alive(&server.handle),
            "isolated server exited; inspect {}",
            error_log.display()
        );
        let out = query("SELECT @@datadir;");
        if out.status.success() {
            let reported = PathBuf::from(String::from_utf8(out.stdout).unwrap().trim());
            assert_eq!(
                fs::canonicalize(reported).unwrap(),
                fs::canonicalize(&data).unwrap(),
                "refuse to mutate a server outside the isolated fixture"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "isolated server did not become ready"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(query("CREATE DATABASE demo; CREATE TABLE demo.transactional(value INT) ENGINE=InnoDB; INSERT INTO demo.transactional VALUES(1); CREATE TABLE demo.nontransactional(value INT) ENGINE=MyISAM; INSERT INTO demo.nontransactional VALUES(1); CREATE DATABASE unrelated; CREATE TABLE unrelated.keep_me(value INT); INSERT INTO unrelated.keep_me VALUES(7);").status.success());
    assert!(query("CREATE VIEW demo.saved_view AS SELECT value FROM demo.transactional; CREATE PROCEDURE demo.saved_routine() SELECT 'line\n-- meaningful\n'; CREATE TRIGGER demo.saved_trigger BEFORE INSERT ON demo.transactional FOR EACH ROW SET NEW.value=NEW.value; CREATE EVENT demo.saved_event ON SCHEDULE EVERY 1 DAY DO SET @marshal_fixture=1;").status.success());
    let dump = bin.join("mysqldump.exe");
    let client = bin.join("mysql.exe");
    let ctx = || MysqlSnapshotContext {
        user: "root",
        mysqldump_exe: Some(&dump),
        mysql_exe: Some(&client),
        port,
        root_password: "",
        db_name: "demo",
    };
    let manifest = snapshot_create(&root, &doc, "demo", None, Some(ctx())).unwrap();
    assert!(query(
        "UPDATE demo.transactional SET value=2; UPDATE demo.nontransactional SET value=2;"
    )
    .status
    .success());
    fs::write(doc.join("demo/content.txt"), b"live-files").unwrap();
    // A checksum-valid but invalid SQL stream mutates the temporary database before
    // the real client exits nonzero. Recovery must restore its previous rows/objects.
    let snapshot = snapshot_project_dir(&root, "demo").join(&manifest.id);
    let original_sql = fs::read(snapshot.join("database.sql")).unwrap();
    let broken_sql = String::from_utf8(original_sql.clone())
        .unwrap()
        .replacen("INSERT INTO", "BROKEN_INSERT INTO", 1)
        .into_bytes();
    assert_ne!(original_sql, broken_sql);
    let mut broken_manifest = manifest.clone();
    broken_manifest.database_sha256 = Some(sha256_hex(&broken_sql));
    broken_manifest.database_size_bytes = Some(broken_sql.len() as u64);
    fs::write(snapshot.join("database.sql"), broken_sql).unwrap();
    fs::write(
        snapshot.join("manifest.json"),
        serde_json::to_vec(&broken_manifest).unwrap(),
    )
    .unwrap();
    let import_error =
        snapshot_restore(&root, &doc, "demo", &manifest.id, Some(ctx())).unwrap_err();
    assert!(
        import_error.to_string().contains("recovery verified"),
        "{import_error}"
    );
    assert_eq!(
        String::from_utf8(query("SELECT value FROM demo.transactional;").stdout)
            .unwrap()
            .trim(),
        "2"
    );
    fs::write(snapshot.join("database.sql"), original_sql).unwrap();
    fs::write(
        snapshot.join("manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let error = snapshot_restore_with_executor(
        &root,
        &doc,
        "demo",
        &manifest.id,
        Some(ctx()),
        &NativeMysql,
        &|stage| {
            if stage == RestoreStage::FilesSwapped {
                Err(fail("injected real database/file commit failure"))
            } else {
                Ok(())
            }
        },
    )
    .unwrap_err();
    assert!(error.to_string().contains("recovery verified"), "{error}");
    assert_eq!(
        String::from_utf8(
            query("SELECT value FROM demo.transactional;SELECT value FROM demo.nontransactional;")
                .stdout
        )
        .unwrap()
        .replace("\r\n", "\n"),
        "2\n2\n"
    );
    assert_eq!(
        fs::read(doc.join("demo/content.txt")).unwrap(),
        b"live-files"
    );
    snapshot_restore(&root, &doc, "demo", &manifest.id, Some(ctx())).unwrap();
    assert_eq!(
        String::from_utf8(
            query("SELECT value FROM demo.transactional;SELECT value FROM demo.nontransactional;")
                .stdout
        )
        .unwrap()
        .replace("\r\n", "\n"),
        "1\n1\n"
    );
    assert_eq!(
        String::from_utf8(query("SELECT value FROM unrelated.keep_me;").stdout)
            .unwrap()
            .replace("\r\n", "\n"),
        "7\n"
    );
    let instance = marshal_db::DatabaseInstance {
        engine: marshal_db::DatabaseEngine::MySql,
        instance: "demo".into(),
        port: Some(port),
        data_dir: data.clone(),
        config_path: None,
        connection_summary: "isolated".into(),
    };
    let backup = marshal_db::create_backup(&root, &instance, None, None, Some(&ctx())).unwrap();
    let mut wrong_owner = instance.clone();
    wrong_owner.data_dir = root.join("not-server-data");
    fs::create_dir(&wrong_owner.data_dir).unwrap();
    assert!(
        marshal_db::create_backup(&root, &wrong_owner, None, None, Some(&ctx()))
            .unwrap_err()
            .to_string()
            .contains("data directory differs")
    );
    assert!(query("UPDATE demo.transactional SET value=3;")
        .status
        .success());
    let generic_error = marshal_db::restore_with_hook(
        &root,
        &instance,
        &backup.manifest.id,
        true,
        false,
        None,
        Some(&ctx()),
        &|stage| {
            if stage == marshal_db::RestoreStage::Swapped {
                Err(fail("injected generic database commit failure"))
            } else {
                Ok(())
            }
        },
    )
    .unwrap_err();
    assert!(
        generic_error.to_string().contains("recovery verified"),
        "{generic_error}"
    );
    assert_eq!(
        String::from_utf8(query("SELECT value FROM demo.transactional;").stdout)
            .unwrap()
            .trim(),
        "3"
    );
    marshal_db::restore_with_hook(
        &root,
        &instance,
        &backup.manifest.id,
        true,
        false,
        None,
        Some(&ctx()),
        &|_| Ok(()),
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(query("SELECT value FROM demo.transactional;").stdout)
            .unwrap()
            .replace("\r\n", "\n"),
        "1\n"
    );
    let fixture_pid: u32 = fs::read_to_string(root.join("mysql.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    server.supervisor.kill_tree(&server.handle).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while server.supervisor.is_pid_alive(fixture_pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !server.supervisor.is_pid_alive(fixture_pid),
        "fixture process tree did not exit"
    );
    drop(server);
    for attempt in 0..50 {
        match fs::remove_dir_all(&root) {
            Ok(()) => break,
            Err(error) if attempt == 49 => panic!("isolated fixture cleanup failed: {error}"),
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

#[test]
fn capture_enforces_shared_limits_and_never_publishes_rejected_manifest() {
    for (entries, bytes, ok) in [(2, 14, true), (1, 14, false), (2, 13, false), (3, 15, true)] {
        let (root, doc, _) = fixture();
        let result = snapshot_create_limited(
            &root,
            &doc,
            "demo",
            None,
            None,
            &NativeMysql,
            Limits { entries, bytes },
        );
        assert_eq!(result.is_ok(), ok, "entries={entries} bytes={bytes}");
        assert_eq!(snapshot_list(&root, "demo").unwrap().len(), usize::from(ok));
        if let Ok(manifest) = result {
            snapshot_restore(&root, &doc, "demo", &manifest.id, None).unwrap();
        }
        let parent = snapshot_project_dir(&root, "demo");
        if parent.exists() {
            assert!(!fs::read_dir(parent).unwrap().any(|x| x
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".pending")));
        }
        assert_eq!(
            fs::read(doc.join("demo/content.txt")).unwrap(),
            b"snapshot-files"
        );
    }
}
#[test]
fn capture_actual_growth_after_preflight_is_not_published() {
    let (root, doc, _) = fixture();
    let source = doc.join("demo");
    preflight_tree(
        &source,
        &source,
        &mut Budget::new(Limits {
            entries: 2,
            bytes: 14,
        }),
    )
    .unwrap();
    fs::write(
        source.join("content.txt"),
        b"more than fourteen actual bytes",
    )
    .unwrap();
    let path = root.join("growth.zip");
    let mut zip = zip::ZipWriter::new(File::create(path).unwrap());
    assert!(add_dir_to_zip(
        &mut zip,
        &source,
        &source,
        &mut Budget::new(Limits {
            entries: 2,
            bytes: 14
        })
    )
    .is_err());
    assert!(snapshot_list(&root, "demo").unwrap().is_empty());
}

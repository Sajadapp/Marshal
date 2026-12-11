#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use marshal_platform::WindowsSqliteDatabase;

fn instance(root: &Path) -> DatabaseInstance {
    let dir = root.join("data/db/sqlite/app");
    fs::create_dir_all(&dir).unwrap();
    let inst = DatabaseInstance {
        engine: DatabaseEngine::Sqlite,
        instance: "app".into(),
        port: None,
        data_dir: dir,
        config_path: None,
        connection_summary: "test".into(),
    };
    WindowsSqliteDatabase
        .initialize(&sqlite_db_file(&inst))
        .unwrap();
    WindowsSqliteDatabase
        .execute(
            &sqlite_db_file(&inst),
            "CREATE TABLE data(value TEXT);INSERT INTO data VALUES('original');",
        )
        .unwrap();
    inst
}
fn root(label: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "marshal-db-bundle-b-{label}-{}",
        next_backup_id().0
    ));
    fs::create_dir_all(&root).unwrap();
    root
}
fn value(inst: &DatabaseInstance) -> String {
    WindowsSqliteDatabase
        .query(&sqlite_db_file(inst), "SELECT value FROM data;")
        .unwrap()
}

#[test]
fn backup_tamper_detection_unconfirmed_rejection_and_rollback() {
    let root = root("restore");
    let inst = instance(&root);
    let backend = WindowsSqliteDatabase;
    let created = create_backup(&root, &inst, None, Some(&backend), None).unwrap();
    assert_eq!(created.manifest.format, BackupFormat::SqliteOnline);
    backend
        .execute(&sqlite_db_file(&inst), "UPDATE data SET value='mutated';")
        .unwrap();
    assert_eq!(
        restore_with_hook(
            &root,
            &inst,
            &created.manifest.id,
            false,
            false,
            Some(&backend),
            None,
            &|_| Ok(())
        )
        .unwrap_err()
        .code(),
        "E_CONFIRMATION_REQUIRED"
    );
    assert_eq!(value(&inst), "mutated");
    let error = restore_with_hook(
        &root,
        &inst,
        &created.manifest.id,
        true,
        false,
        Some(&backend),
        None,
        &|stage| {
            if stage == RestoreStage::Swapped {
                Err(MarshalError::RestoreFailed(
                    "injected after mutation".into(),
                ))
            } else {
                Ok(())
            }
        },
    )
    .unwrap_err();
    assert_eq!(error.code(), "E_RESTORE_FAILED");
    assert!(error.to_string().contains("recovery verified"));
    assert_eq!(value(&inst), "mutated");
    restore_with_hook(
        &root,
        &inst,
        &created.manifest.id,
        true,
        false,
        Some(&backend),
        None,
        &|_| Ok(()),
    )
    .unwrap();
    assert_eq!(value(&inst), "original");
    let payload = backups_dir(&root, inst.engine, "app")
        .join(&created.manifest.id)
        .join(&created.manifest.payload_name);
    fs::write(payload, b"tampered").unwrap();
    assert_eq!(
        restore_with_hook(
            &root,
            &inst,
            &created.manifest.id,
            true,
            false,
            Some(&backend),
            None,
            &|_| Ok(())
        )
        .unwrap_err()
        .code(),
        "E_BACKUP_CORRUPT"
    );
    assert_eq!(value(&inst), "original");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn retention_prunes_oldest_backups_keeping_latest_n() {
    let root = root("retention");
    let inst = instance(&root);
    let backend = WindowsSqliteDatabase;
    create_backup(&root, &inst, None, Some(&backend), None).unwrap();
    create_backup(&root, &inst, None, Some(&backend), None).unwrap();
    let newest = create_backup(&root, &inst, Some(2), Some(&backend), None).unwrap();
    assert_eq!(newest.pruned.len(), 1);
    assert_eq!(
        list_backups_for_instance(&root, inst.engine, "app")
            .unwrap()
            .len(),
        2
    );
    assert!(create_backup(&root, &inst, Some(0), Some(&backend), None).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn retention_preserves_unverified_material_and_obeys_restore_lock() {
    let root = root("retention-safety");
    let inst = instance(&root);
    let backend = WindowsSqliteDatabase;
    create_backup(&root, &inst, None, Some(&backend), None).unwrap();
    let parent = backups_dir(&root, inst.engine, "app");
    for name in [".pending-interrupted", "manual-recovery", "corrupt-backup"] {
        fs::create_dir(parent.join(name)).unwrap();
        fs::write(parent.join(name).join("keep"), b"retained").unwrap();
    }
    assert!(prune_backups(&root, inst.engine, "app", 0).is_err());
    let lock = MaintenanceLock::acquire(&parent).unwrap();
    assert_eq!(
        prune_backups(&root, inst.engine, "app", 1)
            .unwrap_err()
            .code(),
        "E_RECOVERY_REQUIRED"
    );
    drop(lock);
    create_backup(&root, &inst, Some(1), Some(&backend), None).unwrap();
    for name in [".pending-interrupted", "manual-recovery", "corrupt-backup"] {
        assert_eq!(
            fs::read(parent.join(name).join("keep")).unwrap(),
            b"retained"
        );
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn restore_rejects_manifest_identity_and_locks_before_artifact_reads() {
    let root = root("identity-lock");
    let inst = instance(&root);
    let backend = WindowsSqliteDatabase;
    let backup = create_backup(&root, &inst, None, Some(&backend), None).unwrap();
    backend
        .execute(&sqlite_db_file(&inst), "UPDATE data SET value='live';")
        .unwrap();
    let parent = backups_dir(&root, inst.engine, "app");
    let path = parent.join(&backup.manifest.id).join("manifest.json");
    let mut manifest = backup.manifest.clone();
    manifest.id = "different-backup".into();
    fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    let restore = || {
        restore_with_hook(
            &root,
            &inst,
            &backup.manifest.id,
            true,
            false,
            Some(&backend),
            None,
            &|_| Ok(()),
        )
    };
    assert_eq!(restore().unwrap_err().code(), "E_BACKUP_CORRUPT");
    let lock = MaintenanceLock::acquire(&parent).unwrap();
    // An existing maintenance operation wins even over corrupt/missing artifacts.
    fs::remove_file(path).unwrap();
    assert_eq!(restore().unwrap_err().code(), "E_RECOVERY_REQUIRED");
    assert_eq!(value(&inst), "live");
    drop(lock);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn every_server_engine_refuses_unconfigured_raw_backup() {
    let root = root("server-refusal");
    let mut inst = instance(&root);
    for engine in [
        DatabaseEngine::MySql,
        DatabaseEngine::MariaDb,
        DatabaseEngine::Postgres,
        DatabaseEngine::Redis,
    ] {
        inst.engine = engine;
        let error = create_backup(&root, &inst, None, None, None).unwrap_err();
        assert_eq!(error.code(), "E_DATABASE");
        assert!(error
            .to_string()
            .contains("raw live directory copying is disabled"));
        assert!(!backups_dir(&root, engine, "app").exists());
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn legacy_sqlite_backup_can_restore_only_if_it_is_a_valid_database() {
    let root = root("legacy");
    let inst = instance(&root);
    let backend = WindowsSqliteDatabase;
    let created = create_backup(&root, &inst, None, Some(&backend), None).unwrap();
    let path = backups_dir(&root, inst.engine, "app")
        .join(&created.manifest.id)
        .join("manifest.json");
    let mut json: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    json.as_object_mut().unwrap().remove("format");
    fs::write(&path, serde_json::to_vec(&json).unwrap()).unwrap();
    restore_with_hook(
        &root,
        &inst,
        &created.manifest.id,
        true,
        false,
        Some(&backend),
        None,
        &|_| Ok(()),
    )
    .unwrap();
    assert_eq!(value(&inst), "original");
    let mut manifest = created.manifest;
    manifest.payload_name = "../escape".into();
    fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    assert_eq!(
        verify_backup_dir(path.parent().unwrap())
            .unwrap_err()
            .code(),
        "E_BACKUP_CORRUPT"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn failed_sqlite_recovery_retains_real_safety_database_and_lock() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct RecoveryFails(AtomicUsize);
    impl SqliteDatabase for RecoveryFails {
        fn initialize(&self, path: &Path) -> Result<(), MarshalError> {
            WindowsSqliteDatabase.initialize(path)
        }
        fn backup(&self, source: &Path, destination: &Path) -> Result<(), MarshalError> {
            WindowsSqliteDatabase.backup(source, destination)
        }
        fn verify(&self, path: &Path) -> Result<(), MarshalError> {
            WindowsSqliteDatabase.verify(path)
        }
        fn restore(&self, source: &Path, destination: &Path) -> Result<(), MarshalError> {
            if self.0.fetch_add(1, Ordering::Relaxed) == 1 {
                return Err(MarshalError::RestoreFailed(
                    "injected recovery write failure".into(),
                ));
            }
            WindowsSqliteDatabase.restore(source, destination)
        }
    }
    let root = root("recovery-failed");
    let inst = instance(&root);
    let backend = WindowsSqliteDatabase;
    let backup = create_backup(&root, &inst, None, Some(&backend), None).unwrap();
    backend
        .execute(
            &sqlite_db_file(&inst),
            "UPDATE data SET value='preserve-me';",
        )
        .unwrap();
    let failing = RecoveryFails(AtomicUsize::new(0));
    let error = restore_with_hook(
        &root,
        &inst,
        &backup.manifest.id,
        true,
        false,
        Some(&failing),
        None,
        &|stage| {
            if stage == RestoreStage::Swapped {
                Err(MarshalError::RestoreFailed(
                    "injected post-restore failure".into(),
                ))
            } else {
                Ok(())
            }
        },
    )
    .unwrap_err();
    assert_eq!(error.code(), "E_RECOVERY_REQUIRED");
    let recovery = fs::read_dir(root.join("backups/db-recovery"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert_eq!(
        backend
            .query(
                &recovery.join("database-before.sqlite3"),
                "SELECT value FROM data;"
            )
            .unwrap(),
        "preserve-me"
    );
    assert!(recovery.join("state.json").exists());
    assert!(backups_dir(&root, inst.engine, &inst.instance)
        .join(".maintenance.lock")
        .exists());
    assert_eq!(
        create_backup(&root, &inst, None, Some(&backend), None)
            .unwrap_err()
            .code(),
        "E_RECOVERY_REQUIRED"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn legacy_server_backups_are_inspectable_but_not_claimed_consistent_or_restored() {
    let root = root("legacy-server");
    let mut inst = instance(&root);
    for engine in [
        DatabaseEngine::MySql,
        DatabaseEngine::MariaDb,
        DatabaseEngine::Postgres,
        DatabaseEngine::Redis,
    ] {
        inst.engine = engine;
        let dir = backups_dir(&root, engine, &inst.instance).join("legacy-1");
        let payload = dir.join("payload");
        fs::create_dir_all(&payload).unwrap();
        fs::write(payload.join("raw"), b"legacy bytes").unwrap();
        let (sha256, size_bytes) = hash_directory(&payload).unwrap();
        let manifest = BackupManifest {
            format: BackupFormat::LegacyRaw,
            id: "legacy-1".into(),
            engine,
            instance: inst.instance.clone(),
            created_unix: 1,
            source_path: inst.data_dir.clone(),
            payload_name: "payload".into(),
            is_file: false,
            size_bytes,
            sha256,
        };
        fs::write(
            dir.join("manifest.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        let listed = list_backups_for_instance(&root, engine, &inst.instance).unwrap();
        assert!(listed[0].verified);
        assert!(!listed[0].consistency_verified);
        let error = restore_with_hook(&root, &inst, "legacy-1", true, false, None, None, &|_| {
            Ok(())
        })
        .unwrap_err();
        assert!(error.to_string().contains("automatic restore is disabled"));
    }
    fs::remove_dir_all(root).unwrap();
}

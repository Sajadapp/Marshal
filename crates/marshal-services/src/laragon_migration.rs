use marshal_core::MarshalError;
/// Independently configured two-server Laragon database migration.
pub use marshal_db::migration::MigrationEndpoint;
pub fn import_from_laragon(
    root: &std::path::Path,
    request: &marshal_packages::LaragonImportRequest,
    source: &MigrationEndpoint,
    destination: &MigrationEndpoint,
    overwrite_database: bool,
) -> Result<marshal_packages::LaragonImportReport, MarshalError> {
    import_with_executor(
        root,
        request,
        source,
        destination,
        overwrite_database,
        &marshal_db::mysql::NativeMysql,
    )
}
fn import_with_executor(
    root: &std::path::Path,
    request: &marshal_packages::LaragonImportRequest,
    source: &MigrationEndpoint,
    destination: &MigrationEndpoint,
    overwrite_database: bool,
    executor: &dyn marshal_db::migration::MigrationExecutor,
) -> Result<marshal_packages::LaragonImportReport, MarshalError> {
    let mut report = marshal_packages::import_from_laragon(root, request)?;
    for database in report.database_candidates.clone() {
        match marshal_db::migration::migrate_with(
            root,
            source,
            destination,
            &database,
            overwrite_database,
            executor,
        ) {
            Ok(evidence) => {
                report.imported_dbs.push(database.clone());
                report.db_notes.push(format!(
                    "Database '{database}' verified; retained evidence: {}",
                    evidence.display()
                ));
            }
            Err(error) => {
                if error.code() == "E_RECOVERY_REQUIRED" {
                    return Err(error);
                }
                return Err(MarshalError::Database {
                    operation: "Laragon database migration after file copy".into(),
                    resource: database,
                    detail: format!("{error}; copied project files are retained; file copy and SQL are separate outcomes; inspect before retrying"),
                });
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use marshal_db::{
        migration::MigrationExecutor,
        mysql::{MysqlExecutor, MysqlSnapshotContext},
    };
    use std::{
        cell::RefCell,
        fs,
        path::{Path, PathBuf},
    };
    fn sql(value: &str) -> Vec<u8> {
        format!("DROP DATABASE IF EXISTS `demo`;\nCREATE DATABASE `demo`;\nUSE `demo`;\nSELECT '{value}';\n-- Dump completed on fixture\n").into_bytes()
    }
    struct Servers(RefCell<Vec<u8>>);
    impl MysqlExecutor for Servers {
        fn dump(&self, c: &MysqlSnapshotContext<'_>, p: &Path) -> Result<(), MarshalError> {
            fs::write(
                p,
                if c.port == 1 {
                    sql("source")
                } else {
                    self.0.borrow().clone()
                },
            )
            .map_err(|e| MarshalError::io(p.display().to_string(), e))
        }
        fn import(&self, _: &MysqlSnapshotContext<'_>, s: &[u8]) -> Result<(), MarshalError> {
            self.0.replace(s.to_vec());
            Ok(())
        }
    }
    impl MigrationExecutor for Servers {
        fn identity(
            &self,
            e: &MigrationEndpoint,
            _: &str,
            _: &Path,
        ) -> Result<PathBuf, MarshalError> {
            Ok(e.expected_datadir.clone())
        }
        fn exists(&self, _: &MysqlSnapshotContext<'_>, _: &Path) -> Result<bool, MarshalError> {
            Ok(true)
        }
        fn remove_new(&self, _: &MysqlSnapshotContext<'_>, _: &Path) -> Result<(), MarshalError> {
            Err(MarshalError::InvalidInput(
                "fixture destination always exists".into(),
            ))
        }
    }
    fn endpoint(port: u16) -> MigrationEndpoint {
        MigrationEndpoint {
            port,
            user: "root".into(),
            password: String::new(),
            mysql_exe: std::env::temp_dir().join("mysql.exe"),
            mysqldump_exe: std::env::temp_dir().join("mysqldump.exe"),
            expected_datadir: std::env::temp_dir().join(format!("data-{port}")),
        }
    }
    #[test]
    fn laragon_files_and_two_server_database_results_are_separate_and_accurate() {
        for overwrite in [true, false] {
            let root = std::env::temp_dir().join(format!(
                "marshal-laragon-service-{}-{overwrite}",
                std::process::id()
            ));
            fs::create_dir_all(root.join("laragon/www/project")).unwrap();
            let config = b"<?php define('DB_NAME', 'demo');";
            fs::write(root.join("laragon/www/project/wp-config.php"), config).unwrap();
            let request = marshal_packages::LaragonImportRequest {
                laragon_root: root.join("laragon"),
                selected_projects: vec!["project".into()],
                overwrite_existing: false,
                copy_runtimes: false,
            };
            let servers = Servers(RefCell::new(sql("destination")));
            let result = import_with_executor(
                &root.join("marshal"),
                &request,
                &endpoint(1),
                &endpoint(2),
                overwrite,
                &servers,
            );
            if !overwrite {
                assert!(result
                    .unwrap_err()
                    .to_string()
                    .contains("copied project files are retained"));
                assert!(root.join("marshal/www/project/wp-config.php").is_file());
                fs::remove_dir_all(root).unwrap();
                continue;
            }
            let report = result.unwrap();
            assert_eq!(report.imported_projects, vec!["project"]);
            assert_eq!(
                report.imported_dbs,
                if overwrite { vec!["demo"] } else { vec![] }
            );
            assert_eq!(
                *servers.0.borrow(),
                if overwrite {
                    sql("source")
                } else {
                    sql("destination")
                }
            );
            assert_eq!(
                fs::read(root.join("laragon/www/project/wp-config.php")).unwrap(),
                config
            );
            assert_eq!(
                fs::read(root.join("marshal/www/project/wp-config.php")).unwrap(),
                config
            );
            assert!(!report.db_notes.is_empty());
            fs::remove_dir_all(root).unwrap();
        }
    }
}

//! Database lifecycle, integrity-checked configuration, backup, and atomic restore.

mod adapter;
mod backup;
mod manager;
pub mod migration;
pub mod mysql;

pub use adapter::{
    check_port_available, ensure_managed_config, is_unmodified_managed, validate_instance_name,
    ConfigAction, ConfigWriteOutcome, DatabaseAdapter, DatabaseEngine, DatabaseInstance,
    StandardDatabaseAdapter,
};
pub use backup::{
    create_backup, list_backups_for_instance, prune_backups, restore_with_hook, verify_backup_dir,
    BackupFormat, BackupManifest, BackupOutcome, BackupSummary, RestoreOutcome, RestoreStage,
};
pub use manager::{DatabaseInstanceStatus, DatabaseManager, DbInitOutcome};

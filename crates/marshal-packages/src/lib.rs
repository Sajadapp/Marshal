//! Secure package and runtime management for Marshal.

mod archive;
mod bootstrap;
mod catalog;
mod catalog_setup;
mod containment;
mod laragon;
mod manager;
mod manifest;
mod migration;
mod php_ini;
mod scanner;
mod wordpress;
pub mod zip_format;

pub use archive::{
    extract, extract_with_limits, safe_target, sha256_hex, verify_digest, ExtractionLimits,
};
pub use bootstrap::{
    bootstrap_service, initialize_mysql_datadir_if_empty, is_unmodified_managed, BootstrapAction,
    BootstrapOutcome,
};
pub use catalog::{
    install_catalog_entry, CatalogEntry, CatalogInstallOutcome, ChecksumStatus, InstallProgress,
    StackCatalog,
};
pub use catalog_setup::prepare_catalog_install;
pub use laragon::{
    import_from_laragon, parse_wp_db_name, LaragonImportReport, LaragonImportRequest,
    LaragonInspectReport, LaragonProjectInfo, LaragonScanner,
};
pub use manager::{
    InstallStage, InstalledRuntime, PackageManager, ProjectPin, RuntimeRegistry, Verification,
};
pub use manifest::{load_bytes, ArchiveFormat, PackageManifest, PackageSource};
pub use migration::{
    detect_legacy_stacks, detect_legacy_stacks_in, migrate_legacy_folder, LegacyStackInfo,
    MigrationOutcome,
};
pub use php_ini::{
    read_php_ini_state, resolve_php_ini_path, toggle_php_extension, update_php_ini_settings,
    PhpExtensionState, PhpIniState, PhpQuickSettings,
};
pub use scanner::{BinScanner, DiscoveredBinary, DiscoveredServiceSpec, ScanResult};
pub use wordpress::{
    install_wordpress, render_wp_config, WordpressInstallOutcome, WordpressInstallRequest,
    WORDPRESS_LATEST_URL,
};

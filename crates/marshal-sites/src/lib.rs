//! Virtual host engine, local TLS/CA manager, and managed hosts-block planner.

mod cards;
mod domain;
mod hosts;
pub mod project;
pub mod snapshots;
mod tls;
mod vhost;

pub use cards::{
    detect_project_kind, inspect_project_cards, ProjectCardInfo, ProjectKind, ProjectPins,
};
pub use domain::{discover_sites, validate_domain, SiteEntry};
pub use hosts::{
    apply_managed_block, render_managed_block, sync_hosts_file, HostsSyncResult, BEGIN_MARKER,
    END_MARKER,
};
pub use snapshots::{
    snapshot_create, snapshot_delete, snapshot_list, snapshot_restore, MysqlSnapshotContext,
    SnapshotManifest,
};
pub use tls::{CaMetadata, LeafCertMetadata, LeafCertStatus, TlsManager, TlsStatusReport};
pub use vhost::{
    is_unmodified_managed, render_apache_vhost, render_nginx_vhost, sync_sites, SiteSyncReport,
    VhostAction, VhostWriteOutcome,
};

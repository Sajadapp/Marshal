#![forbid(unsafe_code)]
//! Platform-independent domain model for Marshal.
//! No Win32 calls, no GUI, no filesystem I/O live in this crate.

pub mod database;
pub mod preferences;
pub use database::SqliteDatabase;
pub mod qr;
pub use preferences::{
    display_clean_path, GeneralPreferences, Preferences, ServicePortConfig, StartupRegistry,
};

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Confirmed Product Owner default for graceful stop before forced Job Object termination.
pub const DEFAULT_GRACE_MS: u64 = 8_000;
/// Stable structured-output schema version.
pub const SCHEMA_VERSION: u32 = 1;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Error)]
pub enum MarshalError {
    #[error("invalid service transition {from} -> {to}")]
    InvalidTransition {
        from: ServiceState,
        to: ServiceState,
    },
    #[error("service '{0}' is not registered")]
    ServiceNotFound(String),
    #[error("service '{0}' is already registered")]
    AlreadyRegistered(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("{operation} failed: {detail}")]
    Platform { operation: String, detail: String },
    #[error("I/O error on '{resource}': {message}")]
    Io { resource: String, message: String },
    #[error("port {port} is in use (owner pid: {owner_pid:?})")]
    PortConflict { port: u16, owner_pid: Option<u32> },
    #[error("no daemon is running; this command requires the daemon")]
    DaemonUnavailable,
    #[error("IPC {operation} timed out; check the current owner before retrying")]
    IpcTimeout { operation: String },
    #[error("another Engine owns '{resource}'; use its IPC endpoint or wait for it to exit")]
    EngineOwned { resource: String },
    #[error("unauthorized IPC request")]
    Unauthorized,
    #[error("privileged operation unavailable: {0}")]
    PrivilegeBoundary(String),
    #[error("journal error: {0}")]
    Journal(String),
    #[error("process {pid} exited with code {code:?}")]
    ProcessExited { pid: u32, code: Option<i32> },
    #[error("checksum mismatch for '{resource}': expected {expected}, got {actual}")]
    ChecksumMismatch {
        resource: String,
        expected: String,
        actual: String,
    },
    #[error("unsafe archive path rejected: {0}")]
    ZipSlip(String),
    #[error("runtime '{0}' is not installed")]
    MissingRuntime(String),
    #[error("package error: {0}")]
    Package(String),
    #[error("portable root could not be resolved: {0}")]
    RootResolution(String),
    #[error("invalid domain name: {0}")]
    InvalidDomain(String),
    #[error("custom vhost file '{0}' was modified manually and will not be overwritten")]
    CustomVhostConflict(String),
    #[error("local CA is missing or uninitialized: {0}")]
    CaNotInitialized(String),
    #[error("certificate expired: {0}")]
    CertificateExpired(String),
    #[error("privileged operation requires explicit confirmation: {0}")]
    ElevationConfirmationRequired(String),
    #[error("invalid database instance name: {0}")]
    InvalidDbInstance(String),
    #[error("database instance '{0}' not found")]
    DbNotFound(String),
    #[error("backup integrity check failed: {0}")]
    BackupCorrupt(String),
    #[error("database restore failed: {0}")]
    RestoreFailed(String),
    #[error("{operation} on '{resource}' failed: {detail}")]
    Database {
        operation: String,
        resource: String,
        detail: String,
    },
    #[error("recovery required at '{resource}': {detail}")]
    RecoveryRequired { resource: String, detail: String },
    #[error("invalid project name: {0}")]
    InvalidProjectName(String),
    #[error("project directory already exists: {0}")]
    ProjectExists(String),
    #[error("catalog entry '{0}' has pending SHA-256 verification and cannot be installed without a verified checksum pin")]
    UnverifiedCatalogEntry(String),
}

impl MarshalError {
    pub fn io(resource: impl Into<String>, error: std::io::Error) -> Self {
        Self::Io {
            resource: resource.into(),
            message: error.to_string(),
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidTransition { .. } => "E_INVALID_TRANSITION",
            Self::ServiceNotFound(_) => "E_SERVICE_NOT_FOUND",
            Self::AlreadyRegistered(_) => "E_ALREADY_REGISTERED",
            Self::InvalidInput(_) => "E_INVALID_INPUT",
            Self::Platform { .. } => "E_PLATFORM",
            Self::Io { .. } => "E_IO",
            Self::PortConflict { .. } => "E_PORT_CONFLICT",
            Self::DaemonUnavailable => "E_DAEMON_UNAVAILABLE",
            Self::IpcTimeout { .. } => "E_IPC_TIMEOUT",
            Self::EngineOwned { .. } => "E_ENGINE_OWNED",
            Self::Unauthorized => "E_UNAUTHORIZED",
            Self::PrivilegeBoundary(_) => "E_PRIVILEGE_BOUNDARY",
            Self::Journal(_) => "E_JOURNAL",
            Self::ProcessExited { .. } => "E_PROCESS_EXITED",
            Self::ChecksumMismatch { .. } => "E_CHECKSUM_MISMATCH",
            Self::ZipSlip(_) => "E_ZIP_SLIP",
            Self::MissingRuntime(_) => "E_MISSING_RUNTIME",
            Self::Package(_) => "E_PACKAGE",
            Self::RootResolution(_) => "E_ROOT_RESOLUTION",
            Self::InvalidDomain(_) => "E_INVALID_DOMAIN",
            Self::CustomVhostConflict(_) => "E_CUSTOM_VHOST_CONFLICT",
            Self::CaNotInitialized(_) => "E_CA_MISSING",
            Self::CertificateExpired(_) => "E_CERT_EXPIRED",
            Self::ElevationConfirmationRequired(_) => "E_CONFIRMATION_REQUIRED",
            Self::InvalidDbInstance(_) => "E_INVALID_DB_INSTANCE",
            Self::DbNotFound(_) => "E_DB_NOT_FOUND",
            Self::BackupCorrupt(_) => "E_BACKUP_CORRUPT",
            Self::RestoreFailed(_) => "E_RESTORE_FAILED",
            Self::Database { .. } => "E_DATABASE",
            Self::RecoveryRequired { .. } => "E_RECOVERY_REQUIRED",
            Self::InvalidProjectName(_) => "E_INVALID_PROJECT_NAME",
            Self::ProjectExists(_) => "E_PROJECT_EXISTS",
            Self::UnverifiedCatalogEntry(_) => "E_UNVERIFIED_CATALOG_ENTRY",
        }
    }

    pub fn retryable(&self) -> bool {
        matches!(
            self,
            Self::DaemonUnavailable
                | Self::EngineOwned { .. }
                | Self::PortConflict { .. }
                | Self::Platform { .. }
        )
    }
}

/// A possibly transmitted mutation must never advertise safe automatic retry.
pub fn ipc_completion_error(read_only: bool, resource: &Path, error: MarshalError) -> MarshalError {
    if read_only {
        error
    } else {
        MarshalError::RecoveryRequired {
            resource: resource.display().to_string(),
            detail: format!("IPC mutation may still be running or already committed: {error}; inspect status, events and operation artifacts before any new action; do not automatically retry"),
        }
    }
}

// ---------------------------------------------------------------------------
// Service state machine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ServiceState {
    NotInstalled,
    Installed,
    Stopped,
    Starting,
    Running,
    Degraded,
    Stopping,
    Failed,
}

impl fmt::Display for ServiceState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl ServiceState {
    /// Deterministic, pure transition validation. No side effects.
    pub fn can_transition(self, to: Self) -> bool {
        use ServiceState::*;
        matches!(
            (self, to),
            (NotInstalled, Installed)
                | (Installed, Stopped)
                | (Installed, NotInstalled)
                | (Stopped, Starting)
                | (Stopped, NotInstalled)
                | (Starting, Running)
                | (Starting, Degraded)
                | (Starting, Failed)
                | (Starting, Stopping)
                | (Running, Degraded)
                | (Running, Failed)
                | (Running, Stopping)
                | (Degraded, Running)
                | (Degraded, Stopping)
                | (Degraded, Failed)
                | (Stopping, Stopped)
                | (Stopping, Failed)
                | (Failed, Starting)
                | (Failed, Stopped)
                | (Failed, NotInstalled)
        )
    }

    pub fn validate_transition(from: Self, to: Self) -> Result<(), MarshalError> {
        if from.can_transition(to) {
            Ok(())
        } else {
            Err(MarshalError::InvalidTransition { from, to })
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceSnapshot {
    pub id: String,
    pub state: ServiceState,
    pub revision: u64,
    pub pid: Option<u32>,
    pub adopted: bool,
    pub last_error: Option<String>,
    pub port: Option<u16>,
    #[serde(default)]
    pub readiness: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusSnapshot {
    pub services: Vec<ServiceSnapshot>,
    pub daemon: bool,
    pub root: String,
}

// ---------------------------------------------------------------------------
// Commands and events
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EngineCommand {
    Register {
        id: String,
        program: PathBuf,
        args: Vec<String>,
        port: Option<u16>,
        grace_ms: Option<u64>,
        correlation_id: String,
        idempotency_key: String,
    },
    Start {
        id: String,
        correlation_id: String,
        idempotency_key: String,
    },
    Stop {
        id: String,
        correlation_id: String,
        idempotency_key: String,
    },
    Restart {
        id: String,
        correlation_id: String,
        idempotency_key: String,
    },
    Clear {
        id: String,
        correlation_id: String,
        idempotency_key: String,
    },
    Status {
        id: Option<String>,
        correlation_id: String,
    },
    PortCheck {
        port: u16,
        correlation_id: String,
    },
    Events {
        limit: usize,
        correlation_id: String,
    },
    Shutdown {
        correlation_id: String,
    },
    PackageVerify {
        manifest: PathBuf,
        correlation_id: String,
    },
    PackageInstall {
        manifest: PathBuf,
        correlation_id: String,
    },
    PackageList {
        correlation_id: String,
    },
    PackageRemove {
        name: String,
        version: String,
        correlation_id: String,
    },
    RuntimeList {
        name: Option<String>,
        correlation_id: String,
    },
    RuntimeUse {
        name: String,
        version: String,
        correlation_id: String,
    },
    RuntimePin {
        name: String,
        version: String,
        project: PathBuf,
        correlation_id: String,
    },
    RuntimeWhich {
        name: String,
        project: Option<PathBuf>,
        correlation_id: String,
    },
    EnvPrint {
        project: PathBuf,
        correlation_id: String,
    },
    SiteList {
        correlation_id: String,
    },
    SiteSync {
        correlation_id: String,
    },
    SiteInspect {
        name: String,
        correlation_id: String,
    },
    TlsInit {
        correlation_id: String,
    },
    TlsIssue {
        domain: String,
        correlation_id: String,
    },
    TlsStatus {
        correlation_id: String,
    },
    TlsTrust {
        confirm: bool,
        dry_run: bool,
        correlation_id: String,
    },
    TlsUntrust {
        confirm: bool,
        dry_run: bool,
        correlation_id: String,
    },
    DbInit {
        engine: String,
        instance: String,
        port: Option<u16>,
        correlation_id: String,
    },
    DbList {
        correlation_id: String,
    },
    DbStatus {
        instance: Option<String>,
        correlation_id: String,
    },
    DbBackup {
        instance: String,
        keep: Option<usize>,
        correlation_id: String,
    },
    DbBackups {
        instance: Option<String>,
        correlation_id: String,
    },
    DbRestore {
        instance: String,
        backup_id: String,
        confirm: bool,
        dry_run: bool,
        correlation_id: String,
    },
    ProjectTemplates {
        correlation_id: String,
    },
    ProjectCreate {
        template: String,
        name: String,
        https: bool,
        db: Option<String>,
        dry_run: bool,
        correlation_id: String,
    },
    Scan {
        bin_dir: Option<PathBuf>,
        correlation_id: String,
    },
    CatalogList {
        catalog: Option<PathBuf>,
        correlation_id: String,
    },
    CatalogInstall {
        id: String,
        catalog: Option<PathBuf>,
        correlation_id: String,
    },
    Bootstrap {
        service: String,
        correlation_id: String,
    },
    SnapshotCreate {
        project: String,
        label: Option<String>,
        #[serde(default)]
        files_only: bool,
        correlation_id: String,
    },
    SnapshotList {
        project: String,
        correlation_id: String,
    },
    SnapshotRestore {
        project: String,
        snapshot_id: String,
        correlation_id: String,
    },
    SnapshotDelete {
        project: String,
        snapshot_id: String,
        correlation_id: String,
    },
}

impl EngineCommand {
    pub fn is_read_only(&self) -> bool {
        matches!(
            self,
            Self::Status { .. }
                | Self::PortCheck { .. }
                | Self::Events { .. }
                | Self::PackageVerify { .. }
                | Self::PackageList { .. }
                | Self::RuntimeList { .. }
                | Self::RuntimeWhich { .. }
                | Self::EnvPrint { .. }
                | Self::SiteList { .. }
                | Self::SiteInspect { .. }
                | Self::TlsStatus { .. }
                | Self::DbList { .. }
                | Self::DbStatus { .. }
                | Self::DbBackups { .. }
                | Self::ProjectTemplates { .. }
                | Self::CatalogList { .. }
                | Self::SnapshotList { .. }
        )
    }

    pub fn idempotency_key(&self) -> Option<&str> {
        match self {
            Self::Register {
                idempotency_key, ..
            }
            | Self::Start {
                idempotency_key, ..
            }
            | Self::Stop {
                idempotency_key, ..
            }
            | Self::Restart {
                idempotency_key, ..
            }
            | Self::Clear {
                idempotency_key, ..
            } => Some(idempotency_key),
            _ => None,
        }
    }

    pub fn correlation_id(&self) -> &str {
        match self {
            Self::Register { correlation_id, .. }
            | Self::Start { correlation_id, .. }
            | Self::Stop { correlation_id, .. }
            | Self::Restart { correlation_id, .. }
            | Self::Clear { correlation_id, .. }
            | Self::Status { correlation_id, .. }
            | Self::PortCheck { correlation_id, .. }
            | Self::Events { correlation_id, .. }
            | Self::Shutdown { correlation_id }
            | Self::PackageVerify { correlation_id, .. }
            | Self::PackageInstall { correlation_id, .. }
            | Self::PackageList { correlation_id }
            | Self::PackageRemove { correlation_id, .. }
            | Self::RuntimeList { correlation_id, .. }
            | Self::RuntimeUse { correlation_id, .. }
            | Self::RuntimePin { correlation_id, .. }
            | Self::RuntimeWhich { correlation_id, .. }
            | Self::EnvPrint { correlation_id, .. }
            | Self::SiteList { correlation_id }
            | Self::SiteSync { correlation_id }
            | Self::SiteInspect { correlation_id, .. }
            | Self::TlsInit { correlation_id }
            | Self::TlsIssue { correlation_id, .. }
            | Self::TlsStatus { correlation_id }
            | Self::TlsTrust { correlation_id, .. }
            | Self::TlsUntrust { correlation_id, .. }
            | Self::DbInit { correlation_id, .. }
            | Self::DbList { correlation_id }
            | Self::DbStatus { correlation_id, .. }
            | Self::DbBackup { correlation_id, .. }
            | Self::DbBackups { correlation_id, .. }
            | Self::DbRestore { correlation_id, .. }
            | Self::ProjectTemplates { correlation_id }
            | Self::ProjectCreate { correlation_id, .. }
            | Self::Scan { correlation_id, .. }
            | Self::CatalogList { correlation_id, .. }
            | Self::CatalogInstall { correlation_id, .. }
            | Self::Bootstrap { correlation_id, .. }
            | Self::SnapshotCreate { correlation_id, .. }
            | Self::SnapshotList { correlation_id, .. }
            | Self::SnapshotRestore { correlation_id, .. }
            | Self::SnapshotDelete { correlation_id, .. } => correlation_id,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EngineEvent {
    ServiceRegistered {
        id: String,
        program: PathBuf,
    },
    StateChanged {
        id: String,
        from: ServiceState,
        to: ServiceState,
        revision: u64,
        reason: String,
    },
    ProcessStarted {
        id: String,
        pid: u32,
        key: u64,
        identity: Option<ProcessIdentity>,
    },
    OrphanRejected {
        id: String,
        pid: u32,
        reason: String,
    },
    ProcessStopped {
        id: String,
        outcome: StopOutcome,
    },
    PortChecked {
        port: u16,
        listening: bool,
        owner_pid: Option<u32>,
    },
    Adopted {
        id: String,
        pid: u32,
    },
    JournalLoaded {
        entries: usize,
    },
    CommandRejected {
        correlation_id: String,
        code: String,
    },
    DaemonShutdown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventEnvelope {
    pub sequence: u64,
    pub correlation_id: String,
    pub event: EngineEvent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandOutcome {
    pub correlation_id: String,
    pub idempotency_key: String,
    pub message: String,
    pub status: StatusSnapshot,
    pub events: Vec<EventEnvelope>,
    pub duplicate: bool,
    #[serde(default)]
    pub data: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcRequest {
    pub schema_version: u32,
    pub token: String,
    pub command: EngineCommand,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcResponse {
    Ok(CommandOutcome),
    Err {
        code: String,
        message: String,
        retryable: bool,
        correlation_id: String,
    },
}

// ---------------------------------------------------------------------------
// OS abstraction traits — implemented only in marshal-platform
// ---------------------------------------------------------------------------

/// Immutable identity used to detect PID reuse during startup recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessIdentity {
    pub pid: u32,
    /// Windows FILETIME creation timestamp as ticks.
    pub creation_time: u64,
    pub image_path: PathBuf,
}

impl ProcessIdentity {
    pub fn matches(&self, other: &ProcessIdentity) -> bool {
        self.pid == other.pid
            && self.creation_time == other.creation_time
            && self.image_path == other.image_path
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum StopStrategyKind {
    /// Cross-platform deterministic stop file (PoC default).
    #[default]
    StopSignalFile,
    /// Windows console CTRL_BREAK_EVENT to a dedicated process group.
    ConsoleCtrlBreak,
}

/// Pluggable graceful-shutdown adapter. The supervisor always falls back to
/// forced Job Object termination after the configured grace period.
pub trait GracefulStopStrategy: Send + Sync {
    fn signal(
        &self,
        spec: &ProcessSpec,
        handle: &ProcessHandle,
    ) -> Result<SignalOutcome, MarshalError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalOutcome {
    Signalled,
    NotSupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessSpec {
    pub id: String,
    pub program: PathBuf,
    pub args: Vec<String>,
    pub working_dir: PathBuf,
    pub stdout_path: PathBuf,
    pub stderr_path: PathBuf,
    pub stop_signal_path: PathBuf,
    pub grace: Duration,
    pub port: Option<u16>,
    #[serde(default)]
    pub stop_strategy: StopStrategyKind,
    #[serde(default)]
    pub env: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessHandle {
    pub key: u64,
    pub pid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: Option<i32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StopOutcome {
    Graceful,
    Forced,
    AlreadyExited,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortStatus {
    pub port: u16,
    pub listening: bool,
    pub owner_pid: Option<u32>,
}

/// Process supervision boundary. Windows implementation uses per-service Job Objects.
pub trait ProcessSupervisor: Send + Sync {
    /// Mandatory platform enforcement before any managed process is created.
    fn ensure_unprivileged(&self) -> Result<(), MarshalError> {
        Ok(())
    }
    /// Membership of a live process in the owned supervision scope. Never PID-only adoption.
    fn owns_pid(&self, handle: &ProcessHandle, pid: u32) -> bool {
        handle.pid == pid && self.is_alive(handle)
    }
    /// Acquire exclusive, process-lifetime ownership before Engine recovery/mutation.
    fn acquire_engine_ownership(
        &self,
        root: &Path,
    ) -> Result<Box<dyn EngineOwnership>, MarshalError>;
    fn spawn(&self, spec: &ProcessSpec) -> Result<ProcessHandle, MarshalError>;
    fn request_stop(
        &self,
        handle: &ProcessHandle,
        grace: Duration,
    ) -> Result<StopOutcome, MarshalError>;
    fn kill_tree(&self, handle: &ProcessHandle) -> Result<(), MarshalError>;
    fn is_alive(&self, handle: &ProcessHandle) -> bool;
    fn is_pid_alive(&self, pid: u32) -> bool;
    /// Full identity (PID + creation time + image path) for safe adoption.
    fn identity(&self, pid: u32) -> Result<ProcessIdentity, MarshalError>;
    fn take_output(&self, handle: &ProcessHandle) -> Result<ProcessOutput, MarshalError>;
}

/// Platform-held lease, bound to the canonical data root; released on drop/process exit.
pub trait EngineOwnership: Send + Sync {
    fn root(&self) -> &Path;
}

/// TCP loopback port inspection. Never kills foreign processes.
pub trait PortInspector: Send + Sync {
    fn check(&self, port: u16) -> Result<PortStatus, MarshalError>;
}

/// Local named-pipe transport between daemon and CLI.
pub trait IpcEndpoint: Send + Sync {
    fn call(&self, root: &Path, request: &IpcRequest) -> Result<IpcResponse, MarshalError>;
    fn serve(
        &self,
        root: &Path,
        stop: Arc<AtomicBool>,
        handler: Arc<dyn Fn(&IpcRequest) -> IpcResponse + Send + Sync>,
    ) -> Result<(), MarshalError>;
}

// Forward-looking boundaries; Phase 2 declares them but does not implement them.
pub trait HostsEditor: Send + Sync {
    fn read_managed_block(&self, id: &str) -> Result<String, MarshalError>;
    fn apply_managed_block(&self, id: &str, block: &str) -> Result<(), MarshalError>;
    fn remove_managed_block(&self, id: &str) -> Result<(), MarshalError>;
}

pub trait TrustStore: Send + Sync {
    /// Mutation requires an authenticated broker, never a raw OS adapter.
    fn authorize_mutation(&self) -> Result<(), MarshalError> {
        Err(MarshalError::PrivilegeBoundary(
            "trust mutation requires an authenticated paired broker".into(),
        ))
    }
    fn install_ca(&self, der: &[u8]) -> Result<String, MarshalError>;
    fn remove_ca(&self, fingerprint: &str) -> Result<(), MarshalError>;
    fn list(&self) -> Result<Vec<String>, MarshalError>;
}

/// User-scoped secret protection at rest (Windows DPAPI in `marshal-platform`).
pub trait DataProtector: Send + Sync {
    fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, MarshalError>;
    fn unprotect(&self, ciphertext: &[u8]) -> Result<Vec<u8>, MarshalError>;
}

pub trait SystemChangeGateway: Send + Sync {
    fn request(&self, operation: &str, preview: &str, reason: &str) -> Result<bool, MarshalError>;
}

pub trait EnvironmentBuilder: Send + Sync {
    /// Build a process-scoped environment. `runtime_dirs` are prepended to PATH
    /// in priority order; the machine/user registry PATH is never modified.
    fn child_environment(
        &self,
        root: &Path,
        project: Option<&Path>,
        runtime_dirs: &[PathBuf],
    ) -> Vec<(String, String)>;
}

pub trait PathPolicy: Send + Sync {
    fn resolve_under_root(&self, root: &Path, path: &Path) -> Result<PathBuf, MarshalError>;
    /// Validate that a relocated root is canonical and contains no symlinked ancestor.
    fn validate_root(&self, root: &Path) -> Result<PathBuf, MarshalError>;
}

/// Deterministic portable-root discovery: explicit flag, then environment
/// variable, then the directory containing the executable.
pub fn discover_root(
    explicit: Option<PathBuf>,
    env_value: Option<PathBuf>,
    executable_dir: Option<PathBuf>,
) -> Result<PathBuf, MarshalError> {
    explicit
        .or(env_value)
        .or(executable_dir)
        .ok_or_else(|| MarshalError::RootResolution("no root source available".into()))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn uncertain_ipc_mutations_never_advertise_retry() {
        for error in [
            MarshalError::IpcTimeout {
                operation: "response".into(),
            },
            MarshalError::InvalidInput("malformed response".into()),
            MarshalError::Platform {
                operation: "WriteFile".into(),
                detail: "broken pipe".into(),
            },
        ] {
            let error = ipc_completion_error(false, Path::new("C:/isolated-root"), error);
            assert_eq!(error.code(), "E_RECOVERY_REQUIRED");
            assert!(!error.retryable());
            assert!(error.to_string().contains("do not automatically retry"));
        }
        let error = ipc_completion_error(
            true,
            Path::new("C:/root"),
            MarshalError::IpcTimeout {
                operation: "read".into(),
            },
        );
        assert_eq!(error.code(), "E_IPC_TIMEOUT");
        assert!(!error.retryable());
    }

    #[test]
    fn all_valid_transitions_are_accepted() {
        let transitions = [
            (ServiceState::NotInstalled, ServiceState::Installed),
            (ServiceState::Installed, ServiceState::Stopped),
            (ServiceState::Installed, ServiceState::NotInstalled),
            (ServiceState::Stopped, ServiceState::Starting),
            (ServiceState::Stopped, ServiceState::NotInstalled),
            (ServiceState::Starting, ServiceState::Running),
            (ServiceState::Starting, ServiceState::Failed),
            (ServiceState::Starting, ServiceState::Stopping),
            (ServiceState::Running, ServiceState::Degraded),
            (ServiceState::Running, ServiceState::Stopping),
            (ServiceState::Degraded, ServiceState::Running),
            (ServiceState::Degraded, ServiceState::Stopping),
            (ServiceState::Degraded, ServiceState::Failed),
            (ServiceState::Stopping, ServiceState::Stopped),
            (ServiceState::Stopping, ServiceState::Failed),
            (ServiceState::Failed, ServiceState::Starting),
            (ServiceState::Failed, ServiceState::Stopped),
            (ServiceState::Failed, ServiceState::NotInstalled),
        ];
        assert_eq!(transitions.len(), 18);
        for (from, to) in transitions {
            assert!(
                ServiceState::validate_transition(from, to).is_ok(),
                "{from}->{to}"
            );
        }
    }

    #[test]
    fn invalid_transitions_are_rejected_with_typed_error() {
        for (from, to) in [
            (ServiceState::NotInstalled, ServiceState::Running),
            (ServiceState::Installed, ServiceState::Running),
            (ServiceState::Stopped, ServiceState::Running),
            (ServiceState::Running, ServiceState::Starting),
            (ServiceState::Failed, ServiceState::Running),
            (ServiceState::NotInstalled, ServiceState::Stopped),
        ] {
            let err = ServiceState::validate_transition(from, to).unwrap_err();
            assert_eq!(err.code(), "E_INVALID_TRANSITION");
        }
    }

    #[test]
    fn failed_state_is_not_reachable_from_idle_states() {
        assert!(!ServiceState::NotInstalled.can_transition(ServiceState::Failed));
        assert!(!ServiceState::Installed.can_transition(ServiceState::Failed));
        assert!(!ServiceState::Stopped.can_transition(ServiceState::Failed));
    }

    #[test]
    fn command_metadata_is_consistent() {
        let cmd = EngineCommand::Start {
            id: "svc".into(),
            correlation_id: "c-1".into(),
            idempotency_key: "k-1".into(),
        };
        assert!(!cmd.is_read_only());
        assert_eq!(cmd.idempotency_key(), Some("k-1"));
        assert_eq!(cmd.correlation_id(), "c-1");
        let ro = EngineCommand::Status {
            id: None,
            correlation_id: "c-2".into(),
        };
        assert!(ro.is_read_only());
        assert!(ro.idempotency_key().is_none());
    }

    #[test]
    fn legacy_snapshot_command_requires_database_unless_files_only_is_explicit() {
        let command: EngineCommand = serde_json::from_value(serde_json::json!({"SnapshotCreate":{"project":"demo","label":null,"correlation_id":"test"}})).unwrap();
        assert!(matches!(
            command,
            EngineCommand::SnapshotCreate {
                files_only: false,
                ..
            }
        ));
        let command: EngineCommand = serde_json::from_value(serde_json::json!({"SnapshotCreate":{"project":"demo","label":null,"files_only":true,"correlation_id":"test"}})).unwrap();
        assert!(matches!(
            command,
            EngineCommand::SnapshotCreate {
                files_only: true,
                ..
            }
        ));
    }

    #[test]
    fn default_grace_is_eight_seconds() {
        assert_eq!(DEFAULT_GRACE_MS, 8_000);
        assert_eq!(Duration::from_millis(DEFAULT_GRACE_MS).as_secs(), 8);
    }
}

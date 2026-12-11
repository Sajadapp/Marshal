//! Single-owner service orchestrator: state machine execution, durable journal,
//! idempotency, and safe startup adoption of live processes.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use marshal_core::{
    CommandOutcome, DataProtector, EngineCommand, EngineEvent, EnvironmentBuilder, EventEnvelope,
    IpcRequest, IpcResponse, MarshalError, PathPolicy, PortInspector, Preferences, ProcessHandle,
    ProcessIdentity, ProcessSpec, ProcessSupervisor, ServiceSnapshot, ServiceState, SqliteDatabase,
    StatusSnapshot, StopStrategyKind, TrustStore,
};
use marshal_db::{DatabaseEngine, DatabaseManager};
use marshal_packages::{
    bootstrap_service, install_catalog_entry, prepare_catalog_install, BinScanner, PackageManager,
    PackageManifest, ScanResult, StackCatalog,
};
use marshal_sites::{
    discover_sites, is_unmodified_managed, project, snapshot_create, snapshot_delete,
    snapshot_list, snapshot_restore, sync_sites, MysqlSnapshotContext, TlsManager,
};
use serde::{Deserialize, Serialize};

const IDEMPOTENCY_TTL: Duration = Duration::from_secs(60);
const MAX_JOURNAL: usize = 5_000;
mod journal;
mod laragon_migration;
pub use laragon_migration::{import_from_laragon, MigrationEndpoint};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredSpec {
    id: String,
    program: PathBuf,
    args: Vec<String>,
    port: Option<u16>,
    grace_ms: u64,
    #[serde(default)]
    stop_strategy: marshal_core::StopStrategyKind,
}

#[derive(Debug, Clone)]
struct ServiceRecord {
    state: ServiceState,
    revision: u64,
    pid: Option<u32>,
    adopted: bool,
    last_error: Option<String>,
    identity: Option<ProcessIdentity>,
}

pub struct Engine {
    root: PathBuf,
    supervisor: Box<dyn ProcessSupervisor>,
    ports: Box<dyn PortInspector>,
    packages: PackageManager,
    env_builder: Option<Box<dyn EnvironmentBuilder>>,
    data_protector: Option<Box<dyn DataProtector>>,
    trust_store: Option<Box<dyn TrustStore>>,
    path_policy: Option<Box<dyn PathPolicy>>,
    sqlite: Option<Arc<dyn SqliteDatabase>>,
    services: HashMap<String, ServiceRecord>,
    specs: HashMap<String, ProcessSpec>,
    handles: HashMap<String, ProcessHandle>,
    journal: Vec<EventEnvelope>,
    sequence: u64,
    idempotency: HashMap<String, (Instant, CommandOutcome)>,
    journal_writer: Box<dyn journal::JournalWriter>,
    persistence_error: Option<String>,
    _ownership: Box<dyn marshal_core::EngineOwnership>,
}

impl Engine {
    pub fn new(
        root: PathBuf,
        supervisor: Box<dyn ProcessSupervisor>,
        ports: Box<dyn PortInspector>,
    ) -> Result<Self, MarshalError> {
        let ownership = supervisor.acquire_engine_ownership(&root)?;
        let root = ownership.root().to_path_buf();
        fs::create_dir_all(root.join("data"))
            .map_err(|e| MarshalError::io(root.join("data").display().to_string(), e))?;
        let packages = PackageManager::new(root.clone());
        let mut engine = Self {
            _ownership: ownership,
            root,
            supervisor,
            ports,
            packages,
            env_builder: None,
            data_protector: None,
            trust_store: None,
            path_policy: None,
            sqlite: None,
            services: HashMap::new(),
            specs: HashMap::new(),
            handles: HashMap::new(),
            journal: Vec::new(),
            sequence: 0,
            idempotency: HashMap::new(),
            journal_writer: Box::new(journal::SyncedJournal),
            persistence_error: None,
        };
        engine.load_specs()?;
        engine.load_journal()?;
        engine.recover()?;
        Ok(engine)
    }

    pub fn with_env_builder(mut self, builder: Box<dyn EnvironmentBuilder>) -> Self {
        self.env_builder = Some(builder);
        self
    }

    pub fn with_data_protector(mut self, protector: Box<dyn DataProtector>) -> Self {
        self.data_protector = Some(protector);
        self
    }

    pub fn with_trust_store(mut self, store: Box<dyn TrustStore>) -> Self {
        self.trust_store = Some(store);
        self
    }

    pub fn with_path_policy(mut self, policy: Box<dyn PathPolicy>) -> Self {
        self.path_policy = Some(policy);
        self
    }

    pub fn with_sqlite_database(mut self, sqlite: Arc<dyn SqliteDatabase>) -> Self {
        self.sqlite = Some(sqlite);
        self
    }

    fn database_manager(&self) -> DatabaseManager {
        let manager = DatabaseManager::new(self.root.clone());
        match self.sqlite.as_ref() {
            Some(backend) => manager.with_sqlite(Arc::clone(backend)),
            None => manager,
        }
    }

    #[cfg(test)]
    fn apply_read_only_snapshot_for_test(&self, id: &str) -> Option<ServiceSnapshot> {
        self.snapshot(Some(id)).services.into_iter().next()
    }

    fn specs_path(&self) -> PathBuf {
        self.root.join("services.json")
    }

    fn journal_path(&self) -> PathBuf {
        self.root.join("data").join("journal.jsonl")
    }

    fn load_specs(&mut self) -> Result<(), MarshalError> {
        let path = self.specs_path();
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(MarshalError::io(path.display().to_string(), error)),
        };
        let stored: Vec<StoredSpec> = serde_json::from_slice(&bytes)
            .map_err(|e| MarshalError::Journal(format!("services.json: {e}")))?;
        for item in stored {
            let spec = self.make_spec(
                &item.id,
                item.program,
                item.args,
                item.port,
                Duration::from_millis(item.grace_ms),
                item.stop_strategy,
            );
            self.specs.insert(item.id, spec);
        }
        Ok(())
    }

    fn persist_specs(&mut self) -> Result<(), MarshalError> {
        let stored: Vec<StoredSpec> = self
            .specs
            .values()
            .map(|spec| StoredSpec {
                id: spec.id.clone(),
                program: spec.program.clone(),
                args: spec.args.clone(),
                port: spec.port,
                grace_ms: spec.grace.as_millis() as u64,
                stop_strategy: spec.stop_strategy,
            })
            .collect();
        let bytes = serde_json::to_vec_pretty(&stored)
            .map_err(|e| MarshalError::Journal(format!("services.json: {e}")))?;
        let path = self.specs_path();
        let temp = self.root.join("services.json.tmp");
        let result = (|| {
            let mut file = fs::File::create(&temp)
                .map_err(|e| MarshalError::io(temp.display().to_string(), e))?;
            file.write_all(&bytes)
                .and_then(|_| file.sync_all())
                .map_err(|e| MarshalError::io(temp.display().to_string(), e))?;
            fs::rename(&temp, &path).map_err(|e| MarshalError::io(path.display().to_string(), e))
        })();
        if let Err(error) = result {
            return Err(self.persistence_failed(error));
        }
        Ok(())
    }

    fn make_spec(
        &self,
        id: &str,
        program: PathBuf,
        args: Vec<String>,
        port: Option<u16>,
        grace: Duration,
        stop_strategy: StopStrategyKind,
    ) -> ProcessSpec {
        let logs = self.root.join("logs").join(id);
        ProcessSpec {
            id: id.to_string(),
            program,
            args,
            working_dir: self.root.clone(),
            stdout_path: logs.join("stdout.log"),
            stderr_path: logs.join("stderr.log"),
            stop_signal_path: logs.join("stop.signal"),
            grace,
            port,
            stop_strategy,
            env: Vec::new(),
        }
    }

    fn load_journal(&mut self) -> Result<(), MarshalError> {
        let path = self.journal_path();
        let entries = journal::load(&path)?;
        self.sequence = entries
            .iter()
            .map(|entry| entry.sequence)
            .max()
            .unwrap_or(0);
        for entry in &entries {
            match &entry.event {
                EngineEvent::ServiceRegistered { id, .. } => {
                    self.services.insert(
                        id.clone(),
                        ServiceRecord {
                            state: ServiceState::Stopped,
                            revision: 0,
                            pid: None,
                            adopted: false,
                            last_error: None,
                            identity: None,
                        },
                    );
                }
                EngineEvent::StateChanged {
                    id,
                    to,
                    revision,
                    reason,
                    ..
                } => {
                    if let Some(record) = self.services.get_mut(id) {
                        record.state = *to;
                        record.revision = *revision;
                        if *to == ServiceState::Failed {
                            record.last_error = Some(reason.clone());
                        }
                    }
                }
                EngineEvent::ProcessStarted {
                    id, pid, identity, ..
                } => {
                    if let Some(record) = self.services.get_mut(id) {
                        record.pid = Some(*pid);
                        record.identity = identity.clone();
                        record.adopted = false;
                    }
                }
                EngineEvent::ProcessStopped { id, .. } => {
                    if let Some(record) = self.services.get_mut(id) {
                        record.pid = None;
                        record.identity = None;
                        record.adopted = false;
                    }
                }
                EngineEvent::Adopted { id, .. } => {
                    if let Some(record) = self.services.get_mut(id) {
                        record.adopted = true;
                    }
                }
                EngineEvent::OrphanRejected { id, .. } => {
                    if let Some(record) = self.services.get_mut(id) {
                        record.pid = None;
                        record.identity = None;
                        record.adopted = false;
                    }
                }
                _ => {}
            }
        }
        self.journal = entries;
        Ok(())
    }

    /// Confirmed startup orphan policy: inspect and report/adopt; never kill.
    /// Adoption requires PID + creation FILETIME + image path to match the
    /// journal, which prevents PID-reuse false positives.
    fn recover(&mut self) -> Result<(), MarshalError> {
        let interrupted: Vec<String> = self
            .services
            .iter()
            .filter(|(_, r)| {
                r.pid.is_none()
                    && matches!(
                        r.state,
                        ServiceState::Starting
                            | ServiceState::Running
                            | ServiceState::Degraded
                            | ServiceState::Stopping
                    )
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in interrupted {
            self.transition(&id, ServiceState::Failed, "interrupted lifecycle operation without a recorded process; inspect logs before retrying", &id)?;
        }
        let candidates: Vec<(String, u32, Option<ProcessIdentity>)> = self
            .services
            .iter()
            .filter_map(|(id, record)| {
                record
                    .pid
                    .map(|pid| (id.clone(), pid, record.identity.clone()))
            })
            .collect();
        for (id, pid, stored) in candidates {
            if !self.supervisor.is_pid_alive(pid) {
                if let Some(record) = self.services.get_mut(&id) {
                    record.pid = None;
                    record.adopted = false;
                    record.identity = None;
                    record.state = ServiceState::Stopped;
                }
                continue;
            }
            let current = self.supervisor.identity(pid);
            let adopt = match (&stored, &current) {
                (Some(expected), Ok(actual)) => expected.matches(actual),
                (Some(_), Err(_)) => false,
                (None, _) => false,
            };
            if adopt {
                if let Some(record) = self.services.get_mut(&id) {
                    record.adopted = true;
                    if record.state != ServiceState::Degraded {
                        record.state = ServiceState::Degraded;
                    }
                }
                self.emit(
                    &id,
                    EngineEvent::Adopted {
                        id: id.clone(),
                        pid,
                    },
                )?;
            } else {
                let reason = if stored.is_none() {
                    "no stored process identity".to_string()
                } else {
                    match current {
                        Ok(_actual) => format!("identity mismatch for pid {pid}"),
                        Err(error) => error.to_string(),
                    }
                };
                if let Some(record) = self.services.get_mut(&id) {
                    record.pid = None;
                    record.adopted = false;
                    record.identity = None;
                    record.state = ServiceState::Stopped;
                }
                self.emit(
                    &id,
                    EngineEvent::OrphanRejected {
                        id: id.clone(),
                        pid,
                        reason,
                    },
                )?;
            }
        }
        let entries = self.journal.len();
        let ids: Vec<String> = self.services.keys().cloned().collect();
        for id in ids {
            self.emit(&id, EngineEvent::JournalLoaded { entries })?;
        }
        Ok(())
    }

    fn persistence_failed(&mut self, error: MarshalError) -> MarshalError {
        let detail=format!("persistence failed: {error}; state/external effects may be partial; further mutations blocked. Inspect journal, specs and live processes before restart; do not blindly repeat operation");
        self.persistence_error = Some(detail.clone());
        self.idempotency.clear();
        MarshalError::RecoveryRequired {
            resource: self.journal_path().display().to_string(),
            detail,
        }
    }
    fn emit(
        &mut self,
        correlation_id: &str,
        event: EngineEvent,
    ) -> Result<EventEnvelope, MarshalError> {
        let sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| MarshalError::Journal("event sequence exhausted".into()))?;
        let envelope = EventEnvelope {
            sequence,
            correlation_id: correlation_id.to_string(),
            event,
        };
        let mut bytes = serde_json::to_vec(&envelope)
            .map_err(|e| MarshalError::Journal(format!("serialize event: {e}")))?;
        bytes.push(b'\n');
        if let Err(error) = self.journal_writer.append(&self.journal_path(), &bytes) {
            return Err(self.persistence_failed(error));
        }
        self.sequence = sequence;
        self.journal.push(envelope.clone());
        if self.journal.len() > MAX_JOURNAL {
            self.journal.remove(0);
        }
        Ok(envelope)
    }

    fn transition(
        &mut self,
        id: &str,
        to: ServiceState,
        reason: &str,
        correlation_id: &str,
    ) -> Result<(), MarshalError> {
        let from = self
            .services
            .get(id)
            .ok_or_else(|| MarshalError::ServiceNotFound(id.to_string()))?
            .state;
        ServiceState::validate_transition(from, to)?;
        let revision = self
            .services
            .get(id)
            .ok_or_else(|| MarshalError::ServiceNotFound(id.into()))?
            .revision
            .checked_add(1)
            .ok_or_else(|| MarshalError::Journal("service revision exhausted".into()))?;
        self.emit(
            correlation_id,
            EngineEvent::StateChanged {
                id: id.into(),
                from,
                to,
                revision,
                reason: reason.into(),
            },
        )?;
        {
            let record = self
                .services
                .get_mut(id)
                .ok_or_else(|| MarshalError::ServiceNotFound(id.to_string()))?;
            record.state = to;
            record.revision = revision;
            if to == ServiceState::Failed {
                record.last_error = Some(reason.to_string());
            }
        }
        Ok(())
    }

    fn snapshot(&self, id: Option<&str>) -> StatusSnapshot {
        let mut services: Vec<ServiceSnapshot> = self
            .services
            .iter()
            .filter(|(key, _)| id.is_none() || key.as_str() == id.unwrap_or_default())
            .map(|(key, record)| ServiceSnapshot {
                id: key.clone(),
                state: record.state,
                revision: record.revision,
                pid: record.pid,
                adopted: record.adopted,
                last_error: record.last_error.clone(),
                port: self.specs.get(key).and_then(|spec| spec.port),
                readiness: if self.persistence_error.is_some() {
                    "persistence uncertain; inspect state and live processes before restarting"
                        .into()
                } else if record.adopted {
                    "inspect-only adopted process; no owned Job/stop handle".into()
                } else if record.state == ServiceState::Running {
                    "owned TCP listener; application protocol health not verified".into()
                } else if record.pid.is_some() {
                    "process-alive only; listener/service readiness not verified".into()
                } else {
                    "no live process".into()
                },
            })
            .collect();
        services.sort_by(|a, b| a.id.cmp(&b.id));
        StatusSnapshot {
            services,
            daemon: true,
            root: self.root.to_string_lossy().to_string(),
        }
    }

    fn outcome(
        &self,
        correlation_id: &str,
        idempotency_key: &str,
        message: String,
    ) -> CommandOutcome {
        self.outcome_with_data(
            correlation_id,
            idempotency_key,
            message,
            serde_json::Value::Null,
        )
    }

    fn outcome_with_data(
        &self,
        correlation_id: &str,
        idempotency_key: &str,
        message: String,
        data: serde_json::Value,
    ) -> CommandOutcome {
        CommandOutcome {
            correlation_id: correlation_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            message,
            status: self.snapshot(None),
            events: self.journal.iter().rev().take(20).cloned().collect(),
            duplicate: false,
            data,
        }
    }

    fn owned_listener(
        &self,
        spec: &ProcessSpec,
        handle: &ProcessHandle,
    ) -> Result<bool, MarshalError> {
        let Some(port) = spec.port else {
            return Ok(false);
        };
        let status = self.ports.check(port)?;
        Ok(status.listening
            && status
                .owner_pid
                .is_some_and(|pid| self.supervisor.owns_pid(handle, pid)))
    }

    fn wait_for_readiness(
        &self,
        spec: &ProcessSpec,
        handle: &ProcessHandle,
    ) -> Result<(ServiceState, String), MarshalError> {
        // TCP readiness is transport-only. MySQL initialization can take longer than
        // web-server startup; neither contract claims authentication/protocol health.
        let timeout = if matches!(spec.id.as_str(), "mysql" | "mariadb" | "postgres") {
            Duration::from_secs(30)
        } else {
            Duration::from_secs(10)
        };
        let deadline = Instant::now()
            + if spec.port.is_some() {
                timeout
            } else {
                Duration::from_millis(100)
            };
        loop {
            if !self.supervisor.is_alive(handle) {
                return Err(MarshalError::ProcessExited {
                    pid: handle.pid,
                    code: None,
                });
            }
            if spec.port.is_some() && self.owned_listener(spec, handle)? {
                return Ok((
                    ServiceState::Running,
                    format!(
                        "owned TCP listener on {}; application protocol health not verified",
                        spec.port.unwrap_or_default()
                    ),
                ));
            }
            if Instant::now() >= deadline {
                return if spec.port.is_none() {
                    Ok((
                        ServiceState::Degraded,
                        "process-alive only; no service-specific readiness probe".into(),
                    ))
                } else {
                    Err(MarshalError::Platform { operation: format!("readiness for {}", spec.id), detail: format!("no owned listener on {:?} within {}s; inspect service logs and configuration", spec.port, timeout.as_secs()) })
                };
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn reconcile_live(&mut self, correlation_id: &str) -> Result<(), MarshalError> {
        let candidates: Vec<_> = self
            .services
            .iter()
            .filter_map(|(id, r)| {
                r.pid
                    .map(|pid| (id.clone(), pid, r.adopted, r.identity.clone()))
            })
            .collect();
        for (id, pid, adopted, identity) in candidates {
            let handle = self.handles.get(&id).copied();
            let alive = if adopted {
                self.supervisor.is_pid_alive(pid)
                    && identity.as_ref().is_some_and(|expected| {
                        self.supervisor
                            .identity(pid)
                            .is_ok_and(|actual| expected.matches(&actual))
                    })
            } else {
                handle.is_some_and(|h| self.supervisor.is_alive(&h))
            };
            if !alive {
                if let Some(h) = handle {
                    self.supervisor.kill_tree(&h)?;
                }
                self.emit(
                    correlation_id,
                    EngineEvent::ProcessStopped {
                        id: id.clone(),
                        outcome: marshal_core::StopOutcome::AlreadyExited,
                    },
                )?;
                self.handles.remove(&id);
                if let Some(record) = self.services.get_mut(&id) {
                    record.pid = None;
                    record.identity = None;
                    record.adopted = false;
                }
                if self
                    .services
                    .get(&id)
                    .is_some_and(|r| r.state != ServiceState::Failed)
                {
                    self.transition(
                        &id,
                        ServiceState::Failed,
                        "process exited or adopted identity changed; inspect logs before restart",
                        correlation_id,
                    )?;
                }
            } else if !adopted {
                if let (Some(spec), Some(h)) = (self.specs.get(&id), handle) {
                    if spec.port.is_some() {
                        let ready = self.owned_listener(spec, &h)?;
                        let state = self.services[&id].state;
                        if state == ServiceState::Running && !ready {
                            self.transition(
                                &id,
                                ServiceState::Degraded,
                                "owned listener unavailable; process remains alive",
                                correlation_id,
                            )?;
                        } else if state == ServiceState::Degraded && ready {
                            self.transition(
                                &id,
                                ServiceState::Running,
                                "owned TCP listener recovered; protocol health not verified",
                                correlation_id,
                            )?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn do_start(
        &mut self,
        id: &str,
        correlation_id: &str,
        idempotency_key: &str,
    ) -> Result<CommandOutcome, MarshalError> {
        let state = self
            .services
            .get(id)
            .ok_or_else(|| MarshalError::ServiceNotFound(id.to_string()))?
            .state;
        if self.services.get(id).is_some_and(|r| r.adopted) {
            return Err(MarshalError::InvalidInput(format!("{id} is inspect-only adopted; stop it through its original owner before starting/restarting")));
        }
        if matches!(
            state,
            ServiceState::Running | ServiceState::Starting | ServiceState::Degraded
        ) {
            return Ok(self.outcome(
                correlation_id,
                idempotency_key,
                format!("{id} already {state}"),
            ));
        }
        if !matches!(state, ServiceState::Stopped | ServiceState::Failed) {
            return Err(MarshalError::InvalidTransition {
                from: state,
                to: ServiceState::Starting,
            });
        }
        if self.handles.contains_key(id) {
            return Err(MarshalError::InvalidInput(format!(
                "{id} still has an owned process; retry stop before start"
            )));
        }
        self.supervisor.ensure_unprivileged()?;
        let mut spec = self
            .specs
            .get(id)
            .ok_or_else(|| MarshalError::ServiceNotFound(id.to_string()))?
            .clone();
        spec.env = self.build_service_env();
        if let Some(port) = spec.port {
            let status = self.ports.check(port)?;
            if status.listening {
                return Err(MarshalError::PortConflict {
                    port,
                    owner_pid: status.owner_pid,
                });
            }
        }

        self.transition(
            id,
            ServiceState::Starting,
            "start requested",
            correlation_id,
        )?;
        match self.supervisor.spawn(&spec) {
            Ok(handle) => {
                let pid = handle.pid;
                let key = handle.key;
                let identity = self.supervisor.identity(pid).ok();
                self.handles.insert(id.to_string(), handle);
                if let Some(record) = self.services.get_mut(id) {
                    record.identity = identity.clone();
                    record.pid = Some(pid);
                    record.adopted = false;
                    record.last_error = None;
                }
                self.emit(
                    correlation_id,
                    EngineEvent::ProcessStarted {
                        id: id.to_string(),
                        pid,
                        key,
                        identity,
                    },
                )?;
                let readiness = self.wait_for_readiness(&spec, &ProcessHandle { key, pid });
                let (target, description) = match readiness {
                    Ok(value) => value,
                    Err(error) => {
                        // Keep the owned handle if cleanup fails; never forget a live tree.
                        if let Err(cleanup) = self.supervisor.kill_tree(&ProcessHandle { key, pid })
                        {
                            self.transition(
                                id,
                                ServiceState::Failed,
                                &format!("{error}; cleanup failed: {cleanup}; retry stop"),
                                correlation_id,
                            )?;
                            return Err(cleanup);
                        }
                        self.handles.remove(id);
                        self.emit(
                            correlation_id,
                            EngineEvent::ProcessStopped {
                                id: id.into(),
                                outcome: marshal_core::StopOutcome::Forced,
                            },
                        )?;
                        if let Some(record) = self.services.get_mut(id) {
                            record.pid = None;
                            record.identity = None;
                        }
                        self.transition(
                            id,
                            ServiceState::Failed,
                            &error.to_string(),
                            correlation_id,
                        )?;
                        return Err(error);
                    }
                };
                self.transition(id, target, &description, correlation_id)?;
                Ok(self.outcome(
                    correlation_id,
                    idempotency_key,
                    format!("{id} started (pid {pid}): {description}"),
                ))
            }
            Err(error) => {
                let message = error.to_string();
                self.transition(id, ServiceState::Failed, &message, correlation_id)?;
                self.emit(
                    correlation_id,
                    EngineEvent::CommandRejected {
                        correlation_id: correlation_id.to_string(),
                        code: error.code().to_string(),
                    },
                )?;
                Err(error)
            }
        }
    }

    fn do_stop(
        &mut self,
        id: &str,
        correlation_id: &str,
        idempotency_key: &str,
    ) -> Result<CommandOutcome, MarshalError> {
        let state = self
            .services
            .get(id)
            .ok_or_else(|| MarshalError::ServiceNotFound(id.to_string()))?
            .state;
        if self.services.get(id).is_some_and(|r| r.adopted) {
            return Err(MarshalError::InvalidInput(format!(
                "{id} is inspect-only adopted; no owned Job/stop handle; use its original owner"
            )));
        }
        if !self.handles.contains_key(id)
            && matches!(
                state,
                ServiceState::Stopped | ServiceState::NotInstalled | ServiceState::Failed
            )
        {
            return Ok(self.outcome(
                correlation_id,
                idempotency_key,
                format!("{id} already {state}"),
            ));
        }
        if !matches!(
            state,
            ServiceState::Running
                | ServiceState::Degraded
                | ServiceState::Starting
                | ServiceState::Failed
        ) {
            return Err(MarshalError::InvalidTransition {
                from: state,
                to: ServiceState::Stopping,
            });
        }
        if state != ServiceState::Failed {
            self.transition(id, ServiceState::Stopping, "stop requested", correlation_id)?;
        }
        let grace = self
            .specs
            .get(id)
            .map(|spec| spec.grace)
            .unwrap_or(Duration::from_millis(marshal_core::DEFAULT_GRACE_MS));
        let handle = *self.handles.get(id).ok_or_else(|| MarshalError::Platform {
            operation: "stop".into(),
            detail: format!("no process handle for {id}"),
        })?;
        let result = self.supervisor.request_stop(&handle, grace);
        match result {
            Ok(outcome) => {
                self.emit(
                    correlation_id,
                    EngineEvent::ProcessStopped {
                        id: id.to_string(),
                        outcome,
                    },
                )?;
                self.handles.remove(id);
                if let Some(record) = self.services.get_mut(id) {
                    record.pid = None;
                    record.identity = None;
                    record.adopted = false;
                }
                self.transition(
                    id,
                    ServiceState::Stopped,
                    "process terminated",
                    correlation_id,
                )?;
                Ok(self.outcome(correlation_id, idempotency_key, format!("{id} stopped")))
            }
            Err(error) => {
                let message = error.to_string();
                if state != ServiceState::Failed {
                    self.transition(id, ServiceState::Failed, &message, correlation_id)?;
                } else if let Some(record) = self.services.get_mut(id) {
                    record.last_error = Some(message);
                }
                Err(error)
            }
        }
    }

    pub fn apply(&mut self, command: EngineCommand) -> Result<CommandOutcome, MarshalError> {
        if let Some(detail) = self.persistence_error.as_ref() {
            if !matches!(
                command,
                EngineCommand::Status { .. } | EngineCommand::Events { .. }
            ) {
                return Err(MarshalError::RecoveryRequired {
                    resource: self.journal_path().display().to_string(),
                    detail: detail.clone(),
                });
            }
        } else {
            self.reconcile_live(command.correlation_id())?;
        }
        let idempotency_key = command.idempotency_key().unwrap_or("").to_string();

        if !idempotency_key.is_empty() {
            if let Some((created, cached)) = self.idempotency.get(&idempotency_key) {
                if created.elapsed() < IDEMPOTENCY_TTL {
                    let mut result = cached.clone();
                    result.status = self.snapshot(None);
                    result.duplicate = true;
                    return Ok(result);
                }
            }
        }

        let result = match command {
            EngineCommand::Register {
                id,
                program,
                args,
                port,
                grace_ms,
                correlation_id,
                idempotency_key,
            } => {
                if id.is_empty()
                    || id.len() > 64
                    || !id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                {
                    return Err(MarshalError::InvalidInput("invalid service id".into()));
                }
                if self.services.contains_key(&id) {
                    return Err(MarshalError::AlreadyRegistered(id));
                }
                let grace =
                    Duration::from_millis(grace_ms.unwrap_or(marshal_core::DEFAULT_GRACE_MS));
                let spec = self.make_spec(
                    &id,
                    program.clone(),
                    args.clone(),
                    port,
                    grace,
                    StopStrategyKind::default(),
                );
                self.specs.insert(id.clone(), spec);
                self.persist_specs()?;
                self.emit(
                    &correlation_id,
                    EngineEvent::ServiceRegistered {
                        id: id.clone(),
                        program,
                    },
                )?;
                self.services.insert(
                    id.clone(),
                    ServiceRecord {
                        state: ServiceState::Installed,
                        revision: 0,
                        pid: None,
                        adopted: false,
                        last_error: None,
                        identity: None,
                    },
                );
                self.transition(&id, ServiceState::Stopped, "registered", &correlation_id)?;
                Ok(self.outcome(
                    &correlation_id,
                    &idempotency_key,
                    format!("{id} registered"),
                ))
            }
            EngineCommand::Start {
                id,
                correlation_id,
                idempotency_key,
            } => self.do_start(&id, &correlation_id, &idempotency_key),
            EngineCommand::Stop {
                id,
                correlation_id,
                idempotency_key,
            } => self.do_stop(&id, &correlation_id, &idempotency_key),
            EngineCommand::Restart {
                id,
                correlation_id,
                idempotency_key,
            } => {
                let _ = self.do_stop(&id, &correlation_id, &idempotency_key)?;
                self.do_start(&id, &correlation_id, &idempotency_key)
            }
            EngineCommand::Clear {
                id,
                correlation_id,
                idempotency_key,
            } => {
                if self.handles.contains_key(&id)
                    || self.services.get(&id).is_some_and(|r| r.adopted)
                {
                    return Err(MarshalError::InvalidInput(format!(
                        "{id} still has a process; stop through its owner before clearing"
                    )));
                }
                let state = self
                    .services
                    .get(&id)
                    .ok_or_else(|| MarshalError::ServiceNotFound(id.clone()))?
                    .state;
                if state != ServiceState::Failed {
                    return Ok(self.outcome(
                        &correlation_id,
                        &idempotency_key,
                        format!("{id} is {state}"),
                    ));
                }
                self.transition(&id, ServiceState::Stopped, "error cleared", &correlation_id)?;
                if let Some(record) = self.services.get_mut(&id) {
                    record.last_error = None;
                }
                Ok(self.outcome(&correlation_id, &idempotency_key, format!("{id} cleared")))
            }
            EngineCommand::Status { id, correlation_id } => {
                let status = self.snapshot(id.as_deref());
                Ok(CommandOutcome {
                    correlation_id,
                    idempotency_key: String::new(),
                    message: "ok".into(),
                    status,
                    events: self.journal.iter().rev().take(20).cloned().collect(),
                    duplicate: false,
                    data: serde_json::json!({"persistence_error":self.persistence_error}),
                })
            }
            EngineCommand::PortCheck {
                port,
                correlation_id,
            } => {
                let status = self.ports.check(port)?;
                self.emit(
                    &correlation_id,
                    EngineEvent::PortChecked {
                        port,
                        listening: status.listening,
                        owner_pid: status.owner_pid,
                    },
                )?;
                Ok(CommandOutcome {
                    correlation_id: correlation_id.clone(),
                    idempotency_key: String::new(),
                    message: format!(
                        "port {port} {} (owner {:?})",
                        if status.listening { "in use" } else { "free" },
                        status.owner_pid
                    ),
                    status: self.snapshot(None),
                    events: self.journal.iter().rev().take(20).cloned().collect(),
                    duplicate: false,
                    data: serde_json::Value::Null,
                })
            }
            EngineCommand::Events {
                limit,
                correlation_id,
            } => Ok(CommandOutcome {
                correlation_id,
                idempotency_key: String::new(),
                message: "ok".into(),
                status: self.snapshot(None),
                events: self
                    .journal
                    .iter()
                    .rev()
                    .take(limit.min(500))
                    .cloned()
                    .collect(),
                duplicate: false,
                data: serde_json::Value::Null,
            }),
            EngineCommand::Shutdown { correlation_id } => {
                let ids: Vec<String> = self.handles.keys().cloned().collect();
                for id in ids {
                    self.do_stop(&id, &correlation_id, "")?;
                }
                self.emit(&correlation_id, EngineEvent::DaemonShutdown)?;
                Ok(self.outcome(&correlation_id, "", "daemon shutting down".into()))
            }
            EngineCommand::PackageVerify {
                manifest,
                correlation_id,
            } => {
                let pkg = load_manifest(&manifest)?;
                let verification = self.packages.verify(&pkg)?;
                let data = serde_json::json!({
                    "name": pkg.name,
                    "version": pkg.version,
                    "bytes": verification.bytes,
                    "sha256": verification.sha256,
                });
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!(
                        "verified {} {} ({} bytes)",
                        pkg.name, pkg.version, verification.bytes
                    ),
                    data,
                ))
            }
            EngineCommand::PackageInstall {
                manifest,
                correlation_id,
            } => {
                let pkg = load_manifest(&manifest)?;
                let installed = self.packages.install(&pkg)?;
                let data = serde_json::to_value(&installed).map_err(|e| {
                    MarshalError::Package(format!("serialize installed runtime: {e}"))
                })?;
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!("installed {} {}", installed.name, installed.version),
                    data,
                ))
            }
            EngineCommand::PackageList { correlation_id } => {
                let items = self.packages.list()?;
                let data = serde_json::to_value(&items)
                    .map_err(|e| MarshalError::Package(format!("serialize runtime list: {e}")))?;
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!("{} package(s) installed", items.len()),
                    data,
                ))
            }
            EngineCommand::PackageRemove {
                name,
                version,
                correlation_id,
            } => {
                self.packages.remove(&name, &version)?;
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!("removed {name} {version}"),
                    serde_json::json!({ "name": name, "version": version, "removed": true }),
                ))
            }
            EngineCommand::RuntimeList {
                name,
                correlation_id,
            } => {
                let registry = self.packages.registry()?;
                let items: Vec<_> = registry
                    .installed
                    .into_iter()
                    .filter(|item| name.as_deref().is_none_or(|n| item.name == n))
                    .collect();
                let data = serde_json::json!({
                    "installed": items,
                    "defaults": registry.defaults,
                });
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!("{} runtime(s)", items.len()),
                    data,
                ))
            }
            EngineCommand::RuntimeUse {
                name,
                version,
                correlation_id,
            } => {
                self.packages.set_default(&name, &version)?;
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!("global default {name} -> {version}"),
                    serde_json::json!({ "name": name, "version": version, "scope": "global" }),
                ))
            }
            EngineCommand::RuntimePin {
                name,
                version,
                project,
                correlation_id,
            } => {
                self.packages.pin(&project, &name, &version)?;
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!("pinned {name} -> {version} in {}", project.display()),
                    serde_json::json!({ "name": name, "version": version, "project": project }),
                ))
            }
            EngineCommand::RuntimeWhich {
                name,
                project,
                correlation_id,
            } => {
                let path = self.packages.resolve_runtime(project.as_deref(), &name)?;
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!("{}", path.display()),
                    serde_json::json!({ "name": name, "path": path }),
                ))
            }
            EngineCommand::EnvPrint {
                project,
                correlation_id,
            } => {
                let registry = self.packages.registry()?;
                let pin = PackageManager::project_pin(&project)?;
                let mut names: Vec<String> = pin.runtimes.keys().cloned().collect();
                for name in registry.defaults.keys() {
                    if !pin.runtimes.contains_key(name) {
                        names.push(name.clone());
                    }
                }
                let runtime_dirs = self.packages.runtime_directories(Some(&project), &names)?;
                let vars = match &self.env_builder {
                    Some(builder) => {
                        builder.child_environment(&self.root, Some(&project), &runtime_dirs)
                    }
                    None => fallback_child_environment(&self.root, &project, &runtime_dirs),
                };
                let env_map: serde_json::Map<String, serde_json::Value> = vars
                    .into_iter()
                    .map(|(k, v)| (k, serde_json::Value::String(v)))
                    .collect();
                let data = serde_json::json!({
                    "root": self.root,
                    "project": project,
                    "runtime_dirs": runtime_dirs,
                    "env": env_map,
                });
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!("resolved {} runtime(s)", runtime_dirs.len()),
                    data,
                ))
            }
            EngineCommand::SiteList { correlation_id } => {
                let sites = discover_sites(&self.root.join("www"), "test")?;
                let data = serde_json::to_value(&sites)
                    .map_err(|e| MarshalError::Package(format!("serialize sites: {e}")))?;
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!("{} site(s) discovered", sites.len()),
                    data,
                ))
            }
            EngineCommand::SiteSync { correlation_id } => {
                let report = sync_sites(&self.root, "test")?;
                let data = serde_json::to_value(&report)
                    .map_err(|e| MarshalError::Package(format!("serialize sync report: {e}")))?;
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!(
                        "synced {} site(s) ({} warning(s))",
                        report.sites.len(),
                        report.warnings.len()
                    ),
                    data,
                ))
            }
            EngineCommand::SiteInspect {
                name,
                correlation_id,
            } => {
                let sites = discover_sites(&self.root.join("www"), "test")?;
                let site = sites.into_iter().find(|s| s.name == name).ok_or_else(|| {
                    MarshalError::InvalidInput(format!("site '{name}' not found"))
                })?;
                let apache_path = self
                    .root
                    .join("etc")
                    .join("apache2")
                    .join("sites-enabled")
                    .join(format!("{name}.conf"));
                let nginx_path = self
                    .root
                    .join("etc")
                    .join("nginx")
                    .join("sites-enabled")
                    .join(format!("{name}.conf"));
                let vhost_state = |p: &std::path::Path| -> &'static str {
                    match fs::read_to_string(p) {
                        Ok(text) if is_unmodified_managed(&text) => "managed",
                        Ok(_) => "custom",
                        Err(_) => "missing",
                    }
                };
                let tls_status =
                    TlsManager::new(self.root.clone()).status(self.trust_store.as_deref())?;
                let cert = tls_status
                    .certificates
                    .into_iter()
                    .find(|c| c.domain == site.domain);
                let data = serde_json::json!({
                    "site": site,
                    "apache": { "path": apache_path, "state": vhost_state(&apache_path) },
                    "nginx": { "path": nginx_path, "state": vhost_state(&nginx_path) },
                    "certificate": cert,
                });
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!("inspected site '{name}'"),
                    data,
                ))
            }
            EngineCommand::TlsInit { correlation_id } => {
                let protector =
                    self.data_protector
                        .as_deref()
                        .ok_or_else(|| MarshalError::Platform {
                            operation: "DataProtector".into(),
                            detail: "no DPAPI data protector configured".into(),
                        })?;
                let meta = TlsManager::new(self.root.clone()).init_ca(protector)?;
                let data = serde_json::to_value(&meta)
                    .map_err(|e| MarshalError::Package(format!("serialize CA metadata: {e}")))?;
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!("local CA ready (sha256: {})", meta.fingerprint_sha256),
                    data,
                ))
            }
            EngineCommand::TlsIssue {
                domain,
                correlation_id,
            } => {
                let protector =
                    self.data_protector
                        .as_deref()
                        .ok_or_else(|| MarshalError::Platform {
                            operation: "DataProtector".into(),
                            detail: "no DPAPI data protector configured".into(),
                        })?;
                let meta = TlsManager::new(self.root.clone()).issue_leaf(protector, &domain)?;
                let data = serde_json::to_value(&meta)
                    .map_err(|e| MarshalError::Package(format!("serialize cert metadata: {e}")))?;
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!("issued certificate for {}", meta.domain),
                    data,
                ))
            }
            EngineCommand::TlsStatus { correlation_id } => {
                let report =
                    TlsManager::new(self.root.clone()).status(self.trust_store.as_deref())?;
                let data = serde_json::to_value(&report)
                    .map_err(|e| MarshalError::Package(format!("serialize TLS status: {e}")))?;
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!("{} leaf certificate(s)", report.certificates.len()),
                    data,
                ))
            }
            EngineCommand::TlsTrust {
                confirm,
                dry_run,
                correlation_id,
            } => {
                if !dry_run && confirm {
                    self.trust_store
                        .as_deref()
                        .ok_or_else(|| {
                            MarshalError::PrivilegeBoundary(
                                "authenticated trust broker not configured".into(),
                            )
                        })?
                        .authorize_mutation()?;
                }
                let tls = TlsManager::new(self.root.clone());
                let status = tls.status(self.trust_store.as_deref())?;
                let ca = status.ca.ok_or_else(|| {
                    MarshalError::CaNotInitialized("run `marshal tls init` first".into())
                })?;
                if dry_run {
                    let data = serde_json::json!({
                        "operation": "ca-trust",
                        "dry_run": true,
                        "subject": ca.subject,
                        "fingerprint_sha256": ca.fingerprint_sha256,
                        "helper_binary": "marshal-system",
                        "helper_args": ["ca-trust", "--root", self.root, "--confirm"],
                    });
                    return Ok(self.outcome_with_data(
                        &correlation_id,
                        "",
                        "dry-run plan for trusting local CA".into(),
                        data,
                    ));
                }
                if !confirm {
                    return Err(MarshalError::ElevationConfirmationRequired(format!(
                        "trusting local CA ({}) requires --confirm",
                        ca.fingerprint_sha256
                    )));
                }
                let store = self
                    .trust_store
                    .as_deref()
                    .ok_or_else(|| MarshalError::Platform {
                        operation: "TrustStore".into(),
                        detail: "no Windows trust store configured".into(),
                    })?;
                let der = tls.ca_der()?;
                let fp = store.install_ca(&der)?;
                let data = serde_json::json!({
                    "trusted": true,
                    "fingerprint_sha256": fp,
                });
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!("trusted local CA {fp}"),
                    data,
                ))
            }
            EngineCommand::TlsUntrust {
                confirm,
                dry_run,
                correlation_id,
            } => {
                if !dry_run && confirm {
                    self.trust_store
                        .as_deref()
                        .ok_or_else(|| {
                            MarshalError::PrivilegeBoundary(
                                "authenticated trust broker not configured".into(),
                            )
                        })?
                        .authorize_mutation()?;
                }
                let tls = TlsManager::new(self.root.clone());
                let status = tls.status(self.trust_store.as_deref())?;
                let ca = status
                    .ca
                    .ok_or_else(|| MarshalError::CaNotInitialized("no local CA found".into()))?;
                if dry_run {
                    let data = serde_json::json!({
                        "operation": "ca-untrust",
                        "dry_run": true,
                        "subject": ca.subject,
                        "fingerprint_sha256": ca.fingerprint_sha256,
                        "helper_binary": "marshal-system",
                        "helper_args": ["ca-untrust", "--root", self.root, "--confirm"],
                    });
                    return Ok(self.outcome_with_data(
                        &correlation_id,
                        "",
                        "dry-run plan for untrusting local CA".into(),
                        data,
                    ));
                }
                if !confirm {
                    return Err(MarshalError::ElevationConfirmationRequired(format!(
                        "untrusting local CA ({}) requires --confirm",
                        ca.fingerprint_sha256
                    )));
                }
                let store = self
                    .trust_store
                    .as_deref()
                    .ok_or_else(|| MarshalError::Platform {
                        operation: "TrustStore".into(),
                        detail: "no Windows trust store configured".into(),
                    })?;
                store.remove_ca(&ca.fingerprint_sha256)?;
                let data = serde_json::json!({
                    "trusted": false,
                    "fingerprint_sha256": ca.fingerprint_sha256,
                });
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!("untrusted local CA {}", ca.fingerprint_sha256),
                    data,
                ))
            }
            EngineCommand::DbInit {
                engine,
                instance,
                port,
                correlation_id,
            } => {
                let db_engine = DatabaseEngine::parse(&engine)?;
                let fallback = FallbackPathPolicy;
                let policy: &dyn PathPolicy = self.path_policy.as_deref().unwrap_or(&fallback);
                let mgr = self.database_manager();
                let outcome = mgr.init(db_engine, &instance, port, policy, self.ports.as_ref())?;
                let data = serde_json::to_value(&outcome)
                    .map_err(|e| MarshalError::Package(format!("serialize db init: {e}")))?;
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!(
                        "initialized {} instance '{}'",
                        outcome.instance.engine.as_str(),
                        outcome.instance.instance
                    ),
                    data,
                ))
            }
            EngineCommand::DbList { correlation_id } => {
                let items = self.database_manager().list()?;
                let data = serde_json::to_value(&items)
                    .map_err(|e| MarshalError::Package(format!("serialize db list: {e}")))?;
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!("{} database instance(s)", items.len()),
                    data,
                ))
            }
            EngineCommand::DbStatus {
                instance,
                correlation_id,
            } => {
                let items = self
                    .database_manager()
                    .status(instance.as_deref(), self.ports.as_ref())?;
                let data = serde_json::to_value(&items)
                    .map_err(|e| MarshalError::Package(format!("serialize db status: {e}")))?;
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!("{} database status record(s)", items.len()),
                    data,
                ))
            }
            EngineCommand::DbBackup {
                instance,
                keep,
                correlation_id,
            } => {
                let instance = marshal_db::validate_instance_name(&instance)?;
                let manager = self.database_manager();
                let target = manager.list()?.into_iter().find(|i| i.instance == instance);
                let mysql = target.as_ref().is_some_and(|i| {
                    matches!(i.engine, DatabaseEngine::MySql | DatabaseEngine::MariaDb)
                });
                let outcome = if mysql {
                    let prefs = Preferences::load_for_root(&self.root)?;
                    let (dump, client, port, password, _) =
                        self.resolve_mysql_snapshot_info(&prefs, &instance);
                    manager.backup_with_mysql(
                        &instance,
                        keep,
                        &MysqlSnapshotContext {
                            user: "root",
                            mysqldump_exe: dump.as_deref(),
                            mysql_exe: client.as_deref(),
                            port: target.as_ref().and_then(|i| i.port).unwrap_or(port),
                            root_password: &password,
                            db_name: &instance,
                        },
                    )?
                } else {
                    manager.backup(&instance, keep)?
                };
                let data = serde_json::to_value(&outcome)
                    .map_err(|e| MarshalError::Package(format!("serialize db backup: {e}")))?;
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!(
                        "backed up '{}' -> {} ({} bytes)",
                        outcome.manifest.instance, outcome.manifest.id, outcome.manifest.size_bytes
                    ),
                    data,
                ))
            }
            EngineCommand::DbBackups {
                instance,
                correlation_id,
            } => {
                let items = self.database_manager().backups(instance.as_deref())?;
                let data = serde_json::to_value(&items)
                    .map_err(|e| MarshalError::Package(format!("serialize db backups: {e}")))?;
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!("{} backup(s)", items.len()),
                    data,
                ))
            }
            EngineCommand::DbRestore {
                instance,
                backup_id,
                confirm,
                dry_run,
                correlation_id,
            } => {
                let instance = marshal_db::validate_instance_name(&instance)?;
                let manager = self.database_manager();
                let target = manager.list()?.into_iter().find(|i| i.instance == instance);
                let mysql = target.as_ref().is_some_and(|i| {
                    matches!(i.engine, DatabaseEngine::MySql | DatabaseEngine::MariaDb)
                });
                let outcome = if mysql {
                    let prefs = Preferences::load_for_root(&self.root)?;
                    let (dump, client, port, password, _) =
                        self.resolve_mysql_snapshot_info(&prefs, &instance);
                    manager.restore_with_mysql(
                        &instance,
                        &backup_id,
                        confirm,
                        dry_run,
                        &MysqlSnapshotContext {
                            user: "root",
                            mysqldump_exe: dump.as_deref(),
                            mysql_exe: client.as_deref(),
                            port: target.as_ref().and_then(|i| i.port).unwrap_or(port),
                            root_password: &password,
                            db_name: &instance,
                        },
                    )?
                } else {
                    manager.restore(&instance, &backup_id, confirm, dry_run)?
                };
                let data = serde_json::to_value(&outcome)
                    .map_err(|e| MarshalError::Package(format!("serialize db restore: {e}")))?;
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    if outcome.dry_run {
                        format!(
                            "dry-run restore plan for '{}' ({})",
                            outcome.instance, outcome.backup_id
                        )
                    } else {
                        format!("restored '{}' from {}", outcome.instance, outcome.backup_id)
                    },
                    data,
                ))
            }
            EngineCommand::ProjectTemplates { correlation_id } => {
                let templates = project::ProjectTemplate::all();
                let data = serde_json::to_value(&templates)
                    .map_err(|e| MarshalError::Package(format!("serialize templates: {e}")))?;
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!("{} project template(s)", templates.len()),
                    data,
                ))
            }
            EngineCommand::ProjectCreate {
                template,
                name,
                https,
                db,
                dry_run,
                correlation_id,
            } => {
                let tpl = project::ProjectTemplate::parse(&template)?;
                let files = project::create_project_files(&self.root, tpl, &name, dry_run)?;
                let tls_cert = if https && !dry_run {
                    let protector =
                        self.data_protector
                            .as_deref()
                            .ok_or_else(|| MarshalError::Platform {
                                operation: "DataProtector".into(),
                                detail: "no DPAPI data protector configured".into(),
                            })?;
                    let mgr = TlsManager::new(self.root.clone());
                    let _ = mgr.init_ca(protector)?;
                    Some(mgr.issue_leaf(protector, &files.domain)?)
                } else {
                    None
                };
                let db_init = if let Some(ref db_engine_name) = db {
                    let db_engine = DatabaseEngine::parse(db_engine_name)?;
                    if !dry_run {
                        let fallback = FallbackPathPolicy;
                        let policy: &dyn PathPolicy =
                            self.path_policy.as_deref().unwrap_or(&fallback);
                        Some(self.database_manager().init(
                            db_engine,
                            &files.name,
                            None,
                            policy,
                            self.ports.as_ref(),
                        )?)
                    } else {
                        None
                    }
                } else {
                    None
                };
                let scheme = if https { "https" } else { "http" };
                let url = format!("{scheme}://{}", files.domain);
                let data = serde_json::json!({
                    "template": files.template,
                    "name": files.name,
                    "domain": files.domain,
                    "url": url,
                    "path": files.path,
                    "files_created": files.files_created,
                    "vhosts": files.vhosts,
                    "tls": tls_cert,
                    "database": db_init,
                    "dry_run": dry_run,
                });
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    if dry_run {
                        format!("dry-run plan for project '{}' ({url})", files.name)
                    } else {
                        format!("created project '{}' at {url}", files.name)
                    },
                    data,
                ))
            }
            EngineCommand::Scan {
                bin_dir,
                correlation_id,
            } => {
                let (scan, registered_services) =
                    self.scan_and_register_inner(bin_dir, &correlation_id)?;
                let data = serde_json::json!({
                    "bin_dir": scan.bin_dir,
                    "discovered": scan.items,
                    "registered_services": registered_services,
                });
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!(
                        "scanned {} ({} service(s) registered)",
                        scan.bin_dir.display(),
                        registered_services.len()
                    ),
                    data,
                ))
            }
            EngineCommand::CatalogList {
                catalog,
                correlation_id,
            } => {
                let cat = StackCatalog::load_for_root(&self.root, catalog.as_deref())?;
                let data = serde_json::to_value(&cat.entries)
                    .map_err(|e| MarshalError::Package(e.to_string()))?;
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!("{} catalog entry(ies) available", cat.entries.len()),
                    data,
                ))
            }
            EngineCommand::CatalogInstall {
                id,
                catalog,
                correlation_id,
            } => {
                let prefs = Preferences::load_for_root(&self.root)?;
                let bin_dir = prefs.resolved_bin_dir(&self.root);
                let cat = StackCatalog::load_for_root(&self.root, catalog.as_deref())?;
                let entry = cat
                    .get(&id)
                    .cloned()
                    .ok_or_else(|| MarshalError::Package(format!("unknown catalog id '{id}'")))?;
                let install_out = install_catalog_entry(&self.root, &bin_dir, &entry, &mut |_| {})?;
                let boot_out =
                    prepare_catalog_install(&self.root, &id, &prefs, self.supervisor.as_ref())?;
                let (scan, registered_services) =
                    self.scan_and_register_inner(Some(bin_dir), &correlation_id)?;
                let data = serde_json::json!({
                    "install": install_out,
                    "bootstrap": boot_out,
                    "scan": scan,
                    "registered_services": registered_services,
                });
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!(
                        "installed {} {} ({})",
                        entry.display_name, entry.version, boot_out.detail
                    ),
                    data,
                ))
            }
            EngineCommand::Bootstrap {
                service,
                correlation_id,
            } => {
                let prefs = Preferences::load_for_root(&self.root)?;
                let bin_dir = prefs.resolved_bin_dir(&self.root);
                let scan = BinScanner::scan(&bin_dir)?;
                let boot_out = bootstrap_service(&self.root, &service, &prefs, &scan)?;
                let data = serde_json::to_value(&boot_out)
                    .map_err(|e| MarshalError::Package(e.to_string()))?;
                Ok(self.outcome_with_data(&correlation_id, "", boot_out.detail.clone(), data))
            }
            EngineCommand::SnapshotCreate {
                project,
                label,
                files_only,
                correlation_id,
            } => {
                let project = project::validate_project_name(&project)?;
                let prefs = Preferences::load_for_root(&self.root)?;
                let (mysqldump_exe, mysql_exe, port, pwd, db_name) =
                    self.resolve_mysql_snapshot_info(&prefs, &project);
                let manifest = snapshot_create(
                    &self.root,
                    &prefs.general.document_root,
                    &project,
                    label.as_deref(),
                    if files_only {
                        None
                    } else {
                        Some(MysqlSnapshotContext {
                            user: "root",
                            mysqldump_exe: mysqldump_exe.as_deref(),
                            mysql_exe: mysql_exe.as_deref(),
                            port,
                            root_password: &pwd,
                            db_name: &db_name,
                        })
                    },
                )?;
                let data = serde_json::to_value(&manifest)
                    .map_err(|e| MarshalError::Package(e.to_string()))?;
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!(
                        "created {} snapshot '{}' for '{}'",
                        if manifest.has_database {
                            "files + database"
                        } else {
                            "files-only"
                        },
                        manifest.id,
                        project
                    ),
                    data,
                ))
            }
            EngineCommand::SnapshotList {
                project,
                correlation_id,
            } => {
                let items = snapshot_list(&self.root, &project)?;
                let data = serde_json::to_value(&items)
                    .map_err(|e| MarshalError::Package(e.to_string()))?;
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!("{} snapshot(s) for '{}'", items.len(), project),
                    data,
                ))
            }
            EngineCommand::SnapshotRestore {
                project,
                snapshot_id,
                correlation_id,
            } => {
                let project = project::validate_project_name(&project)?;
                let prefs = Preferences::load_for_root(&self.root)?;
                let (mysqldump_exe, mysql_exe, port, pwd, db_name) =
                    self.resolve_mysql_snapshot_info(&prefs, &project);
                let db_name = snapshot_list(&self.root, &project)?
                    .into_iter()
                    .find(|m| m.id == snapshot_id)
                    .and_then(|m| m.database_name)
                    .unwrap_or(db_name);
                let manifest = snapshot_restore(
                    &self.root,
                    &prefs.general.document_root,
                    &project,
                    &snapshot_id,
                    Some(MysqlSnapshotContext {
                        user: "root",
                        mysqldump_exe: mysqldump_exe.as_deref(),
                        mysql_exe: mysql_exe.as_deref(),
                        port,
                        root_password: &pwd,
                        db_name: &db_name,
                    }),
                )?;
                let data = serde_json::to_value(&manifest)
                    .map_err(|e| MarshalError::Package(e.to_string()))?;
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!("restored snapshot '{}' for '{}'", snapshot_id, project),
                    data,
                ))
            }
            EngineCommand::SnapshotDelete {
                project,
                snapshot_id,
                correlation_id,
            } => {
                snapshot_delete(&self.root, &project, &snapshot_id)?;
                Ok(self.outcome_with_data(
                    &correlation_id,
                    "",
                    format!("deleted snapshot '{}' for '{}'", snapshot_id, project),
                    serde_json::Value::Null,
                ))
            }
        };

        if !idempotency_key.is_empty() {
            if let Ok(outcome) = &result {
                self.idempotency
                    .insert(idempotency_key, (Instant::now(), outcome.clone()));
            }
        }
        result
    }

    fn scan_and_register_inner(
        &mut self,
        bin_dir: Option<PathBuf>,
        correlation_id: &str,
    ) -> Result<(ScanResult, Vec<serde_json::Value>), MarshalError> {
        let prefs = Preferences::load_for_root(&self.root)?;
        let target_bin = bin_dir.unwrap_or_else(|| prefs.resolved_bin_dir(&self.root));
        let scan = BinScanner::scan(&target_bin)?;
        if scan
            .active(
                "apache",
                prefs.active_versions.get("apache").map(String::as_str),
            )
            .is_some()
        {
            let _ = bootstrap_service(&self.root, "apache", &prefs, &scan);
        }
        if scan
            .active("php", prefs.active_versions.get("php").map(String::as_str))
            .is_some()
        {
            let _ = bootstrap_service(&self.root, "php", &prefs, &scan);
        }
        let specs = scan.build_service_registrations(&prefs, &self.root);
        let mut registered_services = Vec::new();
        for item in specs {
            let spec = self.make_spec(
                &item.id,
                item.program.clone(),
                item.args.clone(),
                item.port,
                Duration::from_millis(marshal_core::DEFAULT_GRACE_MS),
                StopStrategyKind::ConsoleCtrlBreak,
            );
            self.specs.insert(item.id.clone(), spec);
            // Replay must never publish a new registration without its launch spec.
            self.persist_specs()?;
            if !self.services.contains_key(&item.id) {
                self.services.insert(
                    item.id.clone(),
                    ServiceRecord {
                        state: ServiceState::Installed,
                        revision: 0,
                        pid: None,
                        adopted: false,
                        last_error: None,
                        identity: None,
                    },
                );
                self.emit(
                    correlation_id,
                    EngineEvent::ServiceRegistered {
                        id: item.id.clone(),
                        program: item.program.clone(),
                    },
                )?;
                self.transition(
                    &item.id,
                    ServiceState::Stopped,
                    "auto-registered",
                    correlation_id,
                )?;
            }
            registered_services.push(serde_json::json!({
                "id": item.id,
                "version": item.version,
                "display_name": item.display_name,
                "program": item.program,
                "port": item.port,
            }));
        }
        self.persist_specs()?;
        Ok((scan, registered_services))
    }

    fn build_service_env(&self) -> Vec<(String, String)> {
        let Ok(prefs) = Preferences::load_for_root(&self.root) else {
            return Vec::new();
        };
        let bin_dir = prefs.resolved_bin_dir(&self.root);
        let Ok(scan) = BinScanner::scan(&bin_dir) else {
            return Vec::new();
        };
        let mut extra_dirs: Vec<String> = Vec::new();
        for kind in ["php", "apache", "mysql", "mariadb", "nginx", "mailpit"] {
            if let Some(bin) =
                scan.active(kind, prefs.active_versions.get(kind).map(String::as_str))
            {
                if let Some(parent) = bin.executable.parent() {
                    extra_dirs.push(marshal_core::display_clean_path(parent));
                }
                extra_dirs.push(marshal_core::display_clean_path(&bin.root_dir));
            }
        }
        if extra_dirs.is_empty() {
            return Vec::new();
        }
        let current_path = std::env::var("PATH").unwrap_or_default();
        let combined = if current_path.is_empty() {
            extra_dirs.join(";")
        } else {
            format!("{};{current_path}", extra_dirs.join(";"))
        };
        vec![("PATH".to_string(), combined)]
    }

    fn resolve_mysql_snapshot_info(
        &self,
        prefs: &Preferences,
        project: &str,
    ) -> (Option<PathBuf>, Option<PathBuf>, u16, String, String) {
        let port = prefs
            .services
            .iter()
            .find(|s| s.id == "mysql")
            .map(|s| s.port)
            .unwrap_or(3306);
        let db_name = fs::read_to_string(
            prefs
                .general
                .document_root
                .join(project)
                .join("wp-config.php"),
        )
        .ok()
        .and_then(|content| marshal_packages::parse_wp_db_name(&content))
        .unwrap_or_else(|| project.replace('-', "_"));
        let pwd = self
            .data_protector
            .as_deref()
            .and_then(|p| {
                let path = self
                    .root
                    .join("data")
                    .join("db")
                    .join("mysql")
                    .join("root.dpapi");
                let bytes = fs::read(path).ok()?;
                let plain = p.unprotect(&bytes).ok()?;
                String::from_utf8(plain).ok()
            })
            .unwrap_or_default();

        let bin_dir = prefs.resolved_bin_dir(&self.root);
        let mut dump_exe = None;
        let mut cli_exe = None;
        if let Ok(scan) = BinScanner::scan(&bin_dir) {
            if let Some(mysql_bin) = scan.active(
                "mysql",
                prefs.active_versions.get("mysql").map(String::as_str),
            ) {
                for rel in [
                    "bin/mysqldump.exe",
                    "mysqldump.exe",
                    "bin/mariadb-dump.exe",
                    "mariadb-dump.exe",
                ] {
                    let c = mysql_bin.root_dir.join(rel);
                    if c.is_file() {
                        dump_exe = Some(c);
                        break;
                    }
                }
                for rel in [
                    "bin/mysql.exe",
                    "mysql.exe",
                    "bin/mariadb.exe",
                    "mariadb.exe",
                ] {
                    let c = mysql_bin.root_dir.join(rel);
                    if c.is_file() {
                        cli_exe = Some(c);
                        break;
                    }
                }
            }
        }
        (dump_exe, cli_exe, port, pwd, db_name)
    }
}

struct FallbackPathPolicy;
impl PathPolicy for FallbackPathPolicy {
    fn resolve_under_root(
        &self,
        root: &std::path::Path,
        path: &std::path::Path,
    ) -> Result<PathBuf, MarshalError> {
        if path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
            || path.is_absolute()
        {
            return Err(MarshalError::ZipSlip(format!(
                "unsafe relative path '{}'",
                path.display()
            )));
        }
        Ok(root.join(path))
    }

    fn validate_root(&self, root: &std::path::Path) -> Result<PathBuf, MarshalError> {
        Ok(root.to_path_buf())
    }
}

fn load_manifest(path: &std::path::Path) -> Result<PackageManifest, MarshalError> {
    let bytes = fs::read(path).map_err(|e| MarshalError::io(path.display().to_string(), e))?;
    serde_json::from_slice(&bytes)
        .map_err(|e| MarshalError::Package(format!("invalid manifest '{}': {e}", path.display())))
}

fn fallback_child_environment(
    root: &std::path::Path,
    project: &std::path::Path,
    runtime_dirs: &[PathBuf],
) -> Vec<(String, String)> {
    let mut ordered = runtime_dirs.to_vec();
    ordered.push(root.join("bin"));
    if let Some(inherited) = std::env::var_os("PATH") {
        for entry in std::env::split_paths(&inherited) {
            ordered.push(entry);
        }
    }
    let joined = std::env::join_paths(&ordered)
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    vec![
        ("PATH".to_string(), joined),
        (
            "MARSHAL_ROOT".to_string(),
            root.to_string_lossy().to_string(),
        ),
        (
            "MARSHAL_PROJECT".to_string(),
            project.to_string_lossy().to_string(),
        ),
    ]
}

pub fn handle_request(engine: &mut Engine, request: &IpcRequest) -> IpcResponse {
    match engine.apply(request.command.clone()) {
        Ok(outcome) => IpcResponse::Ok(outcome),
        Err(error) => IpcResponse::Err {
            code: error.code().to_string(),
            message: error.to_string(),
            retryable: error.retryable(),
            correlation_id: request.command.correlation_id().to_string(),
        },
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use marshal_core::{PortStatus, StopOutcome};

    struct FakeSupervisor;
    impl ProcessSupervisor for FakeSupervisor {
        fn acquire_engine_ownership(
            &self,
            root: &std::path::Path,
        ) -> Result<Box<dyn marshal_core::EngineOwnership>, MarshalError> {
            marshal_platform::WindowsEngineOwnership::acquire(root)
        }
        fn spawn(&self, _spec: &ProcessSpec) -> Result<ProcessHandle, MarshalError> {
            Ok(ProcessHandle { key: 1, pid: 4242 })
        }
        fn request_stop(
            &self,
            _h: &ProcessHandle,
            _g: Duration,
        ) -> Result<StopOutcome, MarshalError> {
            Ok(StopOutcome::Graceful)
        }
        fn kill_tree(&self, _h: &ProcessHandle) -> Result<(), MarshalError> {
            Ok(())
        }
        fn is_alive(&self, _h: &ProcessHandle) -> bool {
            true
        }
        fn is_pid_alive(&self, _pid: u32) -> bool {
            false
        }
        fn identity(&self, pid: u32) -> Result<ProcessIdentity, MarshalError> {
            Ok(ProcessIdentity {
                pid,
                creation_time: 100,
                image_path: PathBuf::from("C:\\fake\\service.exe"),
            })
        }
        fn take_output(
            &self,
            _h: &ProcessHandle,
        ) -> Result<marshal_core::ProcessOutput, MarshalError> {
            Ok(marshal_core::ProcessOutput {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: Some(0),
            })
        }
    }
    struct FakePorts;
    impl PortInspector for FakePorts {
        fn check(&self, port: u16) -> Result<PortStatus, MarshalError> {
            Ok(PortStatus {
                port,
                listening: false,
                owner_pid: None,
            })
        }
    }

    fn engine(root: PathBuf) -> Engine {
        Engine::new(root, Box::new(FakeSupervisor), Box::new(FakePorts)).unwrap()
    }

    fn register(id: &str, key: &str) -> EngineCommand {
        EngineCommand::Register {
            id: id.into(),
            program: PathBuf::from("C:/fake/service.exe"),
            args: Vec::new(),
            port: None,
            grace_ms: None,
            correlation_id: "test".into(),
            idempotency_key: key.into(),
        }
    }

    #[test]
    fn only_root_lease_owner_can_recover_or_mutate_journal() {
        let root =
            std::env::temp_dir().join(format!("marshal-engine-exclusion-{}", std::process::id()));
        let mut first = engine(root.clone());
        first.apply(register("svc", "first")).unwrap();
        let journal = root.join("data/journal.jsonl");
        let before = fs::read(&journal).unwrap();
        assert!(matches!(
            Engine::new(root.clone(), Box::new(FakeSupervisor), Box::new(FakePorts)),
            Err(MarshalError::EngineOwned { .. })
        ));
        assert_eq!(fs::read(&journal).unwrap(), before);
        drop(first);
        let next = engine(root.clone());
        assert_eq!(next.snapshot(None).services.len(), 1);
        drop(next);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn duplicate_start_is_a_noop() {
        let dir = std::env::temp_dir().join(format!("marshal-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut engine = engine(dir.clone());
        engine.apply(register("svc", "reg")).unwrap();
        let first = engine
            .apply(EngineCommand::Start {
                id: "svc".into(),
                correlation_id: "c1".into(),
                idempotency_key: "start-1".into(),
            })
            .unwrap();
        assert_eq!(first.status.services[0].state, ServiceState::Degraded);
        let second = engine
            .apply(EngineCommand::Start {
                id: "svc".into(),
                correlation_id: "c2".into(),
                idempotency_key: "start-2".into(),
            })
            .unwrap();
        assert_eq!(second.status.services[0].state, ServiceState::Degraded);
        assert!(second.message.contains("already Degraded"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn duplicate_idempotency_key_returns_cached_outcome() {
        let dir = std::env::temp_dir().join(format!("marshal-unit-idem-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut engine = engine(dir.clone());
        engine.apply(register("svc", "reg")).unwrap();
        let cmd = EngineCommand::Start {
            id: "svc".into(),
            correlation_id: "c1".into(),
            idempotency_key: "same".into(),
        };
        let first = engine.apply(cmd.clone()).unwrap();
        let second = engine.apply(cmd).unwrap();
        assert!(second.duplicate);
        assert_eq!(first.message, second.message);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn event_sequences_are_monotonic() {
        let dir = std::env::temp_dir().join(format!("marshal-unit-events-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut engine = engine(dir.clone());
        engine.apply(register("svc", "reg")).unwrap();
        engine
            .apply(EngineCommand::PortCheck {
                port: 65530,
                correlation_id: "p".into(),
            })
            .unwrap();
        let events = engine
            .apply(EngineCommand::Events {
                limit: 20,
                correlation_id: "e".into(),
            })
            .unwrap()
            .events;
        let mut previous = 0;
        for event in events.iter().rev() {
            assert!(event.sequence > previous);
            previous = event.sequence;
        }
        let _ = fs::remove_dir_all(dir);
    }

    struct ReuseIdentitySupervisor {
        current: ProcessIdentity,
    }
    impl ProcessSupervisor for ReuseIdentitySupervisor {
        fn acquire_engine_ownership(
            &self,
            root: &std::path::Path,
        ) -> Result<Box<dyn marshal_core::EngineOwnership>, MarshalError> {
            marshal_platform::WindowsEngineOwnership::acquire(root)
        }
        fn spawn(&self, _spec: &ProcessSpec) -> Result<ProcessHandle, MarshalError> {
            Ok(ProcessHandle { key: 1, pid: 4242 })
        }
        fn request_stop(
            &self,
            _h: &ProcessHandle,
            _g: Duration,
        ) -> Result<StopOutcome, MarshalError> {
            Ok(StopOutcome::Graceful)
        }
        fn kill_tree(&self, _h: &ProcessHandle) -> Result<(), MarshalError> {
            Ok(())
        }
        fn is_alive(&self, _h: &ProcessHandle) -> bool {
            true
        }
        fn is_pid_alive(&self, _pid: u32) -> bool {
            true
        }
        fn identity(&self, _pid: u32) -> Result<ProcessIdentity, MarshalError> {
            Ok(self.current.clone())
        }
        fn take_output(
            &self,
            _h: &ProcessHandle,
        ) -> Result<marshal_core::ProcessOutput, MarshalError> {
            Ok(marshal_core::ProcessOutput {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: Some(0),
            })
        }
    }

    #[test]
    fn orphan_recovery_adopts_matching_identity_and_rejects_pid_reuse() {
        let dir = std::env::temp_dir().join(format!("marshal-unit-orphan-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        {
            let mut first = engine(dir.clone());
            first.apply(register("svc", "reg")).unwrap();
            first
                .apply(EngineCommand::Start {
                    id: "svc".into(),
                    correlation_id: "c1".into(),
                    idempotency_key: "s1".into(),
                })
                .unwrap();
        }
        // Matching identity (FakeSupervisor recorded creation_time=100, image_path=C:\fake\service.exe)
        let matching_supervisor = ReuseIdentitySupervisor {
            current: ProcessIdentity {
                pid: 4242,
                creation_time: 100,
                image_path: PathBuf::from("C:\\fake\\service.exe"),
            },
        };
        let adopted = Engine::new(
            dir.clone(),
            Box::new(matching_supervisor),
            Box::new(FakePorts),
        )
        .unwrap();
        let snap = adopted
            .apply_read_only_snapshot_for_test("svc")
            .expect("svc present");
        assert!(snap.adopted);
        assert_eq!(snap.state, ServiceState::Degraded);
        assert_eq!(snap.pid, Some(4242));
        drop(adopted);

        // PID reuse: different creation time -> rejected
        let reused_supervisor = ReuseIdentitySupervisor {
            current: ProcessIdentity {
                pid: 4242,
                creation_time: 999_999,
                image_path: PathBuf::from("C:/other/evil.exe"),
            },
        };
        let rejected = Engine::new(
            dir.clone(),
            Box::new(reused_supervisor),
            Box::new(FakePorts),
        )
        .unwrap();
        let snap2 = rejected
            .apply_read_only_snapshot_for_test("svc")
            .expect("svc present");
        assert!(!snap2.adopted);
        assert_eq!(snap2.state, ServiceState::Stopped);
        assert_eq!(snap2.pid, None);
        let _ = fs::remove_dir_all(dir);
    }
    struct InjectedWriter {
        complete: bool,
        remaining: std::sync::atomic::AtomicUsize,
    }
    #[allow(deprecated)] // fetch_update remains compatible with the declared older toolchain.
    impl journal::JournalWriter for InjectedWriter {
        fn append(&self, path: &std::path::Path, bytes: &[u8]) -> Result<(), MarshalError> {
            if self
                .remaining
                .fetch_update(
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::SeqCst,
                    |n| n.checked_sub(1),
                )
                .is_ok()
            {
                return journal::SyncedJournal.append(path, bytes);
            }
            let mut file = fs::OpenOptions::new().append(true).open(path).unwrap();
            file.write_all(if self.complete {
                bytes
            } else {
                &bytes[..bytes.len() / 2]
            })
            .unwrap();
            Err(MarshalError::io(
                path.display().to_string(),
                std::io::Error::other(if self.complete {
                    "injected sync failure after complete write"
                } else {
                    "injected partial append failure"
                }),
            ))
        }
    }
    #[test]
    fn append_and_sync_failure_never_commit_memory_cache_or_allow_retry() {
        for complete in [false, true] {
            let root = std::env::temp_dir().join(format!(
                "marshal-persistence-fail-{}-{complete}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            let mut e = engine(root.clone());
            e.apply(register("svc", "reg")).unwrap();
            let sequence = e.sequence;
            let revision = e.services["svc"].revision;
            e.journal_writer = Box::new(InjectedWriter {
                complete,
                remaining: 0.into(),
            });
            let cmd = EngineCommand::Start {
                id: "svc".into(),
                correlation_id: "fail".into(),
                idempotency_key: "failed-key".into(),
            };
            let response = handle_request(
                &mut e,
                &IpcRequest {
                    schema_version: 1,
                    token: String::new(),
                    command: cmd.clone(),
                },
            );
            assert!(
                matches!(response, IpcResponse::Err { ref code, retryable: false, .. } if code == "E_RECOVERY_REQUIRED")
            );
            assert_eq!(e.sequence, sequence);
            assert_eq!(e.services["svc"].revision, revision);
            assert_eq!(e.services["svc"].state, ServiceState::Stopped);
            assert!(!e.idempotency.contains_key("failed-key"));
            let bytes = fs::read(e.journal_path()).unwrap();
            assert_eq!(e.apply(cmd).unwrap_err().code(), "E_RECOVERY_REQUIRED");
            assert_eq!(fs::read(e.journal_path()).unwrap(), bytes);
            let status = e
                .apply(EngineCommand::Status {
                    id: None,
                    correlation_id: "inspect".into(),
                })
                .unwrap();
            assert!(status.data["persistence_error"]
                .as_str()
                .unwrap()
                .contains("injected"));
            drop(e);
            let recovered = engine(root.clone());
            assert!(recovered.sequence >= sequence);
            drop(recovered);
        }
    }
    #[test]
    fn spawn_followed_by_journal_failure_retains_owned_handle_and_blocks_mutations() {
        let root =
            std::env::temp_dir().join(format!("marshal-spawn-uncertain-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let mut e = engine(root);
        e.apply(register("svc", "reg")).unwrap();
        e.journal_writer = Box::new(InjectedWriter {
            complete: false,
            remaining: 1.into(),
        });
        assert_eq!(
            e.apply(EngineCommand::Start {
                id: "svc".into(),
                correlation_id: "fail".into(),
                idempotency_key: "start".into()
            })
            .unwrap_err()
            .code(),
            "E_RECOVERY_REQUIRED"
        );
        assert!(e.handles.contains_key("svc"));
        assert_eq!(e.services["svc"].pid, Some(4242));
        assert_eq!(e.services["svc"].state, ServiceState::Starting);
    }
    #[test]
    fn adopted_stop_restart_are_refused_without_mutation() {
        let root = std::env::temp_dir().join(format!("marshal-adopt-stop-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let mut e = engine(root);
        e.apply(register("svc", "reg")).unwrap();
        let r = e.services.get_mut("svc").unwrap();
        r.adopted = true;
        r.pid = Some(4242);
        r.state = ServiceState::Degraded;
        // Direct operations demonstrate rejection before state transition/handle lookup.
        let sequence = e.sequence;
        assert_eq!(
            e.do_stop("svc", "test", "stop").unwrap_err().code(),
            "E_INVALID_INPUT"
        );
        assert_eq!(
            e.do_start("svc", "test", "start").unwrap_err().code(),
            "E_INVALID_INPUT"
        );
        assert_eq!(e.sequence, sequence);
        assert_eq!(e.services["svc"].state, ServiceState::Degraded);
    }
    struct ListenerPorts {
        calls: std::sync::atomic::AtomicUsize,
        owner: u32,
    }
    impl PortInspector for ListenerPorts {
        fn check(&self, port: u16) -> Result<PortStatus, MarshalError> {
            let calls = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(PortStatus {
                port,
                listening: calls > 0,
                owner_pid: (calls > 0).then_some(self.owner),
            })
        }
    }
    #[test]
    fn readiness_requires_owned_listener_and_status_uses_current_state() {
        let root = std::env::temp_dir().join(format!("marshal-listener-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let mut e = Engine::new(
            root,
            Box::new(FakeSupervisor),
            Box::new(ListenerPorts {
                calls: 0.into(),
                owner: 4242,
            }),
        )
        .unwrap();
        let mut reg = register("svc", "reg");
        if let EngineCommand::Register { port, .. } = &mut reg {
            *port = Some(18080);
        }
        e.apply(reg).unwrap();
        let cmd = EngineCommand::Start {
            id: "svc".into(),
            correlation_id: "start".into(),
            idempotency_key: "start".into(),
        };
        let result = e.apply(cmd.clone()).unwrap();
        assert_eq!(result.status.services[0].state, ServiceState::Running);
        assert_eq!(result.status.services[0].pid, Some(4242));
        e.ports = Box::new(FakePorts);
        let duplicate = e.apply(cmd).unwrap();
        assert!(duplicate.duplicate);
        assert_eq!(duplicate.status.services[0].state, ServiceState::Degraded);
        let h = e.handles["svc"];
        let spec = e.specs["svc"].clone();
        e.ports = Box::new(ListenerPorts {
            calls: 1.into(),
            owner: 999,
        });
        assert!(!e.owned_listener(&spec, &h).unwrap());
    }
    struct FailingStopSupervisor;
    impl ProcessSupervisor for FailingStopSupervisor {
        fn acquire_engine_ownership(
            &self,
            root: &std::path::Path,
        ) -> Result<Box<dyn marshal_core::EngineOwnership>, MarshalError> {
            FakeSupervisor.acquire_engine_ownership(root)
        }
        fn spawn(&self, spec: &ProcessSpec) -> Result<ProcessHandle, MarshalError> {
            FakeSupervisor.spawn(spec)
        }
        fn request_stop(
            &self,
            _: &ProcessHandle,
            _: Duration,
        ) -> Result<StopOutcome, MarshalError> {
            Err(MarshalError::Platform {
                operation: "fixture stop".into(),
                detail: "injected signaling failure; inspect and retry".into(),
            })
        }
        fn kill_tree(&self, h: &ProcessHandle) -> Result<(), MarshalError> {
            FakeSupervisor.kill_tree(h)
        }
        fn is_alive(&self, h: &ProcessHandle) -> bool {
            FakeSupervisor.is_alive(h)
        }
        fn is_pid_alive(&self, pid: u32) -> bool {
            FakeSupervisor.is_pid_alive(pid)
        }
        fn identity(&self, pid: u32) -> Result<ProcessIdentity, MarshalError> {
            FakeSupervisor.identity(pid)
        }
        fn take_output(
            &self,
            h: &ProcessHandle,
        ) -> Result<marshal_core::ProcessOutput, MarshalError> {
            FakeSupervisor.take_output(h)
        }
    }
    #[test]
    fn failed_stop_preserves_handle_pid_and_refuses_start_or_clear() {
        let root = std::env::temp_dir().join(format!("marshal-stop-fail-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let mut e =
            Engine::new(root, Box::new(FailingStopSupervisor), Box::new(FakePorts)).unwrap();
        e.apply(register("svc", "reg")).unwrap();
        e.apply(EngineCommand::Start {
            id: "svc".into(),
            correlation_id: "start".into(),
            idempotency_key: "start".into(),
        })
        .unwrap();
        assert_eq!(
            e.do_stop("svc", "stop", "stop").unwrap_err().code(),
            "E_PLATFORM"
        );
        assert!(e.handles.contains_key("svc"));
        assert_eq!(e.services["svc"].pid, Some(4242));
        assert_eq!(e.services["svc"].state, ServiceState::Failed);
        assert_eq!(
            e.do_start("svc", "retry", "retry").unwrap_err().code(),
            "E_INVALID_INPUT"
        );
        assert_eq!(
            e.apply(EngineCommand::Clear {
                id: "svc".into(),
                correlation_id: "clear".into(),
                idempotency_key: "clear".into()
            })
            .unwrap_err()
            .code(),
            "E_INVALID_INPUT"
        );
        // The owned handle remains retryable after correcting the adapter.
        e.supervisor = Box::new(FakeSupervisor);
        let stopped = e.do_stop("svc", "stop-again", "stop-again").unwrap();
        assert_eq!(stopped.status.services[0].state, ServiceState::Stopped);
    }
}

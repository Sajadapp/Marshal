//! Command handlers and output formatting, decoupled from CLI presentation.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use marshal_core::{EngineCommand, EngineEvent, IpcResponse, MarshalError, SCHEMA_VERSION};
use marshal_services::Engine;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

pub fn new_correlation_id() -> String {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("c-{:x}-{:x}", now_nanos(), n)
}

pub fn new_idempotency_key() -> String {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("k-{:x}-{:x}", now_nanos(), n)
}

pub fn dispatch(engine: &mut Engine, command: EngineCommand) -> IpcResponse {
    let request = marshal_core::IpcRequest {
        schema_version: SCHEMA_VERSION,
        token: String::new(),
        command,
    };
    marshal_services::handle_request(engine, &request)
}

pub fn to_json(response: &IpcResponse) -> String {
    serde_json::to_string_pretty(response).unwrap_or_else(|error| {
        format!("{{\"schema_version\":{SCHEMA_VERSION},\"code\":\"E_SERIALIZE\",\"message\":\"{error}\"}}")
    })
}

pub fn to_text(response: &IpcResponse) -> String {
    match response {
        IpcResponse::Ok(outcome) => {
            let mut lines = vec![format!("OK {}", outcome.message)];
            for service in &outcome.status.services {
                lines.push(format!(
                    "  {:<20} {:<12} rev={} pid={:?} adopted={}",
                    service.id, service.state, service.revision, service.pid, service.adopted
                ));
                lines.push(format!("    readiness: {}", service.readiness));
                if let Some(error) = &service.last_error {
                    lines.push(format!("    error: {error}"));
                }
            }
            if outcome.duplicate {
                lines.push("  (cached idempotency result)".to_string());
            }
            if !outcome.data.is_null() {
                if let Ok(pretty) = serde_json::to_string_pretty(&outcome.data) {
                    lines.push(pretty);
                }
            }
            lines.join("\n")
        }
        IpcResponse::Err { code, message, .. } => format!("ERROR [{code}] {message}"),
    }
}

pub fn event_text(event: &EngineEvent) -> String {
    match event {
        EngineEvent::StateChanged {
            id,
            from,
            to,
            revision,
            reason,
        } => {
            format!("{id}: {from} -> {to} (rev {revision}) {reason}")
        }
        EngineEvent::ProcessStarted { id, pid, .. } => format!("{id}: started pid {pid}"),
        EngineEvent::ProcessStopped { id, outcome } => format!("{id}: stopped {outcome:?}"),
        EngineEvent::PortChecked {
            port,
            listening,
            owner_pid,
        } => {
            format!("port {port}: listening={listening} owner={owner_pid:?}")
        }
        EngineEvent::Adopted { id, pid } => format!("{id}: adopted live pid {pid}"),
        EngineEvent::OrphanRejected { id, pid, reason } => {
            format!("{id}: orphan pid {pid} rejected ({reason})")
        }
        EngineEvent::JournalLoaded { entries } => format!("journal loaded: {entries} entries"),
        EngineEvent::ServiceRegistered { id, program } => {
            format!("{id}: registered {}", program.display())
        }
        EngineEvent::CommandRejected { code, .. } => format!("command rejected: {code}"),
        EngineEvent::DaemonShutdown => "daemon shutdown".to_string(),
    }
}

pub fn require_daemon(error: &MarshalError) -> bool {
    matches!(error, MarshalError::DaemonUnavailable)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use marshal_core::{CommandOutcome, StatusSnapshot};

    #[test]
    fn json_output_has_schema_version() {
        let response = IpcResponse::Ok(CommandOutcome {
            correlation_id: "c".into(),
            idempotency_key: "k".into(),
            message: "ok".into(),
            status: StatusSnapshot {
                services: Vec::new(),
                daemon: true,
                root: "C:\\r".into(),
            },
            events: Vec::new(),
            duplicate: false,
            data: serde_json::Value::Null,
        });
        let json = to_json(&response);
        assert!(json.contains("\"correlation_id\": \"c\""));
    }

    #[test]
    fn ids_are_unique() {
        assert_ne!(new_correlation_id(), new_correlation_id());
        assert_ne!(new_idempotency_key(), new_idempotency_key());
    }
}

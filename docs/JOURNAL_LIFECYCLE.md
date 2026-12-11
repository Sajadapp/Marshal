# Journal and process lifecycle contract

Implementation: `crates/marshal-services/src/journal.rs`, `lib.rs`, `crates/marshal-platform/src/process.rs`.

## Persistence

The compatible JSONL envelope carries strictly increasing sequence numbers. A required event is serialized with its newline, written with `write_all`, and `File::sync_all` completes before the in-memory sequence/event list advances. Service state/revision transitions are applied after that event append. `services.json` is written to a temporary file, synced, then renamed; spec persistence errors are propagated and fence the Engine too.

Any append/write/sync failure returns structured `E_RECOVERY_REQUIRED`, clears the idempotency cache, and blocks further mutation until restart and inspection. `Status` and `Events` remain available; Status includes `data.persistence_error` and describes uncertain state. Failed operations are not cached as successful. Duplicate successful command keys use a fresh reconciled status, even when the original response was cached.

Spawn, stop and filesystem/database actions cannot be atomically committed with JSONL. Owned handles are retained when persistence after spawn fails. A process might already have stopped before its stop event fails. Inspect actual processes, journal and specs; do not blindly repeat an ambiguous command. Package/site/backup mutations retain their own recovery contracts; the event journal is not a transactional log of every file/database write. Idempotency is memory-only and expires after 60 seconds; it is not crash-safe exactly-once execution.

`sync_all` asks the OS to synchronize file contents and metadata; this code does not synchronize directory rename entries or prove storage-controller behavior. No power-loss durability, atomic cross-resource commit or full-disk/VM crash certification is claimed. Source: https://doc.rust-lang.org/std/fs/struct.File.html#method.sync_all

## Recovery

- Missing/empty journal loads as empty; valid committed records are replayed in order.
- Only a non-newline-terminated final JSON record classified by serde_json as unexpected EOF is repairable. Before truncating, create a unique byte-for-byte original and sync it. Truncate to the last complete line and sync the journal. Report the original path on stderr.
- A complete valid last record lacking only its newline is retained and delimited after preserving/syncing the original. It is never discarded.
- Other malformed final syntax, malformed terminated records, middle corruption, repeated/decreasing sequence numbers fail closed without repair. Blank lines are ignored for compatibility.
- A repaired journal can accept subsequent records and replay again. Failed backup/repair operations propagate errors; retained copies are not auto-deleted.
- Interrupted active states without a recorded process become Failed on startup. Stored PID/creation time/image identity must match before inspect-only adoption; rejected/stopped events clear replayed identity. There is no blind orphan termination.

An EOF classification supports interrupted-tail repair, not proof of why bytes were lost. Preserve originals for manual analysis.

## Readiness and live state

Spawn initially commits Starting. Network registrations wait for an owned TCP listener: the owner PID must belong to the actual supervised Job, checked through `ProcessSupervisor::owns_pid` and Windows `IsProcessInJob`. A foreign listener never proves readiness. Database IDs mysql/mariadb/postgres have a 30-second startup budget; other port-bearing registrations have 10 seconds. These are transport checks for each configured port, not interchangeable protocol health checks. Apache/Nginx ports are HTTP transports; MySQL/MariaDB/Postgres use their configured database port; Mailpit's configured SMTP listener does not establish its separate web UI's health.

Without a port/protocol adapter, a 100 ms initial liveness window produces Degraded, explicitly process-alive only. Early exit produces Failed and cleans the owned Job. Readiness failure is bounded and cleans the Job; cleanup failure retains handles/PID and directs inspection/retry.

Commands/status reconcile live owned handles and full adopted identities before checking cached results. Unexpected exit clears PID and enters Failed; a missing owned listener degrades a live service and its return restores Running. A kernel-held owned handle protects against PID reuse; adoption never fabricates a Job/handle. Status is sampled when commands/refresh run, not a continuously scheduled monitor. IPv6-only listener identification remains limited by the existing IPv4 port inspector.

## Stop, restart and shutdown

Adopted processes remain Degraded and inspect-only. Start/stop/restart refuse them before transition or PID-based termination; use their original owner. Desktop and MCP retain this distinction.

Normal stop signals according to the stored strategy and waits the configured grace interval (8 s default), even when the signal is unsupported; it then terminates the owned Job and waits up to 5 s for the main process. Job close retains kill-on-close cleanup. Stop failure preserves the owned handle/PID; retry stop after correcting the cause. Start/clear cannot discard a failed-but-owned process. Restart removes stale stop-signal files before spawning.

Generic registrations preserve the explicit signal-file strategy for cooperative fixtures. New scanned upstream registrations use ConsoleCtrlBreak. Existing stored strategy values remain compatible. Because children are detached/no-window, CTRL_BREAK can be unsupported; this is reported through Forced/AlreadyExited outcomes rather than a claim of native clean shutdown. Engine-native Apache/MySQL/Postgres admin adapters are not implemented.

Successful daemon Shutdown stops owned services before committing DaemonShutdown. The daemon exit flag is set only after a successful response. Desktop closing attempts the same for its local Engine, never shuts down an independently owned daemon, and reports failed cleanup to stderr before final owned-Job drop. Abrupt parent exit still relies on kill-on-close; adopted external processes are unaffected.

Windows sources: https://learn.microsoft.com/en-us/windows/win32/api/jobapi/nf-jobapi-isprocessinjob ; https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects ; https://learn.microsoft.com/en-us/windows/console/generateconsolectrlevent

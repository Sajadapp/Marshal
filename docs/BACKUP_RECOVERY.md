# Backup and snapshot recovery

This document describes implemented behavior, not a production-grade certification.

## Selecting snapshot contents

- Desktop: **Files only (exclude database)** explicitly selects a files-only snapshot.
- CLI: `marshal snapshot create <project> --files-only` selects files-only mode.
- MCP: `marshal_snapshot_create` accepts `files_only: true`.
- Otherwise a database snapshot is requested. Missing tools, connection/dump failure,
  empty output, and a missing native dump completion footer fail the operation. There
  is no automatic downgrade based on tool availability or a TCP probe.
- `has_database` and `database_name` describe the artifact type. CLI results distinguish
  files-only from files + database. WordPress DB_NAME is used when available; restore
  uses the selected snapshot's saved database identity rather than a changed live config.

Pause application writers before full snapshots and restores. A consistent database
dump does not make the file tree and database simultaneous snapshots of an active app.

## Snapshot integrity and compatibility

New manifests use `manifest_version: 2`. `files.zip` retains its SHA-256 and length.
Full snapshots also store `database_sha256` and `database_size_bytes` for `database.sql`.
Identity, supported version, metadata, required files, lengths, SHA-256 values, dump
completion and database identity are checked before live mutation. Files are extracted
and validated before import; duplicate/case-colliding paths and archive symlinks fail.
The expanded restore limit is 4 GiB / 20,000 entries; oversized artifacts are rejected.

Missing `manifest_version` deserializes as version 1. Legacy files-only snapshots can
still restore when their file artifact verifies. Legacy database snapshots remain
listable but automatic SQL restore is explicitly rejected without a stored digest.
They are never silently re-hashed or migrated. Review/export legacy SQL in an isolated
database and create a new verified snapshot through the native backend if needed.

SHA-256 protects integrity relative to a trusted manifest. It does not authenticate
an attacker who can replace both the manifest and artifacts. SQL is not sandboxed;
only restore trusted local snapshots. Recovery dumps and project archives can contain
private records and configuration secrets; keep recovery directories private.

## Project restore protocol

1. Acquire a per-project operation lock and (for SQL) a shared per-database/port lock.
2. Validate snapshot artifacts, native clients and target database identity.
3. Extract files into a unique `.marshal-recovery-<project>-<unique>/staged-files`
   directory beside the live project (so the final rename stays on the same volume).
4. Capture and validate `database-before.sql`; record its digest and transaction state
   in `transaction.json`. Record the original file-tree digest in memory.
5. Import the requested SQL. Re-dump and compare, retaining interior comments/literal
   lines and ignoring only the final generated completion timestamp and CRLF differences.
6. Rename live files to `original-files`, rename staged files into place, and verify the
   resulting tree. Only after both resources succeed is the transaction committed and
   recovery material removed.

On a handled failure, attempt to restore the safety SQL and original files and verify
their contents. A verified recovery returns an error explaining that the requested
restore failed and gives the retained safety directory. Failure to recover or persist
the recovery result returns `E_RECOVERY_REQUIRED`, retains artifacts and locks, and
reports which resource could not be verified. No later operation automatically deletes
or reuses that unique recovery directory.

## Database backup behavior

| Engine | Current consistency strategy |
|---|---|
| SQLite | Windows SQLite online backup API, including committed WAL data. Source and backup are checked with SQLite integrity verification. Restore uses the transactional backup API, never raw live-file replacement; safety recovery is verified by re-backup/page-content comparison excluding SQLite change-counter/version header fields. |
| MySQL/MariaDB | Native dump with `--lock-all-tables`, drop/create database statements, routines/events/triggers, ordered rows, and completion footer validation. Tools receive explicit loopback host/port and `--no-defaults`. Generic instance operations verify `@@datadir` against the registered instance and use its registered port. |
| PostgreSQL/Redis | No configured consistent backup/restore backend exists yet. Unsafe raw backup creation and automatic legacy raw restore are rejected. No unrelated service is stopped to make a raw copy seem safe. |

MySQL/MariaDB read locking can temporarily block writes on the server, including other
schemas; no server configuration or service lifecycle is changed. Dumps require the
necessary privileges. Tools pass `--no-defaults` and explicit host/port; no Marshal
configuration is changed. Native tools have a 120-second operation limit. SQLite backup
copying has a bounded retry window. Busy/large operations can fail safely; Marshal
does not promise unrestricted database sizes or uninterrupted availability.

New database backup manifests add `format` (`sqlite_online` or `mysql_sql`). Missing
format is `legacy_raw`. Old artifacts remain inspectable and checksum-verifiable;
`consistency_verified: false` distinguishes legacy raw copies from backups created by
the consistent backend. Valid legacy SQLite databases may restore through SQLite's API;
header-only/corrupt SQLite fixtures/files are rejected, not silently repaired. Newly
initialized SQLite instances are real databases. Legacy raw server restores require
an independently reviewed offline/native recovery procedure.

Generic database restore keeps safety data under `backups/db-recovery/<instance>-<id>`
with a synced `state.json` and safety digest. It verifies artifacts/identity, saves the
current database, imports/restores, and verifies the result. On failure it attempts and
verifies safety recovery, retaining material if recovery fails. Retention never prunes
pending backup directories or separate recovery directories; a keep count of zero fails.
Restore takes the instance maintenance lock before reading artifacts, preventing
concurrent publication/pruning during validation and recovery. Public retention uses
the same lock and prunes only checksum-valid backups whose manifest identity matches
their directory and instance. Corrupt, incomplete and unrecognized directories remain
for review. Restore also requires the selected backup ID to match its manifest.

MCP snapshot creation returns a JSON `structuredContent` payload on success and an
`error` object with `code`, `message`, and `retryable` on failure, alongside the text
content and `isError` flag. Database failure cannot become a files-only success.

## Interrupted or failed recovery

There is no automatic crash-resume command. After `E_RECOVERY_REQUIRED`
or process interruption:

1. Pause writers and establish whether a Marshal operation or native tool is still
   active. Do not remove a lock merely because its timestamp is old.
2. Preserve the entire reported recovery directory, current project/database, and the
   original snapshot/backup before attempting manual repair.
3. Inspect `transaction.json` / `state.json`. Check stored safety digests before any SQL
   import. `original-files` contains the previous project after the file swap began;
   `failed-restored-files` can contain the attempted replacement after handled failure.
4. Review which resource committed or recovered. A committed-but-cleanup-failed error
   means **do not repeat the restore**. Keep artifacts until the live state is checked.
5. Remove stale project/database maintenance locks only after active processes and
   recovery state have been reviewed. No automatic cleanup task performs this step.

Power-loss durability, application-wide writer fencing, automatic interrupted recovery,
and native MariaDB/PostgreSQL/Redis compatibility remain separate verification work.

## External API references

- SQLite online backup and transactions: https://www.sqlite.org/backup.html and
  https://www.sqlite.org/c3ref/backup_finish.html
- Windows SQLite API: https://learn.microsoft.com/en-us/windows/win32/winsqlite/winsqlite-portal
- MySQL dump locking/options: https://dev.mysql.com/doc/refman/8.4/en/mysqldump.html


## Laragon database migration

Desktop import uses two explicit loopback endpoints, each with its own absolute
client paths, user/password, port and expected datadir. Keep both servers running
on distinct ports and stop application writers. Datadirs must differ; schema names
are preserved. Existing schemas require the separate database-overwrite checkbox.
Files and SQL are separate outcomes; failed SQL does not roll back copied files.

Native commands have 120-second budgets; SQL reads are capped at 64 MiB. Dump
output is monitored during execution and checked after exit; polling is not a disk
quota. File stdin avoids blocking migration on an input writer thread. Raw native
output/passwords are absent from errors. Credentials stay in memory, are excluded
from diagnostic formatting and are not saved to preferences or migration intent.

Each `backups/laragon-migrations/<unique>/` retains source SQL, destination safety
SQL, verification dumps and synced `intent.json` with datadirs/ports, database and
SHA-256 digests. Existing destinations are dumped twice/compared before mutation.
Import must match a controlled re-dump; source is re-dumped to detect changes.
Handled partial import/verification failures restore and verify existing data or
remove and verify absence of a newly created destination schema.

Unverified recovery retains the maintenance lock and returns E_RECOVERY_REQUIRED.
An import timeout also retains artifacts/lock without automatic recovery: client
termination does not prove server-side SQL is idle. Crashes leave locks for review;
there is no automatic resume. Do not retry or remove recovery material blindly.

Manual recovery: stop writers; verify actual destination datadir/port; inspect
server sessions until uncertain writes are resolved. Review intent and verify the
safety SQL SHA-256. For an existing destination, import `destination-before.sql`
into that exact server and compare a controlled re-dump. For a previously absent
schema, remove only that newly created destination and query absence. Never recover
against the source or an identity-mismatched server. Keep artifacts and clear
`backups/database-locks/mysql-<port>-<db>.lock` only after independent verification.
These are operator steps, not evidence of automatic crash recovery.

Migration supports MySQL 8.4.3. MariaDB/mixed-version migration is unsupported.
Dump-format differences cause verification failure and recovery rather
than silent normalization. Native dump semantics source:
https://dev.mysql.com/doc/refman/8.4/en/mysqldump.html .

## Migration support boundary

Laragon database migration supports only MySQL 8.4.3 server + mysql/mysqldump
8.4.3 on both local endpoints. Native server version/comment and selected tools
are checked with bounded commands before mutation, alongside datadir identity.
MariaDB, mixed versions and unknown version comments fail before import. This
constraint applies to migration, not a new claim about other backup backends.

MyISAM is explicitly included: lock-all-tables captures nontransactional rows,
application writers must remain quiesced, and source identity/content is checked
after import. A changed source causes destination recovery rather than success.
The isolated native test covers MyISAM, real partial import/mismatch recovery,
source mutation recovery, wrong credentials/datadirs, overwrite refusal, existing
and new destinations and owned-process cleanup. A read-only SELECT SLEEP statement
with a shortened injected budget tests actual client termination; uncertain server
state is not permission to restore automatically. No destructive server-timeout
write, process-crash recovery or power-loss guarantee was tested/claimed.

Files may already be copied when SQL fails. Services now returns a database error
with that explicit retained-files warning, rather than a successful batch with a
note. Recovery-required preserves its distinct code. There is no automatic replay
or cross-resource atomicity.

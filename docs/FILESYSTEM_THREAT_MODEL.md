# Filesystem trust

The intended user must control the portable root and its writable ancestors. Shared-writable roots, untrusted concurrent writers, same-user malware and attacker replacement of both metadata and payload are outside the trust boundary. Job Objects manage process lifetime, not filesystem access isolation.

Package extraction checks original ancestors for reparse points, rejects unsafe names and links, bounds sizes and counts, verifies checksums and writes create-new staging files. Snapshot and database recovery have separate integrity and rollback checks. Copy imports may leave already-copied files after failure.

Validation followed by open/create/rename is check-then-use: another writer can replace an ancestor between operations. Canonicalization and repeated metadata checks do not close all races. Case folding is not a complete model of NTFS name equivalence.

Use a local private directory, inspect its ACLs and stop other writers before capture/restore. Never upload roots, projects, SQL, recovery files, IPC tokens or keys as routine diagnostics. Run the core and desktop as an ordinary user.

References: https://learn.microsoft.com/en-us/windows/win32/fileio/reparse-points ; https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file ; https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/icacls ; https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects .

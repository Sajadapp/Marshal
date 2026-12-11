# IPC and process ownership

Each portable root has a single Engine owner protected by a lifetime lease. Clients connect to the owning daemon; a desktop fallback is read-only when another owner holds the root. Do not start independent mutating Engines for the same root.

Daemon IPC uses bounded framed JSON over a local named pipe, a root token and actual user/logon/session authorization. Malformed, disconnected, oversized and unauthorized clients are rejected without terminating the accept loop. Remote-origin clients are refused.

Frame I/O and idle-client deadlines are 5 seconds; mutation replies may wait up to 180 seconds. Handler execution is synchronous. A timeout does not prove that a mutation was cancelled. Inspect state before retrying uncertain operations.

Owned process handles and Job membership establish supervision. Stored PID, creation time and image identity must match before adoption; adoption is inspect-only. Never terminate a process from an unverified PID. Same-user code with access to the root remains trusted.

References: https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights ; https://learn.microsoft.com/en-us/windows/win32/secauthz/logon-sessions ; https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects .

# Windows support

Marshal targets Windows x64 (`x86_64-pc-windows-msvc`) as an experimental preview. Windows 11 has local development coverage. Windows 10 is a design target without a verified compatibility claim. ARM64, x86, Wine and non-Windows builds are unsupported.

Run as an ordinary user with a local, private portable root. Default privileged hosts/CA actions are unavailable. Nginx-generated sites are static-only; Nginx PHP/FastCGI is unsupported. Automatic backups and updates are unavailable.

Service `Running` means an owned IPv4 TCP listener, not successful protocol authentication. No-port processes are `Degraded` and process-alive only. Adopted processes are inspect-only. Stop waits the configured grace period (8 seconds by default), then may terminate the owned Job. Native clean shutdown of every engine is not guaranteed.

MySQL migration is limited to MySQL 8.4.3 tools/servers; mixed engines and versions are refused. SQLite uses native online backup. PostgreSQL/Redis have no consistent backup backend. See [backup recovery](BACKUP_RECOVERY.md).

Stop services through their owner before moving data or changing builds. Runtime registrations and preferences may need deliberate re-registration after relocation. User-scoped DPAPI CA keys are not generally portable across accounts/machines. Source: https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata .

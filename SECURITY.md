# Security policy

Marshal is a development preview. No version is designated a supported production security release. Security fixes target the current development branch.

## Reporting a vulnerability

Report suspected vulnerabilities privately to [progeminiacc22@gmail.com](mailto:progeminiacc22@gmail.com), the security contact designated by the project owner. Do not disclose vulnerability details in public issues.

Release gate F11 was resolved on 2026-12-12 through the email route: a harmless test message received a reply from the designated mailbox confirming the verification identifier and owner responsibility. The owner also confirmed responsibility for regular monitoring. No response-time guarantee is made. See [verification audit](docs/F11_FOLLOWUP_AUDIT.md). GitHub private reporting below is an alternative only when enabled.

Use **Security > Report a vulnerability** on the GitHub repository when private vulnerability reporting is available. If the action is unavailable, open an issue requesting a private reporting channel without disclosing technical details. Do not post vulnerabilities, credentials, keys, databases or sensitive logs publicly.

Include the affected version, Windows version, operation, a minimal reproduction using disposable data and redacted error codes. Maintainers should agree a private transfer method, reproduce the issue, assess affected versions and coordinate a fix and disclosure. No response-time guarantee is made.

GitHub reporting instructions: https://docs.github.com/en/code-security/security-advisories/working-with-repository-security-advisories/privately-reporting-a-security-vulnerability .

## Operational security

Run the core and managed services as an ordinary user. Keep the portable root private. Default builds refuse privileged hosts and CA changes; the narrow helper requires separately provisioned, authenticated pairing. See [privilege boundaries](docs/PRIVILEGE_BOUNDARIES.md).

Job Objects supervise process lifetime; they do not sandbox runtime executables. Filesystem validation assumes trusted writers. Local manifests and SHA-256 checks provide integrity relative to trusted metadata, not publisher authentication. Releases are unsigned.

Project files, SQL, recovery data, IPC tokens and private keys must remain private. Public/LAN sharing exposes project content. Use backups before maintenance and review [filesystem trust](docs/FILESYSTEM_THREAT_MODEL.md) and [backup recovery](docs/BACKUP_RECOVERY.md).

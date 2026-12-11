# Contributing

Use independent designs based on public documentation. Do not copy proprietary implementation code, branding or assets. Link sources for external technical claims. Dependencies must satisfy the permissive license policy in `deny.toml`.

The workspace contains seven crates and three applications. Keep Windows APIs behind `marshal-platform` adapters. Use typed, actionable errors and structured CLI/MCP error codes. Explain each unsafe block with a `SAFETY` comment. Preserve verified process ownership, explicit privilege consent and recovery behavior.

Discuss cross-cutting architecture changes before implementation. Keep pull requests focused and include the problem, resulting behavior and relevant verification. Add regression tests for behavior changes. Do not introduce new features as incidental cleanup.

Run the formatting, Clippy, build and test commands in [the build guide](docs/BUILD_RELEASE.md), plus `cargo deny check`. Use disposable test roots and matching binaries. Report failed checks and environment restrictions accurately. Never test privileged mutations against a working installation.

Do not submit build outputs, runtime downloads, logs, personal paths, credentials, databases, projects, keys or backups. Report vulnerabilities through [SECURITY.md](SECURITY.md).

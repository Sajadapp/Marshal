# Marshal

<img src="resources/branding/marshal-wordmark.png" alt="Marshal" width="720">

<img src="resources/branding/marshal-demo.gif" alt="Marshal desktop interface demo" width="800">

[![Rust: 1.88+](https://img.shields.io/badge/rust-1.88%2B-007ec6?style=flat)](Cargo.toml)
[![Platform: Windows x64](https://img.shields.io/badge/platform-Windows%20x64-007ec6?style=flat)](docs/WINDOWS_SUPPORT.md)
[![Architecture: 7 crates | 3 apps](https://img.shields.io/badge/architecture-7%20crates%20%7C%203%20apps-97ca00?style=flat)](Cargo.toml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-fe7d37?style=flat)](LICENSE-MIT)

Marshal is a portable development environment manager for Windows, with an egui desktop, a CLI and a local MCP server. It manages development services, sites, runtime packages and project backups.

Original code is licensed under **MIT OR Apache-2.0**. Dependencies retain their own licenses; see [third-party notices](THIRD_PARTY_NOTICES.md).

Marshal is an experimental Windows x64 preview. See [supported environments and limitations](docs/WINDOWS_SUPPORT.md).

## Download the Windows preview

**[Download Marshal for Windows x64 (ZIP, 17.9 MB)](https://github.com/Sajadapp/Marshal/releases/download/v0.1.0-preview/marshal-0.1.0-preview-windows-x64.zip)**

[Release notes and assets](https://github.com/Sajadapp/Marshal/releases/tag/v0.1.0-preview) · Experimental, unsigned preview.
Extract the complete ZIP and run `marshal-desktop.exe` as an ordinary user.
Install the Microsoft Visual C++ v14 x64 Redistributable if missing;
see [runtime installation](docs/RUNTIME_INSTALLATION.md).
GitHub's source archives contain no executables.

Verify the downloaded ZIP with `Get-FileHash ./marshal-0.1.0-preview-windows-x64.zip -Algorithm SHA256`.
Expected SHA-256:
`7c04b25d4b3e075bb754ce2a9c306effc37e3e42219309c8d64d07c1a15d7458`.

This version is a prerelease. Use the explicit links above; GitHub's
`/releases/latest` endpoint excludes prereleases ([GitHub documentation](https://docs.github.com/en/rest/releases/releases#get-the-latest-release)).

## Build

Install Visual Studio C++ x64 build tools and the Windows SDK. The repository pins Rust 1.100.1; the minimum supported Rust version is 1.88.

```powershell
cargo build --workspace --bins --locked
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

Build all binaries before integration tests so the CLI can find its matching helper. See [build and packaging](docs/BUILD_RELEASE.md).

## Run

Create a disposable portable root and run as an ordinary user:

```powershell
New-Item -ItemType Directory -Force ./sandbox
./target/debug/marshal-desktop.exe --root ./sandbox
```

For CLI use, start the daemon in one terminal, then query it from another:

```powershell
./target/debug/marshal.exe --root ./sandbox daemon
```

```powershell
./target/debug/marshal.exe --root ./sandbox status --json
./target/debug/marshal.exe --root ./sandbox shutdown --json
```

See the guides below for commands. The `mcp` command serves the local MCP interface over stdio; use the same portable root as the daemon. Keep portable roots, credentials, databases and backups out of the repository.

## Guides

- [Build and release packaging](docs/BUILD_RELEASE.md)
- [Windows support](docs/WINDOWS_SUPPORT.md)
- [Backup and recovery](docs/BACKUP_RECOVERY.md)
- [Service lifecycle](docs/JOURNAL_LIFECYCLE.md)
- [Package security](docs/PACKAGE_SECURITY.md)
- [IPC and process ownership](docs/IPC_OWNERSHIP.md)
- [Privilege boundaries](docs/PRIVILEGE_BOUNDARIES.md)
- [Filesystem trust](docs/FILESYSTEM_THREAT_MODEL.md)
- [Security reporting](SECURITY.md) and [contributing](CONTRIBUTING.md)

Runtime archives are downloaded on demand, with pinned SHA-256 checks; they are not stored in Git. See [runtime installation](docs/RUNTIME_INSTALLATION.md) and [local catalog verification](docs/RUNTIME_CATALOG_VERIFICATION.md).

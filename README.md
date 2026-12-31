<p align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="resources/branding/marshal-wordmark-dark.png">
  <img src="resources/branding/marshal-wordmark.png" alt="Marshal" width="720">
</picture>
</p>

**Manage a portable Windows development environment from a desktop app, a CLI or an MCP client.** Marshal keeps services, sites, runtime packages and project backups under a portable root you choose.

[Download the Windows preview](#download-the-windows-preview) · [Build from source](#build) · [CLI and MCP](#run) · [Guides](#guides)

[![Rust: 1.88+](https://img.shields.io/badge/rust-1.88%2B-007ec6?style=flat)](Cargo.toml)
[![Platform: Windows x64](https://img.shields.io/badge/platform-Windows%20x64-007ec6?style=flat)](docs/WINDOWS_SUPPORT.md)
[![Architecture: 7 crates | 3 apps](https://img.shields.io/badge/architecture-7%20crates%20%7C%203%20apps-97ca00?style=flat)](Cargo.toml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-fe7d37?style=flat)](LICENSE-MIT)

<img src="resources/branding/marshal-demo.gif" alt="Marshal desktop interface demo" width="800">

## Choose an interface

| Interface | Start here |
| --- | --- |
| Desktop | Open `marshal-desktop.exe` to manage your environment in the egui app. |
| CLI | Start the daemon, then inspect service status as JSON from a terminal. |
| MCP | Connect an MCP client over stdio using the same portable root as the daemon. |

> **Preview limits:** Windows 11 x64 has local development coverage. Windows 10 is unverified. Runtime packages download on demand. Backups and updates are manual. Read the [support matrix](docs/WINDOWS_SUPPORT.md) before moving existing projects.

## Download the Windows preview

**[Download Marshal for Windows x64 (ZIP, 18.2 MB)](https://github.com/Sajadapp/Marshal/releases/download/v0.1.0-preview/marshal-0.1.0-preview-windows-x64.zip)**

[Release notes and assets](https://github.com/Sajadapp/Marshal/releases/tag/v0.1.0-preview) · Experimental, unsigned preview.
Extract the complete ZIP and run `marshal-desktop.exe` as an ordinary user.
Install the Microsoft Visual C++ v14 x64 Redistributable if missing;
see [runtime installation](docs/RUNTIME_INSTALLATION.md).
GitHub's source archives contain no executables.

Verify the downloaded ZIP with `Get-FileHash ./marshal-0.1.0-preview-windows-x64.zip -Algorithm SHA256`.
Expected SHA-256:
`1c6a36228d748a22df062ac55a1d586220f15dd1ca0f3938d6da0312cfb23d55`.

This version is a prerelease. Use the explicit links above; GitHub's
`/releases/latest` endpoint excludes prereleases ([GitHub documentation](https://docs.github.com/en/rest/releases/releases#get-the-latest-release)).

## Build

```powershell
git clone https://github.com/Sajadapp/Marshal.git
cd Marshal
```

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

## License

Original code: [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE). Dependencies retain their own licenses; see [third-party notices](THIRD_PARTY_NOTICES.md).

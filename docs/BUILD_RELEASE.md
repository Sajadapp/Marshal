# Build and release packaging

Use Windows x64 with Visual Studio C++ x64 build tools, Windows SDK and the pinned Rust 1.100.1 toolchain. Minimum Rust is 1.88. Python 3.10+ is needed for packaging.

MSVC setup: https://rust-lang.github.io/rustup/installation/windows-msvc.html .

```powershell
rustup toolchain install 1.100.1 --profile minimal --component rustfmt,clippy
cargo fetch --locked --target x86_64-pc-windows-msvc
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --bins --locked
cargo test --workspace --locked
cargo +1.88.0 check --workspace --all-targets --locked
cargo deny check
```

Install Rust 1.88.0 separately for the minimum-version check. CI uses Cargo-deny 0.22.3 and verifies its download checksum. Run all four policy categories: advisories, licenses, bans and sources. Advisory results can change as new findings are published.

Build all three binaries before integration tests. Tests use disposable roots; one registry regression requires access to a temporary current-user registry key. A restricted sandbox may deny that test. Report restrictions instead of treating a failed check as a pass.

## Unsigned preview package

```powershell
python scripts/prepare_release.py
python scripts/prepare_release.py --verify target/pairing-local/control/preview-package
```

The packager requires fresh output/build directories and builds the matching CLI, desktop and helper for `x86_64-pc-windows-msvc`. It copies an allowlist of executables, guides and licenses, records relative source names and hashes, and produces a ZIP, artifact manifest and SHA256SUMS. It rejects source changes during the build. The packager requires two clean builds with byte-identical executables. This check applies to those local builds only.

For another build, select fresh directories using `--output target/<name>` and `--build-dir target/<fresh-build>`. Verify final bytes before uploading. Never package the whole workspace or a portable user root.

Binaries require Windows system libraries, the Microsoft Visual C++ v14 x64 runtime and desktop OpenGL support. External prerequisites are not installed or bundled by the packager. Runtime information: https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist .

Packages are unsigned. SHA-256 verifies integrity against a trusted published manifest; it does not authenticate the publisher. Default builds do not enable privileged helper mutations. Hosted CI and compatibility testing must be assessed from actual runs.

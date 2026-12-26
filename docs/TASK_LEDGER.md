# Publication task ledger

## Completed

- F11 RESOLVED: actual harmless email round trip verified on 2026-12-12; reply from designated mailbox confirmed MSH-F11-20261212-A and owner responsibility. Owner separately confirmed regular monitoring. See [evidence summary](F11_FOLLOWUP_AUDIT.md).

- F02: Hosted Windows CI passed on commit ca159f0f948e5b4a195f52132cce63c26db265d6: formatting, minimum Rust, Clippy, workspace tests and dependency advisories/licenses/bans/sources. Evidence: https://github.com/Sajadapp/Marshal/actions/runs/48898166479 . Earlier failed/cancelled attempts are superseded by this successful run.
- Private repository created and source pushed: https://github.com/Sajadapp/Marshal .
- README badges transferred on 2026-12-12: Rust minimum, Windows x64, workspace structure and dual license; all local badge destinations exist.

## Limitations

- Private vulnerability reporting GET and enable PUT each returned HTTP 404 on 2026-12-12; activation is not claimed. Repository visibility remains private.

No public release, visibility change or binary upload performed. See [current follow-up audit](F11_FOLLOWUP_AUDIT.md).

## Approved branding publication — 2026-12-13

- Synchronized with existing main commit 168407cd69bc3f944b8c5255465ca9f8df8de2ba; preserved its published-preview download instructions and all unrelated newer work. Source snapshot had no Git metadata; only branding assets and integration changes were transferred.
- Added 25 approved production/proof assets under resources/branding/, scripts/generate_branding.py and the Windows icon build script. README uses the new wordmark. Header has one in-content logo; title bar and tray share the approved icon. No dependency or lockfile changes.
- Verified all 25 assets byte-for-byte against the approved source, PNG/SVG validity, RGBA dimensions/pixels, and all six icon image payloads embedded in the built executable against marshal.ico. Verified on disk: marshal.ico 28,924 bytes; generate_branding.py 5,844 bytes; debug marshal-desktop.exe 18,639,872 bytes (build output excluded from Git).
- Passed: `cargo fmt --all -- --check`; `cargo build --workspace --bins --locked --offline`; `cargo test -p marshal-desktop --locked --offline` (18 passed, 0 failed, 1 ignored); `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`. Full workspace runtime tests were not rerun locally because this mission excludes Windows settings changes; the previous hosted CI result above remains historical evidence, not a claim about this commit.
- Remaining visual tasks: replace the old GIF and Services/Projects screenshots. They have not been updated and do not demonstrate the new identity.
- Publication scope is source branding only. No release/tag creation, existing v0.1.0-preview release edits, visibility changes, active application/MCP changes, or user data/service/Windows settings changes are part of this task. Historical publication status above is retained as prior-task context.

## Preview maintenance integration, 2026-12-26

- Integrated the [desktop parser change](adr/ADR-0023-desktop-font-adapter.md), checked startup and preference writes, public pairing review and [preview packaging checks](adr/ADR-0021-preview-reproducibility.md) on top of [5feb5be](https://github.com/Sajadapp/Marshal/commit/5feb5befac68b3ca0fa2ba1d252ed88620dca324).
- Retained the runtime catalog, MariaDB support, verified-install control, CLI exit status checks, public documentation, branding, manual CI trigger and Windows workspace test step. The preview profile pins the repository's LF copy of the notice catalog.
- Local checks passed for formatting, strict workspace and adapter Clippy, the Windows font graph, 62 Python tests and 35 selected Rust tests. Three Rust cases were ignored pending a dedicated optimized fixture and disposable guest environments. Full hosted CI remains unverified for this revision.
- This source update leaves the published preview and its checksum unchanged. No production pairing, signing or activation is authorized by these checks.

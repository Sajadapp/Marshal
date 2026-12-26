# ADR-0021 — Require matching clean preview builds

December 25, 2026. Scope is unsigned preview packaging and I-01 only.

Use two fresh target directories sharing staged source and a dependency cache.
Use identical path maps in both commands and request /Brepro from the selected
MSVC linker. [ASSUMPTION] This should remove observed path and time variation.
Only raw file comparison establishes local equality. No file rewriting or
excluded byte ranges are allowed. Reject differing measured inputs, output sets
or bytes before packaging. Keep both records, logs and dependency inventories
under a fresh target root. Bind packaged files to both records. CI exercises
the same gate. The owner still selects trusted inputs and verifies artifacts.

See [Rust path remapping](https://doc.rust-lang.org/rustc/remap-source-paths.html)
and [Cargo environment](https://doc.rust-lang.org/cargo/reference/environment-variables.html).

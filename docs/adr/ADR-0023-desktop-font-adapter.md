# ADR-0023  Desktop font parser maintenance

Decision made on December 25, 2026 UTC for the development workspace.

Keep Rust 1.88, the current release compiler, eframe 0.31.1 with Glow, the three installed Windows faces and the existing coverage rasterizer. Replace the sole registry ab_glyph consumer's parser path with a private, unpublished compatibility crate under third-party. Use [Skrifa 0.50.0](https://docs.rs/skrifa/0.50.0/skrifa/) in font units at the default location. Keep [epaint's height conversion](https://docs.rs/crate/epaint/0.31.1/source/src/text/fonts.rs) and legacy horizontal kern semantics. This addresses [RUSTSEC-2026-0192](https://rustsec.org/advisories/RUSTSEC-2026-0192.html) through removal.

The [0.34.0 release](https://github.com/emilk/egui/releases/tag/0.34.0) gives upstream ownership of hinting and Vello. Our isolated experiment required Rust 1.92 and changes to panels, menus, viewports and texture handling. The local measurements favored the smaller adapter for this maintenance task. Its cost is local ownership of a narrow interface. It must use documented APIs, pass the same image measurements and keep the exact reviewed reader and rasterizer pins.

The [Cargo patch](https://doc.rust-lang.org/cargo/reference/overriding-dependencies.html#the-patch-section) applies across the workspace. This crate implements only epaint's consumed subset. Treat another consumer, a GUI update or lock regeneration as requiring review. Keep the local version distinguishable, include source in the sealed build and check the effective graph in CI. Retire the patch when moving to an upstream maintained GUI path after layout and MSRV review. No production trust or activation change.

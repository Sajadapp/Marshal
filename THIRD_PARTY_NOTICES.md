# Third-party notices

Marshal's original code is MIT OR Apache-2.0. Dependencies retain their own terms.

The Windows normal/build dependency inventory records selected versions, SPDX declarations, upstream URLs and license/notice file paths in [third-party/dependency-notices.json](third-party/dependency-notices.json). License texts are retained under `third-party/licenses/`; upstream notice source URLs are recorded in the inventory where applicable.

The private Marshal adapter ab_glyph 0.2.33+marshal.1 is original project code
under MIT OR Apache-2.0. The Windows font path uses
[skrifa 0.50.0](https://crates.io/crates/skrifa/0.50.0),
[read-fonts 0.47.0](https://crates.io/crates/read-fonts/0.47.0),
[font-types 0.12.7](https://crates.io/crates/font-types/0.12.7),
[foldhash 0.2.0](https://crates.io/crates/foldhash/0.2.0) and
[ab_glyph_rasterizer 0.1.10](https://crates.io/crates/ab_glyph_rasterizer/0.1.10).
The current catalog supersedes earlier dependency trees for these changes.

The current Windows inventory supersedes the historical tree below for
[serde](https://crates.io/crates/serde/1.0.230),
[serde_core](https://crates.io/crates/serde_core/1.0.230) and
[serde_derive](https://crates.io/crates/serde_derive/1.0.230). All three use
1.0.230. Their MIT and Apache license files match the locked archives byte for byte.

No upstream runtime packages or font binaries are redistributed in this source repository. The desktop reads installed Windows Segoe UI, Consolas and Segoe UI Symbol fonts for rendering. Microsoft retains their rights. Font licensing: https://learn.microsoft.com/en-us/typography/fonts/font-faq .

# Package security

Installable packages require trusted metadata, expected SHA-256 and bounded download/extraction sizes. WordPress uses a compiled reviewed release entry with exact version, HTTPS URL, SHA-256, size and provenance. Download and cache bytes undergo the same validation; extracted version metadata must match before publication.

Extraction rejects traversal, absolute/drive/UNC paths, alternate data streams, invalid Windows names, archive links, special entries, duplicate/case-colliding names and conflicting file/directory paths. Original ancestors are checked for reparse points. ZIP records, CRC and actual size are checked through the rawzip adapter; TAR uses bounded raw-entry processing.

Default package extraction limits are 100,000 entries, 2 GiB per file and 8 GiB aggregate. ZIP expansion ratios above 1,000:1 are rejected for entries larger than 64 MiB. Manifest/catalog compressed downloads are capped at 512 MiB. Snapshot limits are separate.

Installation uses unique staging, create-new writes, install locks and tracked publication/rollback. Existing payloads are preserved on handled failures. Failed recovery reports `E_RECOVERY_REQUIRED`; inspect retained artifacts before retrying. Crash-left locks require review.

Keep the root private and stop concurrent writers. Metadata checks followed by file operations do not eliminate replacement races. Hashes rely on trusted metadata and do not sandbox downloaded executables. See [filesystem trust](FILESYSTEM_THREAT_MODEL.md).

References: https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file ; https://learn.microsoft.com/en-us/windows/win32/fileio/reparse-points ; https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT ; https://docs.rs/rawzip/0.4.4/rawzip/ .

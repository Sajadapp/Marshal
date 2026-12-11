//! Shared bounded extractor; paths and budgets validate before payload writes.
use crate::zip_format as zip;
use crate::{containment, manifest::ArchiveFormat};
use marshal_core::MarshalError;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
#[derive(Debug, Clone, Copy)]
pub struct ExtractionLimits {
    pub max_entries: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_zip_ratio: u64,
}
impl Default for ExtractionLimits {
    fn default() -> Self {
        Self {
            max_entries: 100_000,
            max_file_bytes: 2 * 1024 * 1024 * 1024,
            max_total_bytes: 8 * 1024 * 1024 * 1024,
            max_zip_ratio: 1000,
        }
    }
}
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
pub fn verify_digest(bytes: &[u8], expected: &str, resource: &str) -> Result<(), MarshalError> {
    let actual = sha256_hex(bytes);
    if actual.eq_ignore_ascii_case(expected) {
        Ok(())
    } else {
        Err(MarshalError::ChecksumMismatch {
            resource: resource.into(),
            expected: expected.into(),
            actual,
        })
    }
}
pub fn safe_target(staging: &Path, name: &str) -> Result<PathBuf, MarshalError> {
    let path = staging.join(containment::relative(name)?);
    containment::reject_redirects(&path)?;
    Ok(path)
}
fn rejected(detail: impl Into<String>) -> MarshalError {
    MarshalError::ZipSlip(detail.into())
}

// zip 2.x indexes entries by name and can hide exact duplicate central records.
// Count/check the bounded raw central directory before ZipArchive builds that index.
fn zip_preflight(bytes: &[u8], max_entries: usize) -> Result<usize, MarshalError> {
    fn number(bytes: &[u8], at: usize, len: usize) -> Result<u64, MarshalError> {
        let end = at
            .checked_add(len)
            .ok_or_else(|| rejected("ZIP offset overflow"))?;
        let slice = bytes
            .get(at..end)
            .ok_or_else(|| rejected("truncated ZIP directory"))?;
        Ok(slice
            .iter()
            .enumerate()
            .fold(0, |value, (i, b)| value | (u64::from(*b) << (i * 8))))
    }
    let end = (bytes.len().saturating_sub(65_557)..bytes.len().saturating_sub(21))
        .rev()
        .find(|&i| {
            bytes.get(i..i + 4) == Some(b"PK\x05\x06")
                && number(bytes, i + 20, 2)
                    .ok()
                    .is_some_and(|n| i + 22 + n as usize == bytes.len())
        })
        .ok_or_else(|| rejected("ZIP end directory missing"))?;
    if number(bytes, end + 4, 2)? != 0 || number(bytes, end + 6, 2)? != 0 {
        return Err(rejected("multi-disk ZIP rejected"));
    }
    let mut count = number(bytes, end + 10, 2)?;
    let mut offset = number(bytes, end + 16, 4)?;
    if count == 65535 || offset == u64::from(u32::MAX) {
        let locator = end
            .checked_sub(20)
            .ok_or_else(|| rejected("ZIP64 locator missing"))?;
        if bytes.get(locator..locator + 4) != Some(b"PK\x06\x07") {
            return Err(rejected("ZIP64 locator invalid"));
        }
        let record = usize::try_from(number(bytes, locator + 8, 8)?)
            .map_err(|_| rejected("ZIP64 offset overflow"))?;
        let header = bytes
            .get(
                record
                    ..record
                        .checked_add(56)
                        .ok_or_else(|| rejected("ZIP64 overflow"))?,
            )
            .ok_or_else(|| rejected("ZIP64 record truncated"))?;
        if header.get(..4) != Some(b"PK\x06\x06") {
            return Err(rejected("ZIP64 end record invalid"));
        }
        count = number(header, 32, 8)?;
        offset = number(header, 48, 8)?;
    }
    let count = usize::try_from(count).map_err(|_| rejected("ZIP entry count overflow"))?;
    if count > max_entries {
        return Err(rejected("too many archive entries"));
    }
    let mut cursor = usize::try_from(offset).map_err(|_| rejected("ZIP offset overflow"))?;
    let mut names = std::collections::HashSet::new();
    for _ in 0..count {
        let header = bytes
            .get(
                cursor
                    ..cursor
                        .checked_add(46)
                        .ok_or_else(|| rejected("ZIP header overflow"))?,
            )
            .ok_or_else(|| rejected("ZIP header truncated"))?;
        if header.get(..4) != Some(b"PK\x01\x02") {
            return Err(rejected("ZIP central record invalid"));
        }
        let name_len = number(header, 28, 2)? as usize;
        let extra = number(header, 30, 2)? as usize;
        let comment = number(header, 32, 2)? as usize;
        cursor = cursor
            .checked_add(46)
            .ok_or_else(|| rejected("ZIP directory overflow"))?;
        let name_end = cursor
            .checked_add(name_len)
            .ok_or_else(|| rejected("ZIP name overflow"))?;
        let name = bytes
            .get(cursor..name_end)
            .ok_or_else(|| rejected("ZIP name truncated"))?;
        if !names.insert(name) {
            return Err(rejected("duplicate ZIP central-directory path"));
        }
        cursor = name_end
            .checked_add(extra)
            .and_then(|n| n.checked_add(comment))
            .ok_or_else(|| rejected("ZIP directory overflow"))?;
        if cursor > bytes.len() {
            return Err(rejected("ZIP directory truncated"));
        }
    }
    Ok(count)
}
struct Budget {
    limits: ExtractionLimits,
    count: usize,
    total: u64,
    names: HashMap<String, (bool, bool)>,
}
impl Budget {
    fn new(limits: ExtractionLimits) -> Self {
        Self {
            limits,
            count: 0,
            total: 0,
            names: HashMap::new(),
        }
    }
    fn entry(&mut self, name: &str, dir: bool, size: u64) -> Result<(), MarshalError> {
        let relative = containment::relative(name)?;
        self.count = self
            .count
            .checked_add(1)
            .ok_or_else(|| rejected("entry count overflow"))?;
        if self.count > self.limits.max_entries {
            return Err(rejected("too many archive entries"));
        }
        if size > self.limits.max_file_bytes {
            return Err(rejected("individual expansion limit exceeded"));
        }
        self.total = self
            .total
            .checked_add(size)
            .ok_or_else(|| rejected("aggregate expansion overflow"))?;
        if self.total > self.limits.max_total_bytes {
            return Err(rejected("aggregate expansion limit exceeded"));
        }
        let key = relative.to_string_lossy().replace('\\', "/").to_lowercase();
        let parts: Vec<_> = key.split('/').collect();
        for i in 1..parts.len() {
            let ancestor = parts[..i].join("/");
            match self.names.get(&ancestor) {
                Some((_, false)) => return Err(rejected("file/directory conflict")),
                None => {
                    self.names.insert(ancestor, (false, true));
                }
                _ => {}
            }
        }
        if let Some((explicit, is_dir)) = self.names.get(&key) {
            if *explicit || !dir || !is_dir {
                return Err(rejected(
                    "duplicate/case-colliding path or file/directory conflict",
                ));
            }
        }
        self.names.insert(key, (true, dir));
        Ok(())
    }
}
fn write_entry(target: &Path, reader: &mut impl Read, expected: u64) -> Result<(), MarshalError> {
    if let Some(parent) = target.parent() {
        containment::create_dirs(parent)?;
    }
    containment::reject_redirects(target)?;
    let mut file =
        File::create_new(target).map_err(|e| MarshalError::io(target.display().to_string(), e))?;
    let copied = std::io::copy(&mut reader.take(expected.saturating_add(1)), &mut file)
        .map_err(|e| MarshalError::io(target.display().to_string(), e))?;
    if copied != expected {
        return Err(rejected("archive entry length mismatch"));
    }
    file.flush()
        .map_err(|e| MarshalError::io(target.display().to_string(), e))
}
pub fn extract(bytes: &[u8], format: ArchiveFormat, staging: &Path) -> Result<(), MarshalError> {
    extract_with_limits(bytes, format, staging, ExtractionLimits::default())
}
pub fn extract_with_limits(
    bytes: &[u8],
    format: ArchiveFormat,
    staging: &Path,
    limits: ExtractionLimits,
) -> Result<(), MarshalError> {
    containment::create_dirs(staging)?;
    match format {
        ArchiveFormat::Zip => {
            let count = zip_preflight(bytes, limits.max_entries)?;
            let archive = zip::ZipArchive::new(Cursor::new(bytes))
                .map_err(|e| rejected(format!("invalid zip: {e}")))?;
            if archive.len() != count {
                return Err(rejected("ZIP directory/index entry-count mismatch"));
            }
            if archive.len() > limits.max_entries {
                return Err(rejected("too many archive entries"));
            }
            let mut budget = Budget::new(limits);
            for i in 0..archive.len() {
                let entry = archive
                    .by_index(i)
                    .map_err(|e| rejected(format!("ZIP entry: {e}")))?;
                let kind = entry.unix_mode().unwrap_or(0) & 0o170_000;
                if !matches!(kind, 0 | 0o100_000 | 0o040_000) {
                    return Err(rejected("archive link/special entry rejected"));
                }
                budget.entry(
                    entry.name(),
                    entry.is_dir(),
                    if entry.is_dir() { 0 } else { entry.size() },
                )?;
                safe_target(staging, entry.name())?;
                if u128::from(entry.size())
                    > u128::from(entry.compressed_size()) * u128::from(limits.max_zip_ratio)
                    && entry.size() > 64 * 1024 * 1024
                {
                    return Err(rejected("ZIP expansion ratio exceeded"));
                }
            }
            for i in 0..archive.len() {
                let mut entry = archive
                    .by_index(i)
                    .map_err(|e| rejected(format!("ZIP entry: {e}")))?;
                let target = safe_target(staging, entry.name())?;
                if entry.is_dir() {
                    containment::create_dirs(&target)?;
                } else {
                    let size = entry.size();
                    write_entry(&target, &mut entry, size)?;
                }
            }
        }
        ArchiveFormat::TarGz => {
            for write in [false, true] {
                let decoder = flate2::read::GzDecoder::new(bytes);
                let stream_limit = limits
                    .max_total_bytes
                    .saturating_add((limits.max_entries as u64).saturating_mul(1024))
                    .saturating_add(1024 * 1024);
                let mut archive = tar::Archive::new(decoder.take(stream_limit));
                let mut budget = Budget::new(limits);
                for item in archive
                    .entries()
                    .map_err(|e| MarshalError::Package(format!("invalid tar.gz: {e}")))?
                    .raw(true)
                {
                    let mut entry =
                        item.map_err(|e| MarshalError::Package(format!("tar entry: {e}")))?;
                    let name = entry
                        .path()
                        .map_err(|e| MarshalError::Package(format!("tar path: {e}")))?
                        .to_str()
                        .ok_or_else(|| rejected("non-UTF-8 archive path"))?
                        .to_owned();
                    let kind = entry.header().entry_type();
                    if !kind.is_dir() && !kind.is_file() {
                        return Err(rejected("tar link/special entry rejected"));
                    }
                    let size = entry.size();
                    budget.entry(&name, kind.is_dir(), if kind.is_dir() { 0 } else { size })?;
                    let target = safe_target(staging, &name)?;
                    if write {
                        if kind.is_dir() {
                            containment::create_dirs(&target)?;
                        } else {
                            write_entry(&target, &mut entry, size)?;
                        }
                    } else {
                        std::io::copy(&mut entry, &mut std::io::sink()).map_err(|e| {
                            MarshalError::Package(format!("validate tar content: {e}"))
                        })?;
                    }
                }
            }
        }
    }
    Ok(())
}
#[cfg(test)]
#[path = "archive_tests.rs"]
mod tests;

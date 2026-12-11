//! Narrow ZIP format operations shared by package and snapshot callers.
//! Filesystem policy and expanded-byte budgets stay with those callers.
use std::collections::HashSet;
use std::io::{self, Cursor, Read, Write};

const MAX_ENTRIES: u64 = 100_000;

fn invalid(detail: impl std::fmt::Display) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("ZIP: {detail}; obtain an intact supported archive"),
    )
}

fn number(bytes: &[u8], offset: usize, width: usize) -> io::Result<u64> {
    let end = offset
        .checked_add(width)
        .ok_or_else(|| invalid("header offset overflow"))?;
    let field = bytes
        .get(offset..end)
        .ok_or_else(|| invalid("truncated header"))?;
    Ok(field
        .iter()
        .enumerate()
        .fold(0, |value, (i, byte)| value | (u64::from(*byte) << (i * 8))))
}

fn validate_name(name: &str) -> io::Result<()> {
    if name.is_empty() || name.starts_with('/') || name.contains('\\') || name.contains(':') {
        return Err(invalid("absolute or device path"));
    }
    for part in name.trim_end_matches('/').split('/') {
        if part.is_empty() || part == "." || part == ".." || part.ends_with(['.', ' ']) {
            return Err(invalid("traversal or ambiguous path"));
        }
    }
    Ok(())
}

struct Entry {
    name: String,
    wayfinder: rawzip::ZipArchiveEntryWayfinder,
    method: rawzip::CompressionMethod,
    mode: u32,
    size: u64,
    compressed: u64,
    crc: u32,
    directory: bool,
}

/// Central-directory indexed reader, with bounded metadata and strict local consistency.
pub struct ZipArchive<T> {
    archive: rawzip::ZipSliceArchive<T>,
    entries: Vec<Entry>,
}

impl<T: AsRef<[u8]>> ZipArchive<T> {
    pub fn new(input: Cursor<T>) -> io::Result<Self> {
        let archive = rawzip::ZipArchive::from_slice(input.into_inner()).map_err(invalid)?;
        if archive.entries_hint() > MAX_ENTRIES {
            return Err(invalid("entry limit exceeded"));
        }
        let bytes = archive.as_bytes();
        let directory = archive.directory_offset();
        let mut entries = Vec::new();
        let mut names = HashSet::new();
        let mut ranges = Vec::new();
        let mut iter = archive.entries();
        while let Some(record) = iter.next_entry().map_err(invalid)? {
            if entries.len() as u64 >= MAX_ENTRIES {
                return Err(invalid("entry limit exceeded"));
            }
            let central = usize::try_from(record.central_directory_offset()).map_err(invalid)?;
            let local = usize::try_from(record.local_header_offset()).map_err(invalid)?;
            let flags = number(bytes, central + 8, 2)?;
            if flags & 0x2041 != 0 {
                return Err(invalid("encrypted entry rejected"));
            }
            let method = record.compression_method();
            if !matches!(
                method,
                rawzip::CompressionMethod::Store | rawzip::CompressionMethod::Deflate
            ) {
                return Err(invalid("unsupported compression method"));
            }
            if bytes.get(local..local.saturating_add(4)) != Some(b"PK\x03\x04")
                || number(bytes, local + 6, 2)? != flags
                || number(bytes, local + 8, 2)? != number(bytes, central + 10, 2)?
            {
                return Err(invalid("local/central header flags or method differ"));
            }
            let local_entry = archive.get_entry(record.wayfinder()).map_err(invalid)?;
            let name_bytes = record.file_path().as_bytes();
            if name_bytes != local_entry.file_path().as_bytes() {
                return Err(invalid("local/central file names differ"));
            }
            let name = std::str::from_utf8(name_bytes).map_err(invalid)?.to_owned();
            validate_name(&name)?;
            if !names.insert(name.clone()) {
                return Err(invalid("duplicate central-directory file name"));
            }
            if flags & 8 == 0 {
                if number(bytes, local + 14, 4)? != u64::from(record.crc32()) {
                    return Err(invalid("local/central CRC differ"));
                }
                for (offset, expected) in [
                    (18, record.compressed_size_hint()),
                    (22, record.uncompressed_size_hint()),
                ] {
                    let local_size = number(bytes, local + offset, 4)?;
                    if local_size != u64::from(u32::MAX) && local_size != expected {
                        return Err(invalid("local/central sizes differ"));
                    }
                }
            }
            let (_, end) = local_entry.compressed_data_range();
            if end > directory {
                return Err(invalid("entry data overlaps central directory"));
            }
            ranges.push((record.local_header_offset(), end));
            let directory = record.is_dir();
            if directory && (record.uncompressed_size_hint() != 0 || record.crc32() != 0) {
                return Err(invalid("directory contains payload"));
            }
            entries.push(Entry {
                name,
                wayfinder: record.wayfinder(),
                method,
                mode: record.mode().value(),
                size: record.uncompressed_size_hint(),
                compressed: record.compressed_size_hint(),
                crc: record.crc32(),
                directory,
            });
        }
        if entries.len() as u64 != archive.entries_hint() {
            return Err(invalid("central-directory entry count differs"));
        }
        ranges.sort_unstable();
        if ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
            return Err(invalid("overlapping entry headers/data"));
        }
        Ok(Self { archive, entries })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn by_index(&self, index: usize) -> io::Result<ZipFile<'_>> {
        let entry = self
            .entries
            .get(index)
            .ok_or_else(|| invalid("entry index out of range"))?;
        let local = self.archive.get_entry(entry.wayfinder).map_err(invalid)?;
        let input: Box<dyn Read + '_> = match entry.method {
            rawzip::CompressionMethod::Store => Box::new(local.data()),
            rawzip::CompressionMethod::Deflate => {
                Box::new(flate2::bufread::DeflateDecoder::new(local.data()))
            }
            _ => return Err(invalid("unsupported compression method")),
        };
        Ok(ZipFile {
            entry,
            reader: VerifiedReader {
                input,
                remaining: entry.size,
                expected_crc: entry.crc,
                crc: crc32fast::Hasher::new(),
                complete: false,
            },
        })
    }
}

/// Streaming entry reader. Reading through EOF verifies central-directory size and CRC.
pub struct ZipFile<'a> {
    entry: &'a Entry,
    reader: VerifiedReader<Box<dyn Read + 'a>>,
}
impl ZipFile<'_> {
    pub fn name(&self) -> &str {
        &self.entry.name
    }
    pub fn is_dir(&self) -> bool {
        self.entry.directory
    }
    pub fn size(&self) -> u64 {
        self.entry.size
    }
    pub fn compressed_size(&self) -> u64 {
        self.entry.compressed
    }
    pub fn unix_mode(&self) -> Option<u32> {
        Some(self.entry.mode)
    }
}
impl Read for ZipFile<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.reader.read(buffer)
    }
}

struct VerifiedReader<R> {
    input: R,
    remaining: u64,
    expected_crc: u32,
    crc: crc32fast::Hasher,
    complete: bool,
}
impl<R: Read> Read for VerifiedReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() || self.complete {
            return Ok(0);
        }
        let bound = usize::try_from(self.remaining.saturating_add(1))
            .unwrap_or(usize::MAX)
            .min(buffer.len());
        let count = self.input.read(&mut buffer[..bound])?;
        if count as u64 > self.remaining {
            return Err(invalid("expanded size exceeds declared size"));
        }
        self.remaining -= count as u64;
        self.crc.update(&buffer[..count]);
        if count == 0 {
            if self.remaining != 0 || self.crc.clone().finalize() != self.expected_crc {
                return Err(invalid("expanded size/CRC mismatch"));
            }
            self.complete = true;
        }
        Ok(count)
    }
}

/// Streaming ZIP writer; callers supply content via a fallible closure.
pub struct ZipWriter<W> {
    archive: rawzip::ZipArchiveWriter<W>,
}
impl<W: Write> ZipWriter<W> {
    pub fn new(output: W) -> Self {
        Self {
            archive: rawzip::ZipArchiveWriter::new(output),
        }
    }

    pub fn add_directory(&mut self, name: &str) -> io::Result<()> {
        validate_name(name)?;
        self.archive
            .new_dir(name)
            .unix_permissions(0o040755)
            .create()
            .map_err(invalid)
    }

    pub fn write_file<E: From<io::Error>>(
        &mut self,
        name: &str,
        copy: impl FnOnce(&mut dyn Write) -> Result<(), E>,
    ) -> Result<(), E> {
        validate_name(name)?;
        let (mut entry, config) = self
            .archive
            .new_file(name)
            .compression_method(rawzip::CompressionMethod::Deflate)
            .unix_permissions(0o644)
            .start()
            .map_err(|e| E::from(invalid(e)))?;
        let encoder =
            flate2::write::DeflateEncoder::new(&mut entry, flate2::Compression::default());
        let mut writer = config.wrap(encoder);
        copy(&mut writer)?;
        let (encoder, descriptor) = writer.finish().map_err(|e| E::from(invalid(e)))?;
        encoder.finish()?;
        entry.finish(descriptor).map_err(|e| E::from(invalid(e)))?;
        Ok(())
    }

    /// Writes a symlink-shaped entry solely for hostile-archive tests. Readers never publish it.
    #[cfg(test)]
    pub fn add_symlink(&mut self, name: &str, target: &str) -> io::Result<()> {
        let (mut entry, config) = self
            .archive
            .new_file(name)
            .compression_method(rawzip::CompressionMethod::Store)
            .unix_permissions(0o120777)
            .start()
            .map_err(invalid)?;
        let mut writer = config.wrap(&mut entry);
        writer.write_all(target.as_bytes())?;
        let (_, descriptor) = writer.finish().map_err(invalid)?;
        entry.finish(descriptor).map_err(invalid)?;
        Ok(())
    }

    pub fn finish(self) -> io::Result<W> {
        self.archive.finish().map_err(invalid)
    }
}

/// Build hostile fixtures without passing their paths through rawzip's normalizer.
/// Replace equal-length safe placeholders in both local and central headers.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) fn test_archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in entries {
        let placeholder = "x".repeat(name.len());
        writer
            .write_file(&placeholder, |out| out.write_all(data))
            .unwrap();
    }
    let mut bytes = writer.finish().unwrap().into_inner();
    let archive = rawzip::ZipArchive::from_slice(bytes.as_slice()).unwrap();
    let mut records = archive.entries();
    let mut patches = Vec::new();
    let mut index = 0;
    while let Some(record) = records.next_entry().unwrap() {
        patches.push((record.local_header_offset() as usize + 30, entries[index].0));
        patches.push((
            record.central_directory_offset() as usize + 46,
            entries[index].0,
        ));
        index += 1;
    }
    for (offset, name) in patches {
        bytes[offset..offset + name.len()].copy_from_slice(name.as_bytes());
    }
    bytes
}

#![allow(clippy::unwrap_used)]
use super::*;
use crate::zip_format as zip;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
static SEQ: AtomicU64 = AtomicU64::new(0);
fn root() -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "marshal-containment-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&path).unwrap();
    path
}
fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    zip::test_archive(entries)
}
#[test]
fn safe_target_rejects_traversal_and_absolute_paths() {
    for name in [
        "../escape",
        "..\\escape",
        "C:/escape",
        "C:escape",
        "\\\\host\\share",
        "/abs",
        "x:stream",
        "a/../b",
        "a\\..//b",
        "NUL.txt",
        "COM¹.txt",
        "file.",
        "file ",
        "a//b",
        "./a",
        "a/./b",
    ] {
        assert!(safe_target(Path::new("C:/stage"), name).is_err(), "{name}");
    }
    assert!(containment::relative(&"a/".repeat(34)).is_err());
    assert!(containment::relative(&"a".repeat(256)).is_err());
}
#[test]
fn digest_mismatch_has_typed_code() {
    assert_eq!(
        verify_digest(b"hello", &"0".repeat(64), "fixture")
            .unwrap_err()
            .code(),
        "E_CHECKSUM_MISMATCH"
    );
}

#[test]
fn zip_writer_preserves_directory_type_and_rejects_unsafe_names() {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for name in ["../escape", "/escape", "C:\\escape", "a\\b"] {
        assert!(writer
            .write_file(name, |out| out.write_all(b"bad"))
            .is_err());
        assert!(writer.add_directory(name).is_err());
    }
    writer.add_directory("bin/").unwrap();
    writer
        .write_file("bin/empty", |out| out.write_all(b""))
        .unwrap();
    writer
        .write_file("bin/tool", |out| out.write_all(b"payload"))
        .unwrap();
    let bytes = writer.finish().unwrap().into_inner();
    if let Some(output) = std::env::var_os("MARSHAL_ZIP_ROUNDTRIP_OUTPUT") {
        fs::write(output, &bytes).unwrap();
    }
    let archive = zip::ZipArchive::new(Cursor::new(&bytes)).unwrap();
    assert_eq!(archive.len(), 3);
    assert_eq!(
        archive.by_index(0).unwrap().unix_mode().unwrap() & 0o170000,
        0o040000
    );
    let path = root();
    extract(&bytes, ArchiveFormat::Zip, &path).unwrap();
    assert_eq!(fs::read(path.join("bin/tool")).unwrap(), b"payload");
    assert_eq!(fs::metadata(path.join("bin/empty")).unwrap().len(), 0);
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn hostile_fixture_names_are_stored_verbatim_and_rejected() {
    for name in ["../escape", "/escape", "C:\\escape", "a\\b"] {
        let bytes = zip(&[(name, b"bad")]);
        assert_eq!(&bytes[30..30 + name.len()], name.as_bytes());
        let central = bytes.windows(4).position(|b| b == b"PK\x01\x02").unwrap();
        assert_eq!(
            &bytes[central + 46..central + 46 + name.len()],
            name.as_bytes()
        );
        let path = root();
        assert_eq!(
            extract(&bytes, ArchiveFormat::Zip, &path)
                .unwrap_err()
                .code(),
            "E_ZIP_SLIP"
        );
        assert_eq!(fs::read_dir(&path).unwrap().count(), 0);
        fs::remove_dir_all(path).unwrap();
    }
}

#[test]
fn zip_adapter_rejects_header_disagreement_encryption_methods_overlap_and_bad_crc() {
    let original = zip(&[("file", b"payload"), ("next", b"data")]);
    let central: Vec<_> = original
        .windows(4)
        .enumerate()
        .filter_map(|(i, bytes)| (bytes == b"PK\x01\x02").then_some(i))
        .collect();
    for (offset, value) in [
        (30, b'X'),            // Local filename differs from the central filename.
        (6, 0),                // Local flags differ (writer uses a data descriptor).
        (central[0] + 8, 1),   // Encryption flag.
        (central[0] + 10, 99), // Unsupported compression.
    ] {
        let mut bytes = original.clone();
        bytes[offset] = value;
        assert!(
            zip::ZipArchive::new(Cursor::new(bytes)).is_err(),
            "offset {offset}"
        );
    }
    let mut overlapping = original.clone();
    // Make the second entry reference the first local header, including its name.
    overlapping[central[1] + 42..central[1] + 46].copy_from_slice(&0u32.to_le_bytes());
    overlapping[central[1] + 46..central[1] + 50].copy_from_slice(b"file");
    assert!(zip::ZipArchive::new(Cursor::new(overlapping)).is_err());
    for (name, payload) in [("empty", b"".as_slice()), ("data", b"payload".as_slice())] {
        let mut bytes = zip(&[(name, payload)]);
        let central = bytes.windows(4).position(|b| b == b"PK\x01\x02").unwrap();
        bytes[central + 16] ^= 1;
        let archive = zip::ZipArchive::new(Cursor::new(bytes)).unwrap();
        assert!(std::io::copy(&mut archive.by_index(0).unwrap(), &mut std::io::sink()).is_err());
    }
}
#[test]
fn zip_case_duplicates_normalized_duplicates_and_type_conflicts_never_publish() {
    for entries in [
        vec![("A", b"1".as_slice()), ("a", b"2".as_slice())],
        vec![("a/b", b"1".as_slice()), ("a\\b", b"2".as_slice())],
        vec![("a", b"1".as_slice()), ("a/b", b"2".as_slice())],
        vec![("a/b", b"1".as_slice()), ("a", b"2".as_slice())],
    ] {
        let path = root();
        assert!(extract(&zip(&entries), ArchiveFormat::Zip, &path).is_err());
        assert_eq!(fs::read_dir(&path).unwrap().count(), 0);
        fs::remove_dir_all(path).unwrap();
    }
    let mut bytes = zip(&[("DUPA", b"1"), ("DUPB", b"2")]);
    for i in 0..bytes.len() - 3 {
        if &bytes[i..i + 4] == b"DUPB" {
            bytes[i..i + 4].copy_from_slice(b"DUPA");
        }
    }
    let path = root();
    assert!(extract(&bytes, ArchiveFormat::Zip, &path).is_err());
    fs::remove_dir_all(path).unwrap();
}
#[test]
fn expansion_boundaries_validate_before_writing_and_counters_cannot_wrap() {
    let limits = ExtractionLimits {
        max_entries: 2,
        max_file_bytes: 2,
        max_total_bytes: 4,
        max_zip_ratio: 1000,
    };
    let bytes = zip(&[("a", b"12"), ("b", b"34")]);
    let path = root();
    extract_with_limits(&bytes, ArchiveFormat::Zip, &path, limits).unwrap();
    assert_eq!(fs::read(path.join("b")).unwrap(), b"34");
    fs::remove_dir_all(path).unwrap();
    for bad in [
        ExtractionLimits {
            max_entries: 1,
            ..limits
        },
        ExtractionLimits {
            max_file_bytes: 1,
            ..limits
        },
        ExtractionLimits {
            max_total_bytes: 3,
            ..limits
        },
    ] {
        let path = root();
        assert!(extract_with_limits(&bytes, ArchiveFormat::Zip, &path, bad).is_err());
        assert_eq!(fs::read_dir(&path).unwrap().count(), 0);
        fs::remove_dir_all(path).unwrap();
    }
    let mut budget = Budget::new(ExtractionLimits {
        max_entries: usize::MAX,
        max_file_bytes: u64::MAX,
        max_total_bytes: u64::MAX,
        max_zip_ratio: 1000,
    });
    budget.total = u64::MAX;
    assert!(budget.entry("a", false, 1).is_err());
    budget.count = usize::MAX;
    assert!(budget.entry("b", true, 0).is_err());
}
#[test]
fn zip_symlink_and_tar_links_special_files_are_rejected() {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    writer.add_symlink("link", "../outside").unwrap();
    let path = root();
    assert!(extract(
        &writer.finish().unwrap().into_inner(),
        ArchiveFormat::Zip,
        &path
    )
    .is_err());
    fs::remove_dir_all(path).unwrap();
    for kind in [
        tar::EntryType::Symlink,
        tar::EntryType::Link,
        tar::EntryType::Fifo,
    ] {
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut builder = tar::Builder::new(encoder);
        let mut header = tar::Header::new_gnu();
        header.set_size(0);
        header.set_mode(0o644);
        header.set_entry_type(kind);
        header.set_link_name("../outside").unwrap();
        header.set_cksum();
        builder
            .append_data(&mut header, "link", std::io::empty())
            .unwrap();
        let bytes = builder.into_inner().unwrap().finish().unwrap();
        let path = root();
        assert!(extract(&bytes, ArchiveFormat::TarGz, &path).is_err());
        assert_eq!(fs::read_dir(&path).unwrap().count(), 0);
        fs::remove_dir_all(path).unwrap();
    }
}
#[cfg(windows)]
#[test]
fn parent_junctions_are_rejected_without_touching_outside_files() {
    let base = root();
    let outside = base.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("sentinel"), b"keep").unwrap();
    let link = base.join("junction");
    let result = std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"])
        .arg(&link)
        .arg(&outside)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "junction fixture creation failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(extract(
        &zip(&[("new-file", b"escape")]),
        ArchiveFormat::Zip,
        &link.join("stage")
    )
    .is_err());
    assert!(safe_target(&base, "junction/new-file").is_err());
    assert!(!outside.join("new-file").exists());
    assert_eq!(fs::read(outside.join("sentinel")).unwrap(), b"keep");
    // Package publication also checks the install root's existing ancestors.
    let payload = zip(&[("node.exe", b"binary")]);
    let archive = base.join("runtime.zip");
    fs::write(&archive, &payload).unwrap();
    let manifest = crate::manifest::PackageManifest {
        name: "node".into(),
        version: "1".into(),
        arch: "x86_64".into(),
        platform: "windows".into(),
        source: crate::manifest::PackageSource::Local(archive),
        sha256: sha256_hex(&payload),
        format: ArchiveFormat::Zip,
        entrypoints: vec!["node.exe".into()],
    };
    assert!(crate::PackageManager::new(link.clone())
        .install(&manifest)
        .is_err());
    assert!(!outside.join("bin").exists());
    fs::remove_dir(&link).unwrap();
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn tar_regular_files_use_same_aggregate_limit_and_namespace_checks() {
    let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut builder = tar::Builder::new(encoder);
    for name in ["bin/a", "bin/b"] {
        let mut header = tar::Header::new_gnu();
        header.set_size(2);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, name, b"ok".as_slice())
            .unwrap();
    }
    let bytes = builder.into_inner().unwrap().finish().unwrap();
    let path = root();
    let limits = ExtractionLimits {
        max_total_bytes: 3,
        ..ExtractionLimits::default()
    };
    assert!(extract_with_limits(&bytes, ArchiveFormat::TarGz, &path, limits).is_err());
    assert_eq!(fs::read_dir(&path).unwrap().count(), 0);
    extract(&bytes, ArchiveFormat::TarGz, &path).unwrap();
    assert_eq!(fs::read(path.join("bin/a")).unwrap(), b"ok");
    fs::remove_dir_all(path).unwrap();
}

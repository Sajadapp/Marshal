//! Held local file ancestry shared by review and runtime pairing. No output API.
use marshal_core::MarshalError;
use std::{
    fs::{File, OpenOptions},
    io::Read,
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    path::{Path, PathBuf},
};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileInformationByHandle, GetFinalPathNameByHandleW, BY_HANDLE_FILE_INFORMATION,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
};

fn fail(operation: &str, path: &Path) -> MarshalError {
    MarshalError::Platform {
        operation: operation.into(),
        detail: format!("public artifact '{}'; use a stable local non-redirected staging directory and retry review", path.display()),
    }
}

pub(crate) fn components(path: &Path) -> Result<Vec<PathBuf>, MarshalError> {
    let text = path
        .to_str()
        .ok_or_else(|| fail("validate staging path", path))?;
    let raw = text.as_bytes();
    if raw.len() < 4
        || !raw[0].is_ascii_alphabetic()
        || raw[1..3] != *b":\\"
        || text[3..].contains([':', '/'])
    {
        return Err(fail("require an absolute drive path", path));
    }
    let mut current = PathBuf::from(&text[..3]);
    let mut output = vec![current.clone()];
    for part in text[3..].split('\\') {
        if part.is_empty()
            || part == "."
            || part == ".."
            || part.ends_with(['.', ' '])
            || part
                .chars()
                .any(|ch| ch.is_control() || r#"<>"|?*"#.contains(ch))
            || reserved(part)
        {
            return Err(fail("reject ambiguous path components", path));
        }
        current.push(part);
        output.push(current.clone());
    }
    Ok(output)
}

fn reserved(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or("").to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || ["COM", "LPT"].iter().any(|prefix| {
        stem.strip_prefix(prefix).is_some_and(|suffix| {
            matches!(
                suffix,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
    })
}

/// Normalize OS-produced DOS paths before applying the same strict component policy.
/// Runtime canonicalization can supply an extended DOS prefix or slash separators.
pub(crate) fn runtime_path(path: &Path) -> Result<PathBuf, MarshalError> {
    let text = path
        .to_str()
        .ok_or_else(|| fail("decode runtime path", path))?;
    let text = text.strip_prefix(r"\\?\").unwrap_or(text);
    let normalized = PathBuf::from(text.replace('/', &char::from(92).to_string()));
    components(&normalized)?;
    Ok(normalized)
}

pub(crate) struct LockedImage {
    // All ancestors and the final image remain open until the complete review ends.
    _handles: Vec<File>,
    pub bytes: Vec<u8>,
}

impl AsRef<[u8]> for LockedImage {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// Owns the final file and every ancestor until verification and use finish.
pub(crate) struct LockedFile {
    _ancestors: Vec<File>,
    pub file: File,
    pub path: PathBuf,
}

impl LockedFile {
    pub fn open_runtime(path: &Path) -> Result<Self, MarshalError> {
        Self::open(&runtime_path(path)?)
    }
    pub fn handles(&self) -> impl DoubleEndedIterator<Item = &File> {
        self._ancestors.iter().chain(std::iter::once(&self.file))
    }
    pub(crate) fn protected_runtime(path: &Path) -> Result<Self, MarshalError> {
        Self::open_inner(&runtime_path(path)?, true)
    }
    pub fn open(path: &Path) -> Result<Self, MarshalError> {
        Self::open_inner(path, false)
    }

    pub fn read_bounded(&mut self, limit: u64) -> Result<Vec<u8>, MarshalError> {
        let mut bytes = Vec::new();
        self.file
            .by_ref()
            .take(limit.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|error| MarshalError::io(self.path.display().to_string(), error))?;
        if bytes.len() as u64 > limit {
            return Err(fail("reject oversized pairing input", &self.path));
        }
        Ok(bytes)
    }

    fn open_inner(path: &Path, reviewer: bool) -> Result<Self, MarshalError> {
        let paths = components(path)?;
        let mut handles = Vec::new();
        for (index, component) in paths.iter().enumerate() {
            let directory = index + 1 < paths.len();
            let flags = FILE_FLAG_OPEN_REPARSE_POINT
                | if directory {
                    FILE_FLAG_BACKUP_SEMANTICS
                } else {
                    0
                };
            let mut options = OpenOptions::new();
            options.read(true).share_mode(1).custom_flags(flags);
            // Directories need attributes and ACL queries, never directory enumeration.
            if directory {
                options.access_mode(0x0002_0080);
            }
            let file = options.open(component).map_err(|error| MarshalError::Platform {
                operation: "open held pairing input".into(),
                detail: format!("'{}': {error}; close conflicting writers and use a stable local staging directory", component.display()),
            })?;
            validate_handle(&file, component, directory)?;
            if reviewer {
                crate::pairing_review_store::protected_reviewer_component(
                    file.as_raw_handle(),
                    index + 2 >= paths.len(),
                )?;
            }
            handles.push(file);
        }
        let file = handles
            .pop()
            .ok_or_else(|| fail("require final pairing input", path))?;
        Ok(Self {
            _ancestors: handles,
            file,
            path: path.to_path_buf(),
        })
    }
}

fn validate_handle(file: &File, component: &Path, directory: bool) -> Result<(), MarshalError> {
    // SAFETY: zero is a valid initial state for this plain output structure.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: file owns a live handle and info is a writable output structure.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(fail("query held input identity", component));
    }
    if info.dwFileAttributes & 0x400 != 0
        || (info.dwFileAttributes & 0x10 != 0) != directory
        || (!directory && info.nNumberOfLinks != 1)
    {
        return Err(fail(
            "reject redirected/type-substituted/hardlinked input",
            component,
        ));
    }
    let mut final_name = vec![0u16; 32768];
    // SAFETY: live handle and bounded writable UTF-16 buffer, normalized DOS flags.
    let length = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            final_name.as_mut_ptr(),
            final_name.len() as u32,
            0,
        )
    } as usize;
    if length == 0 || length >= final_name.len() {
        return Err(fail("resolve held input path", component));
    }
    let resolved = String::from_utf16(&final_name[..length])
        .map_err(|_| fail("decode held path", component))?;
    let resolved = resolved
        .strip_prefix(r"\\?\")
        .ok_or_else(|| fail("require local DOS path", component))?;
    if !resolved.eq_ignore_ascii_case(&component.to_string_lossy()) {
        return Err(fail("reject substituted input ancestry", component));
    }
    Ok(())
}

impl LockedImage {
    pub fn read(path: &Path) -> Result<Self, MarshalError> {
        Self::read_inner(path, false)
    }
    pub fn protected_reviewer(path: &Path) -> Result<Self, MarshalError> {
        Self::read_inner(path, true)
    }
    fn read_inner(path: &Path, reviewer: bool) -> Result<Self, MarshalError> {
        let mut held = LockedFile::open_inner(path, reviewer)?;
        let bytes = held.read_bounded(128 * 1024 * 1024)?;
        if bytes.is_empty() {
            return Err(fail("reject empty pairing image", path));
        }
        let mut handles = held._ancestors;
        handles.push(held.file);
        Ok(Self {
            _handles: handles,
            bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    fn fixture() -> std::path::PathBuf {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or_default();
        let path = std::env::temp_dir().join(format!(
            "marshal-native-review-{}-{stamp}",
            std::process::id()
        ));
        assert!(std::fs::create_dir(&path).is_ok());
        path
    }

    #[test]
    fn held_image_and_parent_deny_replacement_and_writes() {
        let root = fixture();
        let image = root.join("image.exe");
        assert!(std::fs::write(&image, b"public fixture").is_ok());
        let held = super::LockedImage::read(&image);
        assert!(held.is_ok());
        assert!(std::fs::write(&image, b"substitution").is_err());
        assert!(std::fs::rename(&image, root.join("replaced.exe")).is_err());
        assert!(std::fs::rename(&root, root.with_extension("substituted")).is_err());
        drop(held);
        assert!(std::fs::write(&image, b"released").is_ok());
        // No cleanup. Preserve the exact native fixture for owner inspection.
    }

    fn check_vm_link(directory: bool) {
        use std::os::windows::fs::{symlink_dir, symlink_file};
        assert_eq!(
            std::env::var("MARSHAL_DISPOSABLE_SYMLINK_TEST").as_deref(),
            Ok("snapshot-confirmed"),
            "use the disposable guest runner"
        );
        let root = fixture();
        let target = root.join("real");
        assert!(std::fs::create_dir(&target).is_ok());
        let image = target.join("image.exe");
        let bytes = b"public fixture";
        assert!(std::fs::write(&image, bytes).is_ok());
        let control = || {
            let held = super::LockedImage::read(&image).unwrap_or_else(|e| panic!("control: {e}"));
            assert_eq!(held.bytes, bytes);
        };
        control();
        println!("CONTROL_BEFORE_OK {}", image.display());
        let (link, expected) = if directory {
            (root.join("alias"), &target)
        } else {
            (root.join("linked.exe"), &image)
        };
        let result = if directory {
            symlink_dir(expected, &link)
        } else {
            symlink_file(expected, &link)
        };
        result.unwrap_or_else(|e| panic!("FIXTURE_ERROR {:?} {e}", e.raw_os_error()));
        assert!(std::fs::symlink_metadata(&link).is_ok_and(|m| m.is_symlink()));
        assert_eq!(std::fs::read_link(&link).ok().as_ref(), Some(expected));
        let input = if directory {
            link.join("image.exe")
        } else {
            link.clone()
        };
        assert_eq!(
            std::fs::read(&input).ok().as_deref(),
            Some(bytes.as_slice())
        );
        println!("LINK_VERIFIED {}", link.display());
        let operation = "reject redirected/type-substituted/hardlinked input";
        match super::LockedImage::read(&input) {
            Err(super::MarshalError::Platform {
                operation: op,
                detail,
            }) => {
                assert_eq!(op, operation);
                assert!(detail.starts_with(&format!("public artifact '{}'", link.display())));
            }
            Err(e) => panic!("unrelated error: {e}"),
            Ok(_) => panic!("accepted redirected input"),
        }
        println!("REJECTED {operation}");
        control();
        println!("CONTROL_AFTER_OK");
    }

    #[test]
    #[ignore = "requires an authorized disposable Windows guest and snapshot"]
    fn vm_directory_symlink_is_refused() {
        check_vm_link(true);
    }

    #[test]
    #[ignore = "requires an authorized disposable Windows guest and snapshot"]
    fn vm_final_file_symlink_is_refused() {
        check_vm_link(false);
    }

    #[test]
    fn junction_ancestry_is_refused_in_workspace_fixture() {
        let root = fixture();
        let target = root.join("real");
        assert!(std::fs::create_dir(&target).is_ok());
        assert!(std::fs::write(target.join("image.exe"), b"public fixture").is_ok());
        let alias = root.join("junction");
        let output = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&alias)
            .arg(&target)
            .output()
            .unwrap_or_else(|error| panic!("cannot create disposable junction fixture: {error}"));
        assert!(
            output.status.success(),
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(super::LockedImage::read(&target.join("image.exe")).is_ok());
        assert!(super::LockedImage::read(&alias.join("image.exe")).is_err());
    }

    #[test]
    fn ambiguous_review_paths_fail_without_io() {
        for path in [
            r"C:\stage\..\image.exe",
            r"C:\stage\x:stream",
            r"\\server\share\x",
            r"C:\stage.\x",
            r"C:\stage\x ",
        ] {
            assert!(super::components(std::path::Path::new(path)).is_err());
        }
    }

    #[test]
    fn runtime_os_dos_paths_normalize_without_io() {
        let separator = char::from(92).to_string();
        let expected = ["C:", "stage", "data", "ca.json"].join(&separator);
        let extended = format!("{separator}{separator}?{separator}C:/stage/data/ca.json");
        for input in ["C:/stage/data/ca.json".to_string(), extended] {
            assert_eq!(
                super::runtime_path(std::path::Path::new(&input)).ok(),
                Some(expected.clone().into())
            );
        }
        for input in ["//server/share/file", "C:/stage/../file", "C:/stage/NUL"] {
            assert!(super::runtime_path(std::path::Path::new(input)).is_err());
        }
    }

    #[test]
    fn image_reader_rejects_hardlinks_empty_and_oversized_inputs() {
        let root = fixture();
        let image = root.join("image.exe");
        assert!(std::fs::write(&image, b"fixture").is_ok());
        let mut file = super::LockedFile::open(&image).unwrap_or_else(|error| panic!("{error}"));
        assert!(file.read_bounded(3).is_err());
        drop(file);
        assert!(std::fs::hard_link(&image, root.join("alias.exe")).is_ok());
        assert!(super::LockedImage::read(&image).is_err());
        let empty = root.join("empty.exe");
        assert!(std::fs::write(&empty, b"").is_ok());
        assert!(super::LockedImage::read(&empty).is_err());
    }

    #[test]
    fn reserved_and_noncanonical_paths_are_refused_without_io() {
        for folder in ["stage", "مرحله"] {
            let path = ["C:", folder, "image.exe"].join(&char::from(92).to_string());
            assert!(super::components(std::path::Path::new(&path)).is_ok());
        }
        for part in [
            "NUL", "con.exe", "COM1.dat", "LPT9", "COM¹", "a?b", "a*b", "a|b", "x.", "x ",
        ] {
            let path = format!("C:\\stage\\{part}");
            assert!(super::components(std::path::Path::new(&path)).is_err());
        }
    }
}

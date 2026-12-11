//! Windows filename policy plus a narrow safe-std filesystem metadata adapter.
use marshal_core::MarshalError;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) fn component(value: &str) -> Result<(), MarshalError> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(&c))
    {
        return Err(MarshalError::InvalidInput(format!("invalid installation component '{value}'; use ASCII letters, digits, '.', '_', '+' or '-'")));
    }
    relative(value).map(|_| ())
}
pub(crate) fn relative(value: &str) -> Result<PathBuf, MarshalError> {
    let normalized = value.replace('\\', "/");
    if normalized.is_empty()
        || normalized.starts_with('/')
        || normalized.encode_utf16().count() > 1024
    {
        return Err(MarshalError::ZipSlip(value.into()));
    }
    let parts: Vec<_> = normalized.trim_end_matches('/').split('/').collect();
    if parts.len() > 32 {
        return Err(MarshalError::ZipSlip("path exceeds 32 components".into()));
    }
    let mut path = PathBuf::new();
    for part in parts {
        let stem = part.split('.').next().unwrap_or_default().to_uppercase();
        let reserved = matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || ["COM", "LPT"].iter().any(|prefix| {
            stem.strip_prefix(prefix).is_some_and(|n| {
                matches!(
                    n,
                    "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
            })
        });
        if part.is_empty()
            || matches!(part, "." | "..")
            || part.ends_with(['.', ' '])
            || part.encode_utf16().count() > 255
            || reserved
            || part
                .chars()
                .any(|c| c.is_control() || "<>:\"|?*".contains(c))
        {
            return Err(MarshalError::ZipSlip(value.into()));
        }
        path.push(part);
    }
    Ok(path)
}

/// Check the original path before canonicalization can hide a junction/symlink.
/// Not a defense against a hostile same-user process replacing ancestors concurrently.
pub(crate) fn reject_redirects(path: &Path) -> Result<(), MarshalError> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| MarshalError::io("working directory", e))?
            .join(path)
    };
    let mut cursor = PathBuf::new();
    for part in absolute.components() {
        if matches!(part, Component::ParentDir) {
            return Err(MarshalError::ZipSlip(path.display().to_string()));
        }
        cursor.push(part);
        if matches!(part, Component::Prefix(_)) {
            continue;
        }
        match fs::symlink_metadata(&cursor) {
            Ok(metadata) => {
                #[cfg(windows)]
                let reparse = {
                    use std::os::windows::fs::MetadataExt;
                    metadata.file_attributes() & 0x400 != 0
                };
                #[cfg(not(windows))]
                let reparse = false;
                if reparse || metadata.file_type().is_symlink() {
                    return Err(MarshalError::ZipSlip(format!("redirected ancestor '{}' rejected; choose an ordinary installation directory",cursor.display())));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(MarshalError::io(cursor.display().to_string(), e)),
        }
    }
    Ok(())
}
pub(crate) fn create_dirs(path: &Path) -> Result<(), MarshalError> {
    reject_redirects(path)?;
    fs::create_dir_all(path).map_err(|e| MarshalError::io(path.display().to_string(), e))?;
    reject_redirects(path)
}
static SEQUENCE: AtomicU64 = AtomicU64::new(0);
pub(crate) fn unique_dir(parent: &Path, label: &str) -> Result<PathBuf, MarshalError> {
    component(label)?;
    create_dirs(parent)?;
    for _ in 0..100 {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = parent.join(format!(
            "{label}-{}-{now}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(MarshalError::io(path.display().to_string(), e)),
        }
    }
    Err(MarshalError::Package(
        "cannot allocate a unique staging directory; inspect staging storage".into(),
    ))
}
pub(crate) fn remove_tree(path: &Path) -> Result<(), MarshalError> {
    reject_redirects(path)?;
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(MarshalError::io(path.display().to_string(), e)),
    }
}

pub(crate) struct InstallLock(PathBuf);
impl InstallLock {
    pub(crate) fn acquire(parent: &Path) -> Result<Self, MarshalError> {
        create_dirs(parent)?;
        let path = parent.join(".marshal-install.lock");
        reject_redirects(&path)?;
        fs::File::create_new(&path).map_err(|e|MarshalError::Package(format!("cannot acquire installation lock '{}': {e}; inspect any interrupted installation before clearing a stale lock",path.display())))?;
        Ok(Self(path))
    }
}
impl Drop for InstallLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

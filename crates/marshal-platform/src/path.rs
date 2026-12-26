//! Portable-root discovery and strict path containment (Windows implementation).

use std::fs;
use std::path::{Component, Path, PathBuf};

use marshal_core::{MarshalError, PathPolicy};

pub struct WindowsPathPolicy;

impl Default for WindowsPathPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsPathPolicy {
    pub fn new() -> Self {
        Self
    }

    /// Validate existing ancestry before creating a new portable root, then
    /// revalidate the created directory before any application initialization.
    pub fn prepare_root(&self, root: &Path) -> Result<PathBuf, MarshalError> {
        reject_traversal(root)?;
        let absolute: PathBuf = if root.is_absolute() {
            root.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|error| {
                    MarshalError::io("discover current directory for portable root", error)
                })?
                .join(root)
        }
        .components()
        .collect();
        // Inspect the supplied spelling before canonicalization can hide aliases.
        crate::pairing_review_io::runtime_path(&absolute.join("root-check"))?;
        reject_redirected_ancestors(&absolute)?;
        let candidate = canonicalize_with_missing_leaf(&absolute)?;
        // Validate every prospective component before the first root write.
        crate::pairing_review_io::runtime_path(&candidate.join("root-check"))?;
        reject_redirected_ancestors(&candidate)?;
        fs::create_dir_all(&candidate)
            .map_err(|error| MarshalError::io(candidate.display().to_string(), error))?;
        self.validate_root(&candidate)
    }
}

fn reject_traversal(path: &Path) -> Result<(), MarshalError> {
    for component in path.components() {
        if matches!(component, Component::ParentDir) {
            return Err(MarshalError::ZipSlip(format!(
                "parent-directory component in '{}'",
                path.display()
            )));
        }
    }
    Ok(())
}

fn has_reparse_point(path: &Path) -> Result<bool, MarshalError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            use std::os::windows::fs::MetadataExt;
            Ok(meta.file_type().is_symlink() || meta.file_attributes() & 0x400 != 0)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(MarshalError::io(path.display().to_string(), error)),
    }
}

pub(crate) fn reject_redirected_ancestors(path: &Path) -> Result<(), MarshalError> {
    let mut cursor = PathBuf::new();
    for component in path.components() {
        cursor.push(component);
        if matches!(component, Component::Prefix(_)) {
            continue;
        }
        if has_reparse_point(&cursor)? {
            return Err(MarshalError::ZipSlip(format!(
                "reparse point rejected before canonicalization: '{}'",
                cursor.display()
            )));
        }
    }
    Ok(())
}

/// Canonicalize a path whose leaf may not exist yet by walking to the deepest
/// existing ancestor, then re-appending the remaining components.
fn canonicalize_with_missing_leaf(path: &Path) -> Result<PathBuf, MarshalError> {
    let mut existing = path.to_path_buf();
    let mut suffix = Vec::new();
    while !existing.exists() {
        if let Some(name) = existing.file_name() {
            suffix.push(name.to_os_string());
        } else {
            break;
        }
        if !existing.pop() {
            break;
        }
    }
    if !existing.exists() {
        return Err(MarshalError::io(
            path.display().to_string(),
            std::io::Error::new(std::io::ErrorKind::NotFound, "no existing ancestor"),
        ));
    }
    let mut result = fs::canonicalize(&existing)
        .map_err(|e| MarshalError::io(existing.display().to_string(), e))?;
    for component in suffix.iter().rev() {
        result.push(component);
    }
    Ok(result)
}

impl PathPolicy for WindowsPathPolicy {
    fn resolve_under_root(&self, root: &Path, path: &Path) -> Result<PathBuf, MarshalError> {
        reject_traversal(path)?;
        let canonical_root =
            fs::canonicalize(root).map_err(|e| MarshalError::io(root.display().to_string(), e))?;
        let candidate = if path.is_absolute() {
            path.to_path_buf()
        } else {
            root.join(path)
        };
        reject_redirected_ancestors(&candidate)?;
        let resolved = canonicalize_with_missing_leaf(&candidate)?;
        if !resolved.starts_with(&canonical_root) {
            return Err(MarshalError::ZipSlip(format!(
                "'{}' escapes root '{}'",
                path.display(),
                root.display()
            )));
        }
        if has_reparse_point(&resolved)? {
            return Err(MarshalError::InvalidInput(format!(
                "reparse point rejected: '{}'",
                resolved.display()
            )));
        }
        Ok(resolved)
    }

    fn validate_root(&self, root: &Path) -> Result<PathBuf, MarshalError> {
        reject_traversal(root)?;
        let absolute: PathBuf = if root.is_absolute() {
            root.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|error| {
                    MarshalError::io("discover current directory for portable root", error)
                })?
                .join(root)
        }
        .components()
        .collect();
        crate::pairing_review_io::runtime_path(&absolute.join("root-check"))?;
        reject_redirected_ancestors(root)?;
        let canonical = fs::canonicalize(root)
            .map_err(|e| MarshalError::RootResolution(format!("{}: {e}", root.display())))?;
        if !canonical.is_dir() {
            return Err(MarshalError::RootResolution(format!(
                "root must be a directory: '{}'; select a portable directory",
                root.display()
            )));
        }
        if has_reparse_point(&canonical)? {
            return Err(MarshalError::RootResolution(format!(
                "root is a reparse point: '{}'",
                canonical.display()
            )));
        }
        // Walk ancestors to reject a root reached through a symlinked parent.
        let mut cursor = canonical.clone();
        while cursor.pop() {
            if has_reparse_point(&cursor)? {
                return Err(MarshalError::RootResolution(format!(
                    "root ancestor is a reparse point: '{}'",
                    cursor.display()
                )));
            }
        }
        Ok(canonical)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn rejects_parent_directory_traversal() {
        let policy = WindowsPathPolicy::new();
        let error = policy
            .resolve_under_root(Path::new("C:\\root"), Path::new("www\\..\\evil"))
            .unwrap_err();
        assert_eq!(error.code(), "E_ZIP_SLIP");
    }

    #[test]
    fn accepts_root_relative_path_with_unicode_and_spaces() {
        let root = std::env::temp_dir().join("Marshal Path ünicode ✓");
        fs::create_dir_all(&root).unwrap();
        let policy = WindowsPathPolicy::new();
        let resolved = policy
            .resolve_under_root(&root, Path::new("bin/node 20.0/node.exe"))
            .unwrap();
        assert!(resolved.starts_with(fs::canonicalize(&root).unwrap()));
        let _ = fs::remove_dir_all(root);
    }
}

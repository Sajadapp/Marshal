//! Kernel-held exclusive root lease; stale marker files do not imply ownership.
use crate::WindowsPathPolicy;
use marshal_core::{EngineOwnership, MarshalError, PathPolicy};
use std::fs::{self, File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub struct WindowsEngineOwnership {
    root: PathBuf,
    _file: File,
}
impl WindowsEngineOwnership {
    pub fn acquire(root: &Path) -> Result<Box<dyn EngineOwnership>, MarshalError> {
        crate::path::reject_redirected_ancestors(root)?;
        fs::create_dir_all(root).map_err(|e| MarshalError::io(root.display().to_string(), e))?;
        let root = WindowsPathPolicy::new().validate_root(root)?;
        crate::ipc::reject_active_endpoint(&root)?;
        let data = root.join("data");
        WindowsPathPolicy::new().resolve_under_root(&root, &data)?;
        fs::create_dir_all(&data).map_err(|e| MarshalError::io(data.display().to_string(), e))?;
        let path = data.join("engine.lock");
        WindowsPathPolicy::new().resolve_under_root(&root, &path)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .open(&path)
            .map_err(|e| {
                if matches!(e.raw_os_error(), Some(32 | 33)) {
                    MarshalError::EngineOwned {
                        resource: root.display().to_string(),
                    }
                } else {
                    MarshalError::io(path.display().to_string(), e)
                }
            })?;
        Ok(Box::new(Self { root, _file: file }))
    }
}
impl EngineOwnership for WindowsEngineOwnership {
    fn root(&self) -> &Path {
        &self.root
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    #[test]
    fn exclusive_root_lease_releases_without_deleting_stale_marker() {
        let root = std::env::temp_dir().join(format!("marshal-lease-{}", std::process::id()));
        let owner = WindowsEngineOwnership::acquire(&root).unwrap();
        assert!(matches!(
            WindowsEngineOwnership::acquire(&root),
            Err(MarshalError::EngineOwned { .. })
        ));
        drop(owner);
        assert!(root.join("data/engine.lock").exists());
        let next = WindowsEngineOwnership::acquire(&root).unwrap();
        drop(next);
        fs::remove_dir_all(root).unwrap();
    }
}

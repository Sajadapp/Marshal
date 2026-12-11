//! Transactional package installation, rollback, and runtime version registry.
#[cfg(test)]
use crate::zip_format as zip;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use marshal_core::MarshalError;
use serde::{Deserialize, Serialize};

use crate::archive::{extract, verify_digest};
use crate::containment;
use crate::manifest::{load_bytes, PackageManifest};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledRuntime {
    pub name: String,
    pub version: String,
    pub path: PathBuf,
    pub sha256: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeRegistry {
    #[serde(default)]
    pub installed: Vec<InstalledRuntime>,
    #[serde(default)]
    pub defaults: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectPin {
    #[serde(default)]
    pub runtimes: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallStage {
    Fetched,
    Verified,
    Extracting,
    Validated,
    Swapping,
    Committed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    pub bytes: usize,
    pub sha256: String,
}

pub struct PackageManager {
    root: PathBuf,
}

impl PackageManager {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn registry_path(&self) -> PathBuf {
        self.root.join("usr").join("runtime-registry.json")
    }

    pub fn registry(&self) -> Result<RuntimeRegistry, MarshalError> {
        let path = self.registry_path();
        containment::reject_redirects(&path)?;
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(RuntimeRegistry::default())
            }
            Err(error) => return Err(MarshalError::io(path.display().to_string(), error)),
        };
        serde_json::from_slice(&bytes).map_err(|e| MarshalError::Package(format!("registry: {e}")))
    }

    fn save_registry(&self, registry: &RuntimeRegistry) -> Result<(), MarshalError> {
        let path = self.registry_path();
        containment::reject_redirects(&path)?;
        if let Some(parent) = path.parent() {
            containment::create_dirs(parent)?;
        }
        let temp = path.with_extension("json.tmp");
        containment::reject_redirects(&temp)?;
        let bytes = serde_json::to_vec_pretty(registry)
            .map_err(|e| MarshalError::Package(format!("registry serialize: {e}")))?;
        fs::write(&temp, &bytes).map_err(|e| MarshalError::io(temp.display().to_string(), e))?;
        fs::rename(&temp, &path).map_err(|e| MarshalError::io(path.display().to_string(), e))
    }

    pub fn verify(&self, manifest: &PackageManifest) -> Result<Verification, MarshalError> {
        manifest.validate()?;
        let bytes = load_bytes(&manifest.source)?;
        verify_digest(&bytes, &manifest.sha256, &manifest.name)?;
        Ok(Verification {
            bytes: bytes.len(),
            sha256: manifest.sha256.to_ascii_lowercase(),
        })
    }

    pub fn install(&self, manifest: &PackageManifest) -> Result<InstalledRuntime, MarshalError> {
        self.install_with_hook(manifest, &|_stage| Ok(()))
    }

    /// Fault-injection friendly install: `hook` is called at each transaction
    /// stage; returning an error aborts and rolls back cleanly.
    pub fn install_with_hook<F>(
        &self,
        manifest: &PackageManifest,
        hook: &F,
    ) -> Result<InstalledRuntime, MarshalError>
    where
        F: Fn(InstallStage) -> Result<(), MarshalError>,
    {
        manifest.validate()?;
        hook(InstallStage::Fetched)?;
        let bytes = load_bytes(&manifest.source)?;
        hook(InstallStage::Verified)?;
        verify_digest(&bytes, &manifest.sha256, &manifest.name)?;

        let _lock = containment::InstallLock::acquire(&self.root.join("bin"))?;
        let mut registry = self.registry()?;
        let final_dir = self
            .root
            .join("bin")
            .join(&manifest.name)
            .join(&manifest.version);
        containment::reject_redirects(&final_dir)?;
        if final_dir.exists() {
            if let Some(existing) = registry.installed.iter().find(|item| {
                item.name == manifest.name
                    && item.version == manifest.version
                    && item.path == final_dir
                    && item.sha256.eq_ignore_ascii_case(&manifest.sha256)
            }) {
                return Ok(existing.clone());
            }
            return Err(MarshalError::Package(format!(
                "runtime directory already exists: '{}'",
                final_dir.display()
            )));
        }

        let staging = containment::unique_dir(&self.root.join("tmp"), "stage")?;
        let mut published = false;

        let result = (|| {
            hook(InstallStage::Extracting)?;
            extract(&bytes, manifest.format, &staging)?;
            hook(InstallStage::Validated)?;
            for entrypoint in &manifest.entrypoints {
                let candidate = crate::archive::safe_target(&staging, entrypoint)?;
                if !candidate.is_file() {
                    return Err(MarshalError::Package(format!(
                        "missing entrypoint '{entrypoint}' in staged package"
                    )));
                }
            }
            hook(InstallStage::Swapping)?;
            containment::reject_redirects(&final_dir)?;
            if let Some(parent) = final_dir.parent() {
                containment::create_dirs(parent)?;
            }
            fs::rename(&staging, &final_dir)
                .map_err(|e| MarshalError::io(final_dir.display().to_string(), e))?;
            published = true;
            let installed = InstalledRuntime {
                name: manifest.name.clone(),
                version: manifest.version.clone(),
                path: final_dir.clone(),
                sha256: manifest.sha256.to_ascii_lowercase(),
            };
            registry.installed.push(installed.clone());
            if !registry.defaults.contains_key(&manifest.name) {
                registry
                    .defaults
                    .insert(manifest.name.clone(), manifest.version.clone());
            }
            // Faults before commit must not leave a registry entry for deleted payload.
            hook(InstallStage::Committed)?;
            self.save_registry(&registry)?;
            Ok(installed)
        })();

        if result.is_err() {
            let cleanup = containment::remove_tree(&staging).and_then(|_| {
                if published {
                    containment::remove_tree(&final_dir)
                } else {
                    Ok(())
                }
            });
            if let Err(error) = cleanup {
                return Err(MarshalError::RecoveryRequired{resource:staging.display().to_string(),detail:format!("installation failed: {:?}; cleanup failed: {error}; inspect retained staging",result.as_ref().err())});
            }
        }
        result
    }

    pub fn list(&self) -> Result<Vec<InstalledRuntime>, MarshalError> {
        let mut items = self.registry()?.installed;
        items.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version)));
        Ok(items)
    }

    pub fn remove(&self, name: &str, version: &str) -> Result<(), MarshalError> {
        containment::component(name)?;
        containment::component(version)?;
        let _lock = containment::InstallLock::acquire(&self.root.join("bin"))?;
        let mut registry = self.registry()?;
        let target = registry
            .installed
            .iter()
            .find(|item| item.name == name && item.version == version)
            .cloned()
            .ok_or_else(|| MarshalError::MissingRuntime(format!("{name} {version}")))?;
        let expected = self.root.join("bin").join(name).join(version);
        if target.path != expected {
            return Err(MarshalError::Package(
                "registered installation path differs from expected destination; inspect registry"
                    .into(),
            ));
        }
        containment::remove_tree(&expected)?;
        registry
            .installed
            .retain(|item| item.name != name || item.version != version);
        if registry.defaults.get(name).map(String::as_str) == Some(version) {
            registry.defaults.remove(name);
        }
        self.save_registry(&registry)
    }

    pub fn set_default(&self, name: &str, version: &str) -> Result<(), MarshalError> {
        containment::component(name)?;
        containment::component(version)?;
        let _lock = containment::InstallLock::acquire(&self.root.join("bin"))?;
        let mut registry = self.registry()?;
        if !registry
            .installed
            .iter()
            .any(|item| item.name == name && item.version == version)
        {
            return Err(MarshalError::MissingRuntime(format!("{name} {version}")));
        }
        registry
            .defaults
            .insert(name.to_string(), version.to_string());
        self.save_registry(&registry)
    }

    pub fn pin(&self, project: &Path, name: &str, version: &str) -> Result<(), MarshalError> {
        containment::component(name)?;
        containment::component(version)?;
        containment::reject_redirects(project)?;
        let registry = self.registry()?;
        if !registry
            .installed
            .iter()
            .any(|item| item.name == name && item.version == version)
        {
            return Err(MarshalError::MissingRuntime(format!("{name} {version}")));
        }
        let path = project.join(".marshal.toml");
        let mut pin = match fs::read(&path) {
            Ok(bytes) => tomlish_pin(&String::from_utf8_lossy(&bytes))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => ProjectPin::default(),
            Err(error) => return Err(MarshalError::io(path.display().to_string(), error)),
        };
        pin.runtimes.insert(name.to_string(), version.to_string());
        let bytes = serialize_pin(&pin);
        let temp = project.join(".marshal.toml.tmp");
        containment::reject_redirects(&path)?;
        containment::reject_redirects(&temp)?;
        fs::write(&temp, bytes).map_err(|e| MarshalError::io(temp.display().to_string(), e))?;
        fs::rename(&temp, &path).map_err(|e| MarshalError::io(path.display().to_string(), e))
    }

    pub fn project_pin(project: &Path) -> Result<ProjectPin, MarshalError> {
        let path = project.join(".marshal.toml");
        match fs::read_to_string(&path) {
            Ok(text) => tomlish_pin(&text),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(ProjectPin::default()),
            Err(error) => Err(MarshalError::io(path.display().to_string(), error)),
        }
    }

    pub fn resolve_runtime(
        &self,
        project: Option<&Path>,
        name: &str,
    ) -> Result<PathBuf, MarshalError> {
        containment::component(name)?;
        let registry = self.registry()?;
        let pinned = project
            .and_then(|path| Self::project_pin(path).ok())
            .and_then(|pin| pin.runtimes.get(name).cloned());
        let version = pinned
            .or_else(|| registry.defaults.get(name).cloned())
            .or_else(|| {
                registry
                    .installed
                    .iter()
                    .filter(|item| item.name == name)
                    .map(|item| item.version.clone())
                    .max()
            })
            .ok_or_else(|| MarshalError::MissingRuntime(name.to_string()))?;
        containment::component(&version)?;
        let expected = self.root.join("bin").join(name).join(&version);
        containment::reject_redirects(&expected)?;
        registry
            .installed
            .iter()
            .find(|item| item.name == name && item.version == version)
            .filter(|item| item.path == expected)
            .map(|_| expected)
            .ok_or_else(|| MarshalError::MissingRuntime(format!("{name} {version}")))
    }

    pub fn runtime_directories(
        &self,
        project: Option<&Path>,
        names: &[String],
    ) -> Result<Vec<PathBuf>, MarshalError> {
        names
            .iter()
            .map(|name| self.resolve_runtime(project, name))
            .collect()
    }
}

/// Minimal reader for the `[runtimes]` section of `.marshal.toml`. We avoid a
/// TOML dependency in Phase 3; Phase 4 replaces this with a full schema.
fn tomlish_pin(text: &str) -> Result<ProjectPin, MarshalError> {
    let mut pin = ProjectPin::default();
    let mut in_section = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            in_section = line == "[runtimes]";
            continue;
        }
        if !in_section || line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            let version = value.trim().trim_matches('"').trim_matches('\'');
            if !version.is_empty() {
                pin.runtimes
                    .insert(key.trim().to_string(), version.to_string());
            }
        }
    }
    Ok(pin)
}

fn serialize_pin(pin: &ProjectPin) -> String {
    let mut text = String::from("[runtimes]\n");
    for (name, version) in &pin.runtimes {
        text.push_str(&format!("{name} = \"{version}\"\n"));
    }
    text
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::archive::sha256_hex;
    use crate::manifest::{ArchiveFormat, PackageSource};

    #[test]
    fn failed_extraction_and_commit_preserve_existing_installation_and_registry() {
        let root =
            std::env::temp_dir().join(format!("marshal-package-preserve-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let archive = root.join("package.zip");
        let good = build_zip(&[("node.exe", b"original")]);
        fs::write(&archive, &good).unwrap();
        let mut manifest = PackageManifest {
            name: "node".into(),
            version: "1".into(),
            platform: "windows".into(),
            arch: "x86_64".into(),
            source: PackageSource::Local(archive.clone()),
            sha256: sha256_hex(&good),
            format: ArchiveFormat::Zip,
            entrypoints: vec!["node.exe".into()],
        };
        let manager = PackageManager::new(root.clone());
        let installed = manager.install(&manifest).unwrap();
        let bad = build_zip(&[("node.exe", b"new"), ("../escape", b"bad")]);
        fs::write(&archive, &bad).unwrap();
        manifest.version = "2".into();
        manifest.sha256 = sha256_hex(&bad);
        assert!(manager.install(&manifest).is_err());
        assert_eq!(
            fs::read(installed.path.join("node.exe")).unwrap(),
            b"original"
        );
        assert_eq!(manager.list().unwrap().len(), 1);
        assert!(!root.join("bin/node/2").exists());
        assert_eq!(fs::read_dir(root.join("tmp")).unwrap().count(), 0);
        fs::write(&archive, &good).unwrap();
        manifest.sha256 = sha256_hex(&good);
        assert!(manager
            .install_with_hook(&manifest, &|stage| if stage == InstallStage::Committed {
                Err(MarshalError::Package(
                    "injected pre-registry commit failure".into(),
                ))
            } else {
                Ok(())
            })
            .is_err());
        assert_eq!(manager.list().unwrap().len(), 1);
        assert!(!root.join("bin/node/2").exists());
        fs::remove_dir_all(root).unwrap();
    }

    fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        zip::test_archive(entries)
    }

    #[test]
    fn zip_slip_entries_fail_and_leave_zero_files_outside_staging() {
        let root = std::env::temp_dir().join(format!("marshal-pkg-zipslip-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let staging_parent = root.join("tmp");
        fs::create_dir_all(&staging_parent).unwrap();
        let outside = root.join("escape.txt");

        for bad_name in ["../escape.txt", "/escape.txt", "C:\\escape.txt"] {
            let bytes = build_zip(&[(bad_name, b"evil")]);
            let archive_path = root.join("bad.zip");
            fs::write(&archive_path, &bytes).unwrap();
            let manifest = PackageManifest {
                name: "node".into(),
                version: "20.0.0".into(),
                platform: "windows".into(),
                arch: "x86_64".into(),
                source: PackageSource::Local(archive_path),
                sha256: sha256_hex(&bytes),
                format: ArchiveFormat::Zip,
                entrypoints: vec!["node.exe".into()],
            };
            let mgr = PackageManager::new(root.clone());
            let err = mgr.install(&manifest).unwrap_err();
            assert_eq!(err.code(), "E_ZIP_SLIP");
            assert!(!outside.exists(), "file escaped staging for {bad_name}");
        }
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn tampered_archive_fails_checksum_before_extraction() {
        let root = std::env::temp_dir().join(format!("marshal-pkg-sha-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let good_bytes = build_zip(&[("node.exe", b"good")]);
        let mut tampered = good_bytes.clone();
        tampered[0] ^= 0xff;
        let archive_path = root.join("tampered.zip");
        fs::write(&archive_path, &tampered).unwrap();

        let manifest = PackageManifest {
            name: "node".into(),
            version: "20.0.0".into(),
            platform: "windows".into(),
            arch: "x86_64".into(),
            source: PackageSource::Local(archive_path),
            sha256: sha256_hex(&good_bytes),
            format: ArchiveFormat::Zip,
            entrypoints: vec!["node.exe".into()],
        };
        let mgr = PackageManager::new(root.clone());
        let err = mgr.install(&manifest).unwrap_err();
        assert_eq!(err.code(), "E_CHECKSUM_MISMATCH");
        assert!(!root.join("tmp").exists(), "staging must not be created");
        assert!(
            !root.join("bin").exists(),
            "runtime store must not be created"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn simulated_mid_install_failure_rolls_back_cleanly() {
        let root =
            std::env::temp_dir().join(format!("marshal-pkg-rollback-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let bytes = build_zip(&[("node.exe", b"binary")]);
        let archive_path = root.join("node.zip");
        fs::write(&archive_path, &bytes).unwrap();
        let manifest = PackageManifest {
            name: "node".into(),
            version: "20.1.0".into(),
            platform: "windows".into(),
            arch: "x86_64".into(),
            source: PackageSource::Local(archive_path),
            sha256: sha256_hex(&bytes),
            format: ArchiveFormat::Zip,
            entrypoints: vec!["node.exe".into()],
        };
        let mgr = PackageManager::new(root.clone());
        let err = mgr
            .install_with_hook(&manifest, &|stage| {
                if stage == InstallStage::Validated {
                    Err(MarshalError::Package("simulated crash".into()))
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
        assert_eq!(err.code(), "E_PACKAGE");
        assert!(!root.join("bin").join("node").join("20.1.0").exists());
        let tmp_entries = fs::read_dir(root.join("tmp"))
            .map(|d| d.count())
            .unwrap_or(0);
        assert_eq!(tmp_entries, 0, "staging directory must be cleaned up");
        assert!(mgr.list().unwrap().is_empty());
        let _ = fs::remove_dir_all(root);
    }
}

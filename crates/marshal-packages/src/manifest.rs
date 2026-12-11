//! Declarative package manifests and typed source descriptors.

use std::fs;
use std::path::{Path, PathBuf};

use marshal_core::MarshalError;
use serde::{Deserialize, Serialize};

fn default_platform() -> String {
    "windows".to_string()
}

fn default_arch() -> String {
    "x86_64".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageSource {
    Local(PathBuf),
    FileUri(String),
    Http(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveFormat {
    Zip,
    TarGz,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageManifest {
    pub name: String,
    pub version: String,
    #[serde(default = "default_platform")]
    pub platform: String,
    #[serde(default = "default_arch")]
    pub arch: String,
    pub source: PackageSource,
    /// Lowercase or uppercase hex SHA-256 of the archive bytes.
    pub sha256: String,
    pub format: ArchiveFormat,
    #[serde(default)]
    pub entrypoints: Vec<String>,
}

impl PackageManifest {
    pub fn load(path: &Path) -> Result<Self, MarshalError> {
        let bytes = fs::read(path).map_err(|e| MarshalError::io(path.display().to_string(), e))?;
        let manifest: Self = serde_json::from_slice(&bytes)
            .map_err(|e| MarshalError::Package(format!("manifest '{}': {e}", path.display())))?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<(), MarshalError> {
        for value in [&self.name, &self.version, &self.arch, &self.platform] {
            crate::containment::component(value)?;
        }
        for path in &self.entrypoints {
            crate::containment::relative(path)?;
        }
        if self.sha256.len() != 64 || !self.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(MarshalError::InvalidInput(
                "sha256 must be 64 hex digits".into(),
            ));
        }
        Ok(())
    }
}

pub fn load_bytes(source: &PackageSource) -> Result<Vec<u8>, MarshalError> {
    match source {
        PackageSource::Local(path) => {
            let reader = fs::File::open(path)
                .map_err(|e| MarshalError::io(path.display().to_string(), e))?;
            read_archive(reader)
        }
        PackageSource::FileUri(uri) => {
            let trimmed = uri
                .strip_prefix("file://")
                .ok_or_else(|| MarshalError::InvalidInput(format!("bad file URI: {uri}")))?;
            let path = PathBuf::from(trimmed.trim_start_matches('/'));
            let reader = fs::File::open(&path)
                .map_err(|e| MarshalError::io(path.display().to_string(), e))?;
            read_archive(reader)
        }
        PackageSource::Http(url) => {
            if !url.starts_with("https://") && !url.starts_with("http://") {
                return Err(MarshalError::InvalidInput(format!(
                    "bad download URL: {url}"
                )));
            }
            let response = ureq::get(url)
                .call()
                .map_err(|e| MarshalError::Package(format!("download failed: {e}")))?;
            read_archive(response.into_reader())
        }
    }
}

fn read_archive(reader: impl std::io::Read) -> Result<Vec<u8>, MarshalError> {
    use std::io::Read;
    const MAX: u64 = 512 * 1024 * 1024;
    let mut bytes = Vec::new();
    reader
        .take(MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| MarshalError::Package(format!("read package archive failed: {e}")))?;
    if bytes.len() as u64 > MAX {
        return Err(MarshalError::Package(
            "compressed package exceeds 512 MiB limit; use a smaller verified runtime package"
                .into(),
        ));
    }
    Ok(bytes)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn every_manifest_destination_component_is_validated() {
        let base = PackageManifest {
            name: "node".into(),
            version: "22.1".into(),
            platform: "windows".into(),
            arch: "x86_64".into(),
            source: PackageSource::Local("unused.zip".into()),
            sha256: "a".repeat(64),
            format: ArchiveFormat::Zip,
            entrypoints: vec!["bin/node.exe".into()],
        };
        for value in [
            "../escape",
            "..\\escape",
            "C:\\absolute",
            "C:relative",
            "\\\\server\\share",
            "x:stream",
            ".",
            "..",
            "NUL",
            "v1.",
            "v1 ",
        ] {
            for field in 0..4 {
                let mut manifest = base.clone();
                match field {
                    0 => manifest.name = value.into(),
                    1 => manifest.version = value.into(),
                    2 => manifest.arch = value.into(),
                    _ => manifest.platform = value.into(),
                };
                assert!(manifest.validate().is_err(), "field={field} value={value}");
            }
        }
        let mut manifest = base;
        manifest.entrypoints = vec!["../outside.exe".into()];
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn manifest_round_trip() {
        let manifest = PackageManifest {
            name: "node".into(),
            version: "20.0.0".into(),
            platform: "windows".into(),
            arch: "x86_64".into(),
            source: PackageSource::Local(PathBuf::from("C:/fixture.zip")),
            sha256: "a".repeat(64),
            format: ArchiveFormat::Zip,
            entrypoints: vec!["node.exe".into()],
        };
        let json = serde_json::to_string(&manifest).unwrap();
        let parsed: PackageManifest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, manifest);
        assert!(parsed.validate().is_ok());
    }

    #[test]
    fn invalid_digest_is_rejected() {
        let manifest = PackageManifest {
            name: "x".into(),
            version: "1".into(),
            platform: "windows".into(),
            arch: "x86_64".into(),
            source: PackageSource::Local(PathBuf::from("x.zip")),
            sha256: "bad".into(),
            format: ArchiveFormat::Zip,
            entrypoints: Vec::new(),
        };
        assert!(manifest.validate().is_err());
    }
}

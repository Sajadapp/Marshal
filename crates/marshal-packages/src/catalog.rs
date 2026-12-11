//! Declarative stack catalog and streaming HTTP installer with pre-extraction SHA-256 verification.
#[cfg(test)]
use crate::zip_format as zip;

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use marshal_core::MarshalError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::archive::{extract, safe_target};
use crate::containment;
use crate::manifest::ArchiveFormat;

const EMBEDDED_CATALOG_TOML: &str = include_str!("../../../resources/manifests/catalog.toml");
const MAX_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024;

fn download_agent(url: &str) -> Result<ureq::Agent, MarshalError> {
    let mut builder = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(30))
        .timeout_read(Duration::from_secs(60))
        .timeout(Duration::from_secs(300));
    // Local fixtures never use an external proxy. Remote downloads honor only
    // this process's explicit proxy environment; Windows settings are untouched.
    let authority = url
        .split_once("://")
        .map(|(_, s)| s.split('/').next().unwrap_or(""))
        .unwrap_or("");
    let local = authority.starts_with("127.0.0.1:")
        || authority.starts_with("localhost:")
        || authority.starts_with("[::1]:");
    if !local {
        let names = if url.starts_with("https://") {
            ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
        } else {
            ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]
        };
        if let Some(value) = names
            .iter()
            .find_map(|name| std::env::var(name).ok().filter(|v| !v.trim().is_empty()))
        {
            let proxy = ureq::Proxy::new(value).map_err(|_| MarshalError::InvalidInput("invalid download proxy environment; correct HTTPS_PROXY/HTTP_PROXY or remove the override and retry".into()))?;
            builder = builder.proxy(proxy);
        }
    }
    Ok(builder.build())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChecksumStatus {
    Verified,
    PendingVerification,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEntry {
    pub id: String,
    pub display_name: String,
    pub version: String,
    pub target_subdir: String,
    pub download_url: String,
    pub sha256: String,
    pub checksum_status: ChecksumStatus,
    pub archive_format: String,
    pub entrypoint: String,
    #[serde(default)]
    pub optional: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackCatalog {
    pub entries: Vec<CatalogEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallProgress {
    pub id: String,
    pub bytes_downloaded: u64,
    pub total_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogInstallOutcome {
    pub id: String,
    pub version: String,
    pub installed_dir: PathBuf,
    pub entrypoint: PathBuf,
    pub bytes_downloaded: u64,
    pub sha256: String,
}

impl StackCatalog {
    pub fn embedded() -> Result<Self, MarshalError> {
        Self::from_toml(EMBEDDED_CATALOG_TOML)
    }

    pub fn load_for_root(root: &Path, override_path: Option<&Path>) -> Result<Self, MarshalError> {
        if let Some(path) = override_path {
            let text = fs::read_to_string(path)
                .map_err(|e| MarshalError::io(path.display().to_string(), e))?;
            return Self::from_toml(&text);
        }
        let local = root.join("config").join("catalog.toml");
        if local.is_file() {
            let text = fs::read_to_string(&local)
                .map_err(|e| MarshalError::io(local.display().to_string(), e))?;
            return Self::from_toml(&text);
        }
        Self::embedded()
    }

    pub fn get(&self, id: &str) -> Option<&CatalogEntry> {
        self.entries.iter().find(|e| e.id == id)
    }

    pub fn from_toml(text: &str) -> Result<Self, MarshalError> {
        let mut entries = Vec::new();
        let mut current: Option<PartialEntry> = None;

        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line == "[[entry]]" {
                if let Some(prev) = current.take() {
                    entries.push(prev.finish()?);
                }
                current = Some(PartialEntry::default());
                continue;
            }
            let Some(item) = current.as_mut() else {
                continue;
            };
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = unquote(v);
            match key {
                "id" => item.id = val,
                "display_name" => item.display_name = val,
                "version" => item.version = val,
                "target_subdir" => item.target_subdir = val,
                "download_url" => item.download_url = val,
                "sha256" => item.sha256 = val,
                "checksum_status" => item.checksum_status = val,
                "archive_format" => item.archive_format = val,
                "entrypoint" => item.entrypoint = val,
                "optional" => item.optional = val.eq_ignore_ascii_case("true"),
                _ => {}
            }
        }
        if let Some(last) = current.take() {
            entries.push(last.finish()?);
        }
        Ok(Self { entries })
    }
}

#[derive(Default)]
struct PartialEntry {
    id: String,
    display_name: String,
    version: String,
    target_subdir: String,
    download_url: String,
    sha256: String,
    checksum_status: String,
    archive_format: String,
    entrypoint: String,
    optional: bool,
}

impl PartialEntry {
    fn finish(self) -> Result<CatalogEntry, MarshalError> {
        if self.id.trim().is_empty() || self.target_subdir.trim().is_empty() {
            return Err(MarshalError::Package(
                "catalog entry missing required 'id' or 'target_subdir'".into(),
            ));
        }
        let checksum_status = match self.checksum_status.trim() {
            "verified" => ChecksumStatus::Verified,
            "pending_verification" | "" => ChecksumStatus::PendingVerification,
            other => {
                return Err(MarshalError::Package(format!(
                    "unknown checksum_status '{other}' for '{}'",
                    self.id
                )))
            }
        };
        Ok(CatalogEntry {
            id: self.id,
            display_name: self.display_name,
            version: self.version,
            target_subdir: self.target_subdir,
            download_url: self.download_url,
            sha256: self.sha256,
            checksum_status,
            archive_format: if self.archive_format.is_empty() {
                "zip".into()
            } else {
                self.archive_format
            },
            entrypoint: self.entrypoint,
            optional: self.optional,
        })
    }
}

fn unquote(raw: &str) -> String {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed)
        .replace("\\\"", "\"")
        .replace("\\\\", "\\")
}

pub fn install_catalog_entry(
    _root: &Path,
    bin_dir: &Path,
    entry: &CatalogEntry,
    on_progress: &mut dyn FnMut(InstallProgress),
) -> Result<CatalogInstallOutcome, MarshalError> {
    containment::component(&entry.id)?;
    containment::component(&entry.version)?;
    containment::relative(&entry.target_subdir)?;
    containment::relative(&entry.entrypoint)?;
    if entry.checksum_status != ChecksumStatus::Verified {
        return Err(MarshalError::UnverifiedCatalogEntry(entry.id.clone()));
    }
    if entry.sha256.len() != 64 || !entry.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(MarshalError::InvalidInput(format!(
            "catalog entry '{}' has invalid sha256 pin",
            entry.id
        )));
    }
    if !entry.download_url.starts_with("https://") && !entry.download_url.starts_with("http://") {
        return Err(MarshalError::InvalidInput(format!(
            "catalog entry '{}' has unsupported URL scheme",
            entry.id
        )));
    }
    let is_raw_exe = entry.archive_format.eq_ignore_ascii_case("exe");
    let format = if is_raw_exe {
        None
    } else {
        Some(match entry.archive_format.as_str() {
            "zip" => ArchiveFormat::Zip,
            "tar.gz" | "tgz" => ArchiveFormat::TarGz,
            other => {
                return Err(MarshalError::Package(format!(
                    "unsupported archive format '{other}'"
                )))
            }
        })
    };

    let dest = safe_target(bin_dir, &entry.target_subdir)?;
    let _lock = containment::InstallLock::acquire(bin_dir)?;
    let work = containment::unique_dir(&bin_dir.join(".marshal-staging"), "catalog")?;
    let dl_path = work.join("archive.download");
    let extract_dir = work.join("extract");

    let result = (|| -> Result<CatalogInstallOutcome, MarshalError> {
        let response = download_agent(&entry.download_url)?
            .get(&entry.download_url)
            .set("User-Agent", "Marshal/0.1.0")
            .set("Accept-Encoding", "identity")
            .set("Connection", "close")
            .call()
            .map_err(|e| MarshalError::Package(format!("download '{}': {e}", entry.id)))?;
        let total_bytes = response
            .header("Content-Length")
            .and_then(|v| v.parse::<u64>().ok());
        let mut reader = response.into_reader().take(MAX_DOWNLOAD_BYTES + 1);
        let mut file = File::create_new(&dl_path)
            .map_err(|e| MarshalError::io(dl_path.display().to_string(), e))?;

        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut bytes_downloaded = 0u64;
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| MarshalError::Package(format!("read '{}': {e}", entry.id)))?;
            if n == 0 {
                break;
            }
            bytes_downloaded += n as u64;
            if bytes_downloaded > MAX_DOWNLOAD_BYTES {
                return Err(MarshalError::Package(format!(
                    "download '{}' exceeded {MAX_DOWNLOAD_BYTES} byte limit",
                    entry.id
                )));
            }
            hasher.update(&buf[..n]);
            file.write_all(&buf[..n])
                .map_err(|e| MarshalError::io(dl_path.display().to_string(), e))?;
            on_progress(InstallProgress {
                id: entry.id.clone(),
                bytes_downloaded,
                total_bytes,
            });
        }
        drop(file);

        let actual_sha = hex::encode(hasher.finalize());
        if !actual_sha.eq_ignore_ascii_case(&entry.sha256) {
            return Err(MarshalError::ChecksumMismatch {
                resource: entry.id.clone(),
                expected: entry.sha256.clone(),
                actual: actual_sha,
            });
        }

        if is_raw_exe {
            let target_file = safe_target(&dest, &entry.entrypoint)?;
            if let Some(parent) = target_file.parent() {
                containment::create_dirs(parent)?;
            }
            publish_payload(&dl_path, &target_file, &work.join("original-file"))?;
            return Ok(CatalogInstallOutcome {
                id: entry.id.clone(),
                version: entry.version.clone(),
                entrypoint: target_file,
                installed_dir: dest,
                bytes_downloaded,
                sha256: actual_sha,
            });
        }

        let archive_bytes =
            fs::read(&dl_path).map_err(|e| MarshalError::io(dl_path.display().to_string(), e))?;
        containment::create_dirs(&extract_dir)?;
        if let Some(fmt) = format {
            extract(&archive_bytes, fmt, &extract_dir)?;
        }

        let payload_dir = locate_payload_root(&extract_dir, &entry.entrypoint)?;
        let entrypoint_rel = containment::relative(&entry.entrypoint)?;
        if !safe_target(&payload_dir, &entry.entrypoint)?.is_file() {
            return Err(MarshalError::Package(format!(
                "entrypoint '{}' missing after extracting '{}'",
                entry.entrypoint, entry.id
            )));
        }

        if let Some(parent) = dest.parent() {
            containment::create_dirs(parent)?;
        }
        publish_payload(&payload_dir, &dest, &work.join("original-directory"))?;

        Ok(CatalogInstallOutcome {
            id: entry.id.clone(),
            version: entry.version.clone(),
            entrypoint: dest.join(entrypoint_rel),
            installed_dir: dest,
            bytes_downloaded,
            sha256: actual_sha,
        })
    })();

    if !matches!(&result, Err(MarshalError::RecoveryRequired { .. })) {
        if let Err(error) = containment::remove_tree(&work) {
            return Err(MarshalError::RecoveryRequired{resource:work.display().to_string(),detail:format!("installation result={:?}; staging cleanup failed: {error}; inspect before retrying",result.as_ref().err())});
        }
    }
    result
}

fn publish_payload(source: &Path, dest: &Path, backup: &Path) -> Result<(), MarshalError> {
    containment::reject_redirects(dest)?;
    containment::reject_redirects(source)?;
    let existing = dest.exists();
    if existing {
        fs::rename(dest, backup).map_err(|e| MarshalError::io(dest.display().to_string(), e))?;
    }
    if let Err(error) = fs::rename(source, dest) {
        if existing {
            if let Err(rollback) = fs::rename(backup, dest) {
                return Err(MarshalError::RecoveryRequired{resource:backup.display().to_string(),detail:format!("publication failed: {error}; rollback failed: {rollback}; preserve original payload here")});
            }
        }
        return Err(MarshalError::io(dest.display().to_string(), error));
    }
    Ok(())
}

fn locate_payload_root(extract_dir: &Path, entrypoint: &str) -> Result<PathBuf, MarshalError> {
    if extract_dir.join(entrypoint).is_file() {
        return Ok(extract_dir.to_path_buf());
    }
    let mut subdirs: Vec<PathBuf> = fs::read_dir(extract_dir)
        .map_err(|e| MarshalError::io(extract_dir.display().to_string(), e))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    if subdirs.len() == 1 {
        let single = subdirs.remove(0);
        if single.join(entrypoint).is_file() {
            return Ok(single);
        }
    }
    Ok(extract_dir.to_path_buf())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::archive::sha256_hex;
    use std::net::TcpListener;
    use std::thread;

    fn make_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = std::io::Cursor::new(Vec::new());
        let mut writer = zip::ZipWriter::new(&mut cursor);
        for (name, bytes) in files {
            writer.write_file(name, |out| out.write_all(bytes)).unwrap();
        }
        writer.finish().unwrap();
        cursor.into_inner()
    }

    fn serve_once(payload: Vec<u8>) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req_buf = [0u8; 1024];
                let _ = stream.read(&mut req_buf);
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&payload);
                let _ = stream.flush();
            }
        });
        (format!("http://{addr}/pkg.zip"), handle)
    }

    #[test]
    fn embedded_catalog_has_direct_pinned_core_entries_and_blocks_pending_verification() {
        let catalog = StackCatalog::embedded().unwrap();
        for id in [
            "apache", "mysql", "mariadb", "mailpit", "nginx", "php", "nodejs", "python",
        ] {
            let entry = catalog.get(id).unwrap();
            assert_eq!(entry.checksum_status, ChecksumStatus::Verified);
            assert!(entry.download_url.starts_with("https://"));
            assert!(entry.download_url.ends_with(".zip"));
            assert_eq!(entry.sha256.len(), 64);
        }

        let tmp = std::env::temp_dir().join(format!("marshal-cat-pend-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let mut pending = catalog.get("apache").unwrap().clone();
        pending.checksum_status = ChecksumStatus::PendingVerification;
        let err = install_catalog_entry(&tmp, &tmp.join("bin"), &pending, &mut |_| {}).unwrap_err();
        assert_eq!(err.code(), "E_UNVERIFIED_CATALOG_ENTRY");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn loopback_http_install_verifies_sha256_and_rejects_tampering() {
        let tmp = std::env::temp_dir().join(format!("marshal-cat-http-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let zip_bytes = make_zip(&[("mailpit.exe", b"MZ-dummy")]);
        let good_sha = sha256_hex(&zip_bytes);
        let (good_url, h1) = serve_once(zip_bytes.clone());

        let entry = CatalogEntry {
            id: "mailpit".into(),
            display_name: "Mailpit".into(),
            version: "1.22.3".into(),
            target_subdir: "mailpit/mailpit-1.22.3".into(),
            download_url: good_url,
            sha256: good_sha,
            checksum_status: ChecksumStatus::Verified,
            archive_format: "zip".into(),
            entrypoint: "mailpit.exe".into(),
            optional: false,
        };

        let mut progress_calls = 0usize;
        let outcome = install_catalog_entry(&tmp, &tmp.join("bin"), &entry, &mut |p| {
            progress_calls += 1;
            assert_eq!(p.total_bytes, Some(zip_bytes.len() as u64));
        })
        .unwrap();
        h1.join().unwrap();
        assert!(progress_calls >= 1);
        assert!(outcome.entrypoint.is_file());

        // Tampered response must fail with E_CHECKSUM_MISMATCH and leave bin_dir untouched
        let (bad_url, h2) = serve_once(make_zip(&[("mailpit.exe", b"TAMPERED")]));
        let mut bad_entry = entry;
        bad_entry.target_subdir = "mailpit/mailpit-bad".into();
        bad_entry.download_url = bad_url;
        let err =
            install_catalog_entry(&tmp, &tmp.join("bin"), &bad_entry, &mut |_| {}).unwrap_err();
        h2.join().unwrap();
        assert_eq!(err.code(), "E_CHECKSUM_MISMATCH");
        assert!(!tmp.join("bin/mailpit/mailpit-bad").exists());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn single_binary_exe_install_verifies_sha256_and_places_cloudflared() {
        let tmp = std::env::temp_dir().join(format!("marshal-exe-cat-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let exe_bytes = b"MZ-cloudflared-mock-binary".to_vec();
        let good_sha = sha256_hex(&exe_bytes);
        let (good_url, h1) = serve_once(exe_bytes);

        let entry = CatalogEntry {
            id: "cloudflared".into(),
            display_name: "Cloudflare Tunnel".into(),
            version: "2026.12.0".into(),
            target_subdir: "cloudflared".into(),
            download_url: good_url,
            sha256: good_sha,
            checksum_status: ChecksumStatus::Verified,
            archive_format: "exe".into(),
            entrypoint: "cloudflared.exe".into(),
            optional: true,
        };

        let outcome = install_catalog_entry(&tmp, &tmp.join("bin"), &entry, &mut |_| {}).unwrap();
        h1.join().unwrap();
        let expected_path = tmp.join("bin").join("cloudflared").join("cloudflared.exe");
        assert_eq!(outcome.entrypoint, expected_path);
        assert_eq!(
            fs::read(&expected_path).unwrap(),
            b"MZ-cloudflared-mock-binary"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn embedded_catalog_pins_verified_cloudflared_sha256() {
        let cat = StackCatalog::embedded().unwrap();
        let cf = cat.get("cloudflared").unwrap();
        assert_eq!(cf.checksum_status, ChecksumStatus::Verified);
        assert_eq!(cf.archive_format, "exe");
        assert_eq!(cf.sha256.len(), 64);
        assert!(cf.sha256.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(cf
            .download_url
            .starts_with("https://github.com/cloudflare/cloudflared/releases/download/"));
    }
}

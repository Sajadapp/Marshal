//! Real WordPress downloader, Zip-Slip-safe extractor, and `wp-config.php` generator.
#[cfg(test)]
use crate::zip_format as zip;

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use marshal_core::MarshalError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::containment;

pub const WORDPRESS_LATEST_URL: &str = "https://wordpress.org/latest.zip";
const MAX_ZIP_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Clone, Copy)]
pub struct WordpressInstallRequest<'a> {
    pub root: &'a Path,
    pub project_name: &'a str,
    pub download_url: &'a str,
    pub db_name: &'a str,
    pub db_user: &'a str,
    pub db_password: &'a str,
    pub db_host: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WordpressInstallOutcome {
    pub project_dir: PathBuf,
    pub cache_zip: PathBuf,
    pub wp_config_written: bool,
    pub files_extracted: usize,
}

pub fn validate_wp_project_name(raw: &str) -> Result<String, MarshalError> {
    if raw.is_empty()
        || raw.len() > 63
        || raw.contains("..")
        || raw.contains('/')
        || raw.contains('\\')
        || !raw.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err(MarshalError::InvalidProjectName(format!(
            "invalid WordPress project name '{raw}'"
        )));
    }
    Ok(raw.to_ascii_lowercase())
}

pub fn render_wp_config(
    sample: &str,
    db_name: &str,
    db_user: &str,
    db_password: &str,
    db_host: &str,
) -> String {
    let esc = |s: &str| s.replace('\\', "\\\\").replace('\'', "\\'");
    sample
        .replace(
            "define( 'DB_NAME', 'database_name_here' );",
            &format!("define( 'DB_NAME', '{}' );", esc(db_name)),
        )
        .replace(
            "define( 'DB_USER', 'username_here' );",
            &format!("define( 'DB_USER', '{}' );", esc(db_user)),
        )
        .replace(
            "define( 'DB_PASSWORD', 'password_here' );",
            &format!("define( 'DB_PASSWORD', '{}' );", esc(db_password)),
        )
        .replace(
            "define( 'DB_HOST', 'localhost' );",
            &format!("define( 'DB_HOST', '{}' );", esc(db_host)),
        )
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    version: String,
    url: String,
    sha256: String,
    bytes: u64,
    source: String,
}
impl Release {
    fn validate(&self) -> Result<(), MarshalError> {
        let version_ok = !self.version.is_empty()
            && self.version.len() < 32
            && self.version.split('.').count() >= 2
            && self
                .version
                .split('.')
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
        if !version_ok
            || self.url != format!("https://wordpress.org/wordpress-{}.zip", self.version)
            || self.source != "https://wordpress.org/download/releases/"
            || self.bytes == 0
            || self.bytes > MAX_ZIP_BYTES
            || self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(MarshalError::Package(
                "invalid trusted WordPress release metadata; obtain a reviewed application catalog"
                    .into(),
            ));
        }
        Ok(())
    }
    fn verify(&self, bytes: &[u8]) -> Result<(), MarshalError> {
        if bytes.len() as u64 != self.bytes || hex::encode(Sha256::digest(bytes)) != self.sha256 {
            return Err(MarshalError::Package("WordPress archive size/SHA-256 mismatch; discard the cache and obtain the pinned release".into()));
        }
        Ok(())
    }
}

pub fn install_wordpress(
    req: &WordpressInstallRequest<'_>,
    on_progress: &mut dyn FnMut(u64, Option<u64>),
) -> Result<WordpressInstallOutcome, MarshalError> {
    // This compiled catalog is a reviewed trust anchor, never runtime/download metadata.
    let catalog: Vec<Release> = serde_json::from_str(include_str!("wordpress-releases.json"))
        .map_err(|_| {
            MarshalError::Package(
                "invalid built-in WordPress trust catalog; replace the application".into(),
            )
        })?;
    for release in &catalog {
        release.validate()?;
    }
    let release = catalog.iter().find(|release| req.download_url == WORDPRESS_LATEST_URL || release.url == req.download_url)
        .ok_or_else(|| MarshalError::Package("no reviewed WordPress version/SHA-256/size pin is available; latest.zip and unverified cache cannot be installed; obtain a build with authenticated release metadata".into()))?;
    let pinned_request = WordpressInstallRequest {
        download_url: &release.url,
        ..*req
    };
    install_release(&pinned_request, release, on_progress, &mut |url| {
        let response = ureq::AgentBuilder::new().redirects(0)
            .timeout(std::time::Duration::from_secs(120)).build().get(url).call()
            .map_err(|_| MarshalError::Package("WordPress HTTPS transfer failed; verify connectivity to the pinned official release".into()))?;
        if response.status() != 200 || response.get_url() != url {
            return Err(MarshalError::Package(
                "WordPress redirect/non-success response refused; obtain reviewed release metadata"
                    .into(),
            ));
        }
        Ok(response.into_reader())
    })
}

type ArchiveReader = Box<dyn Read + Send + Sync>;
type ArchiveFetcher<'a> = dyn FnMut(&str) -> Result<ArchiveReader, MarshalError> + 'a;

fn install_release(
    req: &WordpressInstallRequest<'_>,
    release: &Release,
    on_progress: &mut dyn FnMut(u64, Option<u64>),
    fetch: &mut ArchiveFetcher<'_>,
) -> Result<WordpressInstallOutcome, MarshalError> {
    release.validate()?;
    if req.download_url != release.url {
        return Err(MarshalError::Package(
            "WordPress URL differs from trusted version pin; no transfer or installation attempted"
                .into(),
        ));
    }
    let name = validate_wp_project_name(req.project_name)?;
    let www_dir = req.root.join("www");
    let dest = www_dir.join(&name);
    containment::component(&name)?;
    containment::reject_redirects(&dest)?;
    if dest.exists() {
        return Err(MarshalError::ProjectExists(dest.display().to_string()));
    }
    let tmp_dir = req.root.join("tmp");
    containment::create_dirs(&tmp_dir)?;
    let cache_zip = tmp_dir.join(format!(
        "wordpress-{}-{}.zip",
        release.version, release.sha256
    ));
    containment::reject_redirects(&cache_zip)?;
    let work = containment::unique_dir(&req.root.join("data/staging"), "wp")?;
    let verified = (|| {
        let mut bytes = Vec::new();
        match File::open(&cache_zip) {
            Ok(file) => {
                file.take(release.bytes + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|e| MarshalError::io(cache_zip.display().to_string(), e))?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fetch(&release.url)?.take(release.bytes + 1).read_to_end(&mut bytes)
                    .map_err(|_| MarshalError::Package("WordPress transfer interrupted; retry the pinned release; no install published".into()))?;
                release.verify(&bytes)?;
                let part = work.join("wordpress.part");
                let mut file = File::create_new(&part)
                    .map_err(|e| MarshalError::io(part.display().to_string(), e))?;
                file.write_all(&bytes)
                    .and_then(|_| file.sync_all())
                    .map_err(|e| MarshalError::io(part.display().to_string(), e))?;
                drop(file);
                fs::rename(&part, &cache_zip)
                    .map_err(|e| MarshalError::io(cache_zip.display().to_string(), e))?;
            }
            Err(error) => return Err(MarshalError::io(cache_zip.display().to_string(), error)),
        }
        release.verify(&bytes)?;
        on_progress(bytes.len() as u64, Some(release.bytes));
        Ok(bytes)
    })();
    let zip_bytes = match verified {
        Ok(bytes) => bytes,
        Err(error) => {
            containment::remove_tree(&work)?;
            return Err(error);
        }
    };
    let staging = work.join("extract");

    let extract_res = (|| -> Result<(usize, bool), MarshalError> {
        crate::archive::extract(&zip_bytes, crate::manifest::ArchiveFormat::Zip, &staging)?;
        let staging = if staging.join("wordpress").is_dir() {
            staging.join("wordpress")
        } else {
            staging.clone()
        };
        let version_path = staging.join("wp-includes/version.php");
        let version = fs::read_to_string(&version_path)
            .map_err(|e| MarshalError::io(version_path.display().to_string(), e))?;
        if !version
            .lines()
            .any(|line| line.trim() == format!("$wp_version = '{}';", release.version))
        {
            return Err(MarshalError::Package("WordPress extracted version differs from trusted metadata; no installation published".into()));
        }
        let files_extracted = count_files(&staging)?;
        let sample_path = staging.join("wp-config-sample.php");
        let wp_config_written = if sample_path.is_file() {
            let sample = fs::read_to_string(&sample_path)
                .map_err(|e| MarshalError::io(sample_path.display().to_string(), e))?;
            let rendered = render_wp_config(
                &sample,
                req.db_name,
                req.db_user,
                req.db_password,
                req.db_host,
            );
            let cfg_path = staging.join("wp-config.php");
            fs::write(&cfg_path, rendered.as_bytes())
                .map_err(|e| MarshalError::io(cfg_path.display().to_string(), e))?;
            true
        } else {
            false
        };

        containment::create_dirs(&www_dir)?;
        containment::reject_redirects(&dest)?;
        fs::rename(&staging, &dest).map_err(|e| MarshalError::io(dest.display().to_string(), e))?;
        Ok((files_extracted, wp_config_written))
    })();

    containment::remove_tree(&work)?;
    match extract_res {
        Ok((files_extracted, wp_config_written)) => Ok(WordpressInstallOutcome {
            project_dir: dest,
            cache_zip,
            wp_config_written,
            files_extracted,
        }),
        Err(err) => Err(err),
    }
}

fn count_files(root: &Path) -> Result<usize, MarshalError> {
    let mut count = 0;
    for entry in fs::read_dir(root).map_err(|e| MarshalError::io(root.display().to_string(), e))? {
        let path = entry
            .map_err(|e| MarshalError::io(root.display().to_string(), e))?
            .path();
        containment::reject_redirects(&path)?;
        count += if path.is_dir() {
            count_files(&path)?
        } else {
            1
        };
    }
    Ok(count)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::io::Cursor;
    fn archive(version: &str) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, content) in [
            ("wordpress/index.php", "<?php".to_string()),
            (
                "wordpress/wp-includes/version.php",
                format!("<?php\n$wp_version = '{version}';\n"),
            ),
            (
                "wordpress/wp-config-sample.php",
                "<?php\ndefine( 'DB_NAME', 'database_name_here' );".to_string(),
            ),
        ] {
            writer
                .write_file(name, |out| out.write_all(content.as_bytes()))
                .unwrap();
        }
        writer.finish().unwrap().into_inner()
    }
    fn release(bytes: &[u8]) -> Release {
        Release {
            version: "6.7.1".into(),
            url: "https://wordpress.org/wordpress-6.7.1.zip".into(),
            sha256: hex::encode(Sha256::digest(bytes)),
            bytes: bytes.len() as u64,
            source: "https://wordpress.org/download/releases/".into(),
        }
    }
    fn request<'a>(root: &'a Path, url: &'a str, name: &'a str) -> WordpressInstallRequest<'a> {
        WordpressInstallRequest {
            root,
            project_name: name,
            download_url: url,
            db_name: "demo",
            db_user: "root",
            db_password: "fixture-not-logged",
            db_host: "127.0.0.1",
        }
    }
    fn root() -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "marshal-wp-m02-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ))
    }
    #[test]
    fn verified_stream_cache_version_and_config_before_publication() {
        let root = root();
        let payload = archive("6.7.1");
        let pin = release(&payload);
        let out = install_release(
            &request(&root, &pin.url, "one"),
            &pin,
            &mut |_, _| {},
            &mut |_| Ok(Box::new(Cursor::new(payload.clone()))),
        )
        .unwrap();
        let overwrite = install_release(
            &request(&root, &pin.url, "one"),
            &pin,
            &mut |_, _| {},
            &mut |_| panic!("existing project must not fetch"),
        )
        .unwrap_err();
        assert_eq!(overwrite.code(), "E_PROJECT_EXISTS");
        assert!(out.wp_config_written);
        assert!(fs::read_to_string(out.project_dir.join("wp-config.php"))
            .unwrap()
            .contains("'demo'"));
        install_release(
            &request(&root, &pin.url, "two"),
            &pin,
            &mut |_, _| {},
            &mut |_| panic!("verified cache should be reused"),
        )
        .unwrap();
        fs::write(&out.cache_zip, b"poison").unwrap();
        assert!(install_release(
            &request(&root, &pin.url, "three"),
            &pin,
            &mut |_, _| {},
            &mut |_| panic!("poison cache must fail")
        )
        .is_err());
        assert!(!root.join("www/three").exists());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn invalid_metadata_downgrade_corruption_stale_and_interrupted_transfers_never_install() {
        for mode in 0..12 {
            let root = root();
            let good = archive("6.7.1");
            let mut pin = release(&good);
            let mut url = pin.url.clone();
            let mut payload = good.clone();
            match mode {
                0 => pin.sha256 = "0".repeat(64),
                1 => pin.bytes += 1,
                2 => pin.url = "http://wordpress.org/wordpress-6.7.1.zip".into(),
                3 => pin.source = "https://attacker.invalid/".into(),
                4 => url = "http://wordpress.org/wordpress-6.7.1.zip".into(),
                5 => {
                    payload = archive("6.6.0");
                    pin = release(&payload);
                }
                6 => payload.truncate(payload.len() / 2),
                7 => pin.version = "../6.7.1".into(),
                8 => payload[0] ^= 1,
                9 => {
                    payload = b"not a ZIP archive".to_vec();
                    pin = release(&payload);
                }
                10 => pin.sha256 = "short".into(),
                _ => pin.bytes = MAX_ZIP_BYTES + 1,
            }
            assert!(install_release(
                &request(&root, &url, "demo"),
                &pin,
                &mut |_, _| {},
                &mut |_| Ok(Box::new(Cursor::new(payload.clone())))
            )
            .is_err());
            assert!(!root.join("www/demo").exists());
            if root.exists() {
                fs::remove_dir_all(root).unwrap();
            }
        }
        assert!(serde_json::from_str::<Release>(r#"{"version":"6.7.1","extra":true}"#).is_err());
        let root = root();
        let error = install_wordpress(
            &request(
                &root,
                "https://wordpress.org/latest.zip?secret=not-for-logs",
                "demo",
            ),
            &mut |_, _| {},
        )
        .unwrap_err();
        assert!(!error.to_string().contains("not-for-logs"));
        assert!(!root.exists());
    }
    #[test]
    fn interrupted_reader_and_legacy_nonempty_cache_are_never_trusted() {
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "fixture disconnect",
                ))
            }
        }
        let root = root();
        fs::create_dir_all(root.join("tmp")).unwrap();
        fs::write(root.join("tmp/wordpress-latest.zip"), archive("0.0")).unwrap();
        let payload = archive("6.7.1");
        let pin = release(&payload);
        let error = install_release(
            &request(&root, &pin.url, "demo"),
            &pin,
            &mut |_, _| {},
            &mut |_| Ok(Box::new(Broken)),
        )
        .unwrap_err();
        assert!(error.to_string().contains("interrupted"));
        assert!(!root.join("www/demo").exists());
        assert_eq!(fs::read_dir(root.join("data/staging")).unwrap().count(), 0);
        fs::remove_dir_all(root).unwrap();
    }
}

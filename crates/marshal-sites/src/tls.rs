//! Local development Root CA (DPAPI-protected key) and per-domain TLS certificates.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use marshal_core::{DataProtector, MarshalError, TrustStore};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::{Duration as TimeDuration, OffsetDateTime};

use crate::domain::validate_domain;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaMetadata {
    pub subject: String,
    pub fingerprint_sha256: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub cert_path: PathBuf,
    pub protected_key_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeafCertMetadata {
    pub domain: String,
    pub fingerprint_sha256: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsStatusReport {
    pub ca: Option<CaMetadata>,
    pub ca_expired: bool,
    pub ca_trusted: Option<bool>,
    pub certificates: Vec<LeafCertStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeafCertStatus {
    pub domain: String,
    pub fingerprint_sha256: String,
    pub not_after_unix: i64,
    pub expired: bool,
    pub needs_renewal: bool,
    pub cert_path: PathBuf,
}

pub struct TlsManager {
    root: PathBuf,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn ca_params(not_before: OffsetDateTime, not_after: OffsetDateTime) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
        .distinguished_name
        .push(DnType::CommonName, "Marshal Local Development CA");
    params
        .distinguished_name
        .push(DnType::OrganizationName, "Marshal Local Dev");
    params.not_before = not_before;
    params.not_after = not_after;
    params
}

impl TlsManager {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn ca_dir(&self) -> PathBuf {
        self.root.join("data").join("ca")
    }

    pub fn certs_dir(&self) -> PathBuf {
        self.root.join("data").join("certs")
    }

    pub fn ca_cert_path(&self) -> PathBuf {
        self.ca_dir().join("ca.crt")
    }

    pub fn ca_key_path(&self) -> PathBuf {
        self.ca_dir().join("ca.key.dpapi")
    }

    pub fn ca_meta_path(&self) -> PathBuf {
        self.ca_dir().join("ca.json")
    }

    pub fn ca_der(&self) -> Result<Vec<u8>, MarshalError> {
        let cert_pem = fs::read_to_string(self.ca_cert_path()).map_err(|_| {
            MarshalError::CaNotInitialized("run `marshal tls init` to create local CA".into())
        })?;
        let (_, parsed) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes())
            .map_err(|e| MarshalError::Package(format!("invalid CA PEM: {e}")))?;
        Ok(parsed.contents)
    }

    pub fn init_ca(&self, protector: &dyn DataProtector) -> Result<CaMetadata, MarshalError> {
        if self.ca_meta_path().is_file()
            && self.ca_cert_path().is_file()
            && self.ca_key_path().is_file()
        {
            let bytes = fs::read(self.ca_meta_path())
                .map_err(|e| MarshalError::io(self.ca_meta_path().display().to_string(), e))?;
            let meta: CaMetadata = serde_json::from_slice(&bytes)
                .map_err(|e| MarshalError::Package(format!("corrupt ca.json: {e}")))?;
            if meta.not_after_unix > now_unix() {
                return Ok(meta);
            }
        }

        fs::create_dir_all(self.ca_dir())
            .map_err(|e| MarshalError::io(self.ca_dir().display().to_string(), e))?;

        let now = OffsetDateTime::now_utc();
        let not_after = now + TimeDuration::days(3650);
        let params = ca_params(now - TimeDuration::minutes(5), not_after);

        let ca_key = KeyPair::generate()
            .map_err(|e| MarshalError::Package(format!("generate CA key: {e}")))?;
        let ca_cert = params
            .self_signed(&ca_key)
            .map_err(|e| MarshalError::Package(format!("self-sign CA: {e}")))?;

        let cert_pem = ca_cert.pem();
        let key_pem = ca_key.serialize_pem();
        let protected_key = protector.protect(key_pem.as_bytes())?;
        let fingerprint = sha256_hex(ca_cert.der());

        atomic_write(&self.ca_cert_path(), cert_pem.as_bytes())?;
        atomic_write(&self.ca_key_path(), &protected_key)?;

        let meta = CaMetadata {
            subject: "CN=Marshal Local Development CA, O=Marshal Local Dev".to_string(),
            fingerprint_sha256: fingerprint,
            not_before_unix: now.unix_timestamp(),
            not_after_unix: not_after.unix_timestamp(),
            cert_path: self.ca_cert_path(),
            protected_key_path: self.ca_key_path(),
        };
        let meta_bytes = serde_json::to_vec_pretty(&meta)
            .map_err(|e| MarshalError::Package(format!("serialize ca.json: {e}")))?;
        atomic_write(&self.ca_meta_path(), &meta_bytes)?;
        Ok(meta)
    }

    pub fn issue_leaf(
        &self,
        protector: &dyn DataProtector,
        domain: &str,
    ) -> Result<LeafCertMetadata, MarshalError> {
        let domain = validate_domain(domain)?;
        let meta_bytes = fs::read(self.ca_meta_path()).map_err(|_| {
            MarshalError::CaNotInitialized("run `marshal tls init` before issuing certs".into())
        })?;
        let ca_meta: CaMetadata = serde_json::from_slice(&meta_bytes)
            .map_err(|e| MarshalError::Package(format!("corrupt ca.json: {e}")))?;
        if ca_meta.not_after_unix <= now_unix() {
            return Err(MarshalError::CertificateExpired(
                "local root CA has expired; re-run `marshal tls init`".into(),
            ));
        }

        let protected_key = fs::read(self.ca_key_path())
            .map_err(|e| MarshalError::io(self.ca_key_path().display().to_string(), e))?;
        let ca_key_bytes = protector.unprotect(&protected_key)?;
        let ca_key_pem = String::from_utf8(ca_key_bytes)
            .map_err(|e| MarshalError::Package(format!("decrypted CA key is not UTF-8: {e}")))?;

        let ca_key = KeyPair::from_pem(&ca_key_pem)
            .map_err(|e| MarshalError::Package(format!("parse CA key: {e}")))?;
        let ca_nb = OffsetDateTime::from_unix_timestamp(ca_meta.not_before_unix)
            .map_err(|e| MarshalError::Package(format!("invalid CA timestamp: {e}")))?;
        let ca_na = OffsetDateTime::from_unix_timestamp(ca_meta.not_after_unix)
            .map_err(|e| MarshalError::Package(format!("invalid CA timestamp: {e}")))?;
        let ca_cert = ca_params(ca_nb, ca_na)
            .self_signed(&ca_key)
            .map_err(|e| MarshalError::Package(format!("reconstruct CA issuer: {e}")))?;

        let now = OffsetDateTime::now_utc();
        let not_after = now + TimeDuration::days(397);
        let mut leaf_params = CertificateParams::new(vec![domain.clone()])
            .map_err(|e| MarshalError::Package(format!("leaf cert params: {e}")))?;
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, domain.clone());
        leaf_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf_params.not_before = now - TimeDuration::minutes(5);
        leaf_params.not_after = not_after;

        let leaf_key = KeyPair::generate()
            .map_err(|e| MarshalError::Package(format!("generate leaf key: {e}")))?;
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &ca_cert, &ca_key)
            .map_err(|e| MarshalError::Package(format!("sign leaf cert: {e}")))?;

        fs::create_dir_all(self.certs_dir())
            .map_err(|e| MarshalError::io(self.certs_dir().display().to_string(), e))?;
        let cert_path = self.certs_dir().join(format!("{domain}.crt"));
        let key_path = self.certs_dir().join(format!("{domain}.key"));
        let json_path = self.certs_dir().join(format!("{domain}.json"));

        atomic_write(&cert_path, leaf_cert.pem().as_bytes())?;
        atomic_write(&key_path, leaf_key.serialize_pem().as_bytes())?;

        let leaf_meta = LeafCertMetadata {
            domain,
            fingerprint_sha256: sha256_hex(leaf_cert.der()),
            not_before_unix: now.unix_timestamp(),
            not_after_unix: not_after.unix_timestamp(),
            cert_path,
            key_path,
        };
        let leaf_bytes = serde_json::to_vec_pretty(&leaf_meta)
            .map_err(|e| MarshalError::Package(format!("serialize leaf metadata: {e}")))?;
        atomic_write(&json_path, &leaf_bytes)?;
        Ok(leaf_meta)
    }

    pub fn status(
        &self,
        trust_store: Option<&dyn TrustStore>,
    ) -> Result<TlsStatusReport, MarshalError> {
        let now = now_unix();
        let ca = if self.ca_meta_path().is_file() {
            let bytes = fs::read(self.ca_meta_path())
                .map_err(|e| MarshalError::io(self.ca_meta_path().display().to_string(), e))?;
            Some(
                serde_json::from_slice::<CaMetadata>(&bytes)
                    .map_err(|e| MarshalError::Package(format!("corrupt ca.json: {e}")))?,
            )
        } else {
            None
        };
        let ca_expired = ca.as_ref().is_some_and(|c| c.not_after_unix <= now);
        let ca_trusted = match (&ca, trust_store) {
            (Some(c), Some(store)) => store.list().ok().map(|fps| {
                fps.iter()
                    .any(|f| f.eq_ignore_ascii_case(&c.fingerprint_sha256))
            }),
            _ => None,
        };

        let mut certificates = Vec::new();
        if self.certs_dir().is_dir() {
            let entries = fs::read_dir(self.certs_dir())
                .map_err(|e| MarshalError::io(self.certs_dir().display().to_string(), e))?;
            for entry in entries {
                let entry = entry
                    .map_err(|e| MarshalError::io(self.certs_dir().display().to_string(), e))?;
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("json") {
                    continue;
                }
                let bytes =
                    fs::read(&path).map_err(|e| MarshalError::io(path.display().to_string(), e))?;
                let meta: LeafCertMetadata = serde_json::from_slice(&bytes)
                    .map_err(|e| MarshalError::Package(format!("corrupt cert meta: {e}")))?;
                let expired = meta.not_after_unix <= now;
                let needs_renewal = meta.not_after_unix <= now + (30 * 86_400);
                certificates.push(LeafCertStatus {
                    domain: meta.domain,
                    fingerprint_sha256: meta.fingerprint_sha256,
                    not_after_unix: meta.not_after_unix,
                    expired,
                    needs_renewal,
                    cert_path: meta.cert_path,
                });
            }
        }
        certificates.sort_by(|a, b| a.domain.cmp(&b.domain));
        Ok(TlsStatusReport {
            ca,
            ca_expired,
            ca_trusted,
            certificates,
        })
    }
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), MarshalError> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes).map_err(|e| MarshalError::io(tmp.display().to_string(), e))?;
    fs::rename(&tmp, path).map_err(|e| MarshalError::io(path.display().to_string(), e))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use marshal_platform::WindowsDataProtector;
    use x509_parser::prelude::*;

    #[test]
    fn ca_key_is_dpapi_encrypted_and_leaf_has_valid_san_and_ca_signature() {
        let root = std::env::temp_dir().join(format!("marshal-tls-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let protector = WindowsDataProtector::new();
        let tls = TlsManager::new(root.clone());
        let ca_meta = tls.init_ca(&protector).unwrap();
        assert_eq!(tls.ca_cert_path(), root.join("data/ca/ca.crt"));
        assert_eq!(ca_meta.cert_path, tls.ca_cert_path());
        assert!(tls.ca_cert_path().is_file());
        assert!(!root.join("data/certs/marshal-root-ca.pem").exists());

        // Private key on disk MUST be DPAPI-encrypted, never plaintext PEM
        let on_disk_key = fs::read(&ca_meta.protected_key_path).unwrap();
        assert!(
            !String::from_utf8_lossy(&on_disk_key).contains("BEGIN PRIVATE KEY"),
            "CA private key must not be plaintext PEM on disk"
        );

        let leaf = tls.issue_leaf(&protector, "myapp.test").unwrap();
        let (_, ca_pem) = x509_parser::pem::parse_x509_pem(
            fs::read_to_string(&ca_meta.cert_path).unwrap().as_bytes(),
        )
        .unwrap();
        let (_, leaf_pem) = x509_parser::pem::parse_x509_pem(
            fs::read_to_string(&leaf.cert_path).unwrap().as_bytes(),
        )
        .unwrap();

        let (_, ca_x509) = X509Certificate::from_der(&ca_pem.contents).unwrap();
        let (_, leaf_x509) = X509Certificate::from_der(&leaf_pem.contents).unwrap();

        // Verify signature against CA public key
        leaf_x509
            .verify_signature(Some(ca_x509.public_key()))
            .expect("leaf cert must verify against local CA");

        // Verify SAN contains DNS:myapp.test
        let san = leaf_x509
            .subject_alternative_name()
            .unwrap()
            .expect("SAN extension present");
        assert!(san
            .value
            .general_names
            .iter()
            .any(|gn| matches!(gn, GeneralName::DNSName(d) if *d == "myapp.test")));

        let status = tls.status(None).unwrap();
        assert!(status.ca.is_some());
        assert!(!status.ca_expired);
        assert_eq!(status.certificates.len(), 1);

        let _ = fs::remove_dir_all(root);
    }
}

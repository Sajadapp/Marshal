//! Windows Root Certificate Store adapter for explicit CA trust management.

use std::path::Path;
use std::ptr::null;

use marshal_core::{MarshalError, TrustStore};
use sha2::{Digest, Sha256};
use windows_sys::Win32::Security::Cryptography::{
    CertCloseStore, CertEnumCertificatesInStore, CertOpenStore, CERT_CONTEXT,
    CERT_STORE_PROV_SYSTEM_W, CERT_STORE_READONLY_FLAG, CERT_SYSTEM_STORE_CURRENT_USER,
    CERT_SYSTEM_STORE_LOCAL_MACHINE, HCERTSTORE,
};

pub struct WindowsTrustStore;

impl Default for WindowsTrustStore {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsTrustStore {
    pub fn new() -> Self {
        Self
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

struct StoreGuard(HCERTSTORE);

impl Drop for StoreGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an open HCERTSTORE owned by this guard.
            unsafe { CertCloseStore(self.0, 0) };
        }
    }
}

fn open_root_store_scope(scope: u32, readonly: bool) -> Result<StoreGuard, MarshalError> {
    let name = wide("ROOT");
    let flags = scope
        | if readonly {
            CERT_STORE_READONLY_FLAG
        } else {
            0
        };
    // SAFETY: `CERT_STORE_PROV_SYSTEM_W` expects a null-terminated UTF-16 store name (`"ROOT"`).
    let handle =
        unsafe { CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, flags, name.as_ptr().cast()) };
    if handle.is_null() {
        return Err(MarshalError::Platform {
            operation: "CertOpenStore(ROOT)".into(),
            detail: std::io::Error::last_os_error().to_string(),
        });
    }
    Ok(StoreGuard(handle))
}

fn list_store_fingerprints(scope: u32) -> Result<Vec<String>, MarshalError> {
    let store = open_root_store_scope(scope, true)?;
    let mut results = Vec::new();
    let mut current: *const CERT_CONTEXT = null();
    loop {
        // SAFETY: `store.0` is open; `current` is either null or the previous context.
        current = unsafe { CertEnumCertificatesInStore(store.0, current) };
        if current.is_null() {
            break;
        }
        // SAFETY: `current` is a non-null `CERT_CONTEXT` returned by `CertEnumCertificatesInStore`.
        let ctx = unsafe { &*current };
        // SAFETY: `ctx.pbCertEncoded` is valid for `ctx.cbCertEncoded` bytes.
        let encoded =
            unsafe { std::slice::from_raw_parts(ctx.pbCertEncoded, ctx.cbCertEncoded as usize) };
        results.push(cert_sha256_fingerprint(encoded));
    }
    Ok(results)
}

pub(crate) fn pem_to_der(pem: &str) -> Option<Vec<u8>> {
    let mut b64 = String::new();
    let mut in_cert = false;
    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            in_cert = true;
            continue;
        }
        if trimmed == "-----END CERTIFICATE-----" {
            break;
        }
        if in_cert {
            b64.push_str(trimmed);
        }
    }
    if b64.is_empty() {
        return None;
    }
    decode_base64(b64.as_bytes())
}

fn decode_base64(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for &b in input {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            b' ' | b'\r' | b'\n' | b'\t' => continue,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

/// Read-only, non-admin check whether Marshal's Root CA PEM is installed in
/// Windows `LocalMachine\ROOT` or `CurrentUser\ROOT`.
pub fn is_root_ca_trusted(root_ca_pem_path: &Path) -> bool {
    let Ok(pem) = std::fs::read_to_string(root_ca_pem_path) else {
        return false;
    };
    let Some(der) = pem_to_der(&pem) else {
        return false;
    };
    let target = cert_sha256_fingerprint(&der);
    for scope in [
        CERT_SYSTEM_STORE_LOCAL_MACHINE,
        CERT_SYSTEM_STORE_CURRENT_USER,
    ] {
        if let Ok(list) = list_store_fingerprints(scope) {
            if list.iter().any(|fp| fp.eq_ignore_ascii_case(&target)) {
                return true;
            }
        }
    }
    false
}

fn cert_sha256_fingerprint(der: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(der);
    hex::encode(hasher.finalize())
}

impl TrustStore for WindowsTrustStore {
    fn install_ca(&self, _der: &[u8]) -> Result<String, MarshalError> {
        Err(MarshalError::PrivilegeBoundary("CA trust mutation requires an authenticated paired helper; this boundary is not deployed; no store changed".into()))
    }
    fn remove_ca(&self, _fingerprint: &str) -> Result<(), MarshalError> {
        Err(MarshalError::PrivilegeBoundary("CA untrust mutation requires an authenticated paired helper; this boundary is not deployed; no store changed".into()))
    }

    fn list(&self) -> Result<Vec<String>, MarshalError> {
        list_store_fingerprints(CERT_SYSTEM_STORE_LOCAL_MACHINE)
    }
}

/// Core-only broker adapter. Direct WindowsTrustStore mutations remain denied.
pub struct BrokerTrustStore {
    root: std::path::PathBuf,
}
impl BrokerTrustStore {
    pub fn new(root: std::path::PathBuf) -> Self {
        Self { root }
    }
}
impl TrustStore for BrokerTrustStore {
    fn authorize_mutation(&self) -> Result<(), MarshalError> {
        crate::require_unprivileged_process()?;
        let pairing = crate::helper_pairing::Pairing::current()?;
        let own = std::env::current_exe().map_err(|e| MarshalError::io("current executable", e))?;
        let _own = pairing.image(&own, false)?;
        let _helper = pairing.image(&pairing.directory.join("marshal-system.exe"), true)?;
        Ok(())
    }

    fn install_ca(&self, der: &[u8]) -> Result<String, MarshalError> {
        crate::require_unprivileged_process()?;
        let scope = std::fs::canonicalize(&self.root)
            .map_err(|e| MarshalError::io(self.root.display().to_string(), e))?;
        let fingerprint = cert_sha256_fingerprint(der);
        crate::run_system_operation(
            serde_json::json!({"action":"ca-trust","scope":scope.to_string_lossy(),"der_hex":hex::encode(der),"fingerprint":fingerprint}),
        )?;
        Ok(fingerprint)
    }
    fn remove_ca(&self, fingerprint: &str) -> Result<(), MarshalError> {
        crate::require_unprivileged_process()?;
        let scope = std::fs::canonicalize(&self.root)
            .map_err(|e| MarshalError::io(self.root.display().to_string(), e))?;
        let pem = String::from_utf8(crate::helper_pairing::bytes(
            &scope.join("data/ca/ca.crt"),
            128 * 1024,
        )?)
        .map_err(|_| crate::helper_pairing::denied("invalid CA PEM"))?;
        let der =
            pem_to_der(&pem).ok_or_else(|| crate::helper_pairing::denied("invalid CA PEM"))?;
        if cert_sha256_fingerprint(&der) != fingerprint {
            return Err(crate::helper_pairing::denied(
                "CA fingerprint changed before untrust consent",
            ));
        }
        crate::run_system_operation(
            serde_json::json!({"action":"ca-untrust","scope":scope.to_string_lossy(),"der_hex":hex::encode(der),"fingerprint":fingerprint}),
        )?;
        Ok(())
    }
    fn list(&self) -> Result<Vec<String>, MarshalError> {
        WindowsTrustStore::new().list()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn direct_trust_mutations_are_refused_without_opening_writable_store() {
        let store = WindowsTrustStore::new();
        assert_eq!(
            store.install_ca(&[1, 2, 3]).unwrap_err().code(),
            "E_PRIVILEGE_BOUNDARY"
        );
        assert_eq!(
            store.remove_ca("anything").unwrap_err().code(),
            "E_PRIVILEGE_BOUNDARY"
        );
    }
    #[test]
    fn is_root_ca_trusted_returns_false_for_missing_or_untrusted_pem() {
        let missing = std::env::temp_dir().join("marshal-nonexistent-ca.pem");
        assert!(!is_root_ca_trusted(&missing));

        let tmp = std::env::temp_dir().join(format!("marshal-dummy-ca-{}.pem", std::process::id()));
        std::fs::write(
            &tmp,
            "-----BEGIN CERTIFICATE-----\nAQIDBAUGBwg=\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert!(!is_root_ca_trusted(&tmp));
        let _ = std::fs::remove_file(&tmp);
    }
}

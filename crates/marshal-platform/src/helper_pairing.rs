//! Signed, compile-anchored pairing; filenames and caller claims are not trust anchors.
use crate::{
    pairing_policy as policy,
    pairing_review_io::{runtime_path, LockedFile},
    pairing_review_store::{ApprovalSource, ApprovalStore},
};
use marshal_core::MarshalError;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};
use windows_sys::Win32::Security::Cryptography::{
    BCryptCloseAlgorithmProvider, BCryptDestroyKey, BCryptImportKeyPair,
    BCryptOpenAlgorithmProvider, BCryptVerifySignature, BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE,
    BCRYPT_PAD_PKCS1, BCRYPT_PKCS1_PADDING_INFO, BCRYPT_RSAPUBLIC_BLOB, BCRYPT_RSA_ALGORITHM,
    BCRYPT_SHA256_ALGORITHM,
};

pub(crate) fn denied(detail: impl Into<String>) -> MarshalError {
    MarshalError::PrivilegeBoundary(detail.into())
}
pub(crate) fn bytes(path: &Path, limit: u64) -> Result<Vec<u8>, MarshalError> {
    let mut file = locked(path)?;
    file.read_bounded(limit)
}
pub(crate) fn locked(path: &Path) -> Result<LockedFile, MarshalError> {
    LockedFile::open_runtime(path)
}
pub(crate) fn file_hash(file: &mut File) -> Result<String, MarshalError> {
    let mut digest = Sha256::new();
    let mut buffer = [0u8; 65536];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buffer)
            .map_err(|e| MarshalError::io("locked executable", e))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > 128 * 1024 * 1024 {
            return Err(denied("paired executable exceeds 128 MiB limit"));
        }
        digest.update(&buffer[..n]);
    }
    Ok(hex::encode(digest.finalize()))
}
pub(crate) struct Algorithm(pub BCRYPT_ALG_HANDLE);
impl Drop for Algorithm {
    fn drop(&mut self) {
        // SAFETY: owned CNG algorithm handle closed once.
        unsafe { BCryptCloseAlgorithmProvider(self.0, 0) };
    }
}
pub(crate) struct Key(pub BCRYPT_KEY_HANDLE);
impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: owned CNG key handle destroyed once.
        unsafe { BCryptDestroyKey(self.0) };
    }
}
pub(crate) fn rsa() -> Result<Algorithm, MarshalError> {
    let mut algorithm = std::ptr::null_mut();
    // SAFETY: fixed supported algorithm and writable owned-handle output.
    let status = unsafe {
        BCryptOpenAlgorithmProvider(&mut algorithm, BCRYPT_RSA_ALGORITHM, std::ptr::null(), 0)
    };
    if status < 0 {
        return Err(denied(format!(
            "CNG RSA unavailable ({status:#x}); repair Windows cryptography"
        )));
    }
    Ok(Algorithm(algorithm))
}
pub(crate) fn verify_signature(
    public_key: &[u8],
    payload: &[u8],
    signature: &[u8],
) -> Result<(), MarshalError> {
    if public_key.len() < 24
        || public_key.len() > 4096
        || public_key.get(4..8) != Some(3072u32.to_le_bytes().as_slice())
        || signature.len() != 384
    {
        return Err(denied(
            "pairing key/signature must be RSA-3072; no elevation attempted",
        ));
    }
    let algorithm = rsa()?;
    let mut key = std::ptr::null_mut();
    // SAFETY: bounded public blob, live algorithm, writable owned-key output.
    let imported = unsafe {
        BCryptImportKeyPair(
            algorithm.0,
            std::ptr::null_mut(),
            BCRYPT_RSAPUBLIC_BLOB,
            &mut key,
            public_key.as_ptr(),
            public_key.len() as u32,
            0,
        )
    };
    if imported < 0 {
        return Err(denied(
            "invalid compiled pairing public key; obtain a correctly provisioned build",
        ));
    }
    let key = Key(key);
    let digest = Sha256::digest(payload);
    let padding = BCRYPT_PKCS1_PADDING_INFO {
        pszAlgId: BCRYPT_SHA256_ALGORITHM,
    };
    // SAFETY: live imported key, fixed padding and valid bounded digest/signature slices.
    let verified = unsafe {
        BCryptVerifySignature(
            key.0,
            (&padding as *const BCRYPT_PKCS1_PADDING_INFO).cast(),
            digest.as_ptr(),
            32,
            signature.as_ptr(),
            signature.len() as u32,
            BCRYPT_PAD_PKCS1,
        )
    };
    if verified < 0 {
        return Err(denied("pairing manifest signature is invalid; replace the entire build with a verified matched set"));
    }
    Ok(())
}
pub(crate) fn exact_keys(value: &Value, keys: &[&str]) -> Result<(), MarshalError> {
    let object = value
        .as_object()
        .ok_or_else(|| denied("expected a protocol object"))?;
    if object.len() != keys.len() || keys.iter().any(|key| !object.contains_key(*key)) {
        return Err(denied("unknown or missing protocol/manifest fields"));
    }
    Ok(())
}
pub(crate) fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str, MarshalError> {
    value[key]
        .as_str()
        .ok_or_else(|| denied(format!("invalid {key} in privileged protocol")))
}
pub(crate) fn hash_text(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(crate) fn digest(value: &Value) -> Result<String, MarshalError> {
    serde_json::to_vec(value)
        .map(|v| hex::encode(Sha256::digest(v)))
        .map_err(|_| denied("cannot encode privileged operation"))
}

pub(crate) struct Pairing {
    pub directory: PathBuf,
    payload: Value,
    activation: ApprovalStore,
    _manifest: LockedFile,
    _images: Vec<LockedFile>,
}
impl Pairing {
    pub fn current() -> Result<Self, MarshalError> {
        let (key, release) = crate::pairing_anchor::compiled()?;
        let own = runtime_path(
            &std::env::current_exe().map_err(|e| MarshalError::io("current executable", e))?,
        )?;
        let directory = own
            .parent()
            .ok_or_else(|| denied("executable has no parent"))?
            .to_path_buf();
        let activation = ApprovalStore::runtime()?;
        let mut manifest = LockedFile::protected_runtime(&directory.join("marshal-pairing.json"))?;
        let raw = manifest.read_bounded(16384)?;
        let at = policy::now()?;
        let payload =
            policy::manifest(&raw, &crate::pairing_anchor::public_blob(key)?, release, at)?;
        policy::active(
            activation.snapshot(),
            &payload,
            &policy::sha(&raw),
            &directory,
            at,
        )?;
        let mut images = Vec::new();
        for (name, field) in policy::ROLES {
            let mut held = LockedFile::protected_runtime(&directory.join(name))?;
            let bytes = held.read_bounded(128 * 1024 * 1024)?;
            check_image(&bytes, text(&payload, field)?, key, release)?;
            images.push(held);
        }
        let pair = Self {
            directory,
            payload,
            activation,
            _manifest: manifest,
            _images: images,
        };
        pair.revalidate()?;
        Ok(pair)
    }
    pub fn revalidate(&self) -> Result<(), MarshalError> {
        self.activation.unchanged()?;
        policy::window(&self.payload, policy::now()?)
    }
    pub fn image(&self, path: &Path, helper: bool) -> Result<LockedFile, MarshalError> {
        checked_role(&self.directory, &self.payload, path, helper)
    }
}
pub(crate) fn check_image(
    bytes: &[u8],
    hash: &str,
    key: &str,
    release: &str,
) -> Result<(), MarshalError> {
    if bytes.is_empty()
        || bytes.len() > 128 * 1024 * 1024
        || policy::sha(bytes) != hash
        || crate::pairing_review::embedded(bytes)? != (key, release)
    {
        return Err(denied("paired image digest or embedded release/key mismatch; restore all three approved images"));
    }
    Ok(())
}
pub(crate) fn checked_role(
    root: &Path,
    payload: &Value,
    path: &Path,
    helper: bool,
) -> Result<LockedFile, MarshalError> {
    let mut file = locked(path)?;
    let directory = runtime_path(&root.join("marshal.exe"))?;
    let directory = directory
        .parent()
        .ok_or_else(|| denied("paired directory is missing"))?;
    if file
        .path
        .parent()
        .and_then(Path::to_str)
        .zip(directory.to_str())
        .is_none_or(|(parent, directory)| !parent.eq_ignore_ascii_case(directory))
    {
        return Err(denied("paired image is outside the signed build directory"));
    }
    let hash = file_hash(&mut file.file)?;
    let matches = policy::ROLES.iter().any(|(name, field)| {
        (*field == "helper_sha256") == helper
            && file
                .path
                .file_name()
                .and_then(|v| v.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(name))
            && payload[*field] == hash
    });
    if !matches {
        return Err(denied(
            "executable bytes do not match the signed pairing role; no operation authorized",
        ));
    }
    Ok(file)
}

#[cfg(test)]
mod public_contract_tests {
    #[test]
    fn runtime_image_holds_ancestry_and_matches_the_selected_role() {
        let root =
            std::env::temp_dir().join(format!("marshal-pairing-runtime-{}", std::process::id()));
        assert!(std::fs::create_dir(&root).is_ok());
        let path = root.join("marshal-system.exe");
        let bytes = b"public runtime file-handle fixture";
        assert!(std::fs::write(&path, bytes).is_ok());
        use sha2::{Digest, Sha256};
        let payload = serde_json::json!({"helper_sha256":hex::encode(Sha256::digest(bytes)),"cli_sha256":"0".repeat(64),"desktop_sha256":"1".repeat(64)});
        let held = super::checked_role(&root, &payload, &path, true);
        assert!(held.is_ok());
        assert!(super::checked_role(&root, &payload, &path, false).is_err());
        assert!(std::fs::write(&path, b"changed").is_err());
        assert!(std::fs::rename(&root, root.with_extension("moved")).is_err());
        drop(held);
        assert!(std::fs::write(&path, b"changed").is_ok());
        assert!(super::checked_role(&root, &payload, &path, true).is_err());
        // Retain disposable fixture evidence beneath the validation runner's TEMP.
    }

    #[test]
    fn core_hashes_cannot_be_swapped_between_named_images() {
        let root = std::env::temp_dir().join(format!("marshal-role-{}", std::process::id()));
        assert!(std::fs::create_dir(&root).is_ok());
        let cli = root.join("marshal.exe");
        let desktop = root.join("marshal-desktop.exe");
        let payload = serde_json::json!({"cli_sha256":super::policy::sha(b"cli"),"desktop_sha256":super::policy::sha(b"desktop")});
        for (path, bytes) in [(&cli, b"cli".as_slice()), (&desktop, b"desktop".as_slice())] {
            assert!(std::fs::write(path, bytes).is_ok());
            assert!(super::checked_role(&root, &payload, path, false).is_ok());
        }
        assert!(std::fs::write(&cli, b"desktop").is_ok());
        assert!(super::checked_role(&root, &payload, &cli, false).is_err());
    }
}

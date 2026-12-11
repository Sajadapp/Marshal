//! Signed, compile-anchored pairing; filenames and caller claims are not trust anchors.
use marshal_core::MarshalError;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::Read,
    os::windows::fs::OpenOptionsExt,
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
    let mut data = Vec::new();
    file.by_ref()
        .take(limit + 1)
        .read_to_end(&mut data)
        .map_err(|e| MarshalError::io(path.display().to_string(), e))?;
    if data.len() as u64 > limit {
        return Err(denied(
            "pairing/operation input exceeds limit; select an intact paired build",
        ));
    }
    Ok(data)
}
pub(crate) fn locked(path: &Path) -> Result<File, MarshalError> {
    crate::path::reject_redirected_ancestors(path)?;
    OpenOptions::new()
        .read(true)
        .share_mode(1)
        .custom_flags(0x0020_0000)
        .open(path)
        .map_err(|e| MarshalError::io(path.display().to_string(), e))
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
    pub payload: Value,
    _manifest: Option<File>,
}
impl Pairing {
    pub fn current() -> Result<Self, MarshalError> {
        let key=option_env!("MARSHAL_PAIRING_PUBLIC_KEY").ok_or_else(||denied("build has no compiled pairing trust key; obtain an owner-provisioned paired build; runtime keys are not accepted"))?;
        let release = option_env!("MARSHAL_PAIRING_RELEASE").ok_or_else(|| {
            denied("build has no pairing release identifier; obtain a correctly provisioned build")
        })?;
        let own = std::env::current_exe().map_err(|e| MarshalError::io("current executable", e))?;
        let directory = own
            .parent()
            .ok_or_else(|| denied("executable has no parent"))?
            .to_path_buf();
        let manifest_path = directory.join("marshal-pairing.json");
        let manifest = locked(&manifest_path)?;
        let data = bytes(&manifest_path, 64 * 1024)?;
        let value: Value =
            serde_json::from_slice(&data).map_err(|_| denied("invalid pairing manifest JSON"))?;
        let key = hex::decode(key).map_err(|_| denied("compiled pairing key is not valid hex"))?;
        let mut pairing = Self::verify(directory, &value, &key, release)?;
        pairing._manifest = Some(manifest);
        Ok(pairing)
    }
    pub fn verify(
        directory: PathBuf,
        value: &Value,
        key: &[u8],
        release: &str,
    ) -> Result<Self, MarshalError> {
        exact_keys(value, &["payload", "signature"])?;
        let payload = &value["payload"];
        exact_keys(
            payload,
            &[
                "protocol",
                "release",
                "helper_sha256",
                "cli_sha256",
                "desktop_sha256",
            ],
        )?;
        if payload["protocol"] != 1 || text(payload, "release")? != release || release.is_empty() {
            return Err(denied("pairing protocol/release mismatch; update all three binaries and signed manifest together"));
        }
        for field in ["helper_sha256", "cli_sha256", "desktop_sha256"] {
            if !hash_text(text(payload, field)?) {
                return Err(denied("invalid image hash in pairing manifest"));
            }
        }
        let signature = hex::decode(text(value, "signature")?)
            .map_err(|_| denied("invalid pairing signature encoding"))?;
        let encoded =
            serde_json::to_vec(payload).map_err(|_| denied("cannot encode pairing payload"))?;
        verify_signature(key, &encoded, &signature)?;
        Ok(Self {
            directory,
            payload: payload.clone(),
            _manifest: None,
        })
    }
    pub fn image(&self, path: &Path, helper: bool) -> Result<File, MarshalError> {
        let mut file = locked(path)?;
        let path = std::fs::canonicalize(path)
            .map_err(|e| MarshalError::io(path.display().to_string(), e))?;
        let dir = std::fs::canonicalize(&self.directory)
            .map_err(|e| MarshalError::io(self.directory.display().to_string(), e))?;
        if path.parent() != Some(dir.as_path()) {
            return Err(denied("paired image is outside the signed build directory"));
        }
        let hash = file_hash(&mut file)?;
        let matches = if helper {
            self.payload["helper_sha256"] == hash
        } else {
            self.payload["cli_sha256"] == hash || self.payload["desktop_sha256"] == hash
        };
        if !matches {
            return Err(denied(
                "executable bytes do not match the signed pairing role; no operation authorized",
            ));
        }
        Ok(file)
    }
}

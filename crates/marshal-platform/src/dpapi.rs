//! Windows DPAPI wrapper for user-scoped secret protection at rest.

use std::ptr::{null, null_mut};

use marshal_core::{DataProtector, MarshalError};
use windows_sys::Win32::Foundation::{LocalFree, FALSE};
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};

pub struct WindowsDataProtector;

impl Default for WindowsDataProtector {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsDataProtector {
    pub fn new() -> Self {
        Self
    }
}

impl DataProtector for WindowsDataProtector {
    fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, MarshalError> {
        let input = CRYPT_INTEGER_BLOB {
            cbData: plaintext.len() as u32,
            pbData: plaintext.as_ptr() as *mut u8,
        };
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };
        // SAFETY: `input` points to valid `plaintext` slice for the call; `output`
        // receives a LocalAlloc buffer freed below via `LocalFree`.
        let ok = unsafe {
            CryptProtectData(
                &input,
                null(),
                null(),
                null_mut(),
                null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == FALSE || output.pbData.is_null() {
            return Err(MarshalError::Platform {
                operation: "CryptProtectData".into(),
                detail: std::io::Error::last_os_error().to_string(),
            });
        }
        // SAFETY: `output.pbData` is valid for `output.cbData` bytes as returned by DPAPI.
        let bytes =
            unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
        // SAFETY: `output.pbData` was allocated by `CryptProtectData` and must be freed with `LocalFree`.
        unsafe { LocalFree(output.pbData.cast()) };
        Ok(bytes)
    }

    fn unprotect(&self, ciphertext: &[u8]) -> Result<Vec<u8>, MarshalError> {
        let input = CRYPT_INTEGER_BLOB {
            cbData: ciphertext.len() as u32,
            pbData: ciphertext.as_ptr() as *mut u8,
        };
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };
        // SAFETY: `input` points to valid `ciphertext` slice; `output` receives
        // a LocalAlloc buffer freed below via `LocalFree`.
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null_mut(),
                null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == FALSE || output.pbData.is_null() {
            return Err(MarshalError::Platform {
                operation: "CryptUnprotectData".into(),
                detail: std::io::Error::last_os_error().to_string(),
            });
        }
        // SAFETY: `output.pbData` is valid for `output.cbData` bytes as returned by DPAPI.
        let bytes =
            unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
        // SAFETY: `output.pbData` was allocated by `CryptUnprotectData` and must be freed with `LocalFree`.
        unsafe { LocalFree(output.pbData.cast()) };
        Ok(bytes)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_round_trip_encrypts_and_decrypts() {
        let protector = WindowsDataProtector::new();
        let secret = b"-----BEGIN PRIVATE KEY-----\nmarshal-test-key\n-----END PRIVATE KEY-----";
        let protected = protector.protect(secret).unwrap();
        assert_ne!(protected.as_slice(), secret);
        assert!(
            !protected
                .windows(b"marshal-test-key".len())
                .any(|w| w == b"marshal-test-key"),
            "plaintext leaked into DPAPI ciphertext"
        );
        let recovered = protector.unprotect(&protected).unwrap();
        assert_eq!(recovered.as_slice(), secret);
    }
}

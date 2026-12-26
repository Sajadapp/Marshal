//! Binary identity is meaningful only in a directory the ordinary caller cannot replace.
use crate::{helper_pairing::denied, ipc_io::Handle};
use marshal_core::MarshalError;
use std::{os::windows::io::AsRawHandle, path::Path};
use windows_sys::Win32::{
    Foundation::{LocalFree, HANDLE},
    Security::{
        AccessCheck,
        Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
        DuplicateToken, SecurityImpersonation, DACL_SECURITY_INFORMATION, GENERIC_MAPPING,
        GROUP_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PRIVILEGE_SET, TOKEN_DUPLICATE,
        TOKEN_QUERY,
    },
    System::Threading::OpenProcessToken,
};

pub(crate) fn require_protected_build(core: HANDLE, image: &Path) -> Result<(), MarshalError> {
    let mut raw = std::ptr::null_mut();
    // SAFETY: live actual-core process handle; writable owned token output.
    if unsafe { OpenProcessToken(core, TOKEN_QUERY | TOKEN_DUPLICATE, &mut raw) } == 0 {
        return Err(denied(
            "cannot query/duplicate actual core token for build ACL checks",
        ));
    }
    let primary = Handle(raw);
    let mut raw = std::ptr::null_mut();
    // SAFETY: live token; query impersonation duplicate used only for AccessCheck.
    if unsafe { DuplicateToken(primary.0, SecurityImpersonation, &mut raw) } == 0 {
        return Err(denied(
            "cannot evaluate build ACL against actual core token",
        ));
    }
    let token = Handle(raw);
    let held = crate::pairing_review_io::LockedFile::open_runtime(image)?;
    for (index, file) in held.handles().rev().enumerate() {
        let mut descriptor = std::ptr::null_mut();
        // SAFETY: live held file handle and writable LocalAlloc descriptor output.
        let status = unsafe {
            GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut descriptor,
            )
        };
        if status != 0 || descriptor.is_null() {
            return Err(denied(format!(
                "cannot inspect paired build ACL ({status}); no operation authorized"
            )));
        }
        let mapping = GENERIC_MAPPING {
            GenericRead: 0x120089,
            GenericWrite: 0x120116,
            GenericExecute: 0x1200a0,
            GenericAll: 0x1f01ff,
        };
        let mut privileges = vec![0usize; 512];
        let mut length = (privileges.len() * std::mem::size_of::<usize>()) as u32;
        let mut granted = 0;
        let mut allowed = 0;
        // SAFETY: live descriptor/query token; aligned ample privilege buffer; fixed file mapping.
        let checked = unsafe {
            AccessCheck(
                descriptor,
                token.0,
                0x0200_0000,
                &mapping,
                privileges.as_mut_ptr().cast::<PRIVILEGE_SET>(),
                &mut length,
                &mut granted,
                &mut allowed,
            )
        };
        // SAFETY: descriptor allocated by GetSecurityInfo and freed once.
        unsafe { LocalFree(descriptor) };
        if checked == 0 || allowed == 0 {
            return Err(denied(
                "paired build ACL check failed; no elevation authorized",
            ));
        }
        // File/immediate directory: forbid writes/append, replacement/deletion and ACL takeover.
        // Higher ancestors: forbid replacement of an existing child or ACL takeover.
        let forbidden = if index <= 1 {
            0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000
        } else {
            0x40 | 0x10000 | 0x40000 | 0x80000
        };
        if granted & forbidden != 0 {
            return Err(denied(format!("paired executable/directory ancestry is mutable by the ordinary core token for '{}'; owner must provision an administrator-protected matched build; do not elevate this portable writable copy",image.display())));
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    #[test]
    fn native_acl_allows_readonly_os_binary_ancestry() {
        let path = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32/kernel32.dll");
        // SAFETY: query-only current-process pseudo handle.
        let process = unsafe { windows_sys::Win32::System::Threading::GetCurrentProcess() };
        super::require_protected_build(process, &path).unwrap();
    }
    #[test]
    fn native_actual_token_rejects_user_writable_build_without_acl_changes() {
        let root = std::env::temp_dir().join(format!("marshal-f08-acl-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("core.exe");
        std::fs::write(&path, b"fixture").unwrap();
        // SAFETY: current process pseudo handle, used only for token queries.
        let process = unsafe { windows_sys::Win32::System::Threading::GetCurrentProcess() };
        let error = super::require_protected_build(process, &path).unwrap_err();
        assert_eq!(error.code(), "E_PRIVILEGE_BOUNDARY");
        let expected = format!("paired executable/directory ancestry is mutable by the ordinary core token for '{}'; owner must provision an administrator-protected matched build; do not elevate this portable writable copy", path.display());
        assert!(
            matches!(&error, marshal_core::MarshalError::PrivilegeBoundary(reason) if reason == &expected),
            "permission branch not reached: {error}"
        );
        println!("verified successful ACL query followed by writable-build rejection: {error}");
        std::fs::remove_dir_all(root).unwrap();
    }
}

//! Process-token enforcement; no user supplied integrity claims are accepted.
use marshal_core::MarshalError;
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub fn require_unprivileged_process() -> Result<(), MarshalError> {
    crate::ipc_identity::require_ordinary_current()?;
    let mut token = std::ptr::null_mut();
    // SAFETY: pseudo process handle is valid; token is a writable owned-handle output.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: query-only token access and writable handle output.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(MarshalError::PrivilegeBoundary(
            "cannot query process token; refusing managed spawn; run Marshal as an ordinary user"
                .into(),
        ));
    }
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut len = 0;
    // SAFETY: token is live; output has exactly the stated TOKEN_ELEVATION size.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
    };
    // SAFETY: token is owned here and closed once after the query.
    unsafe { CloseHandle(token) };
    if ok == 0 || len as usize != std::mem::size_of::<TOKEN_ELEVATION>() {
        return Err(MarshalError::PrivilegeBoundary("process integrity query failed; refusing spawn; restart Marshal without administrator privileges".into()));
    }
    authorize_elevation(elevation.TokenIsElevated != 0)
}
fn authorize_elevation(elevated: bool) -> Result<(), MarshalError> {
    if elevated {
        return Err(MarshalError::PrivilegeBoundary("elevated core cannot create managed services; restart Marshal without Run as administrator".into()));
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    #[test]
    fn elevated_refused_normal_allowed() {
        assert!(super::authorize_elevation(true).is_err());
        assert!(super::authorize_elevation(false).is_ok());
    }
    #[test]
    fn actual_process_token_query_has_structured_result() {
        if let Err(error) = super::require_unprivileged_process() {
            assert_eq!(error.code(), "E_PRIVILEGE_BOUNDARY");
        }
    }
}

//! OS-token authorization supplements the root-scoped IPC bearer token.
use marshal_core::MarshalError;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
};

struct Token(HANDLE);
impl Drop for Token {
    fn drop(&mut self) {
        // SAFETY: owned token handle closed exactly once.
        unsafe { CloseHandle(self.0) };
    }
}
fn denied(detail: &str) -> MarshalError {
    MarshalError::PrivilegeBoundary(format!("IPC peer authorization failed: {detail}; use the same ordinary-user logon; no command authorized"))
}
fn info(
    token: HANDLE,
    class: windows_sys::Win32::Security::TOKEN_INFORMATION_CLASS,
) -> Result<Vec<usize>, MarshalError> {
    let mut len = 0;
    // SAFETY: documented required-length query on a live query token.
    unsafe { GetTokenInformation(token, class, std::ptr::null_mut(), 0, &mut len) };
    if len == 0 || len > 1024 * 1024 {
        return Err(denied("token information size unavailable"));
    }
    let mut data = vec![0usize; (len as usize).div_ceil(std::mem::size_of::<usize>())];
    // SAFETY: aligned buffer is at least len bytes; query token remains live.
    if unsafe { GetTokenInformation(token, class, data.as_mut_ptr().cast(), len, &mut len) } == 0 {
        return Err(denied("cannot read peer token"));
    }
    Ok(data)
}
#[derive(Debug, PartialEq)]
pub(crate) struct Identity {
    sid: Vec<u8>,
    logon: (u32, i32),
    session: u32,
    integrity: u32,
    elevated: bool,
}
fn identity(token: HANDLE) -> Result<Identity, MarshalError> {
    use windows_sys::Win32::Security::{
        GetLengthSid, GetSidSubAuthority, GetSidSubAuthorityCount, TokenElevation,
        TokenIntegrityLevel, TokenSessionId, TokenStatistics, TokenUser, TOKEN_ELEVATION,
        TOKEN_MANDATORY_LABEL, TOKEN_STATISTICS, TOKEN_USER,
    };
    let user = info(token, TokenUser)?;
    // SAFETY: successful aligned TokenUser query initializes TOKEN_USER.
    let sid = unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    // SAFETY: valid SID returned by the kernel in live user buffer.
    let len = unsafe { GetLengthSid(sid) };
    if len == 0 {
        return Err(denied("invalid user SID"));
    }
    // SAFETY: GetLengthSid describes readable bytes in this live SID.
    let sid = unsafe { std::slice::from_raw_parts(sid.cast::<u8>(), len as usize) }.to_vec();
    let stats = info(token, TokenStatistics)?;
    // SAFETY: successful aligned TokenStatistics query initializes TOKEN_STATISTICS.
    let stats = unsafe { &*stats.as_ptr().cast::<TOKEN_STATISTICS>() };
    let session = info(token, TokenSessionId)?;
    // SAFETY: successful TokenSessionId query returns DWORD.
    let session = unsafe { *session.as_ptr().cast::<u32>() };
    let elevation = info(token, TokenElevation)?;
    // SAFETY: successful TokenElevation query returns TOKEN_ELEVATION.
    let elevated = unsafe { (*elevation.as_ptr().cast::<TOKEN_ELEVATION>()).TokenIsElevated != 0 };
    let integrity = info(token, TokenIntegrityLevel)?;
    // SAFETY: successful aligned TokenIntegrityLevel query initializes label.
    let label = unsafe { &*integrity.as_ptr().cast::<TOKEN_MANDATORY_LABEL>() };
    // SAFETY: valid kernel-provided integrity SID.
    let count_ptr = unsafe { GetSidSubAuthorityCount(label.Label.Sid) };
    // SAFETY: valid SID subauthority count pointer remains live in integrity buffer.
    let count = unsafe { *count_ptr };
    if count == 0 {
        return Err(denied("invalid integrity SID"));
    }
    // SAFETY: index count-1 is within this valid SID.
    let integrity_ptr = unsafe { GetSidSubAuthority(label.Label.Sid, u32::from(count - 1)) };
    // SAFETY: valid SID subauthority pointer remains live in integrity buffer.
    let integrity = unsafe { *integrity_ptr };
    Ok(Identity {
        sid,
        logon: (
            stats.AuthenticationId.LowPart,
            stats.AuthenticationId.HighPart,
        ),
        session,
        integrity,
        elevated,
    })
}
pub(crate) fn helper_tokens(core: &Identity, helper: &Identity) -> Result<(), MarshalError> {
    if core.sid != helper.sid
        || core.logon != helper.logon
        || core.session != helper.session
        || core.elevated
        || !(0x2000..0x3000).contains(&core.integrity)
        || !helper.elevated
        || helper.integrity != 0x3000
    {
        return Err(denied("helper requires same user/logon/session and medium core/high elevated helper; alternate-account elevation is unsupported"));
    }
    Ok(())
}
pub(crate) fn process_identity(process: HANDLE) -> Result<Identity, MarshalError> {
    let mut raw = std::ptr::null_mut();
    // SAFETY: caller holds a live process handle; owned query token output.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut raw) } == 0 {
        return Err(denied("cannot query peer process token"));
    }
    identity(Token(raw).0)
}
pub(crate) fn client_identity(pipe: HANDLE) -> Result<Identity, MarshalError> {
    use windows_sys::Win32::{Security::RevertToSelf, System::Pipes::ImpersonateNamedPipeClient};
    // SAFETY: live connected pipe with received bytes; kernel identifies client.
    if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
        return Err(denied("cannot impersonate helper client"));
    }
    let mut raw = std::ptr::null_mut();
    // SAFETY: current-thread pseudo handle does not transfer ownership.
    let thread = unsafe { GetCurrentThread() };
    // SAFETY: live impersonation token and writable owned query handle.
    let opened = unsafe { OpenThreadToken(thread, TOKEN_QUERY, 1, &mut raw) };
    // SAFETY: revert this thread immediately before any policy or effect.
    if unsafe { RevertToSelf() } == 0 {
        std::process::abort();
    }
    if opened == 0 {
        return Err(denied("helper client withheld token identity"));
    }
    identity(Token(raw).0)
}
fn current() -> Result<Identity, MarshalError> {
    let mut raw = std::ptr::null_mut();
    // SAFETY: process pseudo handle and writable owned query-token output.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: current process pseudo handle and writable owned token output.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut raw) } == 0 {
        return Err(denied("cannot query local token"));
    }
    identity(Token(raw).0)
}
fn authorize(local: Identity, peer: Identity) -> Result<(), MarshalError> {
    if local.sid != peer.sid
        || local.logon != peer.logon
        || local.session != peer.session
        || local.elevated
        || peer.elevated
        || !(0x2000..0x3000).contains(&local.integrity)
        || !(0x2000..0x3000).contains(&peer.integrity)
    {
        return Err(denied(
            "requires same SID, authentication logon and session, with non-elevated medium tokens",
        ));
    }
    Ok(())
}
pub(crate) fn require_elevated_helper_current() -> Result<(), MarshalError> {
    let token = current()?;
    if !token.elevated || token.integrity != 0x3000 {
        return Err(MarshalError::PrivilegeBoundary("system effects require the authenticated elevated high-integrity helper; invoke the operation through the ordinary core broker".into()));
    }
    Ok(())
}
pub(crate) fn require_ordinary_current() -> Result<(), MarshalError> {
    let identity = current()?;
    if identity.elevated || !(0x2000..0x3000).contains(&identity.integrity) {
        return Err(MarshalError::PrivilegeBoundary("core execution requires a non-elevated medium process token; restart Marshal as an ordinary user".into()));
    }
    Ok(())
}
pub(crate) fn authorize_client(pipe: HANDLE) -> Result<(), MarshalError> {
    use windows_sys::Win32::Security::RevertToSelf;
    use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
    let local = current()?;
    // SAFETY: connected pipe has received request bytes; kernel authenticates its actual client.
    if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
        return Err(denied("cannot impersonate actual pipe client"));
    }
    let mut raw = std::ptr::null_mut();
    // SAFETY: query the current thread's kernel impersonation token, not request-supplied identity.
    let thread = unsafe { GetCurrentThread() };
    // SAFETY: current thread pseudo handle and writable owned token output.
    let opened = unsafe { OpenThreadToken(thread, TOKEN_QUERY, 1, &mut raw) };
    // SAFETY: this thread established impersonation above; always revert before dispatch or return.
    let reverted = unsafe { RevertToSelf() };
    if reverted == 0 {
        // Continuing on an impersonated server thread is unsafe; terminate before any dispatch.
        std::process::abort();
    }
    if opened == 0 {
        return Err(denied("cannot query actual client token"));
    }
    authorize(local, identity(Token(raw).0)?)
}
pub(crate) fn authorize_server(pipe: HANDLE) -> Result<(), MarshalError> {
    use windows_sys::Win32::System::{
        Pipes::GetNamedPipeServerProcessId,
        Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
    };
    let mut pid = 0;
    // SAFETY: connected pipe handle and writable PID output.
    if unsafe { GetNamedPipeServerProcessId(pipe, &mut pid) } == 0 {
        return Err(denied("cannot identify pipe server"));
    }
    // SAFETY: query-only access; handle remains open throughout token query.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return Err(denied("cannot open actual server"));
    }
    let mut raw = std::ptr::null_mut();
    // SAFETY: live process handle and writable owned-token output.
    let ok = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut raw) };
    // SAFETY: query process handle owned here.
    unsafe { CloseHandle(process) };
    if ok == 0 {
        return Err(denied("cannot query server identity"));
    }
    let token = Token(raw);
    authorize(current()?, identity(token.0)?)
}
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    fn ordinary() -> Identity {
        Identity {
            sid: vec![1],
            logon: (1, 0),
            session: 1,
            integrity: 0x2000,
            elevated: false,
        }
    }
    #[test]
    fn policy_rejects_wrong_user_logon_session_low_high_and_elevation() {
        assert!(authorize(ordinary(), ordinary()).is_ok());
        for case in 0..6 {
            let mut peer = ordinary();
            match case {
                0 => peer.sid = vec![2],
                1 => peer.logon = (2, 0),
                2 => peer.session = 2,
                3 => peer.integrity = 0x1000,
                4 => peer.integrity = 0x3000,
                _ => peer.elevated = true,
            }
            assert!(authorize(ordinary(), peer).is_err());
        }
    }
    #[test]
    fn helper_policy_requires_exact_pair_of_token_authorities() {
        let high = || {
            let mut value = ordinary();
            value.elevated = true;
            value.integrity = 0x3000;
            value
        };
        assert!(helper_tokens(&ordinary(), &high()).is_ok());
        assert!(helper_tokens(&ordinary(), &ordinary()).is_err());
        for case in 0..7 {
            let mut helper = high();
            match case {
                0 => helper.sid = vec![2],
                1 => helper.logon = (2, 0),
                2 => helper.session = 2,
                3 => helper.integrity = 0x1000,
                4 => helper.integrity = 0x2000,
                5 => helper.integrity = 0x4000,
                _ => helper.elevated = false,
            }
            assert!(helper_tokens(&ordinary(), &helper).is_err());
        }
        assert!(helper_tokens(&high(), &high()).is_err());
    }
    #[test]
    fn native_current_process_token_cannot_impersonate_elevated_helper() {
        // SAFETY: current process pseudo handle for query only.
        let process = unsafe { GetCurrentProcess() };
        let local = process_identity(process).unwrap();
        assert!(helper_tokens(&local, &local).is_err());
    }
}

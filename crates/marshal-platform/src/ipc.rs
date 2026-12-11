//! Authenticated named-pipe IPC between `marshal daemon` and the CLI.

use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use marshal_core::{IpcEndpoint, IpcRequest, IpcResponse, MarshalError, SCHEMA_VERSION};
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
    TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, DisconnectNamedPipe, PIPE_REJECT_REMOTE_CLIENTS, PIPE_UNLIMITED_INSTANCES,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

const BUFFER_SIZE: u32 = 8192;
const FALSE: i32 = 0;

fn wide(value: &str) -> Vec<u16> {
    std::ffi::OsStr::new(value)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn pipe_name(root: &Path) -> Result<String, MarshalError> {
    let canonical =
        fs::canonicalize(root).map_err(|e| MarshalError::io(root.display().to_string(), e))?;
    let mut hash: u64 = 14_695_981_039_346_656_037;
    for byte in canonical
        .to_string_lossy()
        .to_lowercase()
        .bytes()
        .chain(b"marshal-pipe-v1".iter().copied())
    {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(1_099_511_628_211);
    }
    Ok(format!(r"\\.\pipe\marshal-{hash:08x}"))
}

/// Older binaries lack the Engine lease and use a case-sensitive root hash.
/// Presence of that endpoint is an incompatible owner, never proof of absence.
pub(crate) fn reject_legacy_endpoint(root: &Path) -> Result<(), MarshalError> {
    let current = pipe_name(root)?;
    let canonical =
        fs::canonicalize(root).map_err(|e| MarshalError::io(root.display().to_string(), e))?;
    for candidate in [root, canonical.as_path()] {
        let mut hash: u64 = 14_695_981_039_346_656_037;
        for byte in candidate
            .to_string_lossy()
            .bytes()
            .chain(b"marshal-pipe-v1".iter().copied())
        {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(1_099_511_628_211);
        }
        let name = format!(r"\\.\pipe\marshal-{hash:08x}");
        if name == current {
            continue;
        }
        let name = wide(&name);
        // SAFETY: terminated pipe name, bounded 1 ms query; does not connect or consume a request.
        let available =
            unsafe { windows_sys::Win32::System::Pipes::WaitNamedPipeW(name.as_ptr(), 1) };
        let error = std::io::Error::last_os_error();
        if available != 0 || error.raw_os_error() != Some(2) {
            return Err(MarshalError::Platform{operation:"discover legacy IPC owner".into(),detail:format!("legacy or inaccessible endpoint exists for '{}'; close the older Marshal host normally before using this build; its token was preserved",root.display())});
        }
    }
    Ok(())
}

pub(crate) fn reject_active_endpoint(root: &Path) -> Result<(), MarshalError> {
    reject_legacy_endpoint(root)?;
    let name = wide(&pipe_name(root)?);
    // SAFETY: bounded availability query without connecting or changing the server.
    let available = unsafe { windows_sys::Win32::System::Pipes::WaitNamedPipeW(name.as_ptr(), 1) };
    let error = std::io::Error::last_os_error();
    if available != 0 || error.raw_os_error() != Some(2) {
        return Err(MarshalError::EngineOwned {
            resource: root.display().to_string(),
        });
    }
    Ok(())
}

fn token_path(root: &Path) -> PathBuf {
    root.join("data").join("ipc.token")
}

pub(crate) struct OwnerSecurityDescriptor {
    pub(crate) ptr: PSECURITY_DESCRIPTOR,
}

impl Drop for OwnerSecurityDescriptor {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
            unsafe { LocalFree(self.ptr) };
        }
    }
}

/// Build an SDDL DACL granting Generic All only to the current process user SID.
pub fn current_user_sddl() -> Result<String, MarshalError> {
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle for the calling process.
    let process = unsafe { GetCurrentProcess() };
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: `process` is valid and `token` is a valid out-pointer.
    let ok = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };
    if ok == FALSE {
        return Err(MarshalError::Platform {
            operation: "OpenProcessToken".into(),
            detail: std::io::Error::last_os_error().to_string(),
        });
    }
    let mut len: u32 = 0;
    // SAFETY: querying required buffer size with null buffer is documented Win32 behavior.
    unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut len) };
    let mut buf = vec![0usize; (len as usize).div_ceil(std::mem::size_of::<usize>())];
    // SAFETY: `buf` has `len` writable bytes; `token` is an open handle.
    let info_ok =
        unsafe { GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), len, &mut len) };
    // SAFETY: `token` is an owned handle opened above.
    unsafe { CloseHandle(token) };
    if info_ok == FALSE {
        return Err(MarshalError::Platform {
            operation: "GetTokenInformation(TokenUser)".into(),
            detail: std::io::Error::last_os_error().to_string(),
        });
    }
    // SAFETY: `GetTokenInformation(TokenUser)` initializes a `TOKEN_USER` at the start of `buf`.
    let user_sid = unsafe { (*(buf.as_ptr().cast::<TOKEN_USER>())).User.Sid };
    let mut sid_str: *mut u16 = std::ptr::null_mut();
    // SAFETY: `user_sid` is a valid SID from `TOKEN_USER`; `sid_str` receives a LocalAlloc string.
    let conv_ok = unsafe { ConvertSidToStringSidW(user_sid, &mut sid_str) };
    if conv_ok == FALSE || sid_str.is_null() {
        return Err(MarshalError::Platform {
            operation: "ConvertSidToStringSidW".into(),
            detail: std::io::Error::last_os_error().to_string(),
        });
    }
    let mut slen = 0usize;
    loop {
        // SAFETY: `sid_str` is a null-terminated UTF-16 string from `ConvertSidToStringSidW`.
        let ptr = unsafe { sid_str.add(slen) };
        // SAFETY: `ptr` points within the null-terminated `sid_str` allocation.
        if unsafe { *ptr } == 0 {
            break;
        }
        slen += 1;
    }
    // SAFETY: `sid_str` is valid for `slen` u16 code units.
    let sid = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(sid_str, slen) });
    // SAFETY: `sid_str` was allocated by `ConvertSidToStringSidW`.
    unsafe { LocalFree(sid_str.cast()) };
    let logon = current_logon_sid()?;
    Ok(format!("D:(A;;GA;;;{sid})(A;;GA;;;{logon})"))
}

fn current_logon_sid() -> Result<String, MarshalError> {
    let mut token = std::ptr::null_mut();
    // SAFETY: returns current process pseudo handle without transferring ownership.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: current process pseudo handle and writable token output.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(MarshalError::Platform {
            operation: "OpenProcessToken(logon SID)".into(),
            detail: std::io::Error::last_os_error().to_string(),
        });
    }
    let mut size = 0;
    // SAFETY: documented required-size query.
    unsafe {
        GetTokenInformation(
            token,
            windows_sys::Win32::Security::TokenGroups,
            std::ptr::null_mut(),
            0,
            &mut size,
        )
    };
    let mut data = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>())];
    // SAFETY: aligned buffer provides at least size bytes.
    let ok = unsafe {
        GetTokenInformation(
            token,
            windows_sys::Win32::Security::TokenGroups,
            data.as_mut_ptr().cast(),
            size,
            &mut size,
        )
    };
    let error = std::io::Error::last_os_error();
    // SAFETY: owned query token closed once.
    unsafe { CloseHandle(token) };
    if ok == 0 {
        return Err(MarshalError::Platform {
            operation: "GetTokenInformation(logon SID)".into(),
            detail: error.to_string(),
        });
    }
    // SAFETY: successful TokenGroups query initializes this variable-length structure.
    let groups = unsafe {
        &*data
            .as_ptr()
            .cast::<windows_sys::Win32::Security::TOKEN_GROUPS>()
    };
    // SAFETY: initialized buffer includes GroupCount SID_AND_ATTRIBUTES entries.
    let entries =
        unsafe { std::slice::from_raw_parts(groups.Groups.as_ptr(), groups.GroupCount as usize) };
    let group = entries
        .iter()
        .find(|g| g.Attributes & 0xc0000000 == 0xc0000000)
        .ok_or_else(|| MarshalError::Platform {
            operation: "find logon SID".into(),
            detail: "token has no logon SID; cannot safely expose IPC".into(),
        })?;
    let mut text = std::ptr::null_mut();
    // SAFETY: valid SID from live query buffer and valid output pointer.
    if unsafe { ConvertSidToStringSidW(group.Sid, &mut text) } == 0 {
        return Err(MarshalError::Platform {
            operation: "convert logon SID".into(),
            detail: std::io::Error::last_os_error().to_string(),
        });
    }
    let mut len = 0;
    // SAFETY: converted SID is a null-terminated UTF-16 allocation.
    loop {
        // SAFETY: text is a terminated SID string, advanced only to its first NUL.
        let ptr = unsafe { text.add(len) };
        // SAFETY: ptr points within that live terminated allocation.
        if unsafe { *ptr } == 0 {
            break;
        }
        len += 1;
    }
    // SAFETY: len elements precede the terminator and allocation remains live.
    let sid = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) });
    // SAFETY: returned by ConvertSidToStringSidW and freed exactly once.
    unsafe { LocalFree(text.cast()) };
    Ok(sid)
}

#[cfg(test)]
fn is_low_integrity() -> bool {
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle for the calling process.
    let process = unsafe { GetCurrentProcess() };
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: `process` is valid and `token` is a valid out-pointer.
    let ok = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };
    if ok == FALSE {
        return false;
    }
    let mut len: u32 = 0;
    // SAFETY: querying required buffer size for `TokenIntegrityLevel`.
    unsafe {
        GetTokenInformation(
            token,
            windows_sys::Win32::Security::TokenIntegrityLevel,
            std::ptr::null_mut(),
            0,
            &mut len,
        )
    };
    let mut buf = vec![0usize; (len as usize).div_ceil(std::mem::size_of::<usize>())];
    // SAFETY: `buf` has `len` writable bytes; `token` is an open handle.
    let info_ok = unsafe {
        GetTokenInformation(
            token,
            windows_sys::Win32::Security::TokenIntegrityLevel,
            buf.as_mut_ptr().cast(),
            len,
            &mut len,
        )
    };
    // SAFETY: `token` is an owned handle opened above.
    unsafe { CloseHandle(token) };
    if info_ok == FALSE
        || buf.len() * std::mem::size_of::<usize>()
            < std::mem::size_of::<windows_sys::Win32::Security::TOKEN_MANDATORY_LABEL>()
    {
        return false;
    }
    // SAFETY: `GetTokenInformation(TokenIntegrityLevel)` initializes `TOKEN_MANDATORY_LABEL`.
    let label = unsafe {
        &*(buf
            .as_ptr()
            .cast::<windows_sys::Win32::Security::TOKEN_MANDATORY_LABEL>())
    };
    let mut sid_str: *mut u16 = std::ptr::null_mut();
    // SAFETY: `label.Label.Sid` is a valid SID; `sid_str` receives a LocalAlloc string.
    let conv_ok = unsafe { ConvertSidToStringSidW(label.Label.Sid, &mut sid_str) };
    if conv_ok == FALSE || sid_str.is_null() {
        return false;
    }
    let mut slen = 0usize;
    loop {
        // SAFETY: `sid_str` is null-terminated.
        let ptr = unsafe { sid_str.add(slen) };
        // SAFETY: `ptr` points within `sid_str`.
        if unsafe { *ptr } == 0 {
            break;
        }
        slen += 1;
    }
    // SAFETY: `sid_str` is valid for `slen` u16 code units.
    let sid = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(sid_str, slen) });
    // SAFETY: `sid_str` was allocated by `ConvertSidToStringSidW`.
    unsafe { LocalFree(sid_str.cast()) };
    sid == "S-1-16-4096"
}

impl OwnerSecurityDescriptor {
    pub(crate) fn for_current_user() -> Result<Self, MarshalError> {
        let sddl = wide(&current_user_sddl()?);
        let mut ptr: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `sddl` is null-terminated; `ptr` receives a LocalAlloc security descriptor.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut ptr,
                std::ptr::null_mut(),
            )
        };
        if ok == FALSE || ptr.is_null() {
            return Err(MarshalError::Platform {
                operation: "ConvertStringSecurityDescriptorToSecurityDescriptorW".into(),
                detail: std::io::Error::last_os_error().to_string(),
            });
        }
        Ok(Self { ptr })
    }
}

/// 256-bit token from the OS cryptographically secure random generator.
pub fn new_token() -> Result<String, MarshalError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|error| MarshalError::Platform {
        operation: "getrandom".into(),
        detail: error.to_string(),
    })?;
    Ok(hex::encode(bytes))
}

struct ServingToken {
    path: PathBuf,
    value: String,
}
impl Drop for ServingToken {
    fn drop(&mut self) {
        if fs::read_to_string(&self.path).ok().as_deref() == Some(&self.value) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn listener(
    name: &[u16],
    security: &SECURITY_ATTRIBUTES,
    first: bool,
) -> Result<crate::ipc_io::Handle, MarshalError> {
    // SAFETY: terminated name, current-identity descriptor, owned overlapped byte-mode local pipe.
    let handle = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX
                | FILE_FLAG_OVERLAPPED
                | if first {
                    FILE_FLAG_FIRST_PIPE_INSTANCE
                } else {
                    0
                },
            PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            BUFFER_SIZE,
            BUFFER_SIZE,
            0,
            security,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(MarshalError::Platform {
            operation: "CreateNamedPipeW".into(),
            detail: std::io::Error::last_os_error().to_string(),
        });
    }
    Ok(crate::ipc_io::Handle(handle))
}

pub struct WindowsNamedPipe;
impl Default for WindowsNamedPipe {
    fn default() -> Self {
        Self::new()
    }
}
impl WindowsNamedPipe {
    pub fn new() -> Self {
        Self
    }
}
impl IpcEndpoint for WindowsNamedPipe {
    fn call(&self, root: &Path, request: &IpcRequest) -> Result<IpcResponse, MarshalError> {
        use crate::ipc_io::{read_frame, write_all, write_frame, Handle, IO_TIMEOUT};
        let deadline = std::time::Instant::now() + IO_TIMEOUT;
        let name = wide(&pipe_name(root)?);
        let handle = loop {
            // SAFETY: terminated local pipe path; client requests only data read/write and synchronize.
            let raw = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    1 | 2 | 0x00100000,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    std::ptr::null_mut(),
                )
            };
            if raw != INVALID_HANDLE_VALUE {
                break Handle(raw);
            }
            let error = std::io::Error::last_os_error();
            match error.raw_os_error() {
                Some(2) => {
                    reject_legacy_endpoint(root)?;
                    return Err(MarshalError::DaemonUnavailable);
                }
                Some(231) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(5))
                }
                Some(231) => {
                    return Err(MarshalError::IpcTimeout {
                        operation: "connect to busy pipe".into(),
                    })
                }
                _ => {
                    return Err(MarshalError::Platform {
                        operation: "CreateFileW".into(),
                        detail: error.to_string(),
                    })
                }
            }
        };
        crate::ipc_identity::authorize_server(handle.0)?;
        // A missing/unreadable token after connection is uncertain, never confirmed absence.
        let token = fs::read_to_string(token_path(root))
            .map_err(|e| MarshalError::io(token_path(root).display().to_string(), e))?;
        let mut request = request.clone();
        request.token = token;
        request.schema_version = SCHEMA_VERSION;
        let payload = serde_json::to_vec(&request)
            .map_err(|e| MarshalError::InvalidInput(format!("serialize IPC request: {e}")))?;
        let completion_error =
            |error| marshal_core::ipc_completion_error(request.command.is_read_only(), root, error);
        write_frame(handle.0, &payload, deadline).map_err(completion_error)?;
        let response_deadline = std::time::Instant::now()
            + if request.command.is_read_only() {
                IO_TIMEOUT
            } else {
                std::time::Duration::from_secs(180)
            };
        let payload = read_frame(handle.0, response_deadline, None).map_err(completion_error)?;
        // Acknowledge receipt before server disconnects (which can discard unread pipe data).
        write_all(handle.0, &[1], response_deadline).map_err(completion_error)?;
        serde_json::from_slice(&payload).map_err(|e| {
            completion_error(MarshalError::InvalidInput(format!(
                "malformed IPC response: {e}"
            )))
        })
    }
    fn serve(
        &self,
        root: &Path,
        stop: Arc<AtomicBool>,
        handler: Arc<dyn Fn(&IpcRequest) -> IpcResponse + Send + Sync>,
    ) -> Result<(), MarshalError> {
        use crate::ipc_io::{connect, read_exact, read_frame, write_frame, IO_TIMEOUT};
        use marshal_core::PathPolicy;
        crate::require_unprivileged_process()?;
        let data = root.join("data");
        crate::WindowsPathPolicy::new().resolve_under_root(root, &data)?;
        fs::create_dir_all(&data).map_err(|e| MarshalError::io(data.display().to_string(), e))?;
        crate::WindowsPathPolicy::new().resolve_under_root(root, &token_path(root))?;
        let sd = OwnerSecurityDescriptor::for_current_user()?;
        let security = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.ptr,
            bInheritHandle: 0,
        };
        let name = wide(&pipe_name(root)?);
        // First-instance creation must succeed before publishing/replacing any token.
        let mut next = listener(&name, &security, true)?;
        let value = new_token()?;
        fs::write(token_path(root), &value)
            .map_err(|e| MarshalError::io(token_path(root).display().to_string(), e))?;
        let _token = ServingToken {
            path: token_path(root),
            value,
        };
        while !stop.load(Ordering::Relaxed) {
            match connect(next.0, &stop) {
                Ok(true) => {}
                Ok(false) => {
                    next = listener(&name, &security, false)?;
                    continue;
                }
                Err(_) if stop.load(Ordering::Relaxed) => break,
                Err(error) => return Err(error),
            }
            // Keep another instance available before serving/closing this client; no absence gap.
            let current = std::mem::replace(&mut next, listener(&name, &security, false)?);
            let result = (|| -> Result<(), MarshalError> {
                let body = read_frame(
                    current.0,
                    std::time::Instant::now() + IO_TIMEOUT,
                    Some(&stop),
                )?;
                crate::ipc_identity::authorize_client(current.0)?;
                let request: IpcRequest = serde_json::from_slice(&body).map_err(|e| {
                    MarshalError::InvalidInput(format!("malformed IPC request: {e}"))
                })?;
                let response =
                    if request.schema_version != SCHEMA_VERSION || request.token != _token.value {
                        IpcResponse::Err {
                            code: "E_UNAUTHORIZED".into(),
                            message: "invalid IPC token or schema version".into(),
                            retryable: false,
                            correlation_id: request.command.correlation_id().into(),
                        }
                    } else {
                        handler(&request)
                    };
                let payload = serde_json::to_vec(&response).map_err(|e| {
                    MarshalError::InvalidInput(format!("serialize IPC response: {e}"))
                })?;
                let deadline = std::time::Instant::now() + IO_TIMEOUT;
                write_frame(current.0, &payload, deadline)?;
                let mut acknowledgement = [0];
                read_exact(current.0, &mut acknowledgement, deadline, None)?;
                Ok(())
            })();
            // Malformed/disconnected/idle clients are isolated; transport remains available.
            let _ = result;
            // SAFETY: connected instance is owned by current and closed once on drop.
            unsafe { DisconnectNamedPipe(current.0) };
        }
        Ok(())
    }
}
#[cfg(test)]
#[path = "ipc_tests.rs"]
mod reliability_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ, FILE_GENERIC_WRITE};
    use windows_sys::Win32::System::Pipes::PIPE_TYPE_MESSAGE;

    #[test]
    fn diagnose_restrictive_pipe_client_access() {
        let sd = OwnerSecurityDescriptor::for_current_user().unwrap();
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.ptr,
            bInheritHandle: 0,
        };
        eprintln!(
            "identity={} low_integrity={} pid={}",
            current_user_sddl().unwrap(),
            is_low_integrity(),
            std::process::id()
        );
        for (label, access) in [
            ("file_generic", FILE_GENERIC_READ | FILE_GENERIC_WRITE),
            ("data_only", 1 | 2 | 0x00100000),
        ] {
            let name = wide(&format!(
                r"\\.\pipe\marshal-diagnostic-{}-{label}",
                std::process::id()
            ));
            // SAFETY: bounded diagnostic creates one local, nonblocking, current-user-only pipe.
            let server = unsafe {
                CreateNamedPipeW(
                    name.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS | 1,
                    1,
                    BUFFER_SIZE,
                    BUFFER_SIZE,
                    0,
                    &sa,
                )
            };
            assert_ne!(
                server,
                INVALID_HANDLE_VALUE,
                "CreateNamedPipeW: {}",
                std::io::Error::last_os_error()
            );
            // SAFETY: valid terminated name and standard access mask; result owned below.
            let client = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    access,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                )
            };
            let error = std::io::Error::last_os_error();
            eprintln!(
                "{label} CreateFileW success={} error={error}",
                client != INVALID_HANDLE_VALUE
            );
            assert_ne!(
                client, INVALID_HANDLE_VALUE,
                "current-user/logon DACL must permit intended client: {error}"
            );
            if client != INVALID_HANDLE_VALUE {
                // SAFETY: diagnostic owns client handle exactly once.
                unsafe { CloseHandle(client) };
            }
            // SAFETY: diagnostic owns server handle exactly once.
            unsafe { CloseHandle(server) };
        }
    }

    #[test]
    fn random_token_is_cryptographic_hex_and_unique() {
        let first = new_token().unwrap();
        let second = new_token().unwrap();
        assert_eq!(first.len(), 64);
        assert_eq!(second.len(), 64);
        assert!(first.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(first, second);
    }

    #[test]
    fn dacl_restricts_pipe_to_current_user_sid_and_allows_owner_ipc() {
        let sddl = current_user_sddl().unwrap();
        assert!(
            sddl.starts_with("D:(A;;GA;;;S-1-5-"),
            "unexpected SDDL: {sddl}"
        );
        let _sd = OwnerSecurityDescriptor::for_current_user().unwrap();

        let root = std::env::temp_dir().join(format!("marshal-dacl-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("data")).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_server = stop.clone();
        let stop_cleanup = stop.clone();
        let root_server = root.clone();
        let handle = std::thread::spawn(move || {
            let handler = Arc::new(move |req: &IpcRequest| -> IpcResponse {
                stop_server.store(true, Ordering::Relaxed);
                IpcResponse::Err {
                    code: "OK".into(),
                    message: "pong".into(),
                    retryable: false,
                    correlation_id: req.command.correlation_id().to_string(),
                }
            });
            WindowsNamedPipe::new()
                .serve(&root_server, stop, handler)
                .unwrap();
        });

        let mut resp = None;
        for _ in 0..40 {
            if let Ok(r) = WindowsNamedPipe::new().call(
                &root,
                &IpcRequest {
                    schema_version: SCHEMA_VERSION,
                    token: String::new(),
                    command: marshal_core::EngineCommand::Shutdown {
                        correlation_id: "dacl-test".into(),
                    },
                },
            ) {
                resp = Some(r);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        stop_cleanup.store(true, Ordering::Relaxed);
        handle.join().unwrap();
        assert!(matches!(resp, Some(IpcResponse::Err { message, .. }) if message == "pong"));
        let _ = fs::remove_dir_all(root);
    }
}

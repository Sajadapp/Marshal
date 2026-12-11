//! Windows process supervision: one Job Object per service, create-suspended
//! assignment so grandchildren inherit the job, then graceful-then-forced stop.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::{self, File};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::IntoRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use marshal_core::{
    GracefulStopStrategy, MarshalError, ProcessHandle, ProcessIdentity, ProcessOutput, ProcessSpec,
    ProcessSupervisor, SignalOutcome, StopOutcome, StopStrategyKind,
};
use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{
    CloseHandle, SetHandleInformation, FILETIME, HANDLE, HANDLE_FLAG_INHERIT, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Console::{GenerateConsoleCtrlEvent, CTRL_BREAK_EVENT};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, GetExitCodeProcess, GetProcessTimes, OpenProcess, QueryFullProcessImageNameW,
    ResumeThread, TerminateProcess, WaitForSingleObject, CREATE_NEW_PROCESS_GROUP,
    CREATE_NO_WINDOW, CREATE_SUSPENDED, PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    STARTF_USESTDHANDLES, STARTUPINFOW,
};

const TRUE: BOOL = 1;
const FALSE: BOOL = 0;
const STILL_ACTIVE: u32 = 259;

// HANDLE is a raw pointer and therefore !Send. We store it as usize and cast
// only at the Win32 call site; the value is an owned kernel handle.
struct Slot {
    process: usize,
    job: usize,
    pid: u32,
    stdout: PathBuf,
    stderr: PathBuf,
    stop_signal: PathBuf,
    spec: ProcessSpec,
}

/// Cooperative shutdown via a file polled by the child (PoC default).
pub struct StopSignalFileStrategy;

impl GracefulStopStrategy for StopSignalFileStrategy {
    fn signal(
        &self,
        spec: &ProcessSpec,
        _handle: &ProcessHandle,
    ) -> Result<SignalOutcome, MarshalError> {
        fs::write(&spec.stop_signal_path, b"stop")
            .map_err(|e| MarshalError::io(spec.stop_signal_path.display().to_string(), e))?;
        Ok(SignalOutcome::Signalled)
    }
}

/// OS-native graceful signal to a dedicated Windows process group.
pub struct ConsoleCtrlBreakStrategy;

impl GracefulStopStrategy for ConsoleCtrlBreakStrategy {
    fn signal(
        &self,
        _spec: &ProcessSpec,
        handle: &ProcessHandle,
    ) -> Result<SignalOutcome, MarshalError> {
        // SAFETY: the PID belongs to a child we created with
        // CREATE_NEW_PROCESS_GROUP; no console state is modified here.
        let ok = unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, handle.pid) };
        Ok(if ok == FALSE {
            SignalOutcome::NotSupported
        } else {
            SignalOutcome::Signalled
        })
    }
}

/// Try the OS-native signal first, then fall back to the stop signal file.
pub struct CompositeStopStrategy {
    native: ConsoleCtrlBreakStrategy,
    fallback: StopSignalFileStrategy,
}

impl Default for CompositeStopStrategy {
    fn default() -> Self {
        Self {
            native: ConsoleCtrlBreakStrategy,
            fallback: StopSignalFileStrategy,
        }
    }
}

impl GracefulStopStrategy for CompositeStopStrategy {
    fn signal(
        &self,
        spec: &ProcessSpec,
        handle: &ProcessHandle,
    ) -> Result<SignalOutcome, MarshalError> {
        match spec.stop_strategy {
            StopStrategyKind::ConsoleCtrlBreak => self.native.signal(spec, handle),
            StopStrategyKind::StopSignalFile => self.fallback.signal(spec, handle),
        }
    }
}

fn wide(value: &str) -> Vec<u16> {
    std::ffi::OsStr::new(value)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn build_unicode_env_block(overrides: &[(String, String)]) -> Option<Vec<u16>> {
    if overrides.is_empty() {
        return None;
    }
    let mut merged: std::collections::BTreeMap<String, (String, String)> =
        std::collections::BTreeMap::new();
    for (k, v) in std::env::vars() {
        merged.insert(k.to_ascii_uppercase(), (k, v));
    }
    for (k, v) in overrides {
        merged.insert(k.to_ascii_uppercase(), (k.clone(), v.clone()));
    }
    let mut block = Vec::new();
    for (_, (k, v)) in merged {
        block.extend(std::ffi::OsStr::new(&k).encode_wide());
        block.push(b'=' as u16);
        block.extend(std::ffi::OsStr::new(&v).encode_wide());
        block.push(0);
    }
    block.push(0);
    Some(block)
}

/// Quote one argument for CommandLineToArgvW, preserving spaces and backslashes.
fn quote_arg(argument: &str) -> String {
    if !argument.is_empty() && argument.chars().all(|c| !c.is_whitespace() && c != '"') {
        return argument.to_string();
    }
    let mut result = String::from("\"");
    let mut backslashes = 0usize;
    for character in argument.chars() {
        if character == '\\' {
            backslashes += 1;
        } else if character == '"' {
            result.push_str(&"\\".repeat(backslashes * 2 + 1));
            result.push('"');
            backslashes = 0;
        } else {
            result.push_str(&"\\".repeat(backslashes));
            result.push(character);
            backslashes = 0;
        }
    }
    result.push_str(&"\\".repeat(backslashes * 2));
    result.push('"');
    result
}

fn close_handle(value: usize) {
    // SAFETY: the caller passes an owned kernel handle obtained from a
    // successful Win32 call, and closes it exactly once here.
    unsafe { CloseHandle(value as HANDLE) };
}

pub struct WindowsSupervisor {
    slots: Mutex<HashMap<u64, Slot>>,
    next_key: AtomicU64,
    strategy: Box<dyn GracefulStopStrategy>,
}

impl Default for WindowsSupervisor {
    fn default() -> Self {
        Self::with_strategy(Box::new(CompositeStopStrategy::default()))
    }
}

impl WindowsSupervisor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_strategy(strategy: Box<dyn GracefulStopStrategy>) -> Self {
        Self {
            slots: Mutex::new(HashMap::new()),
            next_key: AtomicU64::new(1),
            strategy,
        }
    }

    fn alive(handle: usize) -> bool {
        // SAFETY: `handle` is an owned process handle stored in the registry and
        // still open; WaitForSingleObject with timeout 0 only queries its state.
        unsafe { WaitForSingleObject(handle as HANDLE, 0) == WAIT_TIMEOUT }
    }

    fn exit_code(handle: usize) -> Option<i32> {
        let mut code: u32 = 0;
        // SAFETY: `handle` is an open process handle; the output pointer is a
        // valid stack location for the duration of the call.
        let ok = unsafe { GetExitCodeProcess(handle as HANDLE, &mut code) };
        if ok == FALSE || code == STILL_ACTIVE {
            None
        } else {
            Some(code as i32)
        }
    }

    fn release(slot: Slot) {
        // SAFETY: closing the last job handle triggers
        // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, terminating the whole tree. Both
        // handles were returned by successful Win32 calls and are owned here.
        close_handle(slot.job);
        // The process handle is owned from CreateProcessW and not closed before this point.
        close_handle(slot.process);
    }
}

impl ProcessSupervisor for WindowsSupervisor {
    fn ensure_unprivileged(&self) -> Result<(), MarshalError> {
        crate::require_unprivileged_process()
    }
    fn owns_pid(&self, handle: &ProcessHandle, pid: u32) -> bool {
        let Ok(slots) = self.slots.lock() else {
            return false;
        };
        let Some(slot) = slots.get(&handle.key).filter(|s| s.pid == handle.pid) else {
            return false;
        };
        // SAFETY: query-only process access; this handle is closed below.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
        if process.is_null() {
            return false;
        }
        let mut member = FALSE;
        // SAFETY: both handles remain live under the registry lock, output is writable.
        let ok = unsafe { IsProcessInJob(process, slot.job as HANDLE, &mut member) };
        close_handle(process as usize);
        ok != FALSE && member != FALSE && Self::alive(slot.process)
    }
    fn acquire_engine_ownership(
        &self,
        root: &Path,
    ) -> Result<Box<dyn marshal_core::EngineOwnership>, MarshalError> {
        crate::WindowsEngineOwnership::acquire(root)
    }
    fn spawn(&self, spec: &ProcessSpec) -> Result<ProcessHandle, MarshalError> {
        self.ensure_unprivileged()?;
        for path in [&spec.stdout_path, &spec.stderr_path, &spec.stop_signal_path] {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| MarshalError::io(parent.display().to_string(), e))?;
            }
        }
        // A previous cooperative stop must not immediately stop a restarted child.
        match fs::remove_file(&spec.stop_signal_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(MarshalError::io(
                    spec.stop_signal_path.display().to_string(),
                    e,
                ))
            }
        }

        // Open logs before allocating the Job so an I/O failure leaks no Job handle.
        let stdout_file = File::create(&spec.stdout_path)
            .map_err(|e| MarshalError::io(spec.stdout_path.display().to_string(), e))?;
        let stderr_file = File::create(&spec.stderr_path)
            .map_err(|e| MarshalError::io(spec.stderr_path.display().to_string(), e))?;

        // SAFETY: null name requests an unnamed job object; no preconditions.
        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job.is_null() {
            return Err(MarshalError::Platform {
                operation: "CreateJobObjectW".into(),
                detail: "could not create Job Object".into(),
            });
        }

        // SAFETY: the limits struct is POD; zeroing is valid before setting flags.
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: `limits` is a fully initialised POD struct and its size is
        // passed accurately; the Job Object handle is valid and owned here.
        let ok = unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &limits as *const _ as *const std::ffi::c_void,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == FALSE {
            close_handle(job as usize);
            return Err(MarshalError::Platform {
                operation: "SetInformationJobObject".into(),
                detail: "could not set KILL_ON_JOB_CLOSE".into(),
            });
        }

        // SAFETY: File::into_raw_handle transfers ownership of a valid file
        // handle to us; it will be duplicated into the child by CreateProcessW.
        let stdout_handle = stdout_file.into_raw_handle() as HANDLE;
        // SAFETY: same ownership transfer for stderr.
        let stderr_handle = stderr_file.into_raw_handle() as HANDLE;
        // SAFETY: both handles are owned and open; marking them inheritable is
        // required for STARTF_USESTDHANDLES to reach the child.
        unsafe { SetHandleInformation(stdout_handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
        // SAFETY: same invariant for the stderr handle.
        unsafe { SetHandleInformation(stderr_handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };

        // SAFETY: STARTUPINFOW is a Plain-Old-Data struct; all-zero is a valid
        // initial state and every field is set before use.
        let mut startup: STARTUPINFOW = unsafe { zeroed() };
        startup.cb = size_of::<STARTUPINFOW>() as u32;
        startup.dwFlags = STARTF_USESTDHANDLES;
        startup.hStdOutput = stdout_handle;
        startup.hStdError = stderr_handle;
        startup.hStdInput = std::ptr::null_mut();

        let mut command = quote_arg(&spec.program.to_string_lossy());
        for arg in &spec.args {
            command.push(' ');
            command.push_str(&quote_arg(arg));
        }
        let mut command_wide = wide(&command);
        let cwd_wide = wide(&spec.working_dir.to_string_lossy());
        let env_block = build_unicode_env_block(&spec.env);
        let (env_ptr, env_flag) = match &env_block {
            Some(buf) => (buf.as_ptr() as *const std::ffi::c_void, 0x0000_0400_u32), // CREATE_UNICODE_ENVIRONMENT
            None => (std::ptr::null(), 0),
        };
        // SAFETY: PROCESS_INFORMATION is POD; all-zero is valid and it is an
        // out-parameter fully written by CreateProcessW on success.
        let mut info: PROCESS_INFORMATION = unsafe { zeroed() };

        // SAFETY: command_wide is null-terminated and mutable as required;
        // startup contains valid inherited file handles; env_ptr (if non-null)
        // points to a valid double-NUL-terminated UTF-16 environment block;
        // PROCESS_INFORMATION is a valid out-parameter.
        let created = unsafe {
            CreateProcessW(
                std::ptr::null(),
                command_wide.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                TRUE,
                CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | env_flag,
                env_ptr,
                cwd_wide.as_ptr(),
                &startup,
                &mut info,
            )
        };
        // The handles were duplicated into the child by CreateProcessW; the
        // parent must close its own copies.
        close_handle(stdout_handle as usize);
        close_handle(stderr_handle as usize);
        if created == FALSE {
            // SAFETY: `job` is owned and still open.
            unsafe { CloseHandle(job) };
            return Err(MarshalError::Platform {
                operation: "CreateProcessW".into(),
                detail: format!("could not launch {}", spec.program.display()),
            });
        }

        // SAFETY: `info.hProcess` is a live process handle, suspended, so no
        // grandchildren exist yet; assigning it to the job makes every future
        // descendant inherit the job.
        let assigned = unsafe { AssignProcessToJobObject(job, info.hProcess) };
        if assigned == FALSE {
            // SAFETY: the handle belongs to the suspended process we just
            // created and must not be left running without a job.
            unsafe { TerminateProcess(info.hProcess, 1) };
            close_handle(info.hThread as usize);
            close_handle(info.hProcess as usize);
            close_handle(job as usize);
            return Err(MarshalError::Platform {
                operation: "AssignProcessToJobObject".into(),
                detail: "child could not be placed in Job Object".into(),
            });
        }

        // SAFETY: `info.hThread` is an owned thread handle from CreateProcessW;
        // resuming exactly once starts the child.
        let resumed = unsafe { ResumeThread(info.hThread) };
        close_handle(info.hThread as usize);
        if resumed == u32::MAX {
            // SAFETY: the process handle belongs to the child we created; it
            // failed to resume and must be terminated.
            unsafe { TerminateProcess(info.hProcess, 1) };
            close_handle(info.hProcess as usize);
            close_handle(job as usize);
            return Err(MarshalError::Platform {
                operation: "ResumeThread".into(),
                detail: "could not resume child".into(),
            });
        }

        let key = self.next_key.fetch_add(1, Ordering::Relaxed);
        let slot = Slot {
            process: info.hProcess as usize,
            job: job as usize,
            pid: info.dwProcessId,
            stdout: spec.stdout_path.clone(),
            stderr: spec.stderr_path.clone(),
            stop_signal: spec.stop_signal_path.clone(),
            spec: spec.clone(),
        };
        let handle = ProcessHandle {
            key,
            pid: info.dwProcessId,
        };
        let mut slots = self.slots.lock().map_err(|_| MarshalError::Platform {
            operation: "slots lock".into(),
            detail: "supervisor registry poisoned".into(),
        })?;
        slots.insert(key, slot);
        Ok(handle)
    }

    fn request_stop(
        &self,
        handle: &ProcessHandle,
        grace: Duration,
    ) -> Result<StopOutcome, MarshalError> {
        let slot = {
            let slots = self.slots.lock().map_err(|_| MarshalError::Platform {
                operation: "slots lock".into(),
                detail: "supervisor registry poisoned".into(),
            })?;
            slots.get(&handle.key).map(|s| Slot {
                process: s.process,
                job: s.job,
                pid: s.pid,
                stdout: s.stdout.clone(),
                stderr: s.stderr.clone(),
                stop_signal: s.stop_signal.clone(),
                spec: s.spec.clone(),
            })
        }
        .ok_or(MarshalError::Platform {
            operation: "request_stop".into(),
            detail: format!("unknown process key {}", handle.key),
        })?;

        if !Self::alive(slot.process) {
            // The main child is gone: close the job so any surviving
            // descendants are reaped by KILL_ON_JOB_CLOSE.
            self.kill_tree(handle)?;
            return Ok(StopOutcome::AlreadyExited);
        }

        // Unsupported signaling still honors the configured grace window.
        let signalled = matches!(
            self.strategy.signal(&slot.spec, handle)?,
            SignalOutcome::Signalled
        );
        let deadline = Instant::now().checked_add(grace).ok_or_else(|| {
            MarshalError::InvalidInput(
                "grace period is too large; choose a bounded stop timeout".into(),
            )
        })?;
        while Instant::now() < deadline {
            if !Self::alive(slot.process) {
                // Close the job after the cooperative main process exits so
                // descendants that ignored the stop signal still die.
                self.kill_tree(handle)?;
                return Ok(if signalled {
                    StopOutcome::Graceful
                } else {
                    StopOutcome::AlreadyExited
                });
            }
            thread::sleep(Duration::from_millis(20));
        }

        self.kill_tree(handle)?;
        Ok(StopOutcome::Forced)
    }

    fn kill_tree(&self, handle: &ProcessHandle) -> Result<(), MarshalError> {
        let slot = {
            let mut slots = self.slots.lock().map_err(|_| MarshalError::Platform {
                operation: "slots lock".into(),
                detail: "supervisor registry poisoned".into(),
            })?;
            let slot = slots
                .get(&handle.key)
                .ok_or_else(|| MarshalError::Platform {
                    operation: "kill_tree".into(),
                    detail: format!("unknown process key {}; inspect owner", handle.key),
                })?;
            // SAFETY: the Job is owned and remains open under the registry lock.
            let ok = unsafe { TerminateJobObject(slot.job as HANDLE, 1) };
            if ok == FALSE {
                return Err(MarshalError::Platform {
                    operation: "TerminateJobObject".into(),
                    detail: format!(
                        "pid {}: {}; retain ownership and retry stop",
                        slot.pid,
                        std::io::Error::last_os_error()
                    ),
                });
            }
            // SAFETY: the owned process handle is live, wait is bounded.
            let wait = unsafe { WaitForSingleObject(slot.process as HANDLE, 5_000) };
            if wait != 0 {
                return Err(MarshalError::Platform {
                    operation: "wait for stopped process".into(),
                    detail: format!(
                        "pid {} wait result {wait}; retain ownership and retry stop",
                        slot.pid
                    ),
                });
            }
            slots.remove(&handle.key)
        }
        .ok_or(MarshalError::Platform {
            operation: "kill_tree".into(),
            detail: format!("unknown process key {}", handle.key),
        })?;
        Self::release(slot);
        Ok(())
    }

    fn is_alive(&self, handle: &ProcessHandle) -> bool {
        let slots = match self.slots.lock() {
            Ok(slots) => slots,
            Err(_) => return false,
        };
        slots
            .get(&handle.key)
            .map(|slot| Self::alive(slot.process))
            .unwrap_or(false)
    }

    fn is_pid_alive(&self, pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        // SAFETY: PROCESS_QUERY_LIMITED_INFORMATION grants only queries; the
        // returned handle is closed before this function returns.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
        if handle.is_null() {
            return false;
        }
        let alive = Self::exit_code(handle as usize).is_none();
        close_handle(handle as usize);
        alive
    }

    fn identity(&self, pid: u32) -> Result<ProcessIdentity, MarshalError> {
        if pid == 0 {
            return Err(MarshalError::Platform {
                operation: "identity".into(),
                detail: "invalid pid 0".into(),
            });
        }
        // SAFETY: query-only access; the handle is closed before returning.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
        if handle.is_null() {
            return Err(MarshalError::Platform {
                operation: "OpenProcess".into(),
                detail: format!("pid {pid} is gone or not queryable"),
            });
        }
        let zero_ft = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut creation = zero_ft;
        let mut exit = zero_ft;
        let mut kernel = zero_ft;
        let mut user = zero_ft;
        // SAFETY: all pointers point to live stack values and `handle` is open.
        let times_ok =
            unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
        let creation_time =
            ((creation.dwHighDateTime as u64) << 32) | u64::from(creation.dwLowDateTime);
        let mut buffer = vec![0u16; 32_768];
        let mut size = buffer.len() as u32;
        // SAFETY: buffer has `size` writable u16 entries and the process handle
        // is open; QueryFullProcessImageNameW writes a null-terminated string.
        let name_ok =
            unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut size) };
        close_handle(handle as usize);
        if times_ok == FALSE || name_ok == FALSE || size == 0 {
            return Err(MarshalError::Platform {
                operation: "QueryFullProcessImageNameW/GetProcessTimes".into(),
                detail: format!("could not read identity for pid {pid}"),
            });
        }
        buffer.truncate(size as usize);
        let image_path = PathBuf::from(OsString::from_wide(&buffer));
        Ok(ProcessIdentity {
            pid,
            creation_time,
            image_path,
        })
    }

    fn take_output(&self, handle: &ProcessHandle) -> Result<ProcessOutput, MarshalError> {
        let mut slots = self.slots.lock().map_err(|_| MarshalError::Platform {
            operation: "slots lock".into(),
            detail: "supervisor registry poisoned".into(),
        })?;
        let slot = slots.remove(&handle.key).ok_or(MarshalError::Platform {
            operation: "take_output".into(),
            detail: format!("unknown process key {}", handle.key),
        })?;
        let stdout = fs::read_to_string(&slot.stdout).unwrap_or_default();
        let stderr = fs::read_to_string(&slot.stderr).unwrap_or_default();
        let exit_code = Self::exit_code(slot.process);
        Self::release(slot);
        Ok(ProcessOutput {
            stdout,
            stderr,
            exit_code,
        })
    }
}

/// Utility for tests that need to read captured files after a process exits.
pub fn read_capture(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn identity_captures_pid_creation_time_and_image_path() {
        let supervisor = WindowsSupervisor::new();
        let pid = std::process::id();
        let id = supervisor.identity(pid).unwrap();
        assert_eq!(id.pid, pid);
        assert!(id.creation_time > 0);
        assert!(!id.image_path.as_os_str().is_empty());
        assert!(id.matches(&id));

        let reused = ProcessIdentity {
            pid,
            creation_time: id.creation_time + 1,
            image_path: id.image_path.clone(),
        };
        assert!(!id.matches(&reused));
    }
}

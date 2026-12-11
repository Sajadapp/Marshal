//! Bounded overlapped pipe I/O. Every pending operation completes/cancels before buffers drop.
use marshal_core::MarshalError;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_TIMEOUT};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::Pipes::ConnectNamedPipe;
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

pub(crate) const MAX_FRAME: usize = 16 * 1024 * 1024;
pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) struct Handle(pub(crate) HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: each wrapper uniquely owns one valid kernel handle.
        unsafe { CloseHandle(self.0) };
    }
}
fn failure(operation: &str) -> MarshalError {
    MarshalError::Platform {
        operation: operation.into(),
        detail: std::io::Error::last_os_error().to_string(),
    }
}
fn operation(
    handle: HANDLE,
    name: &str,
    deadline: Option<Instant>,
    stop: Option<&AtomicBool>,
    start: impl FnOnce(*mut OVERLAPPED) -> i32,
) -> Result<u32, MarshalError> {
    // SAFETY: unnamed manual-reset event with no inherited handles.
    let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if event.is_null() {
        return Err(failure("CreateEventW(IPC)"));
    }
    let event = Handle(event);
    let mut overlap = OVERLAPPED {
        hEvent: event.0,
        ..Default::default()
    };
    let started = start(&mut overlap);
    if started == 0 {
        let error = std::io::Error::last_os_error();
        // A client may connect between instance creation and ConnectNamedPipe.
        if name == "ConnectNamedPipe" && error.raw_os_error() == Some(535) {
            return Ok(0);
        }
        if name == "ConnectNamedPipe" && matches!(error.raw_os_error(), Some(232 | 109)) {
            return Ok(u32::MAX);
        }
        if error.raw_os_error() != Some(997) {
            return Err(MarshalError::Platform {
                operation: name.into(),
                detail: error.to_string(),
            });
        }
        loop {
            // SAFETY: event remains live until operation is reaped.
            let waited = unsafe { WaitForSingleObject(event.0, 25) };
            if waited == 0 {
                break;
            }
            if waited != WAIT_TIMEOUT
                || deadline.is_some_and(|d| Instant::now() >= d)
                || stop.is_some_and(|s| s.load(Ordering::Relaxed))
            {
                // SAFETY: cancel this exact operation; kernel retains overlap/buffer until reaped below.
                unsafe { CancelIoEx(handle, &overlap) };
                let mut transferred = 0;
                // SAFETY: wait for cancellation/completion before stack overlap and caller buffer expire.
                unsafe { GetOverlappedResult(handle, &overlap, &mut transferred, 1) };
                return Err(MarshalError::IpcTimeout {
                    operation: name.into(),
                });
            }
        }
    }
    let mut transferred = 0;
    // SAFETY: overlap belongs to this live handle and completed operation.
    if unsafe { GetOverlappedResult(handle, &overlap, &mut transferred, 0) } == 0 {
        return Err(failure(name));
    }
    Ok(transferred)
}
pub(crate) fn connect(handle: HANDLE, stop: &AtomicBool) -> Result<bool, MarshalError> {
    operation(handle, "ConnectNamedPipe", None, Some(stop), |overlap| {
        // SAFETY: live overlapped pipe and operation storage retained by operation().
        unsafe { ConnectNamedPipe(handle, overlap) }
    })
    .map(|result| result != u32::MAX)
}
pub(crate) fn read_exact(
    handle: HANDLE,
    mut bytes: &mut [u8],
    deadline: Instant,
    stop: Option<&AtomicBool>,
) -> Result<(), MarshalError> {
    while !bytes.is_empty() {
        let len = bytes.len().min(u32::MAX as usize) as u32;
        let transferred = operation(handle, "ReadFile(IPC)", Some(deadline), stop, |overlap| {
            // SAFETY: bytes is writable for len bytes until operation completes/cancels.
            unsafe {
                ReadFile(
                    handle,
                    bytes.as_mut_ptr(),
                    len,
                    std::ptr::null_mut(),
                    overlap,
                )
            }
        })? as usize;
        if transferred == 0 {
            return Err(MarshalError::InvalidInput(
                "IPC peer disconnected before frame completion".into(),
            ));
        }
        bytes = &mut bytes[transferred..];
    }
    Ok(())
}
pub(crate) fn write_all(
    handle: HANDLE,
    mut bytes: &[u8],
    deadline: Instant,
) -> Result<(), MarshalError> {
    while !bytes.is_empty() {
        let len = bytes.len().min(u32::MAX as usize) as u32;
        let transferred = operation(handle, "WriteFile(IPC)", Some(deadline), None, |overlap| {
            // SAFETY: bytes is readable for len bytes until operation completes/cancels.
            unsafe { WriteFile(handle, bytes.as_ptr(), len, std::ptr::null_mut(), overlap) }
        })? as usize;
        if transferred == 0 {
            return Err(MarshalError::InvalidInput(
                "IPC peer accepted no frame bytes".into(),
            ));
        }
        bytes = &bytes[transferred..];
    }
    Ok(())
}
pub(crate) fn read_frame(
    handle: HANDLE,
    deadline: Instant,
    stop: Option<&AtomicBool>,
) -> Result<Vec<u8>, MarshalError> {
    read_frame_limited(handle, deadline, stop, MAX_FRAME)
}
pub(crate) fn read_frame_limited(
    handle: HANDLE,
    deadline: Instant,
    stop: Option<&AtomicBool>,
    maximum: usize,
) -> Result<Vec<u8>, MarshalError> {
    let mut header = [0; 4];
    read_exact(handle, &mut header, deadline, stop)?;
    let length = u32::from_le_bytes(header) as usize;
    if length == 0 || length > maximum.min(MAX_FRAME) {
        return Err(MarshalError::InvalidInput(
            "IPC frame length outside the channel budget".into(),
        ));
    }
    let mut bytes = vec![0; length];
    read_exact(handle, &mut bytes, deadline, stop)?;
    Ok(bytes)
}
pub(crate) fn write_frame(
    handle: HANDLE,
    payload: &[u8],
    deadline: Instant,
) -> Result<(), MarshalError> {
    if payload.is_empty() || payload.len() > MAX_FRAME {
        return Err(MarshalError::InvalidInput(
            "IPC frame length outside 1..16 MiB".into(),
        ));
    }
    write_all(handle, &(payload.len() as u32).to_le_bytes(), deadline)?;
    write_all(handle, payload, deadline)
}

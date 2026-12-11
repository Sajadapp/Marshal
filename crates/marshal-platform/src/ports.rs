//! TCP loopback port inspection. Reports conflicts; never kills foreign processes.

use std::ffi::c_void;
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};

use marshal_core::{MarshalError, PortInspector, PortStatus, ProcessSupervisor};
use windows_sys::Win32::Foundation::FALSE;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
    TCP_TABLE_OWNER_PID_LISTENER,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

const NO_ERROR: u32 = 0;
const MIB_TCP_STATE_LISTEN: u32 = 2;

pub struct WindowsPortInspector;

impl Default for WindowsPortInspector {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsPortInspector {
    pub fn new() -> Self {
        Self
    }
}

fn owner_pid(port: u16) -> Option<u32> {
    owner_pid_v4(port).or_else(|| owner_pid_v6(port))
}

fn owner_pid_v4(port: u16) -> Option<u32> {
    let mut size: u32 = 0;
    // SAFETY: null output buffer with size 0 is the documented way to query
    // the required buffer size; `size` is a valid out-parameter.
    unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            FALSE,
            u32::from(AF_INET),
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if size == 0 {
        return None;
    }
    let mut buffer = vec![0u8; size as usize];
    // SAFETY: `buffer` has at least `size` bytes and `size` is a valid
    // in/out parameter for this call.
    let result = unsafe {
        GetExtendedTcpTable(
            buffer.as_mut_ptr() as *mut c_void,
            &mut size,
            FALSE,
            u32::from(AF_INET),
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if result != NO_ERROR {
        return None;
    }
    // SAFETY: on NO_ERROR the buffer starts with a MIB_TCPTABLE_OWNER_PID
    // header; the pointer is aligned and the buffer is large enough.
    let (count, rows) = unsafe {
        let table = &*(buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        (table.dwNumEntries as usize, table.table.as_ptr())
    };
    for index in 0..count {
        // SAFETY: `rows` points to `count` consecutive row entries returned by
        // the API; `index` is strictly below `count`.
        let row_pointer = unsafe { rows.add(index) };
        // SAFETY: `row_pointer` is one of those valid row entries.
        let (local_port, state, owner) = unsafe {
            let row = &*row_pointer;
            (
                u16::from_be(row.dwLocalPort as u16),
                row.dwState,
                row.dwOwningPid,
            )
        };
        if local_port == port && state == MIB_TCP_STATE_LISTEN {
            return Some(owner);
        }
    }
    None
}

fn owner_pid_v6(port: u16) -> Option<u32> {
    let mut size: u32 = 0;
    // SAFETY: null output buffer with size 0 is the documented way to query
    // the required buffer size; `size` is a valid out-parameter.
    unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            FALSE,
            u32::from(AF_INET6),
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if size == 0 {
        return None;
    }
    let mut buffer = vec![0u8; size as usize];
    // SAFETY: `buffer` has at least `size` bytes and `size` is a valid
    // in/out parameter for this call.
    let result = unsafe {
        GetExtendedTcpTable(
            buffer.as_mut_ptr() as *mut c_void,
            &mut size,
            FALSE,
            u32::from(AF_INET6),
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if result != NO_ERROR {
        return None;
    }
    // SAFETY: on NO_ERROR the buffer starts with a MIB_TCP6TABLE_OWNER_PID
    // header; the pointer is aligned and the buffer is large enough.
    let (count, rows) = unsafe {
        let table = &*(buffer.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
        (table.dwNumEntries as usize, table.table.as_ptr())
    };
    for index in 0..count {
        // SAFETY: `rows` points to `count` consecutive row entries returned by
        // the API; `index` is strictly below `count`.
        let row_pointer = unsafe { rows.add(index) };
        // SAFETY: `row_pointer` is one of those valid row entries.
        let (local_port, state, owner) = unsafe {
            let row = &*row_pointer;
            (
                u16::from_be(row.dwLocalPort as u16),
                row.dwState,
                row.dwOwningPid,
            )
        };
        if local_port == port && state == MIB_TCP_STATE_LISTEN {
            return Some(owner);
        }
    }
    None
}

impl PortInspector for WindowsPortInspector {
    fn check(&self, port: u16) -> Result<PortStatus, MarshalError> {
        if let Some(pid) = owner_pid(port) {
            return Ok(PortStatus {
                port,
                listening: true,
                owner_pid: Some(pid),
            });
        }
        let v4_free = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok();
        let v6_free = TcpListener::bind((Ipv6Addr::LOCALHOST, port)).is_ok();
        if v4_free && v6_free {
            Ok(PortStatus {
                port,
                listening: false,
                owner_pid: None,
            })
        } else {
            Ok(PortStatus {
                port,
                listening: true,
                owner_pid: owner_pid(port),
            })
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortConflictDiagnostic {
    pub port: u16,
    pub owner_pid: Option<u32>,
    pub owner_name: String,
    pub suggested_port: Option<u16>,
}

/// Deterministic TCP bind check on `127.0.0.1` starting at `start_port`.
pub fn find_next_free_port(start_port: u16, max_attempts: u16) -> Option<u16> {
    let start = u32::from(start_port.max(1));
    for offset in 0..u32::from(max_attempts) {
        let candidate = start + offset;
        if candidate > u32::from(u16::MAX) {
            break;
        }
        let port = candidate as u16;
        if TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
            return Some(port);
        }
    }
    None
}

fn default_port_probe_start(port: u16) -> u16 {
    match port {
        80 => 8080,
        443 => 8443,
        3306 => 3307,
        8025 => 8026,
        _ => port.saturating_add(1),
    }
}

pub fn diagnose_port_conflict(port: u16) -> PortConflictDiagnostic {
    let pid = owner_pid(port);
    let owner_name = pid
        .and_then(|p| crate::WindowsSupervisor::new().identity(p).ok())
        .and_then(|id| {
            id.image_path
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "another process".to_string());
    let probe_start = default_port_probe_start(port);
    let suggested_port = find_next_free_port(probe_start, 50);
    PortConflictDiagnostic {
        port,
        owner_pid: pid,
        owner_name,
        suggested_port,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn find_next_free_port_skips_bound_loopback_port() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let bound_port = listener.local_addr().unwrap().port();
        let next = find_next_free_port(bound_port, 10).unwrap();
        assert_ne!(next, bound_port);
        assert!(next > bound_port);
    }
}

//! Fixed, read-only public approval store. No registry write or key-provider API.
use marshal_core::MarshalError;
use std::ptr::{null, null_mut};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::{
            ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT, SE_OBJECT_TYPE,
            SE_REGISTRY_KEY,
        },
        GetAce, GetTokenInformation, TokenUser, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER,
    },
    System::{
        Registry::{
            RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
            KEY_WOW64_64KEY, REG_BINARY, REG_QWORD,
        },
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
};

fn fail(operation: &str) -> MarshalError {
    MarshalError::PrivilegeBoundary(format!(
        "pairing policy {operation}; have the custodian verify the fixed 64-bit HKLM review or runtime record, floor and protected permissions"
    ))
}

struct RegKey(HKEY);
impl Drop for RegKey {
    fn drop(&mut self) {
        // SAFETY: this object owns one successfully opened registry handle.
        unsafe { RegCloseKey(self.0) };
    }
}
struct Allocation(PSECURITY_DESCRIPTOR);
impl Drop for Allocation {
    fn drop(&mut self) {
        // SAFETY: GetSecurityInfo allocated this descriptor with LocalAlloc.
        unsafe { LocalFree(self.0) };
    }
}

fn sid_text(sid: PSID) -> Result<String, MarshalError> {
    let mut text = null_mut();
    // SAFETY: SID comes from an OS-returned descriptor/token; text is an owned output pointer.
    if sid.is_null() || unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(fail("has an unreadable identity"));
    }
    let mut length = 0;
    while length < 184 {
        let character = text.wrapping_add(length);
        // SAFETY: length is within the OS-returned terminated SID string.
        if unsafe { *character } == 0 {
            break;
        }
        length += 1;
    }
    let result = if length == 184 {
        Err(fail("has an oversized identity"))
    } else {
        // SAFETY: length is within the OS-returned, terminated SID string.
        String::from_utf16(unsafe { std::slice::from_raw_parts(text, length) })
            .map_err(|_| fail("has invalid identity encoding"))
    };
    // SAFETY: ConvertSidToStringSidW allocated this string with LocalAlloc.
    unsafe { LocalFree(text.cast()) };
    result
}

fn custodian(sid: &str) -> bool {
    sid == "S-1-5-18" || sid == "S-1-5-32-544"
}

fn permitted_grant(mask: u32, principal: &str, forbidden: u32) -> bool {
    mask & (forbidden | 0x4000_0000 | 0x1000_0000 | 0x0200_0000) == 0 || custodian(principal)
}

fn protected_object(
    handle: windows_sys::Win32::Foundation::HANDLE,
    kind: SE_OBJECT_TYPE,
    forbidden: u32,
) -> Result<(), MarshalError> {
    let mut owner = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: held registry handle; all output pointers refer to writable local variables.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            kind,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 || descriptor.is_null() {
        return Err(fail("ACL query failed"));
    }
    let _allocation = Allocation(descriptor);
    if !custodian(&sid_text(owner)?) || dacl.is_null() {
        return Err(fail("owner or DACL is unprotected"));
    }
    // SAFETY: dacl is part of the live descriptor returned by GetSecurityInfo.
    let count = unsafe { (*dacl).AceCount };
    for index in 0..u32::from(count) {
        let mut ace = null_mut();
        // SAFETY: live ACL, bounded ACE index, writable output pointer.
        if unsafe { GetAce(dacl, index, &mut ace) } == 0 || ace.is_null() {
            return Err(fail("ACE query failed"));
        }
        // SAFETY: GetAce returned a live ACE whose common prefix is ACE_HEADER.
        let header = unsafe { &*ace.cast::<ACE_HEADER>() };
        if header.AceFlags & 0x08 != 0 {
            continue;
        } // INHERIT_ONLY_ACE has no effect on this key.
        if header.AceType == 1 {
            continue;
        } // A deny ACE never grants replacement rights.
        if header.AceType != 0 || header.AceSize < 12 {
            return Err(fail("uses an unsupported effective ACE"));
        }
        let mask_pointer = ace.cast::<u8>().wrapping_add(4).cast::<u32>();
        // SAFETY: a standard ACCESS_ALLOWED_ACE has a u32 mask at byte 4.
        let mask = unsafe { std::ptr::read_unaligned(mask_pointer) };
        // KEY_SET_VALUE, CREATE_SUB_KEY, CREATE_LINK, DELETE, WRITE_DAC, WRITE_OWNER,
        // GENERIC_WRITE, GENERIC_ALL and MAXIMUM_ALLOWED are conservatively forbidden.
        if mask & (forbidden | 0x4000_0000 | 0x1000_0000 | 0x0200_0000) != 0 {
            // SAFETY: standard ACCESS_ALLOWED_ACE stores the OS-validated SID at byte 8.
            let sid = unsafe { ace.cast::<u8>().add(8).cast() };
            if !permitted_grant(mask, &sid_text(sid)?, forbidden) {
                return Err(fail("grants an untrusted principal replacement rights"));
            }
        }
    }
    Ok(())
}

fn protected(key: HKEY) -> Result<(), MarshalError> {
    protected_object(key.cast(), SE_REGISTRY_KEY, 0x000d_0026)
}

pub(crate) fn protected_reviewer_component(
    handle: windows_sys::Win32::Foundation::HANDLE,
    immediate: bool,
) -> Result<(), MarshalError> {
    // File/immediate directory include all writes. Higher ancestry prevents
    // replacement/deletion and ACL takeover without prohibiting unrelated children.
    let forbidden = if immediate { 0x000d_0156 } else { 0x000d_0040 };
    protected_object(handle, SE_FILE_OBJECT, forbidden)
}

fn open(parent: HKEY, name: &str) -> Result<RegKey, MarshalError> {
    let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut handle = null_mut();
    // SAFETY: live parent/predefined HKLM handle, terminated name and writable output.
    if unsafe {
        RegOpenKeyExW(
            parent,
            wide.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut handle,
        )
    } != 0
    {
        return Err(fail("is missing or unreadable"));
    }
    let key = RegKey(handle);
    protected(key.0)?;
    Ok(key)
}

fn value(key: HKEY, name: &str, expected_type: u32) -> Result<Vec<u8>, MarshalError> {
    let name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut data = vec![0u8; 16384];
    let mut size = data.len() as u32;
    let mut kind = 0;
    // SAFETY: held readable key, valid bounded byte buffer and writable size/type outputs.
    let status = unsafe {
        RegQueryValueExW(
            key,
            name.as_ptr(),
            null(),
            &mut kind,
            data.as_mut_ptr(),
            &mut size,
        )
    };
    if status != 0 || kind != expected_type || size == 0 || size as usize > data.len() {
        return Err(fail(
            "value is missing, changing, oversized or has the wrong type",
        ));
    }
    data.truncate(size as usize);
    Ok(data)
}

pub(crate) fn current_sid() -> Result<String, MarshalError> {
    // SAFETY: querying the current process pseudo handle has no side effects.
    let process = unsafe { GetCurrentProcess() };
    let mut raw = null_mut();
    // SAFETY: live process, query-only rights, writable owned-token output.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut raw) } == 0 {
        return Err(fail("cannot query the reviewer token"));
    }
    let token = crate::ipc_io::Handle(raw);
    // usize storage supplies alignment for TOKEN_USER and all SID data.
    let mut data = [0usize; 128];
    let mut size = 0;
    // SAFETY: live query token and aligned, bounded writable token-information storage.
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            data.as_mut_ptr().cast(),
            std::mem::size_of_val(&data) as u32,
            &mut size,
        )
    } == 0
        || size as usize > std::mem::size_of_val(&data)
        || (size as usize) < std::mem::size_of::<TOKEN_USER>()
    {
        return Err(fail("cannot read the reviewer SID"));
    }
    // SAFETY: successful TokenUser query populated aligned storage of sufficient size.
    let user = unsafe { &*data.as_ptr().cast::<TOKEN_USER>() };
    sid_text(user.User.Sid)
}

pub(crate) struct ApprovalStore {
    handles: Vec<RegKey>,
    leaf: &'static str,
    name: &'static str,
    pub bytes: Vec<u8>,
    pub floor: u64,
}

/// Private read-side boundary. The executable always constructs ApprovalStore.
/// Test implementations have no runtime selection or trust-installation route.
pub(crate) trait ApprovalSource {
    fn snapshot(&self) -> (&[u8], u64);
    fn unchanged(&self) -> Result<(), MarshalError>;
}

impl ApprovalSource for ApprovalStore {
    fn snapshot(&self) -> (&[u8], u64) {
        (&self.bytes, self.floor)
    }

    fn unchanged(&self) -> Result<(), MarshalError> {
        self.revalidate()
    }
}
impl ApprovalStore {
    pub fn read() -> Result<Self, MarshalError> {
        Self::load("PairingReview", "ApprovalV2")
    }
    pub fn runtime() -> Result<Self, MarshalError> {
        Self::load("PairingRuntime", "ActiveV2")
    }
    fn load(leaf: &'static str, name: &'static str) -> Result<Self, MarshalError> {
        let software = open(HKEY_LOCAL_MACHINE, "SOFTWARE")?;
        let marshal = open(software.0, "Marshal")?;
        let review = open(marshal.0, leaf)?;
        let bytes = value(review.0, name, REG_BINARY)?;
        let minimum = value(review.0, "MinimumEpoch", REG_QWORD)?;
        let floor = u64::from_le_bytes(
            minimum
                .as_slice()
                .try_into()
                .map_err(|_| fail("minimum epoch is malformed"))?,
        );
        if floor == 0 {
            return Err(fail("minimum epoch is zero"));
        }
        Ok(Self {
            handles: vec![software, marshal, review],
            leaf,
            name,
            bytes,
            floor,
        })
    }
    fn revalidate(&self) -> Result<(), MarshalError> {
        for key in &self.handles {
            protected(key.0)?;
        }
        let key = self
            .handles
            .last()
            .ok_or_else(|| fail("store handle is missing"))?;
        let fresh = Self::load(self.leaf, self.name)?;
        if fresh.snapshot() != self.snapshot()
            || value(key.0, self.name, REG_BINARY)? != self.bytes
            || value(key.0, "MinimumEpoch", REG_QWORD)? != self.floor.to_le_bytes()
        {
            return Err(fail("changed during verification"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn ordinary_principals_receive_only_read_permissions() {
        for mask in [
            0x2, 0x4, 0x20, 0x10000, 0x40000, 0x80000, 0x40000000, 0x10000000, 0x02000000,
        ] {
            assert!(!super::permitted_grant(
                mask,
                "S-1-5-21-1-2-3-1001",
                0xd0026
            ));
            assert!(super::permitted_grant(mask, "S-1-5-18", 0xd0026));
            assert!(super::permitted_grant(mask, "S-1-5-32-544", 0xd0026));
        }
        assert!(super::permitted_grant(0x20019, "S-1-1-0", 0xd0026));
        assert!(!super::custodian("S-1-5-21-1-2-3-500"));
    }
}

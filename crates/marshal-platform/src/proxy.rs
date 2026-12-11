//! Windows WinINET System Proxy inspection and explicitly requested local/TLD `ProxyOverride` bypass.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::time::Duration;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const INTERNET_SETTINGS_KEY: &str =
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const INTERNET_OPTION_REFRESH: u32 = 37;
const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;

#[link(name = "wininet")]
extern "system" {
    fn InternetSetOptionW(
        hinternet: *mut std::ffi::c_void,
        dwoption: u32,
        lpbuffer: *mut std::ffi::c_void,
        dwbufferlength: u32,
    ) -> i32;
}

/// Normalizes a Windows `ProxyServer` registry value (e.g. `127.0.0.1:10808` or
/// `http=127.0.0.1:8080;https=127.0.0.1:8080`) into a proxy URL (`http://...`).
pub fn normalize_proxy_server(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let selected = if trimmed.contains('=') {
        let mut https_val = None;
        let mut http_val = None;
        let mut socks_val = None;
        let mut first_val = None;
        for part in trimmed.split(';') {
            let part = part.trim();
            let Some((scheme, addr)) = part.split_once('=') else {
                continue;
            };
            let addr = addr.trim();
            if addr.is_empty() {
                continue;
            }
            if first_val.is_none() {
                first_val = Some(addr.to_string());
            }
            match scheme.trim().to_ascii_lowercase().as_str() {
                "https" => https_val = Some(format_proxy_addr("http", addr)),
                "http" => http_val = Some(format_proxy_addr("http", addr)),
                "socks" | "socks5" => socks_val = Some(format_proxy_addr("socks5", addr)),
                _ => {}
            }
        }
        https_val
            .or(http_val)
            .or(socks_val)
            .or_else(|| first_val.map(|a| format_proxy_addr("http", &a)))?
    } else {
        format_proxy_addr("http", trimmed)
    };
    Some(selected)
}

fn format_proxy_addr(default_scheme: &str, addr: &str) -> String {
    let lower = addr.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("socks5://")
        || lower.starts_with("socks://")
    {
        addr.to_string()
    } else {
        format!("{default_scheme}://{addr}")
    }
}

/// Merges `localhost`, `127.0.0.1`, `[::1]`, `*.<tld>`, and `<local>` into a semicolon-separated
/// Windows `ProxyOverride` string without removing or duplicating existing entries.
pub fn merge_proxy_override(existing: &str, tld: &str) -> String {
    let clean_tld = tld.trim().trim_start_matches('.').to_ascii_lowercase();
    let tld_token = if clean_tld.is_empty() {
        "*.test".to_string()
    } else {
        format!("*.{clean_tld}")
    };

    let mut items: Vec<String> = Vec::new();
    let mut had_local = false;

    for raw in existing.split(';') {
        let entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        if entry.eq_ignore_ascii_case("<local>") {
            had_local = true;
            continue;
        }
        if !items.iter().any(|e| e.eq_ignore_ascii_case(entry)) {
            items.push(entry.to_string());
        }
    }

    for required in ["localhost", "127.0.0.1", "[::1]", tld_token.as_str()] {
        if !items.iter().any(|e| e.eq_ignore_ascii_case(required)) {
            items.push(required.to_string());
        }
    }

    if had_local || !items.iter().any(|e| e.eq_ignore_ascii_case("<local>")) {
        items.push("<local>".to_string());
    }

    items.join(";")
}

fn reg_query_value(value_name: &str) -> Option<String> {
    let output = Command::new("reg.exe")
        .args(["query", INTERNET_SETTINGS_KEY, "/v", value_name])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(value_name) {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() >= 2 && parts[0].starts_with("REG_") {
                if let Some(pos) = rest.find(parts[0]) {
                    let after_type = &rest[pos + parts[0].len()..];
                    return Some(after_type.trim().to_string());
                }
            }
        }
    }
    None
}

/// Reads the active Windows System Proxy URL from `HKCU\...\Internet Settings` if `ProxyEnable == 1`.
pub fn read_windows_system_proxy() -> Option<String> {
    let enabled = reg_query_value("ProxyEnable")?;
    let is_enabled = enabled == "0x1" || enabled == "1";
    if !is_enabled {
        return None;
    }
    let server = reg_query_value("ProxyServer")?;
    normalize_proxy_server(&server)
}

/// Parses a `127.0.0.1:<port>` or `localhost:<port>` `SocketAddr` from a Windows `ProxyServer` value.
pub fn parse_loopback_proxy_addr(raw: &str) -> Option<SocketAddr> {
    let normalized = normalize_proxy_server(raw)?;
    let without_scheme = normalized
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(&normalized);
    let host_port = without_scheme.split('/').next()?.trim();
    if let Ok(addr) = host_port.parse::<SocketAddr>() {
        return addr.ip().is_loopback().then_some(addr);
    }
    let (host, port_str) = host_port.rsplit_once(':')?;
    let port: u16 = port_str.parse().ok()?;
    if host.eq_ignore_ascii_case("localhost") {
        Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
    } else {
        None
    }
}

/// Returns `true` when Windows System Proxy (`ProxyEnable == 1`), a PAC script (`AutoConfigURL`),
/// or an actively listening local loopback proxy (`ProxyServer = 127.0.0.1:<port>`) is detected.
pub fn is_system_proxy_or_pac_active() -> bool {
    let proxy_enabled = reg_query_value("ProxyEnable").is_some_and(|v| v == "0x1" || v == "1");
    if proxy_enabled {
        return true;
    }
    if reg_query_value("AutoConfigURL").is_some_and(|v| !v.trim().is_empty()) {
        return true;
    }
    if let Some(server) = reg_query_value("ProxyServer") {
        if let Some(addr) = parse_loopback_proxy_addr(&server) {
            if TcpStream::connect_timeout(&addr, Duration::from_millis(50)).is_ok() {
                return true;
            }
        }
    }
    false
}

/// Ensures `localhost`, `127.0.0.1`, `[::1]`, `<local>`, and `*.<tld>` are in Windows
/// `ProxyOverride` and notifies WinINET so open browsers bypass the VPN proxy immediately.
pub fn ensure_local_proxy_bypass(tld: &str) -> Result<bool, String> {
    crate::require_unprivileged_process().map_err(|e| format!("{}: {e}", e.code()))?;
    let changed = update_proxy_bypass_at_key(
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        tld,
    )?;
    if changed {
        notify_wininet_proxy_changed()?;
    }
    Ok(changed)
}

// Private target seam for isolated registry regression fixtures. The public API
// never accepts a caller-supplied key and is called only by explicit UI action.
fn update_proxy_bypass_at_key(subkey: &str, tld: &str) -> Result<bool, String> {
    use windows_sys::Win32::System::Registry::{
        RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY_CURRENT_USER, KEY_QUERY_VALUE,
        KEY_SET_VALUE, REG_SZ,
    };
    if !tld
        .trim_start_matches('.')
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        || tld.is_empty()
    {
        return Err(
            "invalid local TLD; review hostname preferences before applying proxy bypass".into(),
        );
    }
    let key_name: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let mut raw = std::ptr::null_mut();
    // SAFETY: NUL-terminated key name, writable handle output, no retained pointers.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            key_name.as_ptr(),
            0,
            KEY_QUERY_VALUE | KEY_SET_VALUE,
            &mut raw,
        )
    };
    if status != 0 {
        return Err(format!(
            "open current-user proxy settings failed ({status}); settings unchanged"
        ));
    }
    struct Key(windows_sys::Win32::System::Registry::HKEY);
    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: owned registry handle, closed exactly once.
            unsafe { windows_sys::Win32::System::Registry::RegCloseKey(self.0) };
        }
    }
    let key = Key(raw);
    let name: Vec<u16> = "ProxyOverride".encode_utf16().chain(Some(0)).collect();
    let mut kind = 0;
    let mut size = 0;
    // SAFETY: live key and writable metadata outputs; null data requests size only.
    let status = unsafe {
        RegQueryValueExW(
            key.0,
            name.as_ptr(),
            std::ptr::null(),
            &mut kind,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    let current = if status == 2 {
        String::new()
    } else {
        if status != 0 || kind != REG_SZ || size > 1_048_576 || size % 2 != 0 {
            return Err(format!("read ProxyOverride failed or unsupported value type ({status}, type {kind}); settings unchanged"));
        }
        let mut bytes = vec![0u16; size as usize / 2];
        let capacity = size;
        // SAFETY: aligned buffer has capacity bytes; errors (including concurrent growth) are checked.
        let status = unsafe {
            RegQueryValueExW(
                key.0,
                name.as_ptr(),
                std::ptr::null(),
                &mut kind,
                bytes.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if status != 0 || size > capacity || size % 2 != 0 || kind != REG_SZ {
            return Err(format!("read ProxyOverride changed/failed ({status}); settings unchanged, retry after review"));
        }
        bytes.truncate(size as usize / 2);
        if bytes.last() == Some(&0) {
            bytes.pop();
        }
        if bytes.contains(&0) {
            return Err("ProxyOverride contains embedded NUL; settings unchanged".into());
        }
        String::from_utf16(&bytes)
            .map_err(|e| format!("ProxyOverride is invalid UTF-16: {e}; settings unchanged"))?
    };
    let merged = merge_proxy_override(&current, tld);
    if merged == current {
        return Ok(false);
    }
    let value: Vec<u16> = merged.encode_utf16().chain(Some(0)).collect();
    // SAFETY: value provides the exact initialized byte count for a NUL-terminated REG_SZ.
    let status = unsafe {
        RegSetValueExW(
            key.0,
            name.as_ptr(),
            0,
            REG_SZ,
            value.as_ptr().cast(),
            (value.len() * 2) as u32,
        )
    };
    if status != 0 {
        return Err(format!("write ProxyOverride failed ({status}); review permissions and current value before retrying"));
    }
    Ok(true)
}

fn notify_wininet_proxy_changed() -> Result<(), String> {
    // SAFETY: Passing null handle/buffer with INTERNET_OPTION_SETTINGS_CHANGED is the
    // documented WinINET mechanism to broadcast proxy changes without pointer preconditions.
    unsafe {
        let ok = InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null_mut(),
            0,
        );
        if ok == 0 {
            return Err("ProxyOverride was written but WinINET notification failed; inspect settings and refresh applications".into());
        }
    }
    // SAFETY: Refreshing WinINET settings with null handle/buffer has no pointer preconditions.
    unsafe {
        let ok = InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null_mut(),
            0,
        );
        if ok == 0 {
            return Err("ProxyOverride was written but WinINET notification failed; inspect settings and refresh applications".into());
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{merge_proxy_override, normalize_proxy_server, parse_loopback_proxy_addr};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    #[test]
    fn merges_proxy_override_preserving_vpn_entries_and_local_last() {
        assert_eq!(
            merge_proxy_override("", "test"),
            "localhost;127.0.0.1;[::1];*.test;<local>"
        );
        assert_eq!(
            merge_proxy_override("10.*;*.corp.local;<local>;localhost", ".test"),
            "10.*;*.corp.local;localhost;127.0.0.1;[::1];*.test;<local>"
        );
        assert_eq!(
            merge_proxy_override("localhost;127.0.0.1;[::1];*.test;<local>", "test"),
            "localhost;127.0.0.1;[::1];*.test;<local>"
        );
    }

    #[test]
    fn normalizes_windows_proxy_server_formats() {
        assert_eq!(normalize_proxy_server(""), None);
        assert_eq!(
            normalize_proxy_server("127.0.0.1:10808").as_deref(),
            Some("http://127.0.0.1:10808")
        );
        assert_eq!(
            normalize_proxy_server("http=127.0.0.1:8080;https=127.0.0.1:8443").as_deref(),
            Some("http://127.0.0.1:8443")
        );
        assert_eq!(
            normalize_proxy_server("socks=127.0.0.1:1080").as_deref(),
            Some("socks5://127.0.0.1:1080")
        );
    }

    #[test]
    fn parses_loopback_proxy_addrs_only() {
        assert_eq!(
            parse_loopback_proxy_addr("http://127.0.0.1:12334"),
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12334))
        );
        assert_eq!(
            parse_loopback_proxy_addr("localhost:10808"),
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 10808))
        );
        assert_eq!(parse_loopback_proxy_addr("192.168.1.5:8080"), None);
    }
    #[test]
    fn isolated_registry_merge_preserves_values_and_rejects_unreadable_or_wrong_type() {
        use super::update_proxy_bypass_at_key;
        use std::process::Command;
        let subkey = format!("Software\\MarshalBundleDTest-{}", std::process::id());
        let full = format!("HKCU\\{subkey}");
        struct Cleanup(String);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = Command::new("reg.exe")
                    .args(["delete", &self.0, "/f"])
                    .output();
            }
        }
        let _cleanup = Cleanup(full.clone());
        for (name, value) in [
            ("ProxyOverride", "10.*;*.corp.local"),
            ("ProxyServer", "fixture.invalid:9999"),
        ] {
            assert!(Command::new("reg.exe")
                .args(["add", &full, "/v", name, "/t", "REG_SZ", "/d", value, "/f"])
                .output()
                .unwrap()
                .status
                .success());
        }
        assert!(update_proxy_bypass_at_key(&subkey, "test").unwrap());
        assert!(!update_proxy_bypass_at_key(&subkey, "test").unwrap());
        let output = Command::new("reg.exe")
            .args(["query", &full])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(text.contains("10.*;*.corp.local;localhost;127.0.0.1;[::1];*.test;<local>"));
        assert!(text.contains("fixture.invalid:9999"));
        assert!(update_proxy_bypass_at_key(&subkey, "test;*.*").is_err());
        assert!(Command::new("reg.exe")
            .args([
                "add",
                &full,
                "/v",
                "ProxyOverride",
                "/t",
                "REG_DWORD",
                "/d",
                "7",
                "/f"
            ])
            .output()
            .unwrap()
            .status
            .success());
        assert!(update_proxy_bypass_at_key(&subkey, "test").is_err());
        let after = Command::new("reg.exe")
            .args(["query", &full, "/v", "ProxyOverride"])
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&after.stdout).contains("0x7"));
        assert!(update_proxy_bypass_at_key(&format!("{subkey}\\missing"), "test").is_err());
    }
}

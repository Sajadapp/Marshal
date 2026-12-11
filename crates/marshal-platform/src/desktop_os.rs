//! Windows desktop OS helpers: HKCU startup registration, local IPv4, browser/explorer/terminal launch.

use std::fs;
use std::net::UdpSocket;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use marshal_core::{MarshalError, StartupRegistry};

const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
const VALUE_NAME: &str = "Marshal";

pub struct WindowsStartupRegistry {
    key_path: String,
    value_name: String,
}

impl Default for WindowsStartupRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsStartupRegistry {
    pub fn new() -> Self {
        Self {
            key_path: RUN_KEY.to_string(),
            value_name: VALUE_NAME.to_string(),
        }
    }

    pub fn with_key(key_path: impl Into<String>, value_name: impl Into<String>) -> Self {
        Self {
            key_path: key_path.into(),
            value_name: value_name.into(),
        }
    }
}

impl StartupRegistry for WindowsStartupRegistry {
    fn is_enabled(&self) -> Result<bool, MarshalError> {
        let out = Command::new("reg.exe")
            .args(["query", &self.key_path, "/v", &self.value_name])
            .output()
            .map_err(|e| MarshalError::Platform {
                operation: "reg query".into(),
                detail: e.to_string(),
            })?;
        Ok(out.status.success())
    }

    fn set_enabled(&self, executable: &Path, enabled: bool) -> Result<(), MarshalError> {
        crate::require_unprivileged_process()?;
        if enabled {
            let quoted = format!("\"{}\"", executable.display());
            let out = Command::new("reg.exe")
                .args([
                    "add",
                    &self.key_path,
                    "/v",
                    &self.value_name,
                    "/t",
                    "REG_SZ",
                    "/d",
                    &quoted,
                    "/f",
                ])
                .output()
                .map_err(|e| MarshalError::Platform {
                    operation: "reg add".into(),
                    detail: e.to_string(),
                })?;
            if !out.status.success() {
                return Err(MarshalError::Platform {
                    operation: "reg add".into(),
                    detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
                });
            }
        } else if self.is_enabled()? {
            let out = Command::new("reg.exe")
                .args(["delete", &self.key_path, "/v", &self.value_name, "/f"])
                .output()
                .map_err(|e| MarshalError::Platform {
                    operation: "reg delete".into(),
                    detail: e.to_string(),
                })?;
            if !out.status.success() {
                return Err(MarshalError::Platform {
                    operation: "reg delete".into(),
                    detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
                });
            }
        }
        Ok(())
    }
}

/// Detect the host's primary local IPv4 address offline, falling back to `127.0.0.1`.
pub fn local_ipv4() -> String {
    let Ok(socket) = UdpSocket::bind("0.0.0.0:0") else {
        return "127.0.0.1".to_string();
    };
    if socket.connect("8.8.8.8:80").is_err() {
        return "127.0.0.1".to_string();
    }
    socket
        .local_addr()
        .map(|addr| addr.ip().to_string())
        .unwrap_or_else(|_| "127.0.0.1".to_string())
}

pub fn open_url(url: &str) -> Result<(), MarshalError> {
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Err(MarshalError::InvalidInput(format!("unsafe URL: {url}")));
    }
    Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn()
        .map_err(|e| MarshalError::io("open_url", e))?;
    Ok(())
}

pub fn open_explorer(dir: &Path) -> Result<(), MarshalError> {
    Command::new("explorer.exe")
        .arg(dir)
        .spawn()
        .map_err(|e| MarshalError::io(dir.display().to_string(), e))?;
    Ok(())
}

pub fn launch_terminal(dir: &Path, env_vars: &[(String, String)]) -> Result<(), MarshalError> {
    let mut wt = Command::new("wt.exe");
    wt.arg("-d").arg(dir);
    for (k, v) in env_vars {
        wt.env(k, v);
    }
    if wt.spawn().is_ok() {
        return Ok(());
    }
    let mut ps = Command::new("powershell.exe");
    ps.args(["-NoExit"]).current_dir(dir);
    for (k, v) in env_vars {
        ps.env(k, v);
    }
    ps.spawn()
        .map_err(|e| MarshalError::io("powershell.exe", e))?;
    Ok(())
}

fn find_notepad_pp() -> Option<PathBuf> {
    [
        r"C:\Program Files\Notepad++\notepad++.exe",
        r"C:\Program Files (x86)\Notepad++\notepad++.exe",
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|p| p.is_file())
}

pub fn open_file_in_editor(path: &Path, default_content: &str) -> Result<(), MarshalError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| MarshalError::io(parent.display().to_string(), e))?;
    }
    if !path.exists() {
        fs::write(path, default_content.as_bytes())
            .map_err(|e| MarshalError::io(path.display().to_string(), e))?;
    }
    let editor = find_notepad_pp().unwrap_or_else(|| PathBuf::from("notepad.exe"));
    Command::new(editor)
        .arg(path)
        .spawn()
        .map_err(|e| MarshalError::io(path.display().to_string(), e))?;
    Ok(())
}

pub fn launch_notepad_pp() -> Result<bool, MarshalError> {
    if let Some(npp) = find_notepad_pp() {
        Command::new(npp)
            .spawn()
            .map_err(|e| MarshalError::io("notepad++.exe", e))?;
        Ok(true)
    } else {
        Command::new("notepad.exe")
            .spawn()
            .map_err(|e| MarshalError::io("notepad.exe", e))?;
        Ok(false)
    }
}

pub fn launch_heidisql() -> Result<bool, MarshalError> {
    let found = [
        r"C:\Program Files\HeidiSQL\heidisql.exe",
        r"C:\Program Files (x86)\HeidiSQL\heidisql.exe",
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|p| p.is_file());
    if let Some(exe) = found {
        Command::new(exe)
            .spawn()
            .map_err(|e| MarshalError::io("heidisql.exe", e))?;
        Ok(true)
    } else {
        Ok(false)
    }
}

pub fn run_netstat() -> Result<String, MarshalError> {
    let out = Command::new("netstat.exe")
        .args(["-ano", "-p", "TCP"])
        .output()
        .map_err(|e| MarshalError::Platform {
            operation: "netstat.exe".into(),
            detail: e.to_string(),
        })?;
    let text = String::from_utf8_lossy(&out.stdout);
    let listening: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("LISTENING") || l.trim_start().starts_with("Proto"))
        .take(80)
        .collect();
    if listening.is_empty() {
        Ok(text.lines().take(60).collect::<Vec<_>>().join("\n"))
    } else {
        Ok(listening.join("\n"))
    }
}

/// Resolve the OS-controlled hosts target without trusting environment variables.
pub fn system_hosts_path() -> Result<PathBuf, marshal_core::MarshalError> {
    let mut buffer = vec![0u16; 32_768];
    // SAFETY: buffer owns the stated number of writable UTF-16 elements.
    let size = unsafe {
        windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW(
            buffer.as_mut_ptr(),
            buffer.len() as u32,
        )
    } as usize;
    if size == 0 || size >= buffer.len() {
        return Err(marshal_core::MarshalError::Platform {
            operation: "resolve system hosts directory".into(),
            detail: format!(
                "{}; check Windows installation",
                std::io::Error::last_os_error()
            ),
        });
    }
    Ok(PathBuf::from(String::from_utf16_lossy(&buffer[..size])).join("drivers/etc/hosts"))
}
/// Read OS-owned UI fonts for in-process rendering; never copy/distribute font files.
pub fn windows_ui_fonts() -> Result<Vec<(String, Vec<u8>)>, marshal_core::MarshalError> {
    use std::io::Read;
    let hosts = system_hosts_path()?;
    let windows = hosts
        .ancestors()
        .nth(4)
        .ok_or_else(|| marshal_core::MarshalError::Platform {
            operation: "locate Windows fonts".into(),
            detail: "system path has no Windows parent; repair Windows".into(),
        })?;
    let mut fonts = Vec::new();
    for name in ["segoeui.ttf", "consola.ttf", "seguisym.ttf"] {
        let path = windows.join("Fonts").join(name);
        let mut bytes = Vec::new();
        std::fs::File::open(&path)
            .and_then(|f| f.take(16 * 1024 * 1024 + 1).read_to_end(&mut bytes))
            .map_err(|e| {
                marshal_core::MarshalError::io(
                    format!("{}; restore Windows UI fonts", path.display()),
                    e,
                )
            })?;
        if bytes.is_empty() || bytes.len() > 16 * 1024 * 1024 {
            return Err(marshal_core::MarshalError::InvalidInput(
                "OS font empty/oversized; repair Windows fonts".into(),
            ));
        }
        fonts.push((name.into(), bytes));
    }
    Ok(fonts)
}

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Format CLI arguments into a Windows `CommandLineToArgvW`-compatible parameter string.
pub fn format_windows_args(args: &[String]) -> String {
    let mut out = String::new();
    for (idx, arg) in args.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        if !arg.is_empty() && !arg.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
            out.push_str(arg);
            continue;
        }
        out.push('"');
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            if ch == '\\' {
                backslashes += 1;
            } else if ch == '"' {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            } else {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
        for _ in 0..(backslashes * 2) {
            out.push('\\');
        }
        out.push('"');
    }
    out
}

pub fn resolve_system_helper_exe() -> Option<PathBuf> {
    let executable = std::env::current_exe().ok()?;
    canonical_adjacent_helper(&executable).ok()
}
fn canonical_adjacent_helper(executable: &Path) -> Result<PathBuf, MarshalError> {
    crate::path::reject_redirected_ancestors(executable)?;
    let directory = executable.parent().ok_or_else(|| {
        MarshalError::PrivilegeBoundary("application directory unavailable".into())
    })?;
    let candidate = directory.join("marshal-system.exe");
    crate::path::reject_redirected_ancestors(&candidate)?;
    let canonical =
        fs::canonicalize(&candidate).map_err(|e| MarshalError::io("adjacent system helper", e))?;
    if canonical.parent()
        != Some(
            fs::canonicalize(directory)
                .map_err(|e| MarshalError::io("application directory", e))?
                .as_path(),
        )
        || !canonical.is_file()
    {
        return Err(MarshalError::PrivilegeBoundary(
            "helper is not an ordinary adjacent executable".into(),
        ));
    }
    Ok(canonical)
}

/// The legacy command surface is translated to the authenticated one-shot broker.
pub fn run_elevated_system_helper(system_exe: &Path, args: &[String]) -> Result<(), String> {
    run_elevated_system_helper_checked(system_exe, args).map_err(|e| format!("{}: {e}", e.code()))
}
pub fn run_elevated_system_helper_checked(
    system_exe: &Path,
    args: &[String],
) -> Result<(), MarshalError> {
    crate::helper_protocol::legacy_request(system_exe, args)
}

/// Flush Windows DNS resolver cache quietly in the background.
pub fn flush_dns_cache() {
    let _ = Command::new("ipconfig.exe")
        .arg("/flushdns")
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

/// Read-only check whether `hosts_path` already maps `domain` (no admin required).
pub fn hosts_contains_domain_in_file(hosts_path: &Path, domain: &str) -> bool {
    let target = domain.trim().to_ascii_lowercase();
    if target.is_empty() {
        return false;
    }
    let Ok(text) = fs::read_to_string(hosts_path) else {
        return false;
    };
    for raw in text.lines() {
        let active = raw.split('#').next().unwrap_or("").trim();
        if active.is_empty() {
            continue;
        }
        let mut tokens = active.split_whitespace();
        let _ip = tokens.next();
        for host in tokens {
            if host.eq_ignore_ascii_case(&target) {
                return true;
            }
        }
    }
    false
}

/// Read-only check against `C:\Windows\System32\drivers\etc\hosts`.
pub fn hosts_contains_domain(domain: &str) -> bool {
    system_hosts_path().is_ok_and(|path| hosts_contains_domain_in_file(&path, domain))
}

fn find_code_editor() -> Option<(&'static str, PathBuf)> {
    let local_app_data = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let program_files = std::env::var_os("ProgramFiles").map(PathBuf::from);

    if let Some(ref lad) = local_app_data {
        let cursor_exe = lad.join("Programs").join("cursor").join("Cursor.exe");
        if cursor_exe.is_file() {
            return Some(("Cursor", cursor_exe));
        }
        let cursor_cmd = lad
            .join("Programs")
            .join("cursor")
            .join("resources")
            .join("app")
            .join("bin")
            .join("cursor.cmd");
        if cursor_cmd.is_file() {
            return Some(("Cursor", cursor_cmd));
        }
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            for bin in ["cursor.cmd", "cursor.exe"] {
                let c = dir.join(bin);
                if c.is_file() {
                    return Some(("Cursor", c));
                }
            }
        }
    }

    if let Some(ref lad) = local_app_data {
        let code_exe = lad
            .join("Programs")
            .join("Microsoft VS Code")
            .join("Code.exe");
        if code_exe.is_file() {
            return Some(("VS Code", code_exe));
        }
    }
    if let Some(ref pf) = program_files {
        let code_exe = pf.join("Microsoft VS Code").join("Code.exe");
        if code_exe.is_file() {
            return Some(("VS Code", code_exe));
        }
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            for bin in ["code.cmd", "code.exe"] {
                let c = dir.join(bin);
                if c.is_file() {
                    return Some(("VS Code", c));
                }
            }
        }
    }
    None
}

/// Launch Cursor or VS Code on `path` without flashing a console window; falls back to Explorer.
pub fn open_in_code_editor(path: &Path) -> Result<String, String> {
    if let Some((label, exe)) = find_code_editor() {
        let is_cmd = exe
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("cmd"));
        let mut cmd = if is_cmd {
            let mut c = Command::new("cmd.exe");
            c.arg("/C").arg(&exe).arg(path);
            c
        } else {
            let mut c = Command::new(&exe);
            c.arg(path);
            c
        };
        cmd.creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("failed to launch {label}: {e}"))?;
        return Ok(format!("Opened '{}' in {label}", path.display()));
    }
    open_explorer(path).map_err(|e| e.to_string())?;
    Ok(format!(
        "Opened '{}' in Windows Explorer (Cursor / VS Code not found)",
        path.display()
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn helper_launch_refuses_without_uac_or_executable_access() {
        let error = run_elevated_system_helper(
            Path::new("Z:/does-not-exist/marshal-system.exe"),
            &["hosts-sync".into(), "--confirm".into()],
        )
        .unwrap_err();
        assert!(error.starts_with("E_PRIVILEGE_BOUNDARY"));
    }
    #[test]
    fn local_ipv4_returns_valid_address() {
        let ip = local_ipv4();
        assert!(!ip.is_empty());
        assert!(ip.parse::<std::net::Ipv4Addr>().is_ok());
    }

    #[test]
    fn open_url_rejects_non_http_schemes() {
        assert!(open_url("file:///C:/Windows/win.ini").is_err());
    }

    #[test]
    fn hosts_contains_domain_parses_entries_and_ignores_comments() {
        let tmp = std::env::temp_dir().join(format!("marshal-hosts-chk-{}", std::process::id()));
        fs::write(
            &tmp,
            "# 127.0.0.1 commented.test\n127.0.0.1   localhost\n127.0.0.1   myblog.test  # inline comment\n",
        )
        .unwrap();
        assert!(hosts_contains_domain_in_file(&tmp, "myblog.test"));
        assert!(hosts_contains_domain_in_file(&tmp, "MYBLOG.TEST"));
        assert!(!hosts_contains_domain_in_file(&tmp, "commented.test"));
        assert!(!hosts_contains_domain_in_file(&tmp, "missing.test"));
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn format_windows_args_quotes_spaces_and_quotes_safely() {
        let args = vec![
            "hosts-sync".to_string(),
            "--root".to_string(),
            r"C:\Example Workspace\Marshal\root".to_string(),
            "--confirm".to_string(),
        ];
        assert_eq!(
            format_windows_args(&args),
            r#"hosts-sync --root "C:\Example Workspace\Marshal\root" --confirm"#
        );

        let tricky = vec![r#"a"b"#.to_string(), String::new()];
        assert_eq!(format_windows_args(&tricky), r#""a\"b" """#);
    }
}

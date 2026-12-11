use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Strips ANSI CSI escape sequences (e.g., `\x1b[32m`) from terminal output lines.
pub fn strip_ansi_codes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            let _ = chars.next();
            for seq_c in chars.by_ref() {
                if ('@'..='~').contains(&seq_c) {
                    break;
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// Extracts a `https://*.trycloudflare.com` URL from a `cloudflared` output line.
pub fn extract_trycloudflare_url(line: &str) -> Option<String> {
    extract_https_url_with_suffix(line, ".trycloudflare.com")
}

/// Extracts a `https://*.lhr.life` URL from `localhost.run` SSH output (stripping ANSI codes).
pub fn extract_localhost_run_url(line: &str) -> Option<String> {
    let clean = strip_ansi_codes(line);
    extract_https_url_with_suffix(&clean, ".lhr.life")
}

fn extract_https_url_with_suffix(line: &str, suffix: &str) -> Option<String> {
    line.match_indices("https://").find_map(|(start, _)| {
        let rest = &line[start..];
        let end = rest
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '|' | '"' | '\'' | ')' | ']' | '>' | ',')
            })
            .unwrap_or(rest.len());
        let candidate = rest[..end].trim_end_matches(['.', '/']);
        let host = candidate.strip_prefix("https://")?;
        // Check complete DNS labels, not just a suffix: userinfo, ports,
        // lookalike domains and malformed names must never become Share URLs.
        let valid = valid_public_host(host)?;
        (valid.ends_with(suffix) && valid.len() > suffix.len()).then(|| candidate.to_string())
    })
}

/// Checks whether a `cloudflared` log line indicates an edge tunnel connection is registered.
pub fn is_tunnel_registered(line: &str) -> bool {
    line.contains("Registered tunnel connection")
        || (line.contains("Connection ") && line.contains(" registered"))
}

fn is_fatal_cloudflared_line(line: &str) -> bool {
    if line.contains("cfd-features.argotunnel.com") || line.contains("Failed to fetch features") {
        return false;
    }
    line.contains("Initiating shutdown")
        || line.contains("hard_fail=true")
        || (line.contains("argotunnel.com") && line.contains("dnsquery"))
}

fn scan_bin_dir_for_cloudflared(bin_dir: &Path) -> Option<PathBuf> {
    if !bin_dir.is_dir() {
        return None;
    }
    let direct = bin_dir.join("cloudflared.exe");
    if direct.is_file() {
        return Some(direct);
    }
    let entries = std::fs::read_dir(bin_dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name.starts_with("cloudflared") {
            let exe = path.join("cloudflared.exe");
            if exe.is_file() {
                return Some(exe);
            }
            let nested = path.join("bin").join("cloudflared.exe");
            if nested.is_file() {
                return Some(nested);
            }
        }
    }
    None
}

/// Locates `cloudflared.exe` in `bin_dir` (if provided), `<root>/bin`, or system `PATH`.
pub fn find_cloudflared_exe(root: &Path, bin_dir: Option<&Path>) -> Option<PathBuf> {
    if let Some(custom_bin) = bin_dir {
        if let Some(found) = scan_bin_dir_for_cloudflared(custom_bin) {
            return Some(found);
        }
    }
    let default_bin = root.join("bin");
    if bin_dir != Some(default_bin.as_path()) {
        if let Some(found) = scan_bin_dir_for_cloudflared(&default_bin) {
            return Some(found);
        }
    }
    find_exe_in_path("cloudflared.exe")
}

/// Locates Windows built-in OpenSSH `ssh.exe`.
pub fn find_ssh_exe() -> Option<PathBuf> {
    let sys_root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let builtin = sys_root.join("System32").join("OpenSSH").join("ssh.exe");
    if builtin.is_file() {
        return Some(builtin);
    }
    find_exe_in_path("ssh.exe")
}

fn find_exe_in_path(exe_name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(exe_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Keep the provider HTTPS hostname intact for TLS SNI and HTTP Host routing.
fn direct_share_url(raw_url: &str) -> String {
    raw_url.to_string()
}

fn quick_share_fallback(
    project: &str,
    primary: Option<Result<String, String>>,
    fallback: impl FnOnce() -> Result<String, String>,
) -> Result<String, String> {
    let primary_error = match primary {
        Some(Ok(url)) => return Ok(url),
        Some(Err(error)) => Some(error),
        None => None,
    };
    fallback().map_err(|error| {
        let primary = primary_error
            .map(|error| format!(" Cloudflare: {error}."))
            .unwrap_or_default();
        format!(
            "Could not open a public share link for '{project}'.{primary} localhost.run: {error}. Check outbound tunnel connectivity and logs/tunnel/{project}.log, then retry Share."
        )
    })
}

/// Explicit environment configuration wins; fill an absent protocol from the
/// other configured protocol, then from an enabled Windows static proxy.
fn cloudflared_proxies(
    https: Option<&str>,
    http: Option<&str>,
    system: Option<&str>,
) -> (Option<String>, Option<String>) {
    let normalize = |value: Option<&str>| value.and_then(crate::proxy::normalize_proxy_server);
    let https = normalize(https);
    let http = normalize(http);
    let system = normalize(system);
    (
        https
            .clone()
            .or_else(|| http.clone())
            .or_else(|| system.clone()),
        http.or(https).or(system),
    )
}

fn cloudflared_command(
    executable: &Path,
    proxy_port: u16,
    proxies: (Option<String>, Option<String>),
    no_proxy: &str,
) -> Command {
    let mut cmd = Command::new(executable);
    cmd.args([
        "tunnel",
        "--url",
        &format!("http://127.0.0.1:{proxy_port}"),
        "--edge-ip-version",
        "auto",
        "--protocol",
        "http2",
        "--no-autoupdate",
    ])
    .env("NO_PROXY", no_proxy)
    .env("no_proxy", no_proxy)
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::piped());
    // Only the child environment changes. No Windows settings or parent env writes.
    for (name, value) in [("HTTPS_PROXY", proxies.0), ("HTTP_PROXY", proxies.1)] {
        if let Some(value) = value {
            cmd.env(name, value);
        } else {
            cmd.env_remove(name);
        }
    }
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

fn merge_no_proxy(existing: Option<&str>) -> String {
    let mut entries: Vec<String> = existing
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    for required in ["127.0.0.1", "localhost", "*.test"] {
        if !entries.iter().any(|e| e.eq_ignore_ascii_case(required)) {
            entries.push(required.to_string());
        }
    }
    entries.join(",")
}

/// Rewrites the HTTP `Host:` header in raw request bytes to `target_host`, preserving request line,
/// remaining headers, and any trailing body bytes.
pub fn rewrite_http_host_header(raw_req: &[u8], target_host: &str) -> Vec<u8> {
    let header_end = raw_req
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
        .unwrap_or(raw_req.len());
    let header_bytes = &raw_req[..header_end];
    let body_bytes = &raw_req[header_end..];

    let header_str = String::from_utf8_lossy(header_bytes);
    let trimmed_headers = header_str.trim_end_matches("\r\n");
    let mut lines: Vec<String> = Vec::new();
    let mut replaced = false;

    for (idx, line) in trimmed_headers.split("\r\n").enumerate() {
        if idx > 0 {
            if let Some((name, _)) = line.split_once(':') {
                if name.trim().eq_ignore_ascii_case("host") {
                    if !replaced {
                        lines.push(format!("Host: {target_host}"));
                    }
                    replaced = true;
                    continue;
                }
            }
        }
        lines.push(line.to_string());
    }

    if !replaced && !lines.is_empty() {
        lines.insert(1, format!("Host: {target_host}"));
    }

    let mut out = lines.join("\r\n").into_bytes();
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(body_bytes);
    out
}

struct LoopbackHostProxy {
    port: u16,
    shutdown: Arc<AtomicBool>,
    public_tunnel_host: Arc<RwLock<Option<String>>>,
    log_path: Arc<RwLock<Option<PathBuf>>>,
    handle: Option<JoinHandle<()>>,
    connections: Arc<Mutex<BTreeMap<u64, Vec<TcpStream>>>>,
}

impl LoopbackHostProxy {
    fn start(upstream_port: u16, target_host: String) -> Result<Self, String> {
        Self::start_bound(upstream_port, target_host, "127.0.0.1", None)
    }
    fn start_bound(
        upstream_port: u16,
        target_host: String,
        bind_ip: &str,
        lan_ip: Option<std::net::Ipv4Addr>,
    ) -> Result<Self, String> {
        let listener = TcpListener::bind((bind_ip, 0))
            .map_err(|e| format!("failed to bind loopback tunnel proxy: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("failed to read loopback proxy port: {e}"))?
            .port();
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("failed to configure loopback proxy: {e}"))?;

        let target_host = target_host.to_ascii_lowercase();
        let public_tunnel_host =
            Arc::new(RwLock::new(lan_ip.map(|ip| format!("http://{ip}:{port}"))));
        let log_path = Arc::new(RwLock::new(None));
        let connection_log = Arc::clone(&log_path);
        let connections = Arc::new(Mutex::new(BTreeMap::new()));
        let active_connections = Arc::clone(&connections);
        let connection_host = Arc::clone(&public_tunnel_host);
        let shutdown = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&shutdown);
        let handle = std::thread::spawn(move || {
            let mut next_id = 0u64;
            let mut workers: Vec<JoinHandle<()>> = Vec::new();
            while !stop_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((client, _)) => {
                        let host = target_host.clone();
                        let public_host = Arc::clone(&connection_host);
                        let log_path = Arc::clone(&connection_log);
                        next_id = next_id.wrapping_add(1);
                        let id = next_id;
                        let registry = Arc::clone(&active_connections);
                        let Ok(socket) = client.try_clone() else {
                            continue;
                        };
                        if let Ok(mut active) = registry.lock() {
                            active.insert(id, vec![socket]);
                        }
                        workers.retain(|worker| !worker.is_finished());
                        workers.push(std::thread::spawn(move || {
                            handle_proxy_connection_tracked(
                                client,
                                upstream_port,
                                &host,
                                &public_host,
                                Some((&registry, id)),
                                log_path
                                    .read()
                                    .ok()
                                    .and_then(|path| path.clone())
                                    .as_deref(),
                            );
                            if let Ok(mut active) = registry.lock() {
                                active.remove(&id);
                            }
                        }));
                    }
                    Err(ref err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => break,
                }
            }
            if let Ok(mut active) = active_connections.lock() {
                for sockets in active.values() {
                    for socket in sockets {
                        let _ = socket.shutdown(std::net::Shutdown::Both);
                    }
                }
                active.clear();
            }
            for worker in workers {
                let _ = worker.join();
            }
        });
        Ok(Self {
            port,
            shutdown,
            public_tunnel_host,
            log_path,
            handle: Some(handle),
            connections,
        })
    }

    fn set_log_path(&self, path: Option<&Path>) {
        if let Ok(mut log_path) = self.log_path.write() {
            *log_path = path.map(Path::to_path_buf);
        }
    }

    fn set_public_url(&self, url: &str) {
        if let Some(host) = url.strip_prefix("https://").and_then(valid_public_host) {
            if let Ok(mut public) = self.public_tunnel_host.write() {
                *public = Some(host);
            }
        }
    }

    fn stop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        let sockets = self
            .connections
            .lock()
            .map(|mut active| std::mem::take(&mut *active))
            .unwrap_or_default();
        for streams in sockets.values() {
            for socket in streams {
                let _ = socket.shutdown(std::net::Shutdown::Both);
            }
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for LoopbackHostProxy {
    fn drop(&mut self) {
        self.stop();
    }
}

fn valid_lan_origin(origin: &str) -> Option<String> {
    let authority = origin.strip_prefix("http://")?;
    let address: std::net::SocketAddrV4 = authority.parse().ok()?;
    (!address.ip().is_unspecified() && !address.ip().is_multicast() && address.port() != 0)
        .then(|| format!("http://{address}"))
}

/// Owns explicitly enabled LAN preview listeners independently from public Share.
#[derive(Default)]
pub struct LanPreviewManager {
    previews: BTreeMap<String, (String, LoopbackHostProxy)>,
}
impl LanPreviewManager {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn active_urls(&self) -> BTreeMap<String, String> {
        self.previews
            .iter()
            .map(|(project, (url, _))| (project.clone(), url.clone()))
            .collect()
    }
    pub fn start(
        &mut self,
        project: &str,
        domain: &str,
        upstream_port: u16,
        lan_ip: &str,
    ) -> Result<String, String> {
        let ip: std::net::Ipv4Addr = lan_ip.parse().map_err(|_| {
            "No LAN IPv4 address. Connect to Wi-Fi and reopen the QR panel.".to_string()
        })?;
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast() {
            return Err(
                "No usable LAN IPv4 address. Connect to Wi-Fi and reopen the QR panel.".into(),
            );
        }
        if let Some((url, _)) = self.previews.get(project) {
            if url.starts_with(&format!("http://{ip}:")) {
                return Ok(url.clone());
            }
        }
        if domain.is_empty()
            || !domain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        {
            return Err(
                "Invalid local VHost domain. Resync the project before starting LAN preview."
                    .into(),
            );
        }
        self.stop(project);
        let proxy = LoopbackHostProxy::start_bound(
            upstream_port,
            domain.to_ascii_lowercase(),
            "0.0.0.0",
            Some(ip),
        )?;
        let url = format!("http://{ip}:{}", proxy.port);
        self.previews
            .insert(project.to_string(), (url.clone(), proxy));
        Ok(url)
    }
    pub fn stop(&mut self, project: &str) {
        self.previews.remove(project);
    }
    pub fn stop_all(&mut self) {
        self.previews.clear();
    }
}
const MAX_HTTP_HEAD: usize = 64 * 1024;
const MAX_TEXT_BODY: usize = 32 * 1024 * 1024;

fn invalid_http(message: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message)
}

fn read_http_line(reader: &mut impl BufRead) -> std::io::Result<Vec<u8>> {
    let mut line = Vec::new();
    loop {
        let mut byte = [0u8];
        reader.read_exact(&mut byte)?;
        line.push(byte[0]);
        if line.len() > MAX_HTTP_HEAD {
            return Err(invalid_http("HTTP line too large"));
        }
        if line.ends_with(b"\r\n") {
            return Ok(line);
        }
    }
}

fn read_http_head(reader: &mut impl BufRead) -> std::io::Result<Vec<u8>> {
    let mut head = Vec::new();
    loop {
        let line = read_http_line(reader)?;
        let done = line == b"\r\n";
        head.extend_from_slice(&line);
        if head.len() > MAX_HTTP_HEAD {
            return Err(invalid_http("HTTP headers too large"));
        }
        if done {
            return Ok(head);
        }
    }
}

fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.split("\r\n").skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then_some(value.trim())
    })
}

fn valid_public_host(value: &str) -> Option<String> {
    let host = value.trim().to_ascii_lowercase();
    if host.len() > 253 || !(host.ends_with(".lhr.life") || host.ends_with(".trycloudflare.com")) {
        return None;
    }
    host.split('.')
        .all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        .then_some(host)
}

fn request_public_host(head: &str, known: Option<&str>) -> Option<String> {
    known
        .and_then(|origin| valid_lan_origin(origin).or_else(|| valid_public_host(origin)))
        .or_else(|| header_value(head, "X-Forwarded-Host").and_then(valid_public_host))
        .or_else(|| header_value(head, "Host").and_then(valid_public_host))
}

fn rewrite_proxy_request(head: &str, target_host: &str, public_host: Option<&str>) -> Vec<u8> {
    let host_rewritten =
        rewrite_http_host_header(head.as_bytes(), &target_host.to_ascii_lowercase());
    let host_rewritten = String::from_utf8_lossy(&host_rewritten);
    let mut lines = host_rewritten.split("\r\n");
    let mut out = lines.next().unwrap_or("").to_string();
    out.push_str("\r\n");
    for line in lines.filter(|line| !line.is_empty()) {
        let Some((name, _)) = line.split_once(':') else {
            continue;
        };
        if [
            "Accept-Encoding",
            "Connection",
            "Proxy-Connection",
            "Forwarded",
            "X-Forwarded-Proto",
            "X-Forwarded-Host",
            "If-None-Match",
            "If-Modified-Since",
        ]
        .iter()
        .any(|key| name.eq_ignore_ascii_case(key))
        {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    let scheme = if public_host.is_some_and(|host| host.starts_with("http://")) {
        "http"
    } else {
        "https"
    };
    out.push_str(&format!(
        "Accept-Encoding: identity\r\nConnection: close\r\nX-Forwarded-Proto: {scheme}\r\n"
    ));
    if let Some(host) = public_host {
        let host = host.strip_prefix("http://").unwrap_or(host);
        out.push_str(&format!("X-Forwarded-Host: {host}\r\n"));
    }
    out.push_str("\r\n");
    out.into_bytes()
}

fn local_url_hosts(target_host: &str, upstream_port: u16) -> Vec<String> {
    let target = target_host.to_ascii_lowercase();
    let bare = target.split(':').next().unwrap_or(&target);
    let label = bare
        .strip_suffix(".test")
        .or_else(|| bare.strip_suffix(".localhost"));
    let mut hosts = vec![target.clone(), bare.to_string()];
    if let Some(label) = label {
        hosts.extend([
            format!("{label}.test"),
            format!("{label}.localhost"),
            format!("www.{label}.test"),
            format!("www.{label}.localhost"),
        ]);
    }
    hosts.extend(["127.0.0.1".into(), "localhost".into()]);
    for host in hosts.clone() {
        for port in [80, 443, upstream_port] {
            hosts.push(format!("{host}:{port}"));
        }
    }
    if let Some(project) = label {
        for host in ["localhost", "127.0.0.1"] {
            hosts.push(format!("{host}/{project}"));
            for port in [80, 443, upstream_port] {
                hosts.push(format!("{host}:{port}/{project}"));
            }
        }
    }
    hosts.sort_by_key(|host| std::cmp::Reverse(host.len()));
    hosts.dedup();
    hosts
}

fn rewrite_local_urls(body: &[u8], hosts: &[String], public_host: &str) -> Vec<u8> {
    let (scheme, public_host) = public_host
        .strip_prefix("http://")
        .map_or(("https", public_host), |host| ("http", host));
    let mut patterns = Vec::new();
    // Percent encoding applies to the entire origin, including LAN ports and
    // the optional loopback project path. Matching below is ASCII-case-insensitive.
    let encode_origin = |value: &str| value.replace(':', "%3A").replace('/', "%2F");
    for host in hosts {
        for prefix in ["https%3A%2F%2F", "http%3A%2F%2F"] {
            patterns.push((
                format!("{prefix}{}", encode_origin(host)).into_bytes(),
                encode_origin(&format!("{scheme}://{public_host}")).into_bytes(),
            ));
        }
        for prefix in [r"https:\\/\\/", r"http:\\/\\/"] {
            patterns.push((
                format!("{prefix}{}", host.replace('/', r"\\/")).into_bytes(),
                format!(r"{scheme}:\\/\\/{public_host}").into_bytes(),
            ));
        }
        for (prefix, replacement) in [
            ("https://", "https://"),
            ("http://", "https://"),
            ("https:\\/\\/", "https:\\/\\/"),
            ("http:\\/\\/", "https:\\/\\/"),
            ("//", "//"),
            ("\\/\\/", "\\/\\/"),
        ] {
            patterns.push((
                format!(
                    "{prefix}{}",
                    if prefix.contains('\\') {
                        host.replace('/', r"\/")
                    } else {
                        host.clone()
                    }
                )
                .into_bytes(),
                format!("{}{public_host}", replacement.replace("https", scheme)).into_bytes(),
            ));
        }
    }
    let mut out = Vec::with_capacity(body.len());
    let mut pos = 0;
    while pos < body.len() {
        if !matches!(body[pos], b'h' | b'H' | b'/' | b'\\') {
            out.push(body[pos]);
            pos += 1;
            continue;
        }
        let found = patterns.iter().find(|(pattern, _)| {
            body.get(pos..pos + pattern.len())
                .is_some_and(|part| part.eq_ignore_ascii_case(pattern))
                && body.get(pos + pattern.len()).is_none_or(|b| {
                    let tail = &body[pos + pattern.len()..];
                    let encoded_boundary = [b"%2F", b"%3F", b"%23", b"%22", b"%27", b"%20", b"%5C"]
                        .iter()
                        .any(|delimiter| {
                            tail.get(..3)
                                .is_some_and(|part| part.eq_ignore_ascii_case(*delimiter))
                        });
                    encoded_boundary
                        || matches!(
                            b,
                            b'/' | b'\\'
                                | b'?'
                                | b'#'
                                | b'"'
                                | b'\''
                                | b' '
                                | b'\r'
                                | b'\n'
                                | b'\t'
                                | b'<'
                                | b'>'
                                | b')'
                                | b']'
                        )
                })
        });
        if let Some((pattern, replacement)) = found {
            out.extend_from_slice(replacement);
            pos += pattern.len();
        } else {
            out.push(body[pos]);
            pos += 1;
        }
    }
    out
}

fn is_rewritable_text(head: &str) -> bool {
    let content_type = header_value(head, "Content-Type")
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    matches!(
        content_type.as_str(),
        "text/html"
            | "text/css"
            | "application/javascript"
            | "text/javascript"
            | "application/json"
            | "application/xml"
            | "text/xml"
            | "image/svg+xml"
    )
}

fn read_text_body(reader: &mut impl BufRead, head: &str) -> std::io::Result<Vec<u8>> {
    let mut body = Vec::new();
    if let Some(encoding) = header_value(head, "Transfer-Encoding") {
        if !encoding.eq_ignore_ascii_case("chunked") {
            return Err(invalid_http("unsupported transfer encoding"));
        }
        loop {
            let line = read_http_line(reader)?;
            let size = std::str::from_utf8(&line)
                .ok()
                .and_then(|line| {
                    usize::from_str_radix(line.trim().split(';').next().unwrap_or(""), 16).ok()
                })
                .ok_or_else(|| invalid_http("invalid HTTP chunk size"))?;
            if size == 0 {
                read_http_head(reader)?;
                break;
            }
            if size > MAX_TEXT_BODY.saturating_sub(body.len()) {
                return Err(invalid_http("text response exceeds 32 MiB"));
            }
            let offset = body.len();
            body.resize(offset + size, 0);
            reader.read_exact(&mut body[offset..])?;
            let mut ending = [0; 2];
            reader.read_exact(&mut ending)?;
            if ending != *b"\r\n" {
                return Err(invalid_http("invalid HTTP chunk ending"));
            }
        }
    } else if let Some(length) = header_value(head, "Content-Length") {
        let length: usize = length
            .parse()
            .map_err(|_| invalid_http("invalid Content-Length"))?;
        if length > MAX_TEXT_BODY {
            return Err(invalid_http("text response exceeds 32 MiB"));
        }
        body.resize(length, 0);
        reader.read_exact(&mut body)?;
    } else {
        reader
            .take((MAX_TEXT_BODY + 1) as u64)
            .read_to_end(&mut body)?;
        if body.len() > MAX_TEXT_BODY {
            return Err(invalid_http("text response exceeds 32 MiB"));
        }
    }
    Ok(body)
}

/// Streams a framed binary body without interpreting or buffering its payload.
fn copy_proxy_body(
    reader: &mut impl BufRead,
    writer: &mut impl Write,
    head: &str,
) -> std::io::Result<()> {
    if header_value(head, "Transfer-Encoding").is_some_and(|value| {
        value
            .split(',')
            .next_back()
            .is_some_and(|coding| coding.trim().eq_ignore_ascii_case("chunked"))
    }) {
        loop {
            let line = read_http_line(reader)?;
            let size = std::str::from_utf8(&line)
                .ok()
                .and_then(|line| {
                    usize::from_str_radix(line.trim().split(';').next().unwrap_or(""), 16).ok()
                })
                .ok_or_else(|| invalid_http("invalid binary chunk size"))?;
            writer.write_all(&line)?;
            if size == 0 {
                let mut trailer_bytes = 0;
                loop {
                    let trailer = read_http_line(reader)?;
                    trailer_bytes += trailer.len();
                    if trailer_bytes > MAX_HTTP_HEAD {
                        return Err(invalid_http("binary chunk trailers too large"));
                    }
                    writer.write_all(&trailer)?;
                    if trailer == b"\r\n" {
                        return Ok(());
                    }
                }
            }
            let copied = std::io::copy(&mut reader.take(size as u64), writer)?;
            if copied != size as u64 {
                return Err(invalid_http("truncated binary chunk"));
            }
            let mut end = [0; 2];
            reader.read_exact(&mut end)?;
            if end != *b"\r\n" {
                return Err(invalid_http("invalid binary chunk terminator"));
            }
            writer.write_all(&end)?;
        }
    }
    if let Some(length) = header_value(head, "Content-Length") {
        let length = length
            .parse::<u64>()
            .map_err(|_| invalid_http("invalid binary Content-Length"))?;
        let copied = std::io::copy(&mut reader.take(length), writer)?;
        if copied != length {
            return Err(invalid_http("truncated binary body"));
        }
    } else {
        std::io::copy(reader, writer)?;
    }
    Ok(())
}

fn forward_proxy_response(
    reader: &mut impl BufRead,
    writer: &mut impl Write,
    target_host: &str,
    public_host: Option<&str>,
    upstream_port: u16,
    head_request: bool,
) -> std::io::Result<()> {
    let raw_head = loop {
        let head = read_http_head(reader)?;
        let status = std::str::from_utf8(&head)
            .map_err(|_| invalid_http("invalid HTTP headers"))?
            .split_whitespace()
            .nth(1)
            .and_then(|status| status.parse::<u16>().ok())
            .ok_or_else(|| invalid_http("invalid HTTP status"))?;
        if (100..200).contains(&status) {
            if status == 101 {
                return Err(invalid_http(
                    "protocol upgrades are not supported by the share proxy",
                ));
            }
            writer.write_all(&head)?;
            continue;
        }
        break head;
    };
    let head = std::str::from_utf8(&raw_head).map_err(|_| invalid_http("invalid HTTP headers"))?;
    let status = head.split_whitespace().nth(1).unwrap_or("");
    let no_body = head_request || matches!(status, "204" | "205" | "304");
    let rewrite_body = !no_body
        && status != "206"
        && is_rewritable_text(head)
        && header_value(head, "Content-Encoding")
            .is_none_or(|value| value.eq_ignore_ascii_case("identity"))
        && public_host.is_some();
    let Some(public_host) = public_host else {
        let head = head
            .trim_end_matches("\r\n")
            .split("\r\n")
            .filter(|line| {
                !line.split_once(':').is_some_and(|(name, _)| {
                    name.eq_ignore_ascii_case("Connection")
                        || name.eq_ignore_ascii_case("Keep-Alive")
                })
            })
            .collect::<Vec<_>>()
            .join("\r\n");
        writer.write_all(format!("{head}\r\nConnection: close\r\n\r\n").as_bytes())?;
        if !no_body {
            copy_proxy_body(reader, writer, &head)?;
        }
        return Ok(());
    };
    let hosts = local_url_hosts(target_host, upstream_port);
    let body = if rewrite_body {
        Some(rewrite_local_urls(
            &read_text_body(reader, head)?,
            &hosts,
            public_host,
        ))
    } else {
        None
    };
    let mut new_head = String::new();
    for (index, line) in head
        .split("\r\n")
        .filter(|line| !line.is_empty())
        .enumerate()
    {
        if index > 0 {
            let Some((name, value)) = line.split_once(':') else {
                return Err(invalid_http("malformed HTTP header"));
            };
            if name.eq_ignore_ascii_case("Connection") || name.eq_ignore_ascii_case("Keep-Alive") {
                continue;
            }
            if name.eq_ignore_ascii_case("Location") {
                let rewritten = rewrite_local_urls(value.trim().as_bytes(), &hosts, public_host);
                new_head.push_str("Location: ");
                new_head.push_str(
                    std::str::from_utf8(&rewritten)
                        .map_err(|_| invalid_http("invalid Location"))?,
                );
                new_head.push_str("\r\n");
                continue;
            }
            if rewrite_body
                && [
                    "Content-Length",
                    "Transfer-Encoding",
                    "Trailer",
                    "ETag",
                    "Content-MD5",
                    "Digest",
                    "Accept-Ranges",
                ]
                .iter()
                .any(|key| name.eq_ignore_ascii_case(key))
            {
                continue;
            }
        }
        new_head.push_str(line);
        new_head.push_str("\r\n");
    }
    new_head.push_str("Connection: close\r\n");
    if let Some(body) = body {
        new_head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        writer.write_all(new_head.as_bytes())?;
        writer.write_all(&body)?;
    } else {
        new_head.push_str("\r\n");
        writer.write_all(new_head.as_bytes())?;
        if !no_body {
            copy_proxy_body(reader, writer, head)?;
        }
    }
    Ok(())
}

type ProxyConnections = Arc<Mutex<BTreeMap<u64, Vec<TcpStream>>>>;
/// Tracks final response commitment so a late streaming failure cannot append a
/// second status line to an already-started image, range, or text response.
struct ProxyResponseWriter<'a> {
    client: &'a mut TcpStream,
    final_started: bool,
}
impl Write for ProxyResponseWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let written = self.client.write(bytes)?;
        let interim = bytes.starts_with(b"HTTP/1.") && bytes.get(9) == Some(&b'1');
        if written > 0 && !interim {
            self.final_started = true;
        }
        Ok(written)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.client.flush()
    }
}

fn proxy_io_error(operation: &str, error: std::io::Error) -> std::io::Error {
    std::io::Error::new(error.kind(), format!("{operation}: {error}"))
}

fn log_proxy_error(log_path: Option<&Path>, target_host: &str, port: u16, error: &std::io::Error) {
    let line = format!("Proxy error for {target_host} via 127.0.0.1:{port}: {error}\n");
    if let Some(mut file) = open_log_file(log_path, true) {
        let _ = file.write_all(line.as_bytes());
        let _ = file.flush();
    }
    eprint!("{line}");
}

fn handle_proxy_connection_tracked(
    mut client: TcpStream,
    upstream_port: u16,
    target_host: &str,
    public_tunnel_host: &Arc<RwLock<Option<String>>>,
    tracking: Option<(&ProxyConnections, u64)>,
    log_path: Option<&Path>,
) {
    // Windows accepts can inherit the listener's nonblocking mode. A delayed
    // mobile request must wait for headers rather than failing with WSAEWOULDBLOCK.
    if let Err(error) = client.set_nonblocking(false) {
        log_proxy_error(log_path, target_host, upstream_port, &error);
        return;
    }
    let timeout = Some(Duration::from_secs(30));
    let _ = client.set_read_timeout(timeout);
    let _ = client.set_write_timeout(timeout);
    let mut upload_thread = None;
    let mut writer = ProxyResponseWriter {
        client: &mut client,
        final_started: false,
    };
    if let Err(error) = proxy_exchange(
        &mut writer,
        upstream_port,
        target_host,
        public_tunnel_host,
        tracking,
        &mut upload_thread,
    ) {
        // Intentional stop already closed and removed tracked sockets.
        if tracking.is_some_and(|(registry, id)| {
            registry
                .lock()
                .is_ok_and(|active| !active.contains_key(&id))
        }) {
            return;
        }
        log_proxy_error(log_path, target_host, upstream_port, &error);
        if !writer.final_started {
            let body = "Local preview upstream failed. Check the Marshal tunnel log and confirm the local web server is running.\n";
            let response = format!("HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            let _ = writer.write_all(response.as_bytes());
        }
    }
    let _ = client.shutdown(std::net::Shutdown::Both);
    if let Some(upload) = upload_thread {
        let _ = upload.join();
    }
}

// Windows shutdown on another socket clone need not interrupt a blocking recv.
// Poll the registry during bounded reads so stopping an idle mobile connection
// remains prompt while still allowing slow headers their full 30-second deadline.
struct ProxyRequestReader {
    socket: TcpStream,
    tracking: Option<(ProxyConnections, u64)>,
    deadline: Instant,
}
impl Read for ProxyRequestReader {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if self.tracking.as_ref().is_some_and(|(registry, id)| {
                registry.lock().is_ok_and(|active| !active.contains_key(id))
            }) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionAborted,
                    "proxy stopped",
                ));
            }
            match self.socket.read(bytes) {
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) && Instant::now() < self.deadline =>
                {
                    continue
                }
                result => return result,
            }
        }
    }
}

fn proxy_exchange(
    writer: &mut ProxyResponseWriter<'_>,
    upstream_port: u16,
    target_host: &str,
    public_tunnel_host: &Arc<RwLock<Option<String>>>,
    tracking: Option<(&ProxyConnections, u64)>,
    upload_thread: &mut Option<JoinHandle<()>>,
) -> std::io::Result<()> {
    let timeout = Some(Duration::from_secs(30));
    let client_reader = writer
        .client
        .try_clone()
        .map_err(|err| proxy_io_error("clone client socket", err))?;
    client_reader.set_read_timeout(Some(Duration::from_millis(100)))?;
    let mut request_reader = BufReader::new(ProxyRequestReader {
        socket: client_reader,
        tracking: tracking.map(|(registry, id)| (Arc::clone(registry), id)),
        deadline: Instant::now() + Duration::from_secs(30),
    });
    let raw_head = read_http_head(&mut request_reader)
        .map_err(|err| proxy_io_error("read client HTTP headers", err))?;
    let head =
        std::str::from_utf8(&raw_head).map_err(|_| invalid_http("invalid client HTTP headers"))?;
    // Parse the client head before connecting, so idle clients cannot delay shutdown.
    let mut upstream = TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], upstream_port)),
        Duration::from_secs(1),
    )
    .map_err(|err| proxy_io_error("connect local upstream", err))?;
    if let Some((registry, id)) = tracking {
        let mut active = registry
            .lock()
            .map_err(|_| invalid_http("connection registry unavailable"))?;
        // Stop clears the registry under the same lock. Never register after shutdown.
        let sockets = active
            .get_mut(&id)
            .ok_or_else(|| invalid_http("proxy stopped during upstream connection"))?;
        sockets.push(
            upstream
                .try_clone()
                .map_err(|err| proxy_io_error("track upstream socket", err))?,
        );
    }
    upstream.set_read_timeout(timeout)?;
    upstream.set_write_timeout(timeout)?;
    let known = public_tunnel_host.read().ok().and_then(|host| host.clone());
    let public_host = request_public_host(head, known.as_deref());
    let head_request = head.starts_with("HEAD ");
    upstream
        .write_all(&rewrite_proxy_request(
            head,
            target_host,
            public_host.as_deref(),
        ))
        .map_err(|err| proxy_io_error("send upstream HTTP headers", err))?;
    let mut upload = upstream
        .try_clone()
        .map_err(|err| proxy_io_error("clone upstream upload socket", err))?;
    // A GET/HEAD has no upload to drain. Reading it until EOF keeps a blocking
    // HTTP/1.1 socket alive and exhausts workers under parallel mobile asset loads.
    if header_value(head, "Content-Length").is_some()
        || header_value(head, "Transfer-Encoding").is_some()
    {
        let upload_head = head.to_string();
        *upload_thread = Some(std::thread::spawn(move || {
            let _ = copy_proxy_body(&mut request_reader, &mut upload, &upload_head);
            let _ = upload.shutdown(std::net::Shutdown::Write);
        }));
    }
    let result = forward_proxy_response(
        &mut BufReader::new(upstream),
        writer,
        target_host,
        public_host.as_deref(),
        upstream_port,
        head_request,
    )
    .map_err(|err| proxy_io_error("read/forward upstream HTTP response", err));
    // Caller sends any 502, then closes both client directions before joining the
    // upload worker. Shutdown(Read) alone does not reliably unblock Windows recv.
    result
}
/// Formats a concise, user-friendly tunnel failure message from `cloudflared` stderr lines.
pub fn format_tunnel_failure(project: &str, lines: &[String]) -> String {
    let fatal_lines: Vec<&String> = lines
        .iter()
        .filter(|l| {
            !l.contains("cfd-features.argotunnel.com") && !l.contains("Failed to fetch features")
        })
        .collect();
    let joined: String = fatal_lines
        .iter()
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join(" | ");
    let lower = joined.to_ascii_lowercase();
    if lower.contains("7844")
        && (lower.contains("timeout") || lower.contains("refused") || lower.contains("unreachable"))
    {
        return "Cloudflare Tunnel (port 7844) timed out. If you use a VPN/proxy, enable TUN mode and try again.".to_string();
    }
    if lower.contains("argotunnel.com")
        || lower.contains("dnsquery")
        || lower.contains("no such host")
    {
        return "Cloudflare Tunnel DNS lookup failed (SRV lookup for argotunnel.com timed out). Try switching DNS to 1.1.1.1 or enabling VPN TUN mode, then try again.".to_string();
    }
    if let Some(last_err) = fatal_lines.iter().rev().find(|l| l.contains("ERR")) {
        let trimmed = last_err.trim();
        let short: String = trimmed.chars().take(140).collect();
        return format!(
            "Could not connect to Cloudflare Tunnel ({short}). See logs/tunnel/{project}.log."
        );
    }
    format!("Could not connect to Cloudflare Tunnel. See logs/tunnel/{project}.log for details.")
}

struct TunnelEntry {
    child: Child,
    proxy: Option<LoopbackHostProxy>,
}

/// Manages active quick-tunnel child processes (`cloudflared` or `ssh.exe` `localhost.run`) per project.
#[derive(Default)]
pub struct TunnelManager {
    active: BTreeMap<String, TunnelEntry>,
    urls: BTreeMap<String, String>,
}

impl TunnelManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn active_urls(&self) -> &BTreeMap<String, String> {
        &self.urls
    }

    /// Starts a quick tunnel for `project`, trying `cloudflared` first (if available) and
    /// automatically falling back to built-in Windows `ssh.exe` (`localhost.run`).
    pub fn start(
        &mut self,
        project: &str,
        cloudflared_exe: Option<&Path>,
        local_port: u16,
        domain: &str,
        log_path: Option<&Path>,
    ) -> Result<String, String> {
        let _ = self.stop(project);

        let primary = cloudflared_exe
            .map(|exe| self.start_cloudflared(project, exe, local_port, domain, log_path));
        quick_share_fallback(project, primary, || {
            self.start_localhost_run(project, local_port, domain, log_path)
        })
    }

    fn start_cloudflared(
        &mut self,
        project: &str,
        cloudflared_exe: &Path,
        local_port: u16,
        domain: &str,
        log_path: Option<&Path>,
    ) -> Result<String, String> {
        let no_proxy = merge_no_proxy(std::env::var("NO_PROXY").ok().as_deref());
        let https = std::env::var("HTTPS_PROXY").ok();
        let http = std::env::var("HTTP_PROXY").ok();
        let system = crate::proxy::read_windows_system_proxy();
        let proxies = cloudflared_proxies(https.as_deref(), http.as_deref(), system.as_deref());
        let proxy = LoopbackHostProxy::start(local_port, domain.to_ascii_lowercase())?;
        proxy.set_log_path(log_path);
        let mut cmd = cloudflared_command(cloudflared_exe, proxy.port, proxies, &no_proxy);

        let mut child = cmd.spawn().map_err(|err| {
            format!(
                "Could not start Cloudflare Tunnel ({}): {err}",
                cloudflared_exe.display()
            )
        })?;

        let mut log_file = open_log_file(log_path, false);
        let (tx, rx) = mpsc::channel::<String>();
        if let Some(stderr) = child.stderr.take() {
            // Drain stderr continuously until EOF so cloudflared never hits a broken pipe after URL output.
            std::thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for line in reader.lines().map_while(Result::ok) {
                    if let Some(file) = log_file.as_mut() {
                        let _ = writeln!(file, "{line}");
                        let _ = file.flush();
                    }
                    let _ = tx.send(line);
                }
            });
        }

        // Slow DNS/proxy handshakes can outlast quick-URL allocation. Require a
        // registered connection, allowing a bounded minute before SSH fallback.
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut found_url: Option<String> = None;
        let mut registered = false;
        let mut recent_lines: Vec<String> = Vec::new();
        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(remaining.min(Duration::from_millis(250))) {
                Ok(line) => {
                    if found_url.is_none() {
                        found_url = extract_trycloudflare_url(&line);
                        if let Some(url) = found_url.as_deref() {
                            proxy.set_public_url(url);
                        }
                    }
                    if is_tunnel_registered(&line) {
                        registered = true;
                    }
                    let fatal = is_fatal_cloudflared_line(&line);
                    if recent_lines.len() >= 16 {
                        recent_lines.remove(0);
                    }
                    recent_lines.push(line);
                    if fatal {
                        break;
                    }
                    if registered {
                        if let Some(url) = found_url.as_ref() {
                            if matches!(child.try_wait(), Ok(None)) {
                                let url = url.clone();
                                self.active.insert(
                                    project.to_string(),
                                    TunnelEntry {
                                        child,
                                        proxy: Some(proxy),
                                    },
                                );
                                self.urls.insert(project.to_string(), url.clone());
                                return Ok(url);
                            }
                        }
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if !matches!(child.try_wait(), Ok(None)) {
                        let _ = child.wait();
                        return Err(format_tunnel_failure(project, &recent_lines));
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }

        let _ = child.kill();
        let _ = child.wait();
        Err(format_tunnel_failure(project, &recent_lines))
    }

    fn start_localhost_run(
        &mut self,
        project: &str,
        local_port: u16,
        domain: &str,
        log_path: Option<&Path>,
    ) -> Result<String, String> {
        self.start_ssh_tunnel(
            project,
            local_port,
            domain,
            log_path,
            "80:127.0.0.1:{PROXY_PORT}",
            "nokey@localhost.run",
            "localhost.run",
            Duration::from_secs(20),
            extract_localhost_run_url,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_ssh_tunnel(
        &mut self,
        project: &str,
        local_port: u16,
        domain: &str,
        log_path: Option<&Path>,
        forward_template: &str,
        ssh_target: &str,
        provider_label: &str,
        timeout: Duration,
        url_extractor: fn(&str) -> Option<String>,
    ) -> Result<String, String> {
        let ssh_exe = find_ssh_exe().ok_or_else(|| "Windows ssh.exe not found".to_string())?;
        let mut proxy = LoopbackHostProxy::start(local_port, domain.to_string())?;
        proxy.set_log_path(log_path);
        let forward_arg = forward_template.replace("{PROXY_PORT}", &proxy.port.to_string());

        let mut cmd = Command::new(&ssh_exe);
        cmd.args([
            "-T",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=NUL",
            "-o",
            "BatchMode=yes",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=3",
            "-o",
            "ExitOnForwardFailure=yes",
            "-R",
            &forward_arg,
            ssh_target,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                proxy.stop();
                return Err(format!("failed to start ssh.exe: {err}"));
            }
        };

        let shared_log = Arc::new(Mutex::new(open_log_file(log_path, true)));
        if let Ok(mut guard) = shared_log.lock() {
            if let Some(f) = guard.as_mut() {
                let _ = writeln!(
                    f,
                    "--- Trying {provider_label} SSH tunnel (forwarding -> 127.0.0.1:{local_port}, Host: {domain}) ---"
                );
                let _ = f.flush();
            }
        }

        let (tx, rx) = mpsc::channel::<String>();
        for stream in [
            child
                .stdout
                .take()
                .map(|s| Box::new(s) as Box<dyn Read + Send>),
            child
                .stderr
                .take()
                .map(|s| Box::new(s) as Box<dyn Read + Send>),
        ]
        .into_iter()
        .flatten()
        {
            let tx_clone = tx.clone();
            let log_clone = Arc::clone(&shared_log);
            std::thread::spawn(move || {
                let reader = BufReader::new(stream);
                for line in reader.lines().map_while(Result::ok) {
                    let clean = strip_ansi_codes(&line);
                    if let Ok(mut guard) = log_clone.lock() {
                        if let Some(f) = guard.as_mut() {
                            let _ = writeln!(f, "{clean}");
                            let _ = f.flush();
                        }
                    }
                    let _ = tx_clone.send(clean);
                }
            });
        }
        drop(tx);

        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(remaining.min(Duration::from_millis(250))) {
                Ok(line) => {
                    if let Some(url) = url_extractor(&line) {
                        proxy.set_public_url(&url);
                        if matches!(child.try_wait(), Ok(None)) {
                            self.active.insert(
                                project.to_string(),
                                TunnelEntry {
                                    child,
                                    proxy: Some(proxy),
                                },
                            );
                            let share_url = direct_share_url(&url);
                            if let Some(mut file) = open_log_file(log_path, true) {
                                let _ =
                                    writeln!(file, "Share URL: {share_url}\nRaw tunnel URL: {url}");
                            }
                            self.urls.insert(project.to_string(), share_url.clone());
                            return Ok(share_url);
                        }
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if !matches!(child.try_wait(), Ok(None)) {
                        break;
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }

        let _ = child.kill();
        let _ = child.wait();
        proxy.stop();
        Err(format!("{provider_label} SSH tunnel did not return a URL"))
    }

    /// Stops the active tunnel for `project`, if any.
    pub fn stop(&mut self, project: &str) -> Result<(), String> {
        self.urls.remove(project);
        if let Some(mut entry) = self.active.remove(project) {
            let _ = entry.child.kill();
            let _ = entry.child.wait();
            if let Some(mut proxy) = entry.proxy {
                proxy.stop();
            }
        }
        Ok(())
    }

    /// Stops all active tunnels and loopback proxies.
    pub fn stop_all(&mut self) {
        self.urls.clear();
        let entries: Vec<TunnelEntry> = std::mem::take(&mut self.active).into_values().collect();
        for mut entry in entries {
            let _ = entry.child.kill();
            let _ = entry.child.wait();
            if let Some(mut proxy) = entry.proxy {
                proxy.stop();
            }
        }
    }
}

fn open_log_file(log_path: Option<&Path>, append: bool) -> Option<File> {
    let path = log_path?;
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if append {
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .ok()
    } else {
        File::create(path).ok()
    }
}

impl Drop for TunnelManager {
    fn drop(&mut self) {
        self.stop_all();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{
        extract_localhost_run_url, extract_trycloudflare_url, find_cloudflared_exe,
        format_tunnel_failure, is_tunnel_registered, rewrite_http_host_header,
    };
    use std::fs;

    #[test]
    fn lan_proxy_rewrites_live_http_and_https_with_exact_lengths_and_cleans_up() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = std::io::BufReader::new(stream);
            let request = String::from_utf8(super::read_http_head(&mut reader).unwrap()).unwrap();
            assert_eq!(
                super::header_value(&request, "Host"),
                Some("exampleapp.test")
            );
            assert_eq!(
                super::header_value(&request, "X-Forwarded-Proto"),
                Some("http")
            );
            let body=br#"http://exampleapp.test/wp-content/a.css https://exampleapp.test/ http:\/\/exampleapp.localhost\/wp-json //exampleapp.test/a"#;
            reader.get_mut().write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nLocation: https://exampleapp.test/shop\r\n\r\n",body.len()).as_bytes()).unwrap();
            reader.get_mut().write_all(body).unwrap();
        });
        let mut manager = super::LanPreviewManager::new();
        let url = manager
            .start("ExampleApp", "ExampleApp.TEST", upstream_port, "192.0.2.1")
            .unwrap();
        assert_eq!(
            manager
                .start("ExampleApp", "ExampleApp.TEST", upstream_port, "192.0.2.1")
                .unwrap(),
            url
        );
        let port: u16 = url.rsplit(':').next().unwrap().parse().unwrap();
        let mut client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: 192.0.2.1\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(body.contains(&format!("{url}/wp-content/a.css")));
        assert!(body.contains(&format!("{url}/ ")));
        assert!(body.contains(&format!("{}\\/wp-json", url.replace('/', "\\/"))));
        assert_eq!(
            super::header_value(head, "Content-Length")
                .unwrap()
                .parse::<usize>()
                .unwrap(),
            body.len()
        );
        assert_eq!(
            super::header_value(head, "Location"),
            Some(format!("{url}/shop").as_str())
        );
        server.join().unwrap();
        // Stop also shuts down an accepted idle client, not merely the listener.
        let mut idle = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        idle.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let started = std::time::Instant::now();
        manager.stop("ExampleApp");
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        let mut byte = [0];
        assert!(!matches!(idle.read(&mut byte),Ok(n) if n>0));
        assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_err());
        assert!(manager.active_urls().is_empty());
    }

    #[test]
    fn lan_preview_drop_closes_listeners_and_rejects_bad_addresses() {
        let mut manager = super::LanPreviewManager::new();
        for ip in [
            "0.0.0.0",
            "127.0.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "not-an-ip",
        ] {
            assert!(manager.start("test", "test.test", 80, ip).is_err());
        }
        let url = manager.start("test", "test.test", 80, "192.0.2.1").unwrap();
        let port: u16 = url.rsplit(':').next().unwrap().parse().unwrap();
        drop(manager);
        assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_err());
    }
    fn with_connection_close(raw: &[u8]) -> Vec<u8> {
        let end = raw
            .windows(4)
            .position(|bytes| bytes == b"\r\n\r\n")
            .unwrap();
        [&raw[..end], b"\r\nConnection: close", &raw[end..]].concat()
    }
    fn response_bytes(raw: &[u8], head_request: bool) -> Vec<u8> {
        let mut out = Vec::new();
        super::forward_proxy_response(
            &mut std::io::Cursor::new(raw),
            &mut out,
            "exampleapp.test",
            Some("abc.app.lhr.life"),
            80,
            head_request,
        )
        .unwrap();
        out
    }

    #[test]
    fn html_and_json_urls_have_exact_rewritten_byte_length() {
        let body = br#"<link href="http://exampleapp.test/wp-content/style.css"><script src="HTTPS://ExampleApp.TEST/app.js"></script>{"api":"http:\/\/exampleapp.test\/wp-json"}<img src="//exampleapp.localhost/p.png">"#;
        let raw = [format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nETag: old\r\n\r\n", body.len()).as_bytes(), body].concat();
        let result = response_bytes(&raw, false);
        let text = String::from_utf8(result).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        assert!(body.contains("https://abc.app.lhr.life/wp-content/style.css"));
        assert!(body.contains("https://abc.app.lhr.life/app.js"));
        assert!(body.contains(r"https:\/\/abc.app.lhr.life\/wp-json"));
        assert!(body.contains("//abc.app.lhr.life/p.png"));
        assert_eq!(
            super::header_value(head, "Content-Length")
                .unwrap()
                .parse::<usize>()
                .unwrap(),
            body.len()
        );
        assert!(!head.contains("ETag"));
        assert!(!body.contains("exampleapp"));
    }

    #[test]
    fn rewrites_redirect_location_without_changing_body() {
        for status in [301, 302, 307, 308] {
            let raw = format!("HTTP/1.1 {status} Redirect\r\nLocation: http://exampleapp.test/shop/\r\nContent-Length: 3\r\n\r\nabc");
            let output = String::from_utf8(response_bytes(raw.as_bytes(), false)).unwrap();
            assert!(output.contains("Location: https://abc.app.lhr.life/shop/\r\n"));
            assert!(output.ends_with("\r\n\r\nabc"));
        }
    }

    #[test]
    fn binary_response_is_byte_for_byte_unchanged() {
        let raw = [
            b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 8\r\n\r\n".as_slice(),
            &[0x89, b'P', b'N', b'G', 0, 0xff, 0xfe, 0],
        ]
        .concat();
        assert_eq!(response_bytes(&raw, false), with_connection_close(&raw[..]));
        let chunked = b"HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
        assert_eq!(
            response_bytes(chunked, false),
            with_connection_close(&chunked[..])
        );
    }

    #[test]
    fn decodes_chunks_extensions_and_trailers_before_rewriting() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/css\r\nTransfer-Encoding: chunked\r\nTrailer: Checksum\r\n\r\n7;test=1\r\nhttp://\r\n14\r\nexampleapp.test/a.js\r\n0\r\nChecksum: abc\r\n\r\n";
        let out = String::from_utf8(response_bytes(raw, false)).unwrap();
        let (head, body) = out.split_once("\r\n\r\n").unwrap();
        assert_eq!(body, "https://abc.app.lhr.life/a.js");
        assert_eq!(
            super::header_value(head, "Content-Length"),
            Some(body.len().to_string().as_str())
        );
        assert!(!head.contains("Transfer-Encoding"));
        assert!(!head.contains("Trailer:"));
    }

    #[test]
    fn local_aliases_and_ports_respect_authority_boundaries() {
        let hosts = super::local_url_hosts("exampleapp.test", 8080);
        let body = b"http://exampleapp.test.evil/a https://exampleapp.localhost:443/a //exampleapp.test:8080/a http://localhost:8080/a http://127.0.0.1/a";
        let out =
            String::from_utf8(super::rewrite_local_urls(body, &hosts, "abc.app.lhr.life")).unwrap();
        assert_eq!(out, "http://exampleapp.test.evil/a https://abc.app.lhr.life/a //abc.app.lhr.life/a https://abc.app.lhr.life/a https://abc.app.lhr.life/a");
    }

    #[test]
    fn encoded_wordpress_urls_preserve_encoding_and_authority_boundaries() {
        let hosts = super::local_url_hosts("exampleapp.test", 8080);
        for target in ["abc.app.lhr.life", "http://192.168.1.9:12345"] {
            let origin = if target.starts_with("http://") {
                target.to_string()
            } else {
                format!("https://{target}")
            };
            let encoded = origin.replace(':', "%3A").replace('/', "%2F");
            let body = b"http%3a%2f%2fExampleApp.TEST%2fimage.webp https%3A%2F%2Fexampleapp.test%2Fimage.svg http%3A%2F%2Flocalhost%3A8080%2FExampleApp%2Fbuild.png http%3A%2F%2Fexampleapp.test.evil%2Fx http%3A%2F%2Fexampleapp.test%2Eevil%2Fx";
            let out = String::from_utf8(super::rewrite_local_urls(body, &hosts, target)).unwrap();
            assert_eq!(out, format!("{encoded}%2fimage.webp {encoded}%2Fimage.svg {encoded}%2Fbuild.png http%3A%2F%2Fexampleapp.test.evil%2Fx http%3A%2F%2Fexampleapp.test%2Eevil%2Fx"));
        }
    }

    #[test]
    fn double_escaped_json_urls_and_loopback_project_paths_are_rewritten() {
        let hosts = super::local_url_hosts("exampleapp.test", 80);
        let body = r#"http:\\/\\/ExampleApp.TEST\\/image.webp https:\\/\\/exampleapp.test\\/build.png http:\\/\\/localhost\\/ExampleApp\\/asset.svg http://127.0.0.1/ExampleApp/build.png http://localhost/ExampleApp/build.png http://localhost/ExampleApp-other/build.png http:\/\/localhost\/ExampleApp\/image.png"#;
        let out = String::from_utf8(super::rewrite_local_urls(
            body.as_bytes(),
            &hosts,
            "http://192.168.1.9:12345",
        ))
        .unwrap();
        assert_eq!(
            out,
            r#"http:\\/\\/192.168.1.9:12345\\/image.webp http:\\/\\/192.168.1.9:12345\\/build.png http:\\/\\/192.168.1.9:12345\\/asset.svg http://192.168.1.9:12345/build.png http://192.168.1.9:12345/build.png http://192.168.1.9:12345/ExampleApp-other/build.png http:\/\/192.168.1.9:12345\/image.png"#
        );
    }

    #[test]
    fn conditional_cache_headers_are_removed_case_insensitively() {
        let head = "GET /build.png HTTP/1.1\r\nHost: exampleapp.test\r\nIf-None-Match: stale\r\nif-none-match: duplicate\r\niF-mOdIfIeD-sInCe: yesterday\r\nCookie: session=keep\r\n\r\n";
        for target in ["abc.app.lhr.life", "http://192.168.1.9:12345"] {
            let out = String::from_utf8(super::rewrite_proxy_request(
                head,
                "exampleapp.test",
                Some(target),
            ))
            .unwrap();
            assert!(!out.to_ascii_lowercase().contains("if-none-match"));
            assert!(!out.to_ascii_lowercase().contains("if-modified-since"));
            assert_eq!(super::header_value(&out, "Cookie"), Some("session=keep"));
            assert!(out.starts_with("GET /build.png HTTP/1.1\r\n"));
        }
    }

    #[test]
    fn request_forces_one_lowercase_vhost_and_forwarding_headers() {
        let head = "POST /x HTTP/1.1\r\nHost: wrong.test\r\nHost: other.test\r\nAccept-Encoding: gzip\r\nConnection: keep-alive\r\nX-Forwarded-Proto: http\r\nX-Forwarded-Host: evil.com\r\nContent-Length: 3\r\n\r\n";
        let out = String::from_utf8(super::rewrite_proxy_request(
            head,
            "ExampleApp.TEST",
            Some("abc.app.lhr.life"),
        ))
        .unwrap();
        assert_eq!(out.matches("Host: exampleapp.test\r\n").count(), 1);
        assert_eq!(
            super::header_value(&out, "Accept-Encoding"),
            Some("identity")
        );
        assert_eq!(super::header_value(&out, "Connection"), Some("close"));
        assert_eq!(
            super::header_value(&out, "X-Forwarded-Proto"),
            Some("https")
        );
        assert_eq!(
            super::header_value(&out, "X-Forwarded-Host"),
            Some("abc.app.lhr.life")
        );
        assert_eq!(super::header_value(&out, "Content-Length"), Some("3"));
        assert!(!out.contains("wrong.test"));
        assert!(!out.contains("evil.com"));
    }

    #[test]
    fn public_host_is_available_before_discovery_and_pinned_after_discovery() {
        let head = "GET / HTTP/1.1\r\nHost: abc.app.lhr.life\r\n\r\n";
        assert_eq!(
            super::request_public_host(head, None).as_deref(),
            Some("abc.app.lhr.life")
        );
        assert_eq!(
            super::request_public_host(head, Some("real.trycloudflare.com")).as_deref(),
            Some("real.trycloudflare.com")
        );
        let forwarded =
            "GET / HTTP/1.1\r\nHost: local.test\r\nX-Forwarded-Host: abc.app.lhr.life\r\n\r\n";
        assert_eq!(
            super::request_public_host(forwarded, None).as_deref(),
            Some("abc.app.lhr.life")
        );
        for invalid in [
            "abc.app.lhr.life.evil",
            "abc.app.lhr.life\r\nInjected: yes",
            "evil.com",
            "a..lhr.life",
        ] {
            assert_eq!(super::valid_public_host(invalid), None);
        }
    }

    #[test]
    fn head_no_body_and_partial_responses_keep_original_framing() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 999\r\n\r\n";
        assert_eq!(response_bytes(head, true), with_connection_close(&head[..]));
        let no_body = b"HTTP/1.1 304 Not Modified\r\nContent-Length: 100\r\n\r\n";
        assert_eq!(
            response_bytes(no_body, false),
            with_connection_close(&no_body[..])
        );
        let partial = b"HTTP/1.1 206 Partial Content\r\nContent-Type: text/css\r\nContent-Length: 28\r\n\r\nhttp://exampleapp.test/a.css";
        assert_eq!(
            response_bytes(partial, false),
            with_connection_close(&partial[..])
        );
    }

    #[test]
    fn gzip_ignoring_identity_is_never_corrupted() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\n\x1f\x8b\x00\xff";
        assert_eq!(response_bytes(raw, false), with_connection_close(&raw[..]));
    }

    #[test]
    fn malformed_or_oversized_text_is_rejected_before_final_headers() {
        for raw in [b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 9999999999\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 99\r\n\r\nshort"] {
            let mut out = Vec::new();
            assert!(super::forward_proxy_response(&mut std::io::Cursor::new(raw), &mut out,
                "exampleapp.test", Some("abc.app.lhr.life"), 80, false).is_err());
            assert!(out.is_empty());
        }
    }

    #[test]
    fn connection_close_text_and_interim_responses_are_supported() {
        let raw = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n\"http://exampleapp.test/wp-json\"";
        let out = String::from_utf8(response_bytes(raw, false)).unwrap();
        assert!(out.starts_with("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK"));
        assert!(out.ends_with("\"https://abc.app.lhr.life/wp-json\""));
    }

    #[test]
    fn mobile_regression_accepted_socket_waits_for_delayed_mobile_headers() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::time::Duration;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let proxy = super::LoopbackHostProxy::start(port, "exampleapp.test".into()).unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(150)))
            .unwrap();
        let mut byte = [0];
        assert!(
            client.read(&mut byte).is_err(),
            "accepted socket closed/responded before mobile headers arrived"
        );
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        client
            .write_all(b"GET /build.png HTTP/1.1\r\nHost: 9611eb7712486f.app.lhr.life\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 502 Bad Gateway"));
    }

    #[test]
    fn mobile_regression_upstream_parse_error_sends_and_logs_502() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = std::io::BufReader::new(stream);
            super::read_http_head(&mut reader).unwrap();
            reader.get_mut().write_all(b"NOT HTTP\r\n\r\n").unwrap();
        });
        let proxy = super::LoopbackHostProxy::start(port, "exampleapp.test".into()).unwrap();
        let log = std::env::temp_dir().join(format!(
            "marshal-proxy-error-{}-{port}.log",
            std::process::id()
        ));
        proxy.set_log_path(Some(&log));
        let mut client = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: 9611eb7712486f.app.lhr.life\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 502 Bad Gateway"));
        let logged = std::fs::read_to_string(&log).unwrap();
        assert!(logged.contains("exampleapp.test"));
        assert!(logged.contains("invalid HTTP status"));
        assert!(logged.contains("read/forward upstream HTTP response"));
        server.join().unwrap();
        drop(proxy);
        let _ = std::fs::remove_file(log);
    }

    #[test]
    fn mobile_regression_chunked_binary_preserves_trailers_and_stops_at_boundary() {
        let raw = b"HTTP/1.1 206 Partial Content\r\nContent-Type: image/png\r\nTransfer-Encoding: chunked\r\n\r\n3;ext=1\r\nabc\r\n0\r\nChecksum: keep\r\n\r\nNEXT RESPONSE";
        let output = response_bytes(raw, false);
        assert!(output.ends_with(b"3;ext=1\r\nabc\r\n0\r\nChecksum: keep\r\n\r\n"));
        let raw = b"HTTP/1.1 206 Partial Content\r\nContent-Type: image/png\r\nContent-Length: 3\r\nContent-Range: bytes 0-2/99\r\n\r\nabcNEXT RESPONSE";
        let output = response_bytes(raw, false);
        assert!(output.ends_with(b"\r\n\r\nabc"));
        assert!(String::from_utf8_lossy(&output).contains("Content-Range: bytes 0-2/99"));
    }

    #[test]
    fn mobile_regression_refused_upstream_returns_gateway_response() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::time::Duration;
        let reservation = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = reservation.local_addr().unwrap().port();
        drop(reservation);
        let proxy = super::LoopbackHostProxy::start(port, "exampleapp.test".into()).unwrap();
        proxy.set_public_url("https://9611eb7712486f.app.lhr.life");
        let mut client = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        client.write_all(b"GET / HTTP/1.1\r\nHost: 9611eb7712486f.app.lhr.life\r\nUser-Agent: Mobile Chrome\r\n\r\n").unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(
            response.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "Expected 502, received {response:?}"
        );
    }

    #[test]
    fn mobile_regression_png_finishes_at_content_length_not_upstream_eof() {
        use std::io::BufReader;
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::time::Duration;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let payload: Vec<u8> = if let Some(path) = std::env::var_os("MARSHAL_TEST_IMAGE") {
            std::fs::read(path).unwrap()
        } else {
            (0..1_054_302).map(|i| (i % 256) as u8).collect()
        };
        let expected = payload.clone();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let head = String::from_utf8(super::read_http_head(&mut reader).unwrap()).unwrap();
            assert!(head.starts_with("GET /wp-content/themes/woocca-theme/assets/build-epos/Upscaling_watch_image_white_back%E2%80%A6_5c525e90.png HTTP/1.1"));
            reader.get_mut().write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n", payload.len()).as_bytes()).unwrap();
            reader.get_mut().write_all(&payload).unwrap();
            std::thread::sleep(Duration::from_millis(900));
        });
        let proxy = super::LoopbackHostProxy::start(port, "exampleapp.test".into()).unwrap();
        proxy.set_public_url("https://9611eb7712486f.app.lhr.life");
        let mut client = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        client.write_all(b"GET /wp-content/themes/woocca-theme/assets/build-epos/Upscaling_watch_image_white_back%E2%80%A6_5c525e90.png HTTP/1.1\r\nHost: 9611eb7712486f.app.lhr.life\r\n\r\n").unwrap();
        let mut response = Vec::new();
        let result = client.read_to_end(&mut response);
        server.join().unwrap();
        assert!(
            result.is_ok(),
            "proxy waited past the complete binary body: {result:?}"
        );
        let split = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        assert_eq!(&response[split + 4..], expected);
        assert!(String::from_utf8_lossy(&response[..split]).contains("Connection: close"));
    }

    #[test]
    fn socket_proxy_rewrites_first_request_and_response_without_hanging() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let mut reader = std::io::BufReader::new(stream);
            let head = String::from_utf8(super::read_http_head(&mut reader).unwrap()).unwrap();
            assert_eq!(super::header_value(&head, "Host"), Some("exampleapp.test"));
            assert_eq!(
                super::header_value(&head, "Accept-Encoding"),
                Some("identity")
            );
            assert_eq!(
                super::header_value(&head, "X-Forwarded-Host"),
                Some("abc.app.lhr.life")
            );
            reader.get_mut().write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 28\r\nConnection: close\r\n\r\nhttp://exampleapp.test/a.css").unwrap();
        });
        let mut proxy = super::LoopbackHostProxy::start(port, "ExampleApp.TEST".into()).unwrap();
        let mut client = std::net::TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: abc.app.lhr.life\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(response.ends_with("https://abc.app.lhr.life/a.css"));
        server.join().unwrap();
        proxy.set_public_url("https://real.trycloudflare.com");
        assert_eq!(
            proxy.public_tunnel_host.read().unwrap().as_deref(),
            Some("real.trycloudflare.com")
        );
        proxy.stop();
    }
    /// Explicit opt-in live check; normal offline tests never contact a user's site.
    #[test]
    #[ignore = "requires MARSHAL_TEST_DOMAIN and MARSHAL_TEST_PORT with a running local WordPress site"]
    fn live_wordpress_proxy_serves_rewritten_html_and_stylesheet() {
        use std::io::{Read, Write};
        let domain = std::env::var("MARSHAL_TEST_DOMAIN").unwrap();
        let port: u16 = std::env::var("MARSHAL_TEST_PORT").unwrap().parse().unwrap();
        let proxy = super::LoopbackHostProxy::start(port, domain.clone()).unwrap();
        proxy.set_public_url("https://verification.app.lhr.life");
        let fetch = |path: &str| {
            let mut client = std::net::TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
            client
                .set_read_timeout(Some(std::time::Duration::from_secs(15)))
                .unwrap();
            client.write_all(format!("GET {path} HTTP/1.1\r\nHost: verification.app.lhr.life\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).unwrap();
            response
        };
        let raw = fetch("/");
        let html = String::from_utf8(raw).unwrap();
        let (head, body) = html.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 200"));
        assert_eq!(
            super::header_value(head, "Content-Length")
                .unwrap()
                .parse::<usize>()
                .unwrap(),
            body.len()
        );
        assert!(!body
            .to_ascii_lowercase()
            .contains(&format!("http://{}", domain.to_ascii_lowercase())));
        assert!(!body
            .to_ascii_lowercase()
            .contains(&format!("https://{}", domain.to_ascii_lowercase())));
        let css = body
            .split(['\'', '"', '<', '>', ' '])
            .find_map(|token| {
                token
                    .strip_prefix("https://verification.app.lhr.life")
                    .filter(|path| path.contains(".css") && path.starts_with('/'))
            })
            .unwrap();
        let css_response = String::from_utf8(fetch(css)).unwrap();
        let (css_head, css_body) = css_response.split_once("\r\n\r\n").unwrap();
        assert!(css_head.starts_with("HTTP/1.1 200"));
        assert!(super::header_value(css_head, "Content-Type")
            .unwrap()
            .contains("text/css"));
        assert_eq!(
            super::header_value(css_head, "Content-Length")
                .unwrap()
                .parse::<usize>()
                .unwrap(),
            css_body.len()
        );
        assert!(!css_body.is_empty());
        println!("Live proxy: HTML {} bytes and stylesheet {} bytes; exact lengths; no local HTML origins", body.len(), css_body.len());
    }
    #[test]
    fn fallback_urls_keep_provider_hostname_without_shortening() {
        for raw in [
            "https://9611eb7712486f.app.lhr.life",
            "https://abc12345.lhr.life",
            "https://readable.lhr.life",
            "https://readable.trycloudflare.com",
        ] {
            assert_eq!(super::direct_share_url(raw), raw);
        }
    }

    #[test]
    fn share_naming_rejects_malformed_and_foreign_provider_urls() {
        for line in [
            "https://user@name.app.lhr.life",
            "https://name.app.lhr.life:443",
            "https://-name.app.lhr.life",
            "https://name-.app.lhr.life",
            "https://a..app.lhr.life",
            "https://name_app.lhr.life",
            "https://name.app.lhr.life.evil.example",
            "https://name.app.lhr.life/path",
            "https://name.app.lhr.life?name=my-test-site",
            "https://name.app.lhr.life#my-test-site",
            "http://name.app.lhr.life",
            "https://my-test-site.lhr.rocks",
            "remote forward failure: requested name is reserved",
            "remote forward failure: name already in use",
        ] {
            assert_eq!(extract_localhost_run_url(line), None, "{line}");
        }
        assert_eq!(
            extract_localhost_run_url(&format!("https://{}.app.lhr.life", "a".repeat(64))),
            None
        );
        assert_eq!(
            extract_localhost_run_url(
                "Docs https://localhost.run/docs/; connected https://640c796f6d768f.app.lhr.life/"
            )
            .as_deref(),
            Some("https://640c796f6d768f.app.lhr.life")
        );
        assert_eq!(
            extract_trycloudflare_url("https://user@hello.trycloudflare.com"),
            None
        );
    }

    #[test]
    fn share_naming_provider_rejection_keeps_random_fallback_and_errors() {
        let raw = "https://640c796f6d768f.app.lhr.life";
        // Local names (including invalid/reserved/colliding public-name candidates)
        // are map keys, never substitutions for the allocated public hostname.
        for project in ["My Test Site", "نام سایت", "admin", "same-name", ""] {
            let result = super::quick_share_fallback(
                project,
                Some(Err("provider rejected request".into())),
                || Ok(raw.into()),
            )
            .unwrap();
            assert_eq!(result, raw);
        }
        assert_eq!(
            super::quick_share_fallback("site", None, || Ok(raw.into())).unwrap(),
            raw
        );
        let primary = "https://allocated.trycloudflare.com";
        assert_eq!(
            super::quick_share_fallback("site", Some(Ok(primary.into())), || {
                panic!("a successful primary must not start the fallback")
            })
            .unwrap(),
            primary
        );
        let error =
            super::quick_share_fallback("site", Some(Err("primary rejected".into())), || {
                Err("SSH remote forwarding failed".into())
            })
            .unwrap_err();
        assert!(error.contains("primary rejected"));
        assert!(error.contains("SSH remote forwarding failed"));
        assert!(error.contains("logs/tunnel/site.log"));
    }

    #[test]
    fn cloudflared_builder_forces_http2_auto_and_only_configured_proxies() {
        use std::collections::BTreeMap;
        use std::ffi::OsStr;
        use std::path::Path;
        let cmd = super::cloudflared_command(
            Path::new("cloudflared.exe"),
            12345,
            (None, None),
            "127.0.0.1,localhost,*.test",
        );
        let args: Vec<_> = cmd
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            [
                "tunnel",
                "--url",
                "http://127.0.0.1:12345",
                "--edge-ip-version",
                "auto",
                "--protocol",
                "http2",
                "--no-autoupdate"
            ]
        );
        let env: BTreeMap<_, _> = cmd.get_envs().collect();
        assert_eq!(env.get(OsStr::new("HTTPS_PROXY")), Some(&None));
        assert_eq!(env.get(OsStr::new("HTTP_PROXY")), Some(&None));
        assert_eq!(
            env.get(OsStr::new("NO_PROXY")),
            Some(&Some(OsStr::new("127.0.0.1,localhost,*.test")))
        );
        for (https, http, system, expected_https, expected_http) in [
            (None, None, None, None, None),
            (
                None,
                None,
                Some("http://proxy.example:8080"),
                Some("http://proxy.example:8080"),
                Some("http://proxy.example:8080"),
            ),
            (
                None,
                Some("http://env.example:8080"),
                Some("http://registry.example:8080"),
                Some("http://env.example:8080"),
                Some("http://env.example:8080"),
            ),
            (
                Some(" "),
                Some("socks5://socks.example:1080"),
                None,
                Some("socks5://socks.example:1080"),
                Some("socks5://socks.example:1080"),
            ),
            (
                Some("https://secure.example:8443"),
                Some("http://plain.example:8080"),
                Some("http://registry.example:8080"),
                Some("https://secure.example:8443"),
                Some("http://plain.example:8080"),
            ),
        ] {
            let proxies = super::cloudflared_proxies(https, http, system);
            assert_eq!(proxies.0.as_deref(), expected_https);
            assert_eq!(proxies.1.as_deref(), expected_http);
            let cmd = super::cloudflared_command(
                Path::new("cloudflared.exe"),
                12345,
                proxies,
                "localhost",
            );
            let env: BTreeMap<_, _> = cmd.get_envs().collect();
            assert_eq!(
                env.get(OsStr::new("HTTPS_PROXY")),
                Some(&expected_https.map(OsStr::new))
            );
            assert_eq!(
                env.get(OsStr::new("HTTP_PROXY")),
                Some(&expected_http.map(OsStr::new))
            );
        }
    }

    #[test]
    fn unexpected_incoming_hosts_keep_pinned_provider_origin_and_local_vhost() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        for incoming in ["88.255.216.16", "custom.example", "unexpected.app.lhr.life"] {
            let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = upstream.local_addr().unwrap().port();
            let server = std::thread::spawn(move || {
                let (stream, _) = upstream.accept().unwrap();
                let mut reader = std::io::BufReader::new(stream);
                let head = String::from_utf8(super::read_http_head(&mut reader).unwrap()).unwrap();
                assert_eq!(super::header_value(&head, "Host"), Some("exampleapp.test"));
                assert_eq!(
                    super::header_value(&head, "X-Forwarded-Host"),
                    Some("9611eb7712486f.app.lhr.life")
                );
                let body = b"http://exampleapp.test/build.png";
                reader.get_mut().write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes()).unwrap();
                reader.get_mut().write_all(body).unwrap();
            });
            let proxy = super::LoopbackHostProxy::start(port, "ExampleApp.TEST".into()).unwrap();
            proxy.set_public_url("https://9611eb7712486f.app.lhr.life");
            let mut client = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
            client
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            client.write_all(format!("GET / HTTP/1.1\r\nHost: {incoming}\r\nX-Forwarded-Host: spoof.app.lhr.life\r\n\r\n").as_bytes()).unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).unwrap();
            assert!(response.starts_with("HTTP/1.1 200 OK"));
            assert!(response.ends_with("https://9611eb7712486f.app.lhr.life/build.png"));
            server.join().unwrap();
        }
    }

    #[test]
    fn extracts_trycloudflare_url_from_box_output() {
        let line = "2026-04-04T12:00:00Z INF |  https://alpha-beta-1234.trycloudflare.com  |";
        assert_eq!(
            extract_trycloudflare_url(line).as_deref(),
            Some("https://alpha-beta-1234.trycloudflare.com")
        );
    }

    #[test]
    fn ignores_non_trycloudflare_urls() {
        assert_eq!(
            extract_trycloudflare_url("INF Requesting new quick Tunnel on https://cloudflare.com"),
            None
        );
        assert_eq!(extract_trycloudflare_url("INF Starting tunnel"), None);
    }

    #[test]
    fn extracts_localhost_run_url_stripping_ansi_codes() {
        let line = "\x1b[32ma1b2c3d4.lhr.life tunneled with tls termination, \x1b[1mhttps://a1b2c3d4.lhr.life\x1b[0m";
        assert_eq!(
            extract_localhost_run_url(line).as_deref(),
            Some("https://a1b2c3d4.lhr.life")
        );
        let multi =
            "e3ca204701dd09.app.lhr.life tunneled with tls termination, https://e3ca204701dd09.app.lhr.life";
        assert_eq!(
            extract_localhost_run_url(multi).as_deref(),
            Some("https://e3ca204701dd09.app.lhr.life")
        );
        assert_eq!(extract_localhost_run_url("admin@localhost.run"), None);
    }

    #[test]
    fn rewrites_http_host_header_preserving_request_line_and_headers() {
        let raw = b"GET /wp-admin/ HTTP/1.1\r\nHost: abc123.lhr.life\r\nUser-Agent: curl/8.0\r\nAccept: */*\r\n\r\nbody=1";
        let rewritten = rewrite_http_host_header(raw, "woocca.test");
        let text = String::from_utf8_lossy(&rewritten);
        assert!(text.starts_with("GET /wp-admin/ HTTP/1.1\r\nHost: woocca.test\r\n"));
        assert!(text.contains("User-Agent: curl/8.0\r\n"));
        assert!(text.ends_with("\r\n\r\nbody=1"));
        assert!(!text.contains("abc123.lhr.life"));
    }

    #[test]
    fn detects_tunnel_registration_lines() {
        assert!(is_tunnel_registered(
            "2026-12-06T11:00:00Z INF Registered tunnel connection connIndex=0 connection=abc location=fra"
        ));
        assert!(is_tunnel_registered(
            "INF Connection xyz registered with edge"
        ));
        assert!(!is_tunnel_registered(
            "INF Requesting new quick Tunnel on trycloudflare.com"
        ));
    }

    #[test]
    fn find_cloudflared_exe_searches_custom_bin_dir_outside_root() {
        let base = std::env::temp_dir().join(format!("marshal-cf-find-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("root");
        let custom_bin = base.join("custom-bin");
        let exe_path = custom_bin.join("cloudflared").join("cloudflared.exe");
        fs::create_dir_all(exe_path.parent().unwrap()).unwrap();
        fs::write(&exe_path, b"MZ").unwrap();

        assert_eq!(
            find_cloudflared_exe(&root, Some(&custom_bin)),
            Some(exe_path)
        );
        assert_eq!(find_cloudflared_exe(&root, None), None);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn formats_port_7844_and_dns_failures_actionably() {
        let port_err = format_tunnel_failure(
            "woocca",
            &["ERR Failed to dial edge error=\"dial tcp 198.41.192.77:7844: i/o timeout\"".into()],
        );
        assert!(port_err.contains("7844"));
        assert!(port_err.contains("TUN mode"));

        let dns_err = format_tunnel_failure(
            "woocca",
            &[
                "ERR Failed to fetch features, default to disable error=\"lookup cfd-features.argotunnel.com: dnsquery: This operation returned because the timeout period expired.\"".into(),
                "ERR edge discovery: error looking up Cloudflare edge IPs: the DNS query failed error=\"lookup argotunnel.com: dnsquery: This operation returned because the timeout period expired.\"".into(),
            ],
        );
        assert!(dns_err.contains("SRV lookup for argotunnel.com"));

        let non_fatal_only = format_tunnel_failure(
            "woocca",
            &["ERR Failed to fetch features, default to disable error=\"lookup cfd-features.argotunnel.com: dnsquery: timeout\"".into()],
        );
        assert!(!non_fatal_only.contains("cfd-features"));
    }
}

#![allow(clippy::unwrap_used)]
use super::*;
use crate::ipc_io::{read_frame, write_all, write_frame, Handle, IO_TIMEOUT};
use std::sync::atomic::AtomicU64;
use std::time::{Duration, Instant};
static SEQUENCE: AtomicU64 = AtomicU64::new(0);
fn request() -> IpcRequest {
    IpcRequest {
        schema_version: SCHEMA_VERSION,
        token: String::new(),
        command: marshal_core::EngineCommand::Status {
            id: None,
            correlation_id: "fixture".into(),
        },
    }
}
struct Server {
    root: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<Result<(), MarshalError>>>,
}
impl Server {
    fn start() -> Self {
        let root = std::env::temp_dir().join(format!(
            "marshal-ipc-bundle-c-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = stop.clone();
        let worker_root = root.clone();
        let thread = std::thread::spawn(move || {
            WindowsNamedPipe::new().serve(
                &worker_root,
                worker_stop,
                Arc::new(|_| IpcResponse::Err {
                    code: "FIXTURE".into(),
                    message: "x".repeat(64 * 1024),
                    retryable: false,
                    correlation_id: "fixture".into(),
                }),
            )
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        while !root.join("data/ipc.token").exists() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        Self {
            root,
            stop,
            thread: Some(thread),
        }
    }
    fn raw(&self) -> Handle {
        self.raw_with_flags(FILE_FLAG_OVERLAPPED)
    }
    fn raw_with_flags(&self, flags: u32) -> Handle {
        let name = wide(&pipe_name(&self.root).unwrap());
        let deadline = Instant::now() + IO_TIMEOUT;
        loop {
            // SAFETY: live test pipe and standard overlapped data-only client access.
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    1 | 2 | 0x00100000,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    flags,
                    std::ptr::null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE
                && std::io::Error::last_os_error().raw_os_error() == Some(231)
                && Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
            assert_ne!(
                handle,
                INVALID_HANDLE_VALUE,
                "{}",
                std::io::Error::last_os_error()
            );
            return Handle(handle);
        }
    }
}
#[test]
fn anonymous_kernel_client_with_valid_bearer_token_cannot_dispatch() {
    let server = Server::start();
    // SECURITY_SQOS_PRESENT with SECURITY_ANONYMOUS deliberately withholds identity.
    let handle = server.raw_with_flags(FILE_FLAG_OVERLAPPED | 0x0010_0000);
    let mut req = request();
    req.token = fs::read_to_string(token_path(&server.root)).unwrap();
    let deadline = Instant::now() + IO_TIMEOUT;
    write_frame(handle.0, &serde_json::to_vec(&req).unwrap(), deadline).unwrap();
    assert!(
        read_frame(handle.0, deadline, None).is_err(),
        "anonymous peer reached handler with a valid root token"
    );
    drop(handle);
    let response = WindowsNamedPipe::new()
        .call(&server.root, &request())
        .unwrap();
    assert!(matches!(response, IpcResponse::Err { code, .. } if code == "FIXTURE"));
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let result = thread.join();
            if !std::thread::panicking() {
                result.unwrap().unwrap();
            }
        }
        fs::remove_dir_all(&self.root).unwrap();
    }
}
#[test]
fn malformed_oversized_disconnected_unauthorized_and_fragmented_clients_do_not_kill_server() {
    let server = Server::start();
    for payload in [b"not-json".as_slice(),br#"{"token":"wrong","schema_version":1,"command":{"Status":{"id":null,"correlation_id":"bad"}}}"#]{
  let handle=server.raw();write_frame(handle.0,payload,Instant::now()+IO_TIMEOUT).unwrap();drop(handle);
 }
    {
        let handle = server.raw();
        write_all(
            handle.0,
            &u32::MAX.to_le_bytes(),
            Instant::now() + IO_TIMEOUT,
        )
        .unwrap();
    }
    {
        let handle = server.raw();
        let mut req = request();
        req.token = "incorrect".into();
        let payload = serde_json::to_vec(&req).unwrap();
        write_frame(handle.0, &payload, Instant::now() + IO_TIMEOUT).unwrap();
        let body = read_frame(handle.0, Instant::now() + IO_TIMEOUT, None).unwrap();
        write_all(handle.0, &[1], Instant::now() + IO_TIMEOUT).unwrap();
        assert!(
            matches!(serde_json::from_slice::<IpcResponse>(&body).unwrap(),IpcResponse::Err{code,..}if code=="E_UNAUTHORIZED")
        );
    }
    {
        let handle = server.raw();
        let mut req = request();
        req.token = fs::read_to_string(token_path(&server.root)).unwrap();
        let payload = serde_json::to_vec(&req).unwrap();
        let deadline = Instant::now() + IO_TIMEOUT;
        for byte in (payload.len() as u32).to_le_bytes() {
            write_all(handle.0, &[byte], deadline).unwrap();
        }
        for part in payload.chunks(3) {
            write_all(handle.0, part, deadline).unwrap();
        }
        let body = read_frame(handle.0, deadline, None).unwrap();
        assert!(body.len() > 8192);
        write_all(handle.0, &[1], deadline).unwrap();
    }
    assert!(WindowsNamedPipe::new()
        .call(&server.root, &request())
        .is_ok());
}
#[test]
fn idle_client_has_bounded_timeout_and_shutdown_cancels_pending_read() {
    let server = Server::start();
    let idle = server.raw();
    let start = Instant::now();
    let result = WindowsNamedPipe::new().call(&server.root, &request());
    assert!(result.is_ok() || matches!(result, Err(MarshalError::IpcTimeout { .. })));
    assert!(start.elapsed() < Duration::from_secs(7));
    drop(idle);
    assert!(WindowsNamedPipe::new()
        .call(&server.root, &request())
        .is_ok());
    let idle = server.raw();
    std::thread::sleep(Duration::from_millis(30));
    let start = Instant::now();
    drop(server);
    assert!(start.elapsed() < Duration::from_secs(1));
    drop(idle);
}
#[test]
fn concurrent_clients_case_aliases_and_second_server_preserve_token() {
    let server = Server::start();
    let original = fs::read(token_path(&server.root)).unwrap();
    let other = WindowsNamedPipe::new().serve(
        &server.root,
        Arc::new(AtomicBool::new(false)),
        Arc::new(|_| unreachable!()),
    );
    assert!(other.is_err());
    assert_eq!(fs::read(token_path(&server.root)).unwrap(), original);
    let clients: Vec<_> = (0..8)
        .map(|_| {
            let root = server.root.clone();
            std::thread::spawn(move || {
                for _ in 0..4 {
                    assert!(WindowsNamedPipe::new().call(&root, &request()).is_ok());
                }
            })
        })
        .collect();
    for client in clients {
        client.join().unwrap();
    }
    let alias = PathBuf::from(server.root.to_string_lossy().to_uppercase());
    assert!(WindowsNamedPipe::new().call(&alias, &request()).is_ok());
}

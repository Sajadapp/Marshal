//! One request per mutually authenticated elevated helper process.

use crate::helper_pairing::{denied, digest, exact_keys, hash_text, text, Pairing};

use crate::ipc_io::{read_frame_limited, write_frame, Handle};

use marshal_core::MarshalError;

use serde_json::{json, Value};

use std::{
    os::windows::ffi::OsStrExt,
    path::Path,
    time::{Duration, Instant},
};

use windows_sys::Win32::{
    Foundation::{HANDLE, INVALID_HANDLE_VALUE},
    Security::SECURITY_ATTRIBUTES,
    Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
        PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    },
    System::{
        Pipes::{
            CreateNamedPipeW, GetNamedPipeClientProcessId, GetNamedPipeServerProcessId,
            PIPE_REJECT_REMOTE_CLIENTS,
        },
        Threading::{
            GetCurrentProcess, GetProcessId, OpenProcess, QueryFullProcessImageNameW,
            WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
        },
    },
    UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW},
};

// Even an unauthenticated pipe server may inspect identity, never act as the helper.
const HELPER_CLIENT_FLAGS: u32 =
    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;
const MAX_PRIVILEGED_FRAME: usize = 128 * 1024;

fn wide(value: &str) -> Vec<u16> {
    std::ffi::OsStr::new(value)
        .encode_wide()
        .chain(Some(0))
        .collect()
}

fn encode(value: &Value) -> Result<Vec<u8>, MarshalError> {
    let bytes =
        serde_json::to_vec(value).map_err(|_| denied("cannot serialize privileged protocol"))?;
    if bytes.len() > MAX_PRIVILEGED_FRAME {
        return Err(denied(
            "privileged frame exceeds 128 KiB; reduce the requested operation",
        ));
    }
    Ok(bytes)
}

fn read(pipe: HANDLE, deadline: Instant) -> Result<Value, MarshalError> {
    let data = read_frame_limited(pipe, deadline, None, MAX_PRIVILEGED_FRAME)?;
    if data.len() > MAX_PRIVILEGED_FRAME {
        return Err(denied("privileged frame exceeds 128 KiB"));
    }
    serde_json::from_slice(&data).map_err(|_| denied("malformed privileged frame"))
}

fn write(pipe: HANDLE, value: &Value, deadline: Instant) -> Result<(), MarshalError> {
    write_frame(pipe, &encode(value)?, deadline)
}

fn uncertain(id: &str, detail: impl std::fmt::Display) -> MarshalError {
    MarshalError::RecoveryRequired {
        resource: id.into(),
        detail: format!("authorized helper outcome requires inspection: {detail}; inspect fixed system audit and target; do not automatically retry"),
    }
}

fn authorization_envelope(id: &str, operation: Value) -> Result<Value, MarshalError> {
    validate_operation(&operation)?;
    let envelope =
        json!({"protocol":1,"challenge":"0".repeat(64),"operation_id":id,"operation":operation});
    // The authenticated challenge has exactly this length. Check the entire frame
    // before consent/UAC, including escaping and envelope overhead.
    encode(&envelope)?;
    Ok(envelope)
}

fn validate_reply(response: &Value, id: &str) -> Result<(), MarshalError> {
    exact_keys(response, &["ok", "operation_id", "data", "code", "message"])
        .map_err(|error| uncertain(id, error))?;
    let valid_payload = match response["ok"].as_bool() {
        Some(true) => {
            response["data"].is_object()
                && response["code"].is_null()
                && response["message"].is_null()
        }
        Some(false) => {
            response["data"].is_null()
                && response["code"]
                    .as_str()
                    .is_some_and(|code| code.starts_with("E_"))
                && response["message"]
                    .as_str()
                    .is_some_and(|message| !message.is_empty())
        }
        None => false,
    };
    if response["operation_id"] != id || !valid_payload {
        return Err(uncertain(id, "malformed or mismatched helper reply"));
    }
    Ok(())
}

fn process(pid: u32) -> Result<Handle, MarshalError> {
    // SAFETY: query-only access to kernel-reported pipe peer PID.

    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };

    if raw.is_null() {
        return Err(denied("cannot query actual privileged peer process"));
    }
    Ok(Handle(raw))
}

fn image(process: HANDLE) -> Result<std::path::PathBuf, MarshalError> {
    let mut buffer = vec![0u16; 32768];
    let mut len = buffer.len() as u32;

    // SAFETY: live query process handle and bounded UTF-16 output.

    if unsafe { QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut len) } == 0 {
        return Err(denied("cannot resolve actual peer executable"));
    }

    Ok(String::from_utf16(&buffer[..len as usize])
        .map_err(|_| denied("invalid peer image path"))?
        .into())
}

fn connect(pipe: HANDLE, deadline: Instant) -> Result<(), MarshalError> {
    // Existing cancellable overlapped connect; watchdog is joined and cannot outlive call.

    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let signal = stop.clone();

    let (tx, rx) = std::sync::mpsc::channel();

    let watchdog = std::thread::spawn(move || {
        let _ = rx.recv_timeout(deadline.saturating_duration_since(Instant::now()));
        signal.store(true, std::sync::atomic::Ordering::Relaxed);
    });

    let result = crate::ipc_io::connect(pipe, &stop);
    let _ = tx.send(());
    let _ = watchdog.join();

    if result? {
        Ok(())
    } else {
        Err(denied("helper disconnected before authentication"))
    }
}

/// Execute only after one explicit UI/CLI consent action; no implicit retries.
pub fn run_system_operation(operation: Value) -> Result<Value, MarshalError> {
    crate::require_unprivileged_process()?;

    let id = crate::new_token()?;
    let mut envelope = authorization_envelope(&id, operation)?;
    let operation = &envelope["operation"];

    let pairing = Pairing::current()?;
    let own = std::env::current_exe().map_err(|e| MarshalError::io("current image", e))?;

    let _core_image = pairing.image(&own, false)?;
    // SAFETY: current process pseudo handle used only for ACL/token inspection.
    let current = unsafe { GetCurrentProcess() };
    crate::helper_acl::require_protected_build(current, &own)?;
    crate::helper_acl::require_protected_build(
        current,
        &pairing.directory.join("marshal-system.exe"),
    )?;

    let helper = pairing.directory.join("marshal-system.exe");
    let _helper_image = pairing.image(&helper, true)?;

    confirm_exact(operation)?;

    let binding = digest(operation)?;
    let name = format!(r"\\.\pipe\marshal-privileged-{id}");

    let sd = crate::ipc::OwnerSecurityDescriptor::for_current_user()?;

    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.ptr,
        bInheritHandle: 0,
    };
    let pipe_name = wide(&name);

    // SAFETY: unique first local overlapped instance, restricted descriptor and noninherited handle.

    let raw = unsafe {
        CreateNamedPipeW(
            pipe_name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_REJECT_REMOTE_CLIENTS,
            1,
            8192,
            8192,
            0,
            &sa,
        )
    };

    if raw == INVALID_HANDLE_VALUE {
        return Err(denied(
            "cannot create exclusive helper channel; no elevation attempted",
        ));
    }
    let pipe = Handle(raw);

    let args = crate::format_windows_args(&["--broker".into(), name.clone(), binding.clone()]);
    let file = wide(&helper.to_string_lossy());
    let args = wide(&args);
    let verb = wide("runas");

    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: args.as_ptr(),
        nShow: 0,
        ..Default::default()
    };

    pairing.revalidate()?;
    // SAFETY: pinned helper image, fixed runas verb, validated fixed broker arguments; buffers live through call.
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        return Err(denied(format!(
            "helper elevation cancelled or failed: {}; no operation sent",
            std::io::Error::last_os_error()
        )));
    }

    if info.hProcess.is_null() {
        return Err(denied(
            "launcher returned no helper process identity; no operation sent",
        ));
    }
    let launched = Handle(info.hProcess);

    let deadline = Instant::now() + Duration::from_secs(30);
    connect(pipe.0, deadline)?;

    let hello = read(pipe.0, deadline)?;
    exact_keys(&hello, &["protocol", "challenge"])?;

    if hello["protocol"] != 1 || !hash_text(text(&hello, "challenge")?) {
        return Err(denied("helper protocol/challenge mismatch"));
    }

    let mut pid = 0;

    // SAFETY: connected owned server pipe with writable actual-client PID output.

    if unsafe { GetNamedPipeClientProcessId(pipe.0, &mut pid) } == 0 {
        return Err(denied("cannot identify helper pipe client"));
    }

    // SAFETY: live process handle returned by launcher.

    if pid != unsafe { GetProcessId(launched.0) } {
        return Err(denied("pipe client is not the process launched by runas"));
    }

    let _peer_image = pairing.image(&image(launched.0)?, true)?;

    // SAFETY: pseudo handle used only for process token queries.

    let core = unsafe { GetCurrentProcess() };

    let core_identity = crate::ipc_identity::process_identity(core)?;

    crate::ipc_identity::helper_tokens(
        &core_identity,
        &crate::ipc_identity::process_identity(launched.0)?,
    )?;

    crate::ipc_identity::helper_tokens(
        &core_identity,
        &crate::ipc_identity::client_identity(pipe.0)?,
    )?;

    envelope["challenge"] = hello["challenge"].clone();
    pairing.revalidate()?;
    // A failed frame write can still have delivered authorization to the helper.
    write(pipe.0, &envelope, deadline).map_err(|error| uncertain(&id, error))?;

    let response = read(pipe.0, Instant::now() + Duration::from_secs(30))
        .map_err(|error| uncertain(&id, error))?;
    validate_reply(&response, &id)?;

    write(
        pipe.0,
        &json!({"ack":id}),
        Instant::now() + Duration::from_secs(5),
    )
    .map_err(|error| uncertain(&id, error))?;
    // SAFETY: launched process handle permits bounded completion wait, no mutation.

    if unsafe { WaitForSingleObject(launched.0, 5000) } != 0 {
        return Err(MarshalError::RecoveryRequired{resource:id,detail:"helper returned a response but did not exit; inspect privileged process/audit before retrying".into()});
    }

    if response["ok"] == true {
        Ok(response["data"].clone())
    } else {
        Err(MarshalError::RecoveryRequired {
            resource: id,
            detail: format!(
                "{}: {}; inspect audit before retry",
                response["code"], response["message"]
            ),
        })
    }
}

/// Invoked only by the helper's strict --broker entrypoint.
pub fn serve_system_operation(pipe_name: &str, binding: &str) -> Result<(), MarshalError> {
    if !pipe_name
        .strip_prefix(r"\\.\pipe\marshal-privileged-")
        .is_some_and(hash_text)
        || !hash_text(binding)
    {
        return Err(denied("invalid helper broker arguments"));
    }

    let pairing = Pairing::current()?;
    let own = std::env::current_exe().map_err(|e| MarshalError::io("helper image", e))?;
    let _own = pairing.image(&own, true)?;

    // SAFETY: pseudo handle used only for token query.

    let current = unsafe { GetCurrentProcess() };
    let helper_identity = crate::ipc_identity::process_identity(current)?;

    let name = wide(pipe_name);
    let deadline = Instant::now() + Duration::from_secs(10);

    let pipe = loop {
        // SAFETY: validated local pipe name, bounded connect retries, noninherited overlapped handle.

        let raw = unsafe {
            CreateFileW(
                name.as_ptr(),
                1 | 2 | 0x00100000,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                HELPER_CLIENT_FLAGS,
                std::ptr::null_mut(),
            )
        };

        if raw != INVALID_HANDLE_VALUE {
            break Handle(raw);
        }
        if Instant::now() >= deadline {
            return Err(denied("core channel unavailable; no mutation"));
        }
        std::thread::sleep(Duration::from_millis(10));
    };

    let mut pid = 0;

    // SAFETY: connected client pipe and writable actual-server PID output.

    if unsafe { GetNamedPipeServerProcessId(pipe.0, &mut pid) } == 0 {
        return Err(denied("cannot identify requesting core"));
    }

    let core = process(pid)?;
    let _core_image = pairing.image(&image(core.0)?, false)?;
    crate::helper_acl::require_protected_build(core.0, &image(core.0)?)?;
    crate::helper_acl::require_protected_build(core.0, &own)?;

    crate::ipc_identity::helper_tokens(
        &crate::ipc_identity::process_identity(core.0)?,
        &helper_identity,
    )?;

    let challenge = crate::new_token()?;
    write(
        pipe.0,
        &json!({"protocol":1,"challenge":challenge}),
        deadline,
    )?;

    let envelope = read(pipe.0, deadline)?;

    let mut authorization = Authorization {
        challenge,
        binding: binding.into(),
        operation_id: pipe_name
            .trim_start_matches(r"\\.\pipe\marshal-privileged-")
            .into(),
        consumed: false,
    };

    let (id, operation) = authorization.consume(&envelope)?;

    // Check core is still alive immediately before committing authorization.

    let mut exit = 0;
    // SAFETY: core handle is query-only, GetExitCodeProcess checks liveness without waiting.
    let live =
        unsafe { windows_sys::Win32::System::Threading::GetExitCodeProcess(core.0, &mut exit) };

    if live == 0 || exit != 259 {
        return Err(denied(
            "core exited before authorization; no operation executed",
        ));
    }

    let requester = crate::ipc_identity::process_identity(core.0)?;
    let audit_identity = json!({"core_pid":pid,"core_token":format!("{requester:?}"),"helper_token":format!("{helper_identity:?}")});
    pairing.revalidate()?;
    let result = crate::helper_effects::execute(&id, binding, operation, audit_identity);

    let response = match result {
        Ok(data) => json!({"ok":true,"operation_id":id,"data":data,"code":null,"message":null}),
        Err(error) => {
            json!({"ok":false,"operation_id":id,"data":null,"code":error.code(),"message":error.to_string()})
        }
    };

    let deadline = Instant::now() + Duration::from_secs(5);
    write(pipe.0, &response, deadline)?;
    let acknowledgement = read(pipe.0, deadline)?;
    exact_keys(&acknowledgement, &["ack"])?;
    if acknowledgement["ack"] != id {
        return Err(denied(
            "core acknowledgement mismatch; inspect durable audit",
        ));
    }
    Ok(())
}

pub(crate) struct Authorization {
    pub challenge: String,
    pub binding: String,
    pub operation_id: String,
    pub consumed: bool,
}

impl Authorization {
    pub fn consume<'a>(
        &mut self,
        envelope: &'a Value,
    ) -> Result<(String, &'a Value), MarshalError> {
        if self.consumed {
            return Err(denied("privileged authorization already consumed"));
        }

        self.consumed = true;

        exact_keys(
            envelope,
            &["protocol", "challenge", "operation_id", "operation"],
        )?;

        if envelope["protocol"] != 1
            || text(envelope, "challenge")? != self.challenge
            || !hash_text(text(envelope, "operation_id")?)
            || text(envelope, "operation_id")? != self.operation_id
            || digest(&envelope["operation"])? != self.binding
        {
            return Err(denied(
                "stale/replayed/substituted privileged authorization",
            ));
        }

        validate_operation(&envelope["operation"])?;
        Ok((
            text(envelope, "operation_id")?.into(),
            &envelope["operation"],
        ))
    }
}

pub(crate) fn validate_operation(value: &Value) -> Result<(), MarshalError> {
    let action = text(value, "action")?;

    let scope = text(value, "scope")?;
    if scope.is_empty() || scope.len() > 4096 || !Path::new(scope).is_absolute() {
        return Err(denied("operation requires canonical absolute root scope"));
    }

    match action {
        "hosts-sync" => {
            exact_keys(value, &["action", "scope", "domains", "before_sha256"])?;
            if !hash_text(text(value, "before_sha256")?) {
                return Err(denied("hosts precondition missing"));
            }
            let domains = value["domains"]
                .as_array()
                .ok_or_else(|| denied("invalid domains"))?;
            if domains.len() > 512 {
                return Err(denied("too many hosts entries"));
            }
            for domain in domains {
                let domain = domain.as_str().ok_or_else(|| denied("invalid domain"))?;
                if domain.len() > 253
                    || !domain.ends_with(".test")
                    || domain.split('.').any(|part| {
                        part.is_empty()
                            || part.len() > 63
                            || part.starts_with('-')
                            || part.ends_with('-')
                            || !part
                                .bytes()
                                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                    })
                {
                    return Err(denied(
                        "helper permits only canonical lowercase .test development domains",
                    ));
                }
            }
        }

        "ca-trust" | "ca-untrust" => {
            exact_keys(value, &["action", "scope", "der_hex", "fingerprint"])?;
            let encoded = text(value, "der_hex")?;
            if encoded.len() > 128 * 1024 || !hash_text(text(value, "fingerprint")?) {
                return Err(denied("invalid certificate limits/fingerprint"));
            }
            let der =
                hex::decode(encoded).map_err(|_| denied("invalid public certificate encoding"))?;
            if hex::encode(sha2::Sha256::digest(&der)) != text(value, "fingerprint")? {
                return Err(denied("certificate changed after consent"));
            }
            crate::helper_effects::validate_ca(&der)?;
        }

        _ => return Err(denied("operation is outside privileged helper allowlist")),
    }
    Ok(())
}

use sha2::Digest;

fn confirm_exact(operation: &Value) -> Result<(), MarshalError> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_YESNO,
    };

    let detail=match text(operation,"action")? {

        "hosts-sync"=>format!("Replace only the Marshal managed block in Windows hosts with loopback mappings for:\n{}\nExisting hosts SHA-256: {}",operation["domains"],operation["before_sha256"]),

        action=>format!("{action} exact Marshal CA in Windows LocalMachine ROOT.\nSHA-256: {}",operation["fingerprint"]),

    };

    let message = wide(&format!(
        "{detail}\nRoot scope: {}\nContinue with this exact operation?",
        text(operation, "scope")?
    ));
    let title = wide("Marshal — confirm system change");

    // SAFETY: fixed confirmation style, valid UTF-16 buffers; default is No.

    if unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            message.as_ptr(),
            title.as_ptr(),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
        )
    } != IDYES
    {
        return Err(denied(
            "exact operation consent declined; no elevation or mutation",
        ));
    }
    Ok(())
}

/// Ordinary-side adapter for the existing desktop command surface.
pub(crate) fn legacy_request(helper: &Path, args: &[String]) -> Result<(), MarshalError> {
    crate::require_unprivileged_process()?;

    let own = std::env::current_exe().map_err(|e| MarshalError::io("current image", e))?;

    let expected = own
        .parent()
        .ok_or_else(|| denied("missing application directory"))?
        .join("marshal-system.exe");

    if helper != expected
        && std::fs::canonicalize(helper).ok() != std::fs::canonicalize(&expected).ok()
    {
        return Err(denied("helper path is not the intended adjacent image"));
    }

    if args.len() != 4 || args[1] != "--root" || args[3] != "--confirm" {
        return Err(denied("legacy launcher accepts only an explicit operation/root/confirm; use authenticated protocol"));
    }

    let root = std::fs::canonicalize(&args[2])
        .map_err(|e| MarshalError::io("privileged root scope", e))?;

    crate::path::reject_redirected_ancestors(Path::new(&args[2]))?;

    let scope = root.to_string_lossy().to_string();

    let operation = match args[0].as_str() {
        "hosts-sync" => {
            let mut domains = Vec::new();
            let www = root.join("www");
            crate::path::reject_redirected_ancestors(&www)?;

            for entry in std::fs::read_dir(&www)
                .map_err(|e| MarshalError::io(www.display().to_string(), e))?
            {
                let entry = entry.map_err(|e| MarshalError::io("discover hosts projects", e))?;

                if entry
                    .file_type()
                    .map_err(|e| MarshalError::io("inspect hosts project", e))?
                    .is_dir()
                {
                    let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                    if !name.starts_with('.') {
                        domains.push(format!("{name}.test"));
                    }
                }
            }

            domains.sort();
            domains.dedup();
            let bytes = crate::helper_pairing::bytes(&crate::system_hosts_path()?, 1024 * 1024)?;

            json!({"action":"hosts-sync","scope":scope,"domains":domains,"before_sha256":hex::encode(sha2::Sha256::digest(bytes))})
        }

        "ca-trust" | "ca-untrust" => {
            let metadata: Value = serde_json::from_slice(&crate::helper_pairing::bytes(
                &root.join("data/ca/ca.json"),
                65536,
            )?)
            .map_err(|_| denied("invalid CA metadata"))?;

            let pem = String::from_utf8(crate::helper_pairing::bytes(
                &root.join("data/ca/ca.crt"),
                128 * 1024,
            )?)
            .map_err(|_| denied("invalid CA PEM"))?;

            let der = crate::trust::pem_to_der(&pem).ok_or_else(|| denied("invalid CA PEM"))?;

            let fingerprint = hex::encode(sha2::Sha256::digest(&der));
            if metadata["fingerprint_sha256"] != fingerprint {
                return Err(denied(
                    "CA metadata/DER fingerprint mismatch before consent",
                ));
            }

            json!({"action":args[0],"scope":scope,"der_hex":hex::encode(der),"fingerprint":fingerprint})
        }

        _ => return Err(denied("operation not allowlisted")),
    };

    run_system_operation(operation).map(|_| ())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    #[test]
    fn launch_id_substitution_is_rejected_and_consumes_authorization() {
        let operation = json!({"action":"hosts-sync","scope":"C:/fixture","domains":[],"before_sha256":"a".repeat(64)});
        let mut envelope = authorization_envelope(&"b".repeat(64), operation.clone()).unwrap();
        let mut auth = Authorization {
            challenge: "0".repeat(64),
            binding: digest(&operation).unwrap(),
            operation_id: "c".repeat(64),
            consumed: false,
        };
        assert!(auth.consume(&envelope).is_err());
        envelope["operation_id"] = json!("c".repeat(64));
        assert!(auth.consume(&envelope).is_err());
        auth.consumed = false;
        assert!(auth.consume(&envelope).is_ok());
    }

    #[test]
    fn oversized_authorization_is_refused_before_consent_or_launch() {
        // Valid individual domain values may still exceed the wire budget together.
        let domain = format!(
            "{}.{}.{}.{}.test",
            "a".repeat(60),
            "b".repeat(60),
            "c".repeat(60),
            "d".repeat(60)
        );
        let operation = json!({"action":"hosts-sync","scope":format!("C:/{}", "s".repeat(4090)),"domains":vec![domain;512],"before_sha256":"a".repeat(64)});
        validate_operation(&operation).unwrap();
        let error = authorization_envelope(&"b".repeat(64), operation).unwrap_err();
        assert_eq!(error.code(), "E_PRIVILEGE_BOUNDARY");
        assert!(error.to_string().contains("128 KiB"));
    }

    #[test]
    fn reply_schema_and_identity_failures_require_recovery_review() {
        let id = "b".repeat(64);
        let success =
            json!({"ok":true,"operation_id":id,"data":{"changed":true},"code":null,"message":null});
        validate_reply(&success, &id).unwrap();
        let failure = json!({"ok":false,"operation_id":id,"data":null,"code":"E_RECOVERY_REQUIRED","message":"inspect audit"});
        validate_reply(&failure, &id).unwrap();
        for (field, value) in [
            ("operation_id", json!("c".repeat(64))),
            ("ok", json!("true")),
            ("data", Value::Null),
            ("code", json!("E_UNEXPECTED")),
            ("message", json!("unexpected")),
            ("extra", json!(true)),
        ] {
            let mut bad = success.clone();
            bad[field] = value;
            assert_eq!(
                validate_reply(&bad, &id).unwrap_err().code(),
                "E_RECOVERY_REQUIRED"
            );
        }
        let mut bad = failure;
        bad["message"] = json!("");
        assert_eq!(
            validate_reply(&bad, &id).unwrap_err().code(),
            "E_RECOVERY_REQUIRED"
        );
        assert_eq!(
            uncertain(&id, "partial authorization write").code(),
            "E_RECOVERY_REQUIRED"
        );
    }

    #[test]
    fn native_one_shot_pipe_queries_actual_peers_and_binds_challenge() {
        // This exercises native transport at medium integrity, not successful elevation.
        let name = format!(
            r"\\.\pipe\marshal-f08-fixture-{}",
            crate::new_token().unwrap()
        );
        let sd = crate::ipc::OwnerSecurityDescriptor::for_current_user().unwrap();
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.ptr,
            bInheritHandle: 0,
        };
        let wide_name = wide(&name);
        // SAFETY: test-only unique first-instance local restricted pipe.
        let raw = unsafe {
            CreateNamedPipeW(
                wide_name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_REJECT_REMOTE_CLIENTS,
                1,
                8192,
                8192,
                0,
                &sa,
            )
        };
        assert_ne!(raw, INVALID_HANDLE_VALUE);
        let pipe = Handle(raw);
        let client = std::thread::spawn(move || {
            let name = wide(&name);
            // SAFETY: fixture pipe is alive; noninherited overlapped local client.
            let raw = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    1 | 2 | 0x00100000,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    HELPER_CLIENT_FLAGS,
                    std::ptr::null_mut(),
                )
            };
            assert_ne!(raw, INVALID_HANDLE_VALUE);
            let pipe = Handle(raw);
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut pid = 0;
            // SAFETY: live pipe and writable server PID output.
            assert_ne!(unsafe { GetNamedPipeServerProcessId(pipe.0, &mut pid) }, 0);
            assert_eq!(pid, std::process::id());
            let peer = process(pid).unwrap();
            assert_eq!(image(peer.0).unwrap(), std::env::current_exe().unwrap());
            let challenge = crate::new_token().unwrap();
            write(pipe.0, &json!({"challenge":challenge}), deadline).unwrap();
            let envelope = read(pipe.0, deadline).unwrap();
            let binding = digest(&envelope["operation"]).unwrap();
            let mut auth = Authorization {
                challenge,
                binding,
                operation_id: "b".repeat(64),
                consumed: false,
            };
            assert!(auth.consume(&envelope).is_ok());
            assert!(auth.consume(&envelope).is_err());
            write(pipe.0, &json!({"accepted":true}), deadline).unwrap();
            assert_eq!(read(pipe.0, deadline).unwrap()["ack"], true);
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        connect(pipe.0, deadline).unwrap();
        let hello = read(pipe.0, deadline).unwrap();
        let mut pid = 0;
        // SAFETY: live server pipe and writable actual-client PID.
        assert_ne!(unsafe { GetNamedPipeClientProcessId(pipe.0, &mut pid) }, 0);
        assert_eq!(pid, std::process::id());
        // Verify the OS applied the production client's QoS before trusting a peer.
        use windows_sys::Win32::{
            Security::{
                GetTokenInformation, RevertToSelf, SecurityIdentification, TokenImpersonationLevel,
                TOKEN_QUERY,
            },
            System::{
                Pipes::ImpersonateNamedPipeClient,
                Threading::{GetCurrentThread, OpenThreadToken},
            },
        };
        // SAFETY: connected fixture pipe has received its client's hello.
        let impersonated = unsafe { ImpersonateNamedPipeClient(pipe.0) };
        assert_ne!(impersonated, 0);
        let mut token = std::ptr::null_mut();
        // SAFETY: current-thread pseudo handle used only to query its token.
        let thread = unsafe { GetCurrentThread() };
        // SAFETY: writable owned token output; query uses the server's own context.
        let opened = unsafe { OpenThreadToken(thread, TOKEN_QUERY, 1, &mut token) };
        // SAFETY: always revert before assertions or any fixture I/O.
        let reverted = unsafe { RevertToSelf() };
        assert_ne!(reverted, 0);
        assert_ne!(opened, 0);
        let token = Handle(token);
        let mut level = 0i32;
        let mut length = 0;
        // SAFETY: live query token and aligned fixed-size impersonation-level output.
        let queried = unsafe {
            GetTokenInformation(
                token.0,
                TokenImpersonationLevel,
                (&mut level as *mut i32).cast(),
                std::mem::size_of_val(&level) as u32,
                &mut length,
            )
        };
        assert_ne!(queried, 0);
        assert_eq!(level, SecurityIdentification);
        let actual = crate::ipc_identity::client_identity(pipe.0).unwrap();
        let peer = process(pid).unwrap();
        let token = crate::ipc_identity::process_identity(peer.0).unwrap();
        assert_eq!(actual, token);
        // Same medium token must never pass the production elevated-helper policy.
        assert!(crate::ipc_identity::helper_tokens(&token, &actual).is_err());
        let op = json!({"action":"hosts-sync","scope":"C:/fixture","domains":["demo.test"],"before_sha256":"a".repeat(64)});
        write(pipe.0,&json!({"protocol":1,"challenge":hello["challenge"],"operation_id":"b".repeat(64),"operation":op}),deadline).unwrap();
        assert_eq!(read(pipe.0, deadline).unwrap()["accepted"], true);
        write(pipe.0, &json!({"ack":true}), deadline).unwrap();
        client.join().unwrap();
    }
    #[test]
    fn native_helper_wait_is_bounded_without_a_client() {
        let name = wide(&format!(
            r"\\.\pipe\marshal-f08-no-client-{}",
            crate::new_token().unwrap()
        ));
        let sd = crate::ipc::OwnerSecurityDescriptor::for_current_user().unwrap();
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.ptr,
            bInheritHandle: 0,
        };
        // SAFETY: unique restricted local fixture pipe, no user targets.
        let raw = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_REJECT_REMOTE_CLIENTS,
                1,
                8192,
                8192,
                0,
                &sa,
            )
        };
        assert_ne!(raw, INVALID_HANDLE_VALUE);
        let pipe = Handle(raw);
        let start = Instant::now();
        assert!(connect(pipe.0, start + Duration::from_millis(50)).is_err());
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}

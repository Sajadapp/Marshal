//! Fixed-target effects; only the authenticated one-shot dispatcher calls execute.
use crate::helper_pairing::{denied, text};
use marshal_core::MarshalError;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::windows::fs::OpenOptionsExt,
    path::Path,
};
use windows_sys::Win32::Security::Cryptography::{
    szOID_BASIC_CONSTRAINTS2, CertAddEncodedCertificateToStore, CertCloseStore,
    CertCreateCertificateContext, CertDeleteCertificateFromStore, CertEnumCertificatesInStore,
    CertFindExtension, CertFreeCertificateContext, CertGetIntendedKeyUsage, CertGetNameStringW,
    CertOpenStore, CryptDecodeObjectEx, CERT_BASIC_CONSTRAINTS2_INFO, CERT_CONTEXT,
    CERT_KEY_CERT_SIGN_KEY_USAGE, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_STORE_ADD_NEW,
    CERT_STORE_PROV_SYSTEM_W, CERT_SYSTEM_STORE_LOCAL_MACHINE, HCERTSTORE, X509_ASN_ENCODING,
    X509_BASIC_CONSTRAINTS2,
};

struct Cert(*mut CERT_CONTEXT);
impl Drop for Cert {
    fn drop(&mut self) {
        // SAFETY: owned certificate context freed once.
        unsafe { CertFreeCertificateContext(self.0) };
    }
}
pub(crate) fn validate_ca(der: &[u8]) -> Result<(), MarshalError> {
    if der.is_empty() || der.len() > 65536 {
        return Err(denied("CA DER outside 1..64 KiB"));
    }
    // SAFETY: bounded DER buffer; returned context owned below.
    let raw =
        unsafe { CertCreateCertificateContext(X509_ASN_ENCODING, der.as_ptr(), der.len() as u32) };
    if raw.is_null() {
        return Err(denied("invalid X.509 certificate DER"));
    }
    let cert = Cert(raw);
    // SAFETY: successful context creation initializes pCertInfo.
    let context = unsafe { &*cert.0 };
    // SAFETY: context's initialized certificate info lives until Cert guard drops.
    let info = unsafe { &*context.pCertInfo };
    // SAFETY: live extension array from certificate context.
    let extension =
        unsafe { CertFindExtension(szOID_BASIC_CONSTRAINTS2, info.cExtension, info.rgExtension) };
    if extension.is_null() {
        return Err(denied("certificate is missing CA basic constraints"));
    }
    // SAFETY: extension is live within certificate context.
    let extension = unsafe { &*extension };
    let mut constraints = CERT_BASIC_CONSTRAINTS2_INFO::default();
    let mut len = std::mem::size_of_val(&constraints) as u32;
    // SAFETY: bounded extension, fixed aligned constraints output and size.
    let ok = unsafe {
        CryptDecodeObjectEx(
            X509_ASN_ENCODING,
            X509_BASIC_CONSTRAINTS2,
            extension.Value.pbData,
            extension.Value.cbData,
            0,
            std::ptr::null(),
            (&mut constraints as *mut CERT_BASIC_CONSTRAINTS2_INFO).cast(),
            &mut len,
        )
    };
    if ok == 0 || constraints.fCA == 0 {
        return Err(denied("certificate must be a CA"));
    }
    let mut usage = 0u8;
    // SAFETY: live certificate info and one-byte output.
    if unsafe { CertGetIntendedKeyUsage(X509_ASN_ENCODING, info, &mut usage, 1) } == 0
        || usage & CERT_KEY_CERT_SIGN_KEY_USAGE as u8 == 0
    {
        return Err(denied("CA must permit certificate signing"));
    }
    let mut name = [0u16; 128];
    // SAFETY: live certificate and fixed output for simple display CN.
    let count = unsafe {
        CertGetNameStringW(
            cert.0,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            std::ptr::null(),
            name.as_mut_ptr(),
            name.len() as u32,
        )
    };
    if count == 0
        || count as usize > name.len()
        || String::from_utf16_lossy(&name[..count.saturating_sub(1) as usize])
            != "Marshal Local Development CA"
    {
        return Err(denied(
            "only Marshal Local Development CA may be trusted by this helper",
        ));
    }
    Ok(())
}
struct Store(HCERTSTORE);
impl Drop for Store {
    fn drop(&mut self) {
        // SAFETY: owned certificate store closed once.
        unsafe { CertCloseStore(self.0, 0) };
    }
}
fn certificate(store: HCERTSTORE, der: &[u8], trust: bool) -> Result<Value, MarshalError> {
    validate_ca(der)?;
    let fingerprint = hex::encode(Sha256::digest(der));
    let mut current = std::ptr::null();
    let mut found = std::ptr::null();
    loop {
        // SAFETY: live store; previous enumeration context consumed by this call.
        current = unsafe { CertEnumCertificatesInStore(store, current) };
        if current.is_null() {
            if std::io::Error::last_os_error()
                .raw_os_error()
                .map(|code| code as u32)
                != Some(0x80092004)
            {
                return Err(denied("certificate enumeration failed; result is unverified; inspect exact store before retry"));
            }
            break;
        }
        // SAFETY: current points to a live enumeration context.
        let context = unsafe { &*current };
        // SAFETY: encoded certificate valid for stated kernel-owned context length.
        let encoded = unsafe {
            std::slice::from_raw_parts(context.pbCertEncoded, context.cbCertEncoded as usize)
        };
        if hex::encode(Sha256::digest(encoded)) == fingerprint {
            found = current;
            break;
        }
    }
    if trust {
        if !found.is_null() {
            // SAFETY: enumeration stopped before consuming this owned context.
            unsafe { CertFreeCertificateContext(found) };
            return Ok(json!({"trusted":true,"changed":false,"fingerprint":fingerprint}));
        }
        // SAFETY: live store and validated exact public DER; add-new never replaces another cert.
        if unsafe {
            CertAddEncodedCertificateToStore(
                store,
                X509_ASN_ENCODING,
                der.as_ptr(),
                der.len() as u32,
                CERT_STORE_ADD_NEW,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(denied(format!(
                "add exact CA failed: {}; inspect store before retrying",
                std::io::Error::last_os_error()
            )));
        }
    } else if !found.is_null() {
        // SAFETY: exact fingerprint enumeration context; delete consumes context on all outcomes.
        if unsafe { CertDeleteCertificateFromStore(found) } == 0 {
            return Err(denied(format!(
                "remove exact CA failed: {}; inspect store",
                std::io::Error::last_os_error()
            )));
        }
    }
    // Independently enumerate exact result after the effect.
    let mut present = false;
    let mut current = std::ptr::null();
    loop {
        // SAFETY: live store and consumed previous enumeration context.
        current = unsafe { CertEnumCertificatesInStore(store, current) };
        if current.is_null() {
            if std::io::Error::last_os_error()
                .raw_os_error()
                .map(|code| code as u32)
                != Some(0x80092004)
            {
                return Err(denied("certificate enumeration failed; result is unverified; inspect exact store before retry"));
            }
            break;
        }
        // SAFETY: live context returned by enumeration.
        let context = unsafe { &*current };
        // SAFETY: valid encoded buffer in context.
        let encoded = unsafe {
            std::slice::from_raw_parts(context.pbCertEncoded, context.cbCertEncoded as usize)
        };
        if encoded == der {
            present = true;
        }
    }
    if present != trust {
        return Err(MarshalError::RecoveryRequired{resource:fingerprint,detail:"certificate store result could not be verified; inspect exact fingerprint and system audit".into()});
    }
    Ok(json!({"trusted":present,"changed":true,"fingerprint":fingerprint}))
}
fn audit(file: &mut File, record: Value) -> Result<(), MarshalError> {
    let mut bytes =
        serde_json::to_vec(&record).map_err(|_| denied("cannot encode system audit"))?;
    bytes.push(b'\n');
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| MarshalError::RecoveryRequired {
            resource: "fixed system helper audit".into(),
            detail: format!("audit write/sync failed: {e}; inspect intent and target before retry"),
        })
}
pub(crate) fn execute(
    id: &str,
    binding: &str,
    operation: &Value,
    identity: Value,
) -> Result<Value, MarshalError> {
    crate::ipc_identity::require_elevated_helper_current()?;
    crate::helper_protocol::validate_operation(operation)?;
    let hosts = crate::system_hosts_path()?;
    let parent = hosts
        .parent()
        .ok_or_else(|| denied("OS hosts directory unavailable"))?;
    let audit_path = parent.join("marshal-system-audit.jsonl");
    crate::path::reject_redirected_ancestors(&audit_path)?;
    let mut log = OpenOptions::new()
        .create(true)
        .append(true)
        .share_mode(0)
        .custom_flags(0x0020_0000)
        .open(&audit_path)
        .map_err(|e| MarshalError::io(audit_path.display().to_string(), e))?;
    if log
        .metadata()
        .map_err(|e| MarshalError::io("system audit metadata", e))?
        .len()
        > 16 * 1024 * 1024
    {
        return Err(denied("fixed system audit exceeds 16 MiB; administrator must inspect/archive it before further system changes"));
    }
    let action = text(operation, "action")?;
    let backup = parent.join(format!("marshal-hosts-before-{id}.txt"));
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| denied("system clock invalid"))?
        .as_secs();
    audit(
        &mut log,
        json!({"stage":"intent","protocol":1,"operation_id":id,"digest":binding,"action":action,"scope":operation["scope"],"verified_identity":identity,"helper_pid":std::process::id(),"verified_same_user_logon_session":true,"timestamp":timestamp,"hosts_recovery":if action=="hosts-sync"{Some(&backup)}else{None}}),
    )?;
    let result = if action == "hosts-sync" {
        hosts_update(&hosts, &backup, operation)
    } else {
        let der = hex::decode(text(operation, "der_hex")?)
            .map_err(|_| denied("invalid certificate encoding"))?;
        let name: Vec<u16> = "ROOT\0".encode_utf16().collect();
        // SAFETY: fixed LocalMachine ROOT target; never accepts store/path arguments.
        let store = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                0,
                0,
                CERT_SYSTEM_STORE_LOCAL_MACHINE,
                name.as_ptr().cast(),
            )
        };
        if store.is_null() {
            Err(denied(format!(
                "cannot open LocalMachine ROOT: {}",
                std::io::Error::last_os_error()
            )))
        } else {
            let store = Store(store);
            certificate(store.0, &der, action == "ca-trust")
        }
    };
    audit(
        &mut log,
        json!({"stage":"completion","operation_id":id,"digest":binding,"ok":result.is_ok(),"code":result.as_ref().err().map(MarshalError::code)}),
    )?;
    result
}
fn hosts_update(path: &Path, backup: &Path, operation: &Value) -> Result<Value, MarshalError> {
    crate::path::reject_redirected_ancestors(path)?;
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .custom_flags(0x0020_0000)
        .open(path)
        .map_err(|e| MarshalError::io(path.display().to_string(), e))?;
    let mut before = Vec::new();
    Read::by_ref(&mut file)
        .take(1024 * 1024 + 1)
        .read_to_end(&mut before)
        .map_err(|e| MarshalError::io(path.display().to_string(), e))?;
    if before.len() > 1024 * 1024
        || hex::encode(Sha256::digest(&before)) != text(operation, "before_sha256")?
    {
        return Err(denied(
            "hosts changed since consent or exceeds 1 MiB; no hosts write; preview again",
        ));
    }
    let existing =
        std::str::from_utf8(&before).map_err(|_| denied("hosts must be UTF-8; no mutation"))?;
    let after = render_hosts(existing, operation)?;
    if after.as_bytes() == before {
        return Ok(json!({"changed":false}));
    }
    let mut safety = OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .open(backup)
        .map_err(|e| MarshalError::io(backup.display().to_string(), e))?;
    safety
        .write_all(&before)
        .and_then(|_| safety.sync_all())
        .map_err(|e| MarshalError::io(backup.display().to_string(), e))?;
    let write = |file: &mut File, bytes: &[u8]| -> std::io::Result<()> {
        file.seek(SeekFrom::Start(0))?;
        file.write_all(bytes)?;
        file.set_len(bytes.len() as u64)?;
        file.sync_all()
    };
    if let Err(error) = write(&mut file, after.as_bytes()) {
        let recovered = write(&mut file, &before);
        return Err(MarshalError::RecoveryRequired{resource:backup.display().to_string(),detail:format!("hosts write failed: {error}; rollback write result: {recovered:?}; inspect fixed target and safety bytes before retry")});
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|e| MarshalError::io("verify hosts", e))?;
    let mut actual = Vec::new();
    file.take(1024 * 1024 + 1)
        .read_to_end(&mut actual)
        .map_err(|e| MarshalError::io("verify hosts", e))?;
    if actual != after.as_bytes() {
        return Err(MarshalError::RecoveryRequired {
            resource: backup.display().to_string(),
            detail: "hosts read-back differs; inspect backup and audit".into(),
        });
    }
    Ok(
        json!({"changed":true,"before_sha256":operation["before_sha256"],"after_sha256":hex::encode(Sha256::digest(after.as_bytes()))}),
    )
}
fn render_hosts(existing: &str, operation: &Value) -> Result<String, MarshalError> {
    let mut preserved = Vec::new();
    let mut inside = false;
    let mut seen = false;
    for line in existing.lines() {
        match line.trim() {
            "# BEGIN MARSHAL MANAGED" => {
                if inside || seen {
                    return Err(denied(
                        "ambiguous existing Marshal hosts markers; inspect manually",
                    ));
                }
                inside = true;
                seen = true;
            }
            "# END MARSHAL MANAGED" => {
                if !inside {
                    return Err(denied("unmatched hosts marker; inspect manually"));
                }
                inside = false;
            }
            _ => {
                if !inside {
                    preserved.push(line)
                }
            }
        }
    }
    if inside {
        return Err(denied(
            "unterminated hosts block; refusing to discard unmanaged lines",
        ));
    }
    let newline = if existing.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    while preserved.last().is_some_and(|l| l.trim().is_empty()) {
        preserved.pop();
    }
    let mut output = preserved.join(newline);
    let domains = operation["domains"]
        .as_array()
        .ok_or_else(|| denied("domains unavailable"))?;
    if !domains.is_empty() {
        if !output.is_empty() {
            output.push_str(newline);
        }
        output.push_str("# BEGIN MARSHAL MANAGED");
        output.push_str(newline);
        let mut domains = domains
            .iter()
            .map(|d| d.as_str().ok_or_else(|| denied("invalid domain")))
            .collect::<Result<Vec<_>, _>>()?;
        domains.sort();
        domains.dedup();
        for d in domains {
            output.push_str(&format!("127.0.0.1 {d}{newline}::1 {d}{newline}"));
        }
        output.push_str("# END MARSHAL MANAGED");
    }
    if !output.is_empty() {
        output.push_str(newline);
    }
    Ok(output)
}

#[cfg(test)]
#[path = "helper_tests.rs"]
mod tests;

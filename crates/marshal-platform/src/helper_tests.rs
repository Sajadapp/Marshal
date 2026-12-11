#![allow(clippy::unwrap_used, clippy::panic_in_result_fn)]
use super::*;
use crate::helper_pairing::{digest, rsa, Algorithm, Key, Pairing};
use crate::helper_protocol::{validate_operation, Authorization};
use windows_sys::Win32::Security::Cryptography::{
    BCryptExportKey, BCryptFinalizeKeyPair, BCryptGenerateKeyPair, BCryptSignHash,
    BCRYPT_PAD_PKCS1, BCRYPT_PKCS1_PADDING_INFO, BCRYPT_RSAPUBLIC_BLOB, BCRYPT_SHA256_ALGORITHM,
    CERT_STORE_CREATE_NEW_FLAG, CERT_STORE_PROV_MEMORY,
};
fn operation() -> Value {
    json!({"action":"hosts-sync","scope":"C:/disposable-root","domains":["demo.test"],"before_sha256":hex::encode(Sha256::digest(b"127.0.0.1 localhost\n"))})
}
fn temp() -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!(
        "marshal-f08-{}-{}",
        std::process::id(),
        crate::new_token().unwrap()
    ));
    std::fs::create_dir(&root).unwrap();
    root
}
fn keypair() -> (Algorithm, Key, Vec<u8>) {
    let algorithm = rsa().unwrap();
    let mut raw = std::ptr::null_mut();
    // SAFETY: test-only ephemeral in-memory RSA key, writable owned output.
    assert!(unsafe { BCryptGenerateKeyPair(algorithm.0, &mut raw, 3072, 0) } >= 0);
    let key = Key(raw);
    // SAFETY: live newly generated key; finalization enables signing.
    assert!(unsafe { BCryptFinalizeKeyPair(key.0, 0) } >= 0);
    let mut size = 0;
    assert!(
        // SAFETY: documented size query for public-only export.
        unsafe {
            BCryptExportKey(
                key.0,
                std::ptr::null_mut(),
                BCRYPT_RSAPUBLIC_BLOB,
                std::ptr::null_mut(),
                0,
                &mut size,
                0,
            )
        } >= 0
    );
    let mut public = vec![0; size as usize];
    assert!(
        // SAFETY: live key, bounded public output buffer of queried size.
        unsafe {
            BCryptExportKey(
                key.0,
                std::ptr::null_mut(),
                BCRYPT_RSAPUBLIC_BLOB,
                public.as_mut_ptr(),
                size,
                &mut size,
                0,
            )
        } >= 0
    );
    (algorithm, key, public)
}
fn signed(payload: Value, key: &Key) -> Value {
    let hash = Sha256::digest(serde_json::to_vec(&payload).unwrap());
    let padding = BCRYPT_PKCS1_PADDING_INFO {
        pszAlgId: BCRYPT_SHA256_ALGORITHM,
    };
    let mut signature = vec![0; 384];
    let mut size = 0;
    assert!(
        // SAFETY: test-only private key and bounded digest/signature buffers; key never persisted.
        unsafe {
            BCryptSignHash(
                key.0,
                (&padding as *const BCRYPT_PKCS1_PADDING_INFO).cast(),
                hash.as_ptr(),
                32,
                signature.as_mut_ptr(),
                384,
                &mut size,
                BCRYPT_PAD_PKCS1,
            )
        } >= 0
    );
    json!({"payload":payload,"signature":hex::encode(signature)})
}
#[test]
fn native_cng_signature_and_pinned_image_pairing_reject_tamper_and_role_substitution() {
    let root = temp();
    let own = std::env::current_exe().unwrap();
    let core = root.join("marshal.exe");
    let helper = root.join("marshal-system.exe");
    std::fs::copy(&own, &core).unwrap();
    std::fs::write(&helper, b"fixture helper bytes").unwrap();
    let (_algorithm, key, public) = keypair();
    let hash = |p: &Path| hex::encode(Sha256::digest(std::fs::read(p).unwrap()));
    let value = signed(
        json!({"protocol":1,"release":"fixture-1","helper_sha256":hash(&helper),"cli_sha256":hash(&core),"desktop_sha256":hash(&core)}),
        &key,
    );
    let pairing = Pairing::verify(root.clone(), &value, &public, "fixture-1").unwrap();
    let pinned = pairing.image(&helper, true).unwrap();
    assert!(std::fs::write(&helper, b"tampered").is_err());
    assert!(std::fs::rename(&helper, root.join("replaced.exe")).is_err());
    drop(pinned);
    assert!(pairing.image(&core, true).is_err());
    assert!(pairing.image(&helper, false).is_err());
    assert!(pairing.image(&root.join("missing.exe"), true).is_err());
    let mut modified = value.clone();
    modified["payload"]["helper_sha256"] = json!("a".repeat(64));
    assert!(Pairing::verify(root.clone(), &modified, &public, "fixture-1").is_err());
    assert!(Pairing::verify(root.clone(), &value, &public, "outdated").is_err());
    let (_, _, wrong_key) = keypair();
    assert!(Pairing::verify(root.clone(), &value, &wrong_key, "fixture-1").is_err());
    std::fs::write(&helper, b"replaced").unwrap();
    assert!(pairing.image(&helper, true).is_err());
    std::fs::remove_dir_all(root).unwrap();
}
#[test]
fn protocol_challenge_digest_allowlist_and_single_use_are_enforced() {
    let op = operation();
    let challenge = "a".repeat(64);
    let envelope =
        json!({"protocol":1,"challenge":challenge,"operation_id":"b".repeat(64),"operation":op});
    let mut auth = Authorization {
        challenge: challenge.clone(),
        binding: digest(&op).unwrap(),
        operation_id: "b".repeat(64),
        consumed: false,
    };
    assert!(auth.consume(&envelope).is_ok());
    assert!(auth.consume(&envelope).is_err());
    for field in ["challenge", "operation_id", "protocol", "operation"] {
        let mut bad = envelope.clone();
        bad[field] = json!("substituted");
        let mut auth = Authorization {
            challenge: challenge.clone(),
            binding: digest(&op).unwrap(),
            operation_id: "b".repeat(64),
            consumed: false,
        };
        assert!(auth.consume(&bad).is_err());
        assert!(auth.consume(&envelope).is_err());
    }
    for change in ["action", "scope", "domains", "before_sha256"] {
        let mut bad = op.clone();
        bad[change] = json!("modified after consent");
        let mut auth = Authorization {
            challenge: challenge.clone(),
            binding: digest(&op).unwrap(),
            operation_id: "b".repeat(64),
            consumed: false,
        };
        let mut envelope = envelope.clone();
        envelope["operation"] = bad;
        assert!(auth.consume(&envelope).is_err());
    }
    for action in ["spawn", "proxy", "service-stop", "ca-arbitrary"] {
        let mut bad = op.clone();
        bad["action"] = json!(action);
        assert!(validate_operation(&bad).is_err());
    }
    let mut bad = op;
    bad["target"] = json!("C:/arbitrary");
    assert!(validate_operation(&bad).is_err());
}
#[test]
fn native_hosts_fixture_mutation_inverse_stale_consent_and_audit_failures() {
    let root = temp();
    let path = root.join("hosts");
    let backup = root.join("backup");
    let original = b"127.0.0.1 localhost\n";
    std::fs::write(&path, original).unwrap();
    let op = operation();
    assert!(hosts_update(&path, &backup, &op).unwrap()["changed"] == true);
    let updated = std::fs::read(&path).unwrap();
    assert!(String::from_utf8_lossy(&updated).contains("demo.test"));
    assert_eq!(std::fs::read(&backup).unwrap(), original);
    assert!(hosts_update(&path, &root.join("stale"), &op).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), updated);
    let inverse = json!({"action":"hosts-sync","scope":"C:/fixture","domains":[],"before_sha256":hex::encode(Sha256::digest(&updated))});
    hosts_update(&path, &root.join("inverse"), &inverse).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), original);
    let mut readonly = File::open(&path).unwrap();
    assert!(audit(&mut readonly, json!({"stage":"intent"})).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), original);
    assert!(render_hosts("# BEGIN MARSHAL MANAGED\nkeep this\n", &op).is_err());
    std::fs::remove_dir_all(root).unwrap();
}
#[test]
fn native_memory_certificate_store_exact_add_remove_inverse_and_invalid_ca() {
    let der = include_bytes!("../test-fixtures/helper-ca.der");
    validate_ca(der).unwrap();
    assert!(validate_ca(b"not DER").is_err());
    // SAFETY: test-only fresh in-memory certificate store; no user/system store accessed.
    let raw = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_MEMORY,
            0,
            0,
            CERT_STORE_CREATE_NEW_FLAG,
            std::ptr::null(),
        )
    };
    assert!(!raw.is_null());
    let store = Store(raw);
    assert!(certificate(store.0, der, true).unwrap()["trusted"] == true);
    assert!(certificate(store.0, der, true).unwrap()["changed"] == false);
    assert!(certificate(store.0, der, false).unwrap()["trusted"] == false);
    let mut op = json!({"action":"ca-trust","scope":"C:/fixture","der_hex":hex::encode(der),"fingerprint":hex::encode(Sha256::digest(der))});
    validate_operation(&op).unwrap();
    op["fingerprint"] = json!("f".repeat(64));
    assert!(validate_operation(&op).is_err());
}
#[test]
fn unprovisioned_build_never_requests_consent_or_elevation() {
    if option_env!("MARSHAL_PAIRING_PUBLIC_KEY").is_none() {
        assert_eq!(
            crate::run_system_operation(operation()).unwrap_err().code(),
            "E_PRIVILEGE_BOUNDARY"
        );
    }
}

#[test]
fn final_effect_dispatch_rejects_actual_ordinary_token_before_system_access() {
    crate::require_unprivileged_process().unwrap();
    let error = execute(
        &"a".repeat(64),
        &digest(&operation()).unwrap(),
        &operation(),
        json!({}),
    )
    .unwrap_err();
    assert_eq!(error.code(), "E_PRIVILEGE_BOUNDARY");
    assert!(error.to_string().contains("high-integrity helper"));
}

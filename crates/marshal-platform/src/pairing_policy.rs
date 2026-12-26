//! ADR-0022. Public data alone grants no authority.
use crate::{
    helper_pairing::{denied, exact_keys, hash_text, text, verify_signature},
    pairing_anchor::release_valid,
};
use marshal_core::MarshalError;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) const ROLES: [(&str, &str); 3] = [
    ("marshal.exe", "cli_sha256"),
    ("marshal-desktop.exe", "desktop_sha256"),
    ("marshal-system.exe", "helper_sha256"),
];
pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");
fn invalid() -> MarshalError {
    denied("pairing v2 policy mismatch, inactive epoch or invalid validity window; check UTC and obtain the current complete owner-approved set")
}
pub(crate) fn now() -> Result<u64, MarshalError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| invalid())
}
pub(crate) fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
pub(crate) fn canonical(bytes: &[u8]) -> Result<Value, MarshalError> {
    if bytes.is_empty() || bytes.len() > 16384 || !bytes.is_ascii() {
        return Err(invalid());
    }
    let v: Value = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    if serde_json::to_vec(&v).map_err(|_| invalid())? != bytes {
        return Err(invalid());
    }
    Ok(v)
}
pub(crate) fn window(v: &Value, at: u64) -> Result<(), MarshalError> {
    let start = v["not_before"].as_u64().ok_or_else(invalid)?;
    let end = v["expires"].as_u64().ok_or_else(invalid)?;
    if start == 0 || at < start || at >= end || end.saturating_sub(start) > 90 * 86400 {
        return Err(invalid());
    }
    Ok(())
}
pub(crate) fn payload(a: &Value, approval_bytes: &[u8]) -> Value {
    let mut p = json!({"purpose":"marshal-pairing","protocol":2,"version":a["version"],"release":a["release"],"epoch":a["epoch"],"not_before":a["not_before"],"expires":a["expires"],"public_key_sha256":a["public_key_sha256"],"approval_sha256":sha(approval_bytes)});
    for (name, field) in ROLES {
        p[field] = a["images"][name].clone();
    }
    p
}
pub(crate) fn validate(p: &Value, key: &[u8], release: &str, at: u64) -> Result<(), MarshalError> {
    exact_keys(
        p,
        &[
            "purpose",
            "protocol",
            "version",
            "release",
            "epoch",
            "not_before",
            "expires",
            "public_key_sha256",
            "approval_sha256",
            "cli_sha256",
            "desktop_sha256",
            "helper_sha256",
        ],
    )?;
    if p["purpose"] != "marshal-pairing"
        || p["protocol"].as_u64() != Some(2)
        || p["version"] != VERSION
        || !release_valid(release)
        || p["release"] != release
        || p["public_key_sha256"] != sha(key)
        || p["epoch"].as_u64().is_none_or(|e| e == 0 || e == u64::MAX)
        || !hash_text(text(p, "approval_sha256")?)
    {
        return Err(invalid());
    }
    let mut seen = std::collections::HashSet::new();
    for (_, field) in ROLES {
        let hash = text(p, field)?;
        if !hash_text(hash) || !seen.insert(hash) {
            return Err(invalid());
        }
    }
    window(p, at)
}
pub(crate) fn manifest(
    raw: &[u8],
    key: &[u8],
    release: &str,
    at: u64,
) -> Result<Value, MarshalError> {
    let value = canonical(raw)?;
    exact_keys(&value, &["payload", "signature"])?;
    let p = &value["payload"];
    validate(p, key, release, at)?;
    let sig = text(&value, "signature")?;
    if sig.len() != 768
        || sig
            .bytes()
            .any(|x| !x.is_ascii_hexdigit() || x.is_ascii_uppercase())
    {
        return Err(invalid());
    }
    let signature = hex::decode(sig).map_err(|_| invalid())?;
    verify_signature(
        key,
        &serde_json::to_vec(p).map_err(|_| invalid())?,
        &signature,
    )?;
    Ok(p.clone())
}
pub(crate) fn active(
    snapshot: (&[u8], u64),
    p: &Value,
    manifest_hash: &str,
    directory: &Path,
    at: u64,
) -> Result<(), MarshalError> {
    let (bytes, floor) = snapshot;
    let record = canonical(bytes)?;
    exact_keys(
        &record,
        &["schema_version", "epoch", "manifest_sha256", "directory"],
    )?;
    let dir = text(&record, "directory")?;
    crate::pairing_review_io::components(Path::new(dir))?;
    if floor == 0
        || floor == u64::MAX
        || record["schema_version"].as_u64() != Some(2)
        || record["epoch"].as_u64() != Some(floor)
        || p["epoch"].as_u64() != Some(floor)
        || record["manifest_sha256"] != manifest_hash
        || !dir.eq_ignore_ascii_case(directory.to_str().ok_or_else(invalid)?)
    {
        return Err(invalid());
    }
    window(p, at)
}

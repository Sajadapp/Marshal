//! Public-only approval review. No signing, private keys or output file.
use crate::{
    helper_pairing::{denied, exact_keys, text},
    pairing_anchor::{decode_record, public_blob, release_valid, RECORD_SIZE},
    pairing_policy as policy,
    pairing_review_io::{LockedFile, LockedImage},
    pairing_review_store::{current_sid, ApprovalSource, ApprovalStore},
};
use marshal_core::MarshalError;
use serde_json::{json, Value};
#[cfg(test)]
use sha2::{Digest, Sha256};
use std::path::Path;

#[cfg(test)]
const IMAGES: [&str; 3] = ["marshal.exe", "marshal-desktop.exe", "marshal-system.exe"];

fn invalid() -> MarshalError {
    denied("public approval or PE trust record is missing, malformed, substituted or downgraded; owner must independently review the protected approval and exact final image set")
}
fn hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn sid(value: &str) -> bool {
    value.starts_with("S-1-5-21-")
        && value.len() <= 184
        && value[9..].split('-').count() == 4
        && value[9..].split('-').all(|part| {
            !part.is_empty()
                && part.bytes().all(|b| b.is_ascii_digit())
                && part
                    .parse::<u32>()
                    .is_ok_and(|number| number.to_string() == part)
        })
}

pub(crate) fn approval(bytes: &[u8], floor: u64, caller: &str) -> Result<Value, MarshalError> {
    let value = policy::canonical(bytes)?;
    exact_keys(
        &value,
        &[
            "schema_version",
            "protocol",
            "epoch",
            "release",
            "public_key_hex",
            "public_key_sha256",
            "reviewer_sid",
            "agent_sid",
            "build_sid",
            "images",
            "owner_sid",
            "custodian_sid",
            "reviewer_sha256",
            "source_sha256",
            "build_evidence_sha256",
            "version",
            "not_before",
            "expires",
        ],
    )?;
    if value["schema_version"].as_u64() != Some(2)
        || value["protocol"].as_u64() != Some(2)
        || floor == 0
        || floor == u64::MAX
        || value["epoch"].as_u64() != Some(floor)
        || !release_valid(text(&value, "release")?)
        || value["version"] != policy::VERSION
    {
        return Err(invalid());
    }
    let blob = public_blob(text(&value, "public_key_hex")?)?;
    if value["public_key_sha256"] != policy::sha(&blob) || value["reviewer_sid"] != caller {
        return Err(invalid());
    }
    for key in ["source_sha256", "build_evidence_sha256", "reviewer_sha256"] {
        if !hash(text(&value, key)?) {
            return Err(invalid());
        }
    }
    let mut accounts = std::collections::HashSet::new();
    for role in [
        "owner_sid",
        "custodian_sid",
        "reviewer_sid",
        "build_sid",
        "agent_sid",
    ] {
        let id = text(&value, role)?;
        if !sid(id) || !accounts.insert(id) {
            return Err(invalid());
        }
    }
    exact_keys(&value["images"], &policy::ROLES.map(|(n, _)| n))?;
    let mut hashes = std::collections::HashSet::new();
    for (name, _) in policy::ROLES {
        let digest = text(&value["images"], name)?;
        if !hash(digest) || !hashes.insert(digest) {
            return Err(invalid());
        }
    }
    Ok(value)
}

fn word(data: &[u8], offset: usize) -> Result<u32, MarshalError> {
    let end = offset.checked_add(4).ok_or_else(invalid)?;
    let bytes: [u8; 4] = data
        .get(offset..end)
        .ok_or_else(invalid)?
        .try_into()
        .map_err(|_| invalid())?;
    Ok(u32::from_le_bytes(bytes))
}
fn short(data: &[u8], offset: usize) -> Result<u16, MarshalError> {
    let end = offset.checked_add(2).ok_or_else(invalid)?;
    let bytes: [u8; 2] = data
        .get(offset..end)
        .ok_or_else(invalid)?
        .try_into()
        .map_err(|_| invalid())?;
    Ok(u16::from_le_bytes(bytes))
}

pub(crate) fn embedded(data: &[u8]) -> Result<(&str, &str), MarshalError> {
    if !(64..=128 * 1024 * 1024).contains(&data.len()) || data.get(..2) != Some(b"MZ".as_slice()) {
        return Err(invalid());
    }
    let pe = word(data, 60)? as usize;
    if pe < 64 {
        return Err(invalid());
    }
    let optional = pe.checked_add(24).ok_or_else(invalid)?;
    if data.get(pe..pe.checked_add(4).ok_or_else(invalid)?) != Some(b"PE\0\0".as_slice())
        || short(data, pe + 4)? != 0x8664
        || short(data, optional)? != 0x20b
    {
        return Err(invalid());
    }
    let count = short(data, pe + 6)? as usize;
    let optional_size = short(data, pe + 20)? as usize;
    if count == 0 || count > 96 || !(112..=4096).contains(&optional_size) {
        return Err(invalid());
    }
    let table = optional.checked_add(optional_size).ok_or_else(invalid)?;
    let table_end = table.checked_add(count * 40).ok_or_else(invalid)?;
    let headers = word(data, optional + 60)? as usize;
    if table_end > data.len() || headers < table_end || headers > data.len() {
        return Err(invalid());
    }
    let directories = word(data, optional + 108)? as usize;
    let alignment = word(data, optional + 32)? as usize;
    let file_alignment = word(data, optional + 36)? as usize;
    let image_size = word(data, optional + 56)? as usize;
    if directories > 16
        || directories > (optional_size - 112) / 8
        || !(512..=65536).contains(&file_alignment)
        || !file_alignment.is_power_of_two()
        || alignment < file_alignment
        || !alignment.is_power_of_two()
        || !headers.is_multiple_of(file_alignment)
        || image_size < headers
        || !image_size.is_multiple_of(alignment)
    {
        return Err(invalid());
    }
    let mut ranges = Vec::new();
    let mut virtual_ranges = Vec::new();
    let mut record = None;
    for index in 0..count {
        let section = table + index * 40;
        let size = word(data, section + 16)? as usize;
        let start = word(data, section + 20)? as usize;
        let end = start.checked_add(size).ok_or_else(invalid)?;
        let virtual_size = word(data, section + 8)? as usize;
        let address = word(data, section + 12)? as usize;
        let extent = virtual_size.max(size);
        let virtual_end = address.checked_add(extent).ok_or_else(invalid)?;
        if (size > 0
            && (!start.is_multiple_of(file_alignment) || !size.is_multiple_of(file_alignment)))
            || (extent > 0 && (!address.is_multiple_of(alignment) || virtual_end > image_size))
        {
            return Err(invalid());
        }
        if start > data.len() || end > data.len() {
            return Err(invalid());
        }
        if extent > 0 {
            if address < headers
                || virtual_end > u32::MAX as usize
                || virtual_ranges
                    .iter()
                    .any(|&(a, b)| address < b && a < virtual_end)
            {
                return Err(invalid());
            }
            virtual_ranges.push((address, virtual_end));
        }
        if size > 0 {
            if start < headers
                || end > data.len()
                || ranges.iter().any(|&(a, b)| start < b && a < end)
            {
                return Err(invalid());
            }
            ranges.push((start, end));
        }
        if data.get(section..section + 8) == Some(b".mshpair".as_slice()) {
            let flags = word(data, section + 36)?;
            if record.is_some()
                || word(data, section + 8)? as usize != RECORD_SIZE
                || size < RECORD_SIZE
                || flags & 0x4000_0040 != 0x4000_0040
                || flags & 0xa000_0000 != 0
            {
                return Err(invalid());
            }
            record = Some(start);
        }
    }
    let start = record.ok_or_else(invalid)?;
    decode_record(data.get(start..start + RECORD_SIZE).ok_or_else(invalid)?)
}

/// Check the pending public candidate. No signing or installation.
pub fn review_pairing_build(directory: &Path) -> Result<Value, MarshalError> {
    review(directory, false)
}
/// Check the returned signed manifest against the same fixed pending approval.
pub fn review_signed_pairing_build(directory: &Path) -> Result<Value, MarshalError> {
    review(directory, true)
}
fn review(directory: &Path, signed: bool) -> Result<Value, MarshalError> {
    crate::require_unprivileged_process()?;
    let own = std::env::current_exe().map_err(|_| invalid())?;
    let reviewer = LockedImage::protected_reviewer(&crate::pairing_review_io::runtime_path(&own)?)?;
    let store = ApprovalStore::read()?;
    let mut held_manifest = None;
    review_with(
        &store,
        &current_sid()?,
        &policy::sha(&reviewer.bytes),
        policy::now,
        |image| LockedImage::read(&directory.join(image)),
        || {
            if !signed {
                return Ok(None);
            }
            let mut file = LockedFile::open(&directory.join("marshal-pairing.json"))?;
            let raw = file.read_bounded(16384)?;
            held_manifest = Some(file);
            Ok(Some(raw))
        },
    )
}
pub(crate) fn review_with<T: AsRef<[u8]>>(
    store: &impl ApprovalSource,
    caller: &str,
    reviewer_hash: &str,
    clock: impl Fn() -> Result<u64, MarshalError>,
    mut read: impl FnMut(&str) -> Result<T, MarshalError>,
    read_manifest: impl FnOnce() -> Result<Option<Vec<u8>>, MarshalError>,
) -> Result<Value, MarshalError> {
    let (bytes, floor) = store.snapshot();
    let approved = approval(bytes, floor, caller)?;
    if approved["reviewer_sha256"] != reviewer_hash {
        return Err(invalid());
    }
    let payload = policy::payload(&approved, bytes);
    let key = text(&approved, "public_key_hex")?;
    let release = text(&approved, "release")?;
    let blob = public_blob(key)?;
    policy::validate(&payload, &blob, release, clock()?)?;
    let mut held = Vec::new();
    for (name, field) in policy::ROLES {
        let image = read(name)?;
        crate::helper_pairing::check_image(image.as_ref(), text(&payload, field)?, key, release)?;
        held.push(image);
    }
    let mut manifest_hash = None;
    if let Some(raw) = read_manifest()? {
        if policy::manifest(&raw, &blob, release, clock()?)? != payload {
            return Err(invalid());
        }
        manifest_hash = Some(policy::sha(&raw));
    }
    store.unchanged()?;
    policy::window(&payload, clock()?)?;
    let encoded = serde_json::to_vec(&payload).map_err(|_| invalid())?;
    Ok(
        json!({"schema_version":2,"ok":true,"signed":false,"manifest_verified":manifest_hash.is_some(),"manifest_sha256":manifest_hash,
        "approval_epoch":floor,"approval_sha256":policy::sha(bytes),"reviewer_sha256":reviewer_hash,"reviewer_sid":caller,
        "source_sha256":approved["source_sha256"],"build_evidence_sha256":approved["build_evidence_sha256"],
        "embedded_records_match":true,"owner_approved_image_hashes_match":true,
        "payload":payload,"payload_sha256":policy::sha(&encoded),"scope":"public consistency only, independent owner decision required"}),
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::Cell;

    pub(crate) const REVIEWER: &str = "S-1-5-21-1-2-3-1001";
    const AGENT: &str = "S-1-5-21-1-2-3-1002";

    #[test]
    #[ignore = "run explicitly after the isolated synthetic-public fixture release build"]
    fn optimized_three_binary_fixture_records_match_native_parser() {
        let directory = std::env::var_os("MARSHAL_TEST_IMAGE_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                panic!("explicit test-only optimized-image directory prerequisite is required")
            });
        let mut expected = None;
        for image in IMAGES {
            let data = std::fs::read(directory.join(image)).unwrap_or_default();
            let parsed = embedded(&data);
            assert!(parsed.is_ok(), "{image}: {parsed:?}");
            let (key, release) = parsed.unwrap_or_default();
            assert_eq!(release, "TEST-ONLY-NOT-FOR-DEPLOYMENT");
            assert_eq!(public_blob(key).map(|blob| blob.len()).ok(), Some(411));
            if let Some(previous) = &expected {
                assert_eq!(previous, key);
            }
            expected = Some(key.to_string());
        }
    }

    // Public parser-shaped bytes only. No CNG, signing, or private key exists.
    fn fixture() -> (Value, Vec<u8>) {
        let mut blob = Vec::new();
        for word in [0x31415352u32, 3072, 3, 384, 0, 0] {
            blob.extend_from_slice(&word.to_le_bytes());
        }
        blob.extend_from_slice(&[1, 0, 1]);
        blob.extend_from_slice(&[129; 384]);
        fixture_for(&blob)
    }
    pub(crate) fn fixture_for(blob: &[u8]) -> (Value, Vec<u8>) {
        let key = hex::encode(blob);
        let release = "TEST-ONLY";
        let mut image = vec![0u8; 1536];
        image[..2].copy_from_slice(b"MZ");
        image[60..64].copy_from_slice(&128u32.to_le_bytes());
        image[128..132].copy_from_slice(b"PE\0\0");
        image[132..134].copy_from_slice(&0x8664u16.to_le_bytes());
        image[134..136].copy_from_slice(&1u16.to_le_bytes());
        image[148..150].copy_from_slice(&240u16.to_le_bytes());
        image[152..154].copy_from_slice(&0x20bu16.to_le_bytes());
        image[212..216].copy_from_slice(&512u32.to_le_bytes());
        image[184..188].copy_from_slice(&4096u32.to_le_bytes());
        image[188..192].copy_from_slice(&512u32.to_le_bytes());
        image[208..212].copy_from_slice(&8192u32.to_le_bytes());
        image[392..400].copy_from_slice(b".mshpair");
        for (offset, word) in [
            (400, 1024u32),
            (404, 4096),
            (408, 1024),
            (412, 512),
            (428, 0x40000040),
        ] {
            image[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
        }
        let record = &mut image[512..];
        record[..8].copy_from_slice(b"MSHPAIR1");
        record[8..12].copy_from_slice(&1u32.to_le_bytes());
        record[12..16].copy_from_slice(&(key.len() as u32).to_le_bytes());
        record[16..20].copy_from_slice(&(release.len() as u32).to_le_bytes());
        record[20..20 + key.len()].copy_from_slice(key.as_bytes());
        record[852..852 + release.len()].copy_from_slice(release.as_bytes());
        let mut images = json!({});
        for name in IMAGES {
            images[name] = json!(policy::sha(&role_image(&image, name)));
        }
        (
            json!({"schema_version":2,"protocol":2,"epoch":2,"release":release,"version":policy::VERSION,
            "not_before":100,"expires":200,"reviewer_sha256":"b".repeat(64),"source_sha256":"c".repeat(64),"build_evidence_sha256":"d".repeat(64),
            "public_key_hex":key,"public_key_sha256":hex::encode(Sha256::digest(blob)),
            "reviewer_sid":REVIEWER,"agent_sid":AGENT,"build_sid":"S-1-5-21-1-2-3-1003","owner_sid":"S-1-5-21-1-2-3-1004","custodian_sid":"S-1-5-21-1-2-3-1005","images":images}),
            image,
        )
    }
    pub(crate) fn role_image(data: &[u8], name: &str) -> Vec<u8> {
        let mut image = data.to_vec();
        image[66..66 + name.len()].copy_from_slice(name.as_bytes());
        image
    }
    pub(crate) struct MockStore {
        pub bytes: Vec<u8>,
        pub changed: bool,
        pub checked: Cell<bool>,
    }
    fn unsigned(
        store: &MockStore,
        caller: &str,
        read: impl FnMut(&str) -> Result<Vec<u8>, MarshalError>,
    ) -> Result<Value, MarshalError> {
        review_with(
            store,
            caller,
            &"b".repeat(64),
            || Ok(100),
            read,
            || Ok(None),
        )
    }
    impl ApprovalSource for MockStore {
        fn snapshot(&self) -> (&[u8], u64) {
            (&self.bytes, 2)
        }
        fn unchanged(&self) -> Result<(), MarshalError> {
            self.checked.set(true);
            if self.changed {
                Err(invalid())
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn native_public_approval_and_three_image_review_match() {
        let (value, image) = fixture();
        let bytes = serde_json::to_vec(&value).unwrap_or_default();
        let store = MockStore {
            bytes,
            changed: false,
            checked: Cell::new(false),
        };
        let count = Cell::new(0);
        let result = unsigned(&store, REVIEWER, |name| {
            count.set(count.get() + 1);
            Ok(role_image(&image, name))
        });
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(count.get(), 3);
        assert!(store.checked.get());
        let receipt = result.unwrap_or_default();
        assert_eq!(receipt["signed"], false);
        assert_eq!(receipt["approval_epoch"], 2);
    }

    #[test]
    fn snapshot_change_refuses_receipt_and_failed_identity_never_reads_images() {
        let (value, image) = fixture();
        let store = MockStore {
            bytes: serde_json::to_vec(&value).unwrap_or_default(),
            changed: true,
            checked: Cell::new(false),
        };
        assert!(unsigned(&store, REVIEWER, |name| Ok(role_image(&image, name))).is_err());
        assert!(store.checked.get());
        let count = Cell::new(0);
        assert!(unsigned(&store, AGENT, |name| {
            count.set(count.get() + 1);
            Ok(role_image(&image, name))
        })
        .is_err());
        assert_eq!(count.get(), 0);
    }

    #[test]
    fn five_roles_reviewer_digest_and_exact_image_set_are_required() {
        let (a, image) = fixture();
        let roles = [
            "reviewer_sid",
            "owner_sid",
            "agent_sid",
            "build_sid",
            "custodian_sid",
        ];
        for (i, role) in roles.iter().enumerate() {
            for other in &roles[i + 1..] {
                let mut v = a.clone();
                v[*other] = a[*role].clone();
                assert!(
                    approval(&serde_json::to_vec(&v).unwrap_or_default(), 2, REVIEWER).is_err()
                );
            }
        }
        let mut duplicate = a.clone();
        duplicate["images"][IMAGES[2]] = a["images"][IMAGES[0]].clone();
        assert!(approval(
            &serde_json::to_vec(&duplicate).unwrap_or_default(),
            2,
            REVIEWER
        )
        .is_err());
        let store = MockStore {
            bytes: serde_json::to_vec(&a).unwrap_or_default(),
            changed: false,
            checked: Cell::new(false),
        };
        let read = |n: &str| Ok(role_image(&image, n));
        assert!(review_with(
            &store,
            REVIEWER,
            &"0".repeat(64),
            || Ok(100),
            read,
            || Ok(None)
        )
        .is_err());
        assert!(!store.checked.get());
        let tick = Cell::new(100);
        assert!(review_with(
            &store,
            REVIEWER,
            &"b".repeat(64),
            || Ok(tick.replace(200)),
            read,
            || Ok(None)
        )
        .is_err());
        assert!(store.checked.get());
    }
    #[test]
    fn strict_time_and_canonical_format() {
        let (a, _) = fixture();
        for t in [0, 99, 200, u64::MAX] {
            assert!(policy::window(&a, t).is_err());
        }
        assert!(policy::window(&a, 100).is_ok());
        assert!(policy::window(&a, 199).is_ok());
        for end in [
            json!(100),
            json!(100 + 90 * 86400 + 1),
            json!(true),
            json!("200"),
        ] {
            let mut bad = a.clone();
            bad["expires"] = end;
            assert!(policy::window(&bad, 100).is_err());
        }
        for raw in [
            br#"{"a":1,"a":2}"#.as_slice(),
            br#"{"a": 1}"#,
            br#"{"b":1,"a":2}"#,
        ] {
            assert!(policy::canonical(raw).is_err());
        }
        assert!(policy::canonical(&vec![b' '; 16385]).is_err());
    }
    #[test]
    fn native_contract_rejects_inconsistent_epoch_identity_and_encoding() {
        let (value, _) = fixture();
        let bytes = serde_json::to_vec(&value).unwrap_or_default();
        for floor in [0, 1, 3, u64::MAX] {
            assert!(approval(&bytes, floor, REVIEWER).is_err());
        }
        for caller in [AGENT, "S-1-5-18", ""] {
            assert!(approval(&bytes, 2, caller).is_err());
        }
        for bad in [json!(true), json!(0), json!("2")] {
            let mut wrong = value.clone();
            wrong["epoch"] = bad;
            assert!(
                approval(&serde_json::to_vec(&wrong).unwrap_or_default(), 2, REVIEWER).is_err()
            );
        }
        for identity in ["S-1-5-21-01-2-3-1002", "S-1-5-21-+1-2-3-1002", REVIEWER] {
            let mut wrong = value.clone();
            wrong["agent_sid"] = json!(identity);
            assert!(
                approval(&serde_json::to_vec(&wrong).unwrap_or_default(), 2, REVIEWER).is_err()
            );
        }
        let mut noncanonical = bytes;
        noncanonical.push(b' ');
        assert!(approval(&noncanonical, 2, REVIEWER).is_err());
    }

    #[test]
    fn all_image_roles_and_read_failures_are_required() {
        let (value, image) = fixture();
        let store = MockStore {
            bytes: serde_json::to_vec(&value).unwrap_or_default(),
            changed: false,
            checked: Cell::new(false),
        };
        for role in IMAGES {
            assert!(unsigned(&store, REVIEWER, |name| {
                if name == role {
                    Err(invalid())
                } else {
                    Ok(role_image(&image, name))
                }
            })
            .is_err());
            assert!(unsigned(&store, REVIEWER, |name| {
                let mut bytes = role_image(&image, name);
                if name == role {
                    bytes[100] ^= 1;
                }
                Ok(bytes)
            })
            .is_err());
        }
        assert!(!store.checked.get());
    }

    #[test]
    fn native_pe_parser_requires_bounded_unique_readonly_record() {
        let (_, image) = fixture();
        assert!(embedded(&image).is_ok());
        for length in [0, 2, 63, 128, 432, 512, 1535] {
            assert!(embedded(&image[..length]).is_err());
        }
        for flags in [0u32, 0xc0000040, 0x60000040] {
            let mut wrong = image.clone();
            wrong[428..432].copy_from_slice(&flags.to_le_bytes());
            assert!(embedded(&wrong).is_err());
        }
        let mut duplicate = image.clone();
        duplicate[134..136].copy_from_slice(&2u16.to_le_bytes());
        duplicate.copy_within(392..432, 432);
        assert!(embedded(&duplicate).is_err());
    }

    #[test]
    fn shared_pe_structure_corpus_matches_native_parser() {
        let (_, image) = fixture();
        let cases: Value = serde_json::from_str(include_str!(
            "../../../resources/test-fixtures/pe-structure-v1.json"
        ))
        .unwrap_or_else(|error| panic!("public corpus prerequisite failed: {error}"));
        let cases = cases
            .as_array()
            .unwrap_or_else(|| panic!("corpus must be an array"));
        assert!(cases.len() >= 38);
        for case in cases {
            let mut data = image.clone();
            if let Some(size) = case["extend"].as_u64() {
                data.resize(size as usize, 0);
            }
            if case["second"].as_bool() == Some(true) {
                data[134..136].copy_from_slice(&2u16.to_le_bytes());
                data[208..212].copy_from_slice(&12288u32.to_le_bytes());
                data[432..440].copy_from_slice(b".other00");
                for (offset, value) in [
                    (440, 512u32),
                    (444, 8192),
                    (448, 512),
                    (452, 1536),
                    (468, 0x40000040),
                ] {
                    data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
                }
            }
            if case["copy_record_header"].as_bool() == Some(true) {
                data.copy_within(392..432, 432);
            }
            for patch in case["patches"]
                .as_array()
                .unwrap_or_else(|| panic!("missing patches"))
            {
                let offset = patch[0].as_u64().unwrap_or_default() as usize;
                let width = patch[1].as_u64().unwrap_or_default() as usize;
                let value = patch[2].as_u64().unwrap_or_default();
                data[offset..offset + width].copy_from_slice(&value.to_le_bytes()[..width]);
            }
            if let Some(size) = case["truncate"].as_u64() {
                data.truncate(size as usize);
            }
            assert_eq!(
                embedded(&data).is_ok(),
                case["valid"].as_bool() == Some(true),
                "{}",
                case["name"]
            );
        }
        println!("verified {} shared PE structural fixtures", cases.len());
    }

    #[test]
    fn absent_downgraded_or_malformed_review_approval_is_refused() {
        for data in [
            b"".as_slice(),
            b"{}".as_slice(),
            b"{\"epoch\":1,\"epoch\":2}".as_slice(),
        ] {
            assert!(super::approval(data, 2, "S-1-5-21-1-2-3-4").is_err());
        }
    }
    #[test]
    fn absent_or_malformed_pe_anchor_is_refused() {
        for data in [b"".as_slice(), b"MZ".as_slice(), b"MSHPAIR1".as_slice()] {
            assert!(super::embedded(data).is_err());
        }
    }
}

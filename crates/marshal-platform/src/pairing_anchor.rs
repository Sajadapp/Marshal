//! One retained PE record supplies both runtime pairing and offline review.
use marshal_core::MarshalError;

pub(crate) const RECORD_SIZE: usize = 1024;
const KEY_START: usize = 20;
const RELEASE_START: usize = 852;

const fn record() -> [u8; RECORD_SIZE] {
    let mut output = [0u8; RECORD_SIZE];
    let magic = b"MSHPAIR1";
    let mut index = 0;
    while index < magic.len() {
        output[index] = magic[index];
        index += 1;
    }
    output[8] = 1;
    let key = match option_env!("MARSHAL_PAIRING_PUBLIC_KEY") {
        Some(value) => value.as_bytes(),
        None => return output,
    };
    let release = match option_env!("MARSHAL_PAIRING_RELEASE") {
        Some(value) => value.as_bytes(),
        None => return output,
    };
    if key.is_empty() || key.len() > 832 || release.is_empty() || release.len() > 128 {
        return output;
    }
    let key_length = (key.len() as u32).to_le_bytes();
    let release_length = (release.len() as u32).to_le_bytes();
    index = 0;
    while index < 4 {
        output[12 + index] = key_length[index];
        output[16 + index] = release_length[index];
        index += 1;
    }
    index = 0;
    while index < key.len() {
        output[KEY_START + index] = key[index];
        index += 1;
    }
    index = 0;
    while index < release.len() {
        output[RELEASE_START + index] = release[index];
        index += 1;
    }
    output
}

#[used]
#[link_section = ".mshpair"]
static PUBLIC_ANCHOR: [u8; RECORD_SIZE] = record();

fn denied() -> MarshalError {
    MarshalError::PrivilegeBoundary(
        "missing or malformed compiled public pairing record; obtain an independently reviewed paired build".into(),
    )
}

pub(crate) fn release_valid(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

pub(crate) fn public_blob(key: &str) -> Result<Vec<u8>, MarshalError> {
    if !(818..=832).contains(&key.len())
        || !key.len().is_multiple_of(2)
        || !key
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(denied());
    }
    let blob = hex::decode(key).map_err(|_| denied())?;
    let word = |offset: usize| -> u32 {
        u32::from_le_bytes([
            blob[offset],
            blob[offset + 1],
            blob[offset + 2],
            blob[offset + 3],
        ])
    };
    let exponent = word(8) as usize;
    if word(0) != 0x3141_5352
        || word(4) != 3072
        || !(1..=8).contains(&exponent)
        || word(12) != 384
        || word(16) != 0
        || word(20) != 0
        || blob.len() != 24 + exponent + 384
    {
        return Err(denied());
    }
    Ok(blob)
}

pub(crate) fn decode_record(data: &[u8]) -> Result<(&str, &str), MarshalError> {
    if data.len() != RECORD_SIZE
        || data.get(..8) != Some(b"MSHPAIR1".as_slice())
        || data[8..12] != [1, 0, 0, 0]
    {
        return Err(denied());
    }
    let key_length = u32::from_le_bytes([data[12], data[13], data[14], data[15]]) as usize;
    let release_length = u32::from_le_bytes([data[16], data[17], data[18], data[19]]) as usize;
    if !(818..=832).contains(&key_length)
        || !(1..=128).contains(&release_length)
        || data[KEY_START + key_length..RELEASE_START]
            .iter()
            .any(|b| *b != 0)
        || data[RELEASE_START + release_length..]
            .iter()
            .any(|b| *b != 0)
    {
        return Err(denied());
    }
    let key =
        std::str::from_utf8(&data[KEY_START..KEY_START + key_length]).map_err(|_| denied())?;
    let release = std::str::from_utf8(&data[RELEASE_START..RELEASE_START + release_length])
        .map_err(|_| denied())?;
    public_blob(key)?;
    if !release_valid(release) {
        return Err(denied());
    }
    Ok((key, release))
}

pub(crate) fn compiled() -> Result<(&'static str, &'static str), MarshalError> {
    decode_record(std::hint::black_box(&PUBLIC_ANCHOR))
}

#[cfg(test)]
mod tests {
    #[test]
    fn default_build_is_unprovisioned_and_release_grammar_is_bounded() {
        assert!(super::compiled().is_err());
        for value in ["", "../release", "release 1", "فارسی"] {
            assert!(!super::release_valid(value));
        }
        assert!(super::release_valid("TEST-ONLY_1.0"));
        assert!(!super::release_valid(&"a".repeat(129)));
    }

    #[test]
    fn record_parser_refuses_missing_version_lengths_and_padding() {
        for length in [0, 20, 1023, 1025] {
            assert!(super::decode_record(&vec![0; length]).is_err());
        }
        let mut bytes = [0u8; 1024];
        bytes[..8].copy_from_slice(b"MSHPAIR1");
        for version in [0u32, 1, 2] {
            bytes[8..12].copy_from_slice(&version.to_le_bytes());
            assert!(super::decode_record(&bytes).is_err());
        }
        bytes[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        bytes[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(super::decode_record(&bytes).is_err());
    }
}

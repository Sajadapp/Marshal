//! Compatible JSONL persistence with conservative, backed-up interrupted-tail repair.
use marshal_core::{EventEnvelope, MarshalError};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
pub(crate) trait JournalWriter: Send {
    fn append(&self, path: &Path, bytes: &[u8]) -> Result<(), MarshalError>;
}
pub(crate) struct SyncedJournal;
impl JournalWriter for SyncedJournal {
    fn append(&self, path: &Path, bytes: &[u8]) -> Result<(), MarshalError> {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| MarshalError::io(path.display().to_string(), e))?;
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|e| MarshalError::io(path.display().to_string(), e))
    }
}
fn original_copy(path: &Path, bytes: &[u8]) -> Result<PathBuf, MarshalError> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let backup = path.with_extension(format!(
        "jsonl-before-repair-{}-{stamp}",
        std::process::id()
    ));
    let mut copy =
        File::create_new(&backup).map_err(|e| MarshalError::io(backup.display().to_string(), e))?;
    copy.write_all(bytes)
        .and_then(|_| copy.sync_all())
        .map_err(|e| MarshalError::io(backup.display().to_string(), e))?;
    Ok(backup)
}
pub(crate) fn load(path: &Path) -> Result<Vec<EventEnvelope>, MarshalError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(MarshalError::io(path.display().to_string(), e)),
    };
    let mut entries = Vec::new();
    let mut start = 0;
    let mut previous = 0;
    for (index, line) in bytes.split_inclusive(|b| *b == b'\n').enumerate() {
        let terminated = line.ends_with(b"\n");
        if line.iter().all(u8::is_ascii_whitespace) {
            start += line.len();
            continue;
        }
        match serde_json::from_slice::<EventEnvelope>(line) {
            Ok(entry) => {
                if entry.sequence <= previous {
                    return Err(MarshalError::Journal(format!("non-monotonic sequence at '{}' line {}; preserve journal and inspect before retrying",path.display(),index+1)));
                }
                previous = entry.sequence;
                entries.push(entry);
            }
            Err(error) if !terminated && error.is_eof() => {
                let backup = original_copy(path, &bytes)?;
                let file = OpenOptions::new()
                    .write(true)
                    .open(path)
                    .map_err(|e| MarshalError::io(path.display().to_string(), e))?;
                file.set_len(start as u64).and_then(|_|file.sync_all()).map_err(|e|MarshalError::RecoveryRequired{resource:backup.display().to_string(),detail:format!("journal repair failed: {e}; preserve original and inspect journal before retrying")})?;
                eprintln!("Marshal recovered incomplete final journal record at '{}'; original retained at '{}'",path.display(),backup.display());
                return Ok(entries);
            }
            Err(error) => {
                return Err(MarshalError::Journal(format!(
                "corrupt journal '{}' line {}: {error}; preserve journal; automatic repair refused",
                path.display(),
                index + 1
            )))
            }
        }
        start += line.len();
    }
    // Preserve valid committed JSON even if its trailing delimiter was interrupted.
    if !bytes.is_empty() && !bytes.ends_with(b"\n") {
        let backup = original_copy(path, &bytes)?;
        SyncedJournal
            .append(path, b"\n")
            .map_err(|e| MarshalError::RecoveryRequired {
                resource: backup.display().to_string(),
                detail: format!("cannot delimit final valid journal record: {e}"),
            })?;
        eprintln!(
            "Marshal retained valid final journal record and added its delimiter; original at '{}'",
            backup.display()
        );
    }
    Ok(entries)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    fn fixture(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("marshal-journal-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.join("journal.jsonl")
    }
    fn record(sequence: u64) -> Vec<u8> {
        let mut bytes = serde_json::to_vec(&EventEnvelope {
            sequence,
            correlation_id: "test".into(),
            event: marshal_core::EngineEvent::DaemonShutdown,
        })
        .unwrap();
        bytes.push(b'\n');
        bytes
    }
    fn copies(path: &Path) -> Vec<PathBuf> {
        fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p != path)
            .collect()
    }
    #[test]
    fn empty_and_valid_journal_replay() {
        let path = fixture("valid");
        assert!(load(&path).unwrap().is_empty());
        fs::write(&path, []).unwrap();
        assert!(load(&path).unwrap().is_empty());
        let bytes = [record(1), record(2)].concat();
        fs::write(&path, &bytes).unwrap();
        assert_eq!(load(&path).unwrap().len(), 2);
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert!(copies(&path).is_empty());
    }
    #[test]
    fn truncated_tail_preserves_original_and_replays_after_repair() {
        let path = fixture("torn");
        let good = record(1);
        let original = [
            good.clone(),
            br#"{"sequence":2,"correlation_id":"test","event":{"#.to_vec(),
        ]
        .concat();
        fs::write(&path, &original).unwrap();
        assert_eq!(load(&path).unwrap().len(), 1);
        assert_eq!(fs::read(copies(&path).first().unwrap()).unwrap(), original);
        assert_eq!(fs::read(&path).unwrap(), good);
        SyncedJournal.append(&path, &record(2)).unwrap();
        assert_eq!(load(&path).unwrap().len(), 2);
    }
    #[test]
    fn complete_final_event_without_newline_is_never_discarded() {
        let path = fixture("delimiter");
        let mut bytes = record(1);
        bytes.pop();
        fs::write(&path, &bytes).unwrap();
        assert_eq!(load(&path).unwrap().len(), 1);
        assert_eq!(fs::read(copies(&path).first().unwrap()).unwrap(), bytes);
        assert_eq!(fs::read(&path).unwrap(), record(1));
        assert_eq!(load(&path).unwrap().len(), 1);
    }
    #[test]
    fn invalid_final_middle_terminated_and_sequence_corruption_fail_closed() {
        for (i, bytes) in [
            [record(1), b"{invalid}".to_vec()].concat(),
            [record(1), b"{invalid}\n".to_vec(), record(2)].concat(),
            [record(1), b"{\"sequence\":\n".to_vec()].concat(),
            [record(1), record(1)].concat(),
            [record(2), record(1)].concat(),
        ]
        .into_iter()
        .enumerate()
        {
            let path = fixture(&format!("corrupt-{i}"));
            fs::write(&path, &bytes).unwrap();
            assert!(matches!(load(&path), Err(MarshalError::Journal(_))));
            assert_eq!(fs::read(&path).unwrap(), bytes);
            assert!(copies(&path).is_empty());
        }
    }
    #[test]
    fn append_open_failure_is_actionable() {
        let path = fixture("open-failure");
        fs::create_dir(&path).unwrap();
        let error = SyncedJournal.append(&path, &record(1)).unwrap_err();
        assert_eq!(error.code(), "E_IO");
        assert!(error.to_string().contains("journal.jsonl"));
    }
}

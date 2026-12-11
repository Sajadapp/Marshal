//! One eligibility contract for snapshot writers and readers; no live mutation.
use marshal_core::MarshalError;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::PathBuf;

#[derive(Clone, Copy)]
pub(super) struct Limits {
    pub entries: u64,
    pub bytes: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            entries: 20_000,
            bytes: 4 * 1024 * 1024 * 1024,
        }
    }
}
fn error(detail: &str) -> MarshalError {
    MarshalError::RestoreFailed(format!(
        "snapshot eligibility: {detail}; capture a smaller ordinary file tree"
    ))
}
pub(super) fn relative(name: &str) -> Result<PathBuf, MarshalError> {
    let normalized = name.replace('\\', "/");
    let parts: Vec<_> = normalized.trim_end_matches('/').split('/').collect();
    if normalized.starts_with('/') || parts.is_empty() {
        return Err(error("absolute/empty path"));
    }
    let mut path = PathBuf::new();
    for part in parts {
        let stem = part.split('.').next().unwrap_or_default().to_uppercase();
        let reserved = matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || ["COM", "LPT"].iter().any(|p| {
            stem.strip_prefix(p).is_some_and(|n| {
                matches!(
                    n,
                    "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
            })
        });
        if matches!(part, "" | "." | "..")
            || part.ends_with(['.', ' '])
            || reserved
            || part
                .chars()
                .any(|c| c.is_control() || "<>:\"|?*".contains(c))
        {
            return Err(MarshalError::ZipSlip(format!(
                "invalid snapshot path '{name}'"
            )));
        }
        path.push(part);
    }
    Ok(path)
}
pub(super) struct Budget {
    limits: Limits,
    entries: u64,
    bytes: u64,
    names: HashMap<String, (bool, bool)>,
}
impl Budget {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            entries: 0,
            bytes: 0,
            names: HashMap::new(),
        }
    }
    pub fn entry(&mut self, name: &str, directory: bool) -> Result<(), MarshalError> {
        let path = relative(name)?;
        self.entries = self
            .entries
            .checked_add(1)
            .ok_or_else(|| error("entry count overflow"))?;
        if self.entries > self.limits.entries {
            return Err(error("entry limit exceeded"));
        }
        let key = path.to_string_lossy().replace('\\', "/").to_lowercase();
        let parts: Vec<_> = key.split('/').collect();
        for i in 1..parts.len() {
            let parent = parts[..i].join("/");
            if self.names.get(&parent).is_some_and(|(dir, _)| !dir) {
                return Err(error("file/directory namespace conflict"));
            }
            self.names.entry(parent).or_insert((true, false));
        }
        if let Some((dir, explicit)) = self.names.get(&key) {
            if *explicit || !directory || !dir {
                return Err(error("duplicate/case/namespace conflict"));
            }
        }
        self.names.insert(key, (directory, true));
        Ok(())
    }
    pub fn bytes(&mut self, count: u64) -> Result<(), MarshalError> {
        self.bytes = self
            .bytes
            .checked_add(count)
            .ok_or_else(|| error("expanded byte overflow"))?;
        if self.bytes > self.limits.bytes {
            return Err(error("expanded byte limit exceeded"));
        }
        Ok(())
    }
}
pub(super) fn copy(
    reader: &mut impl Read,
    writer: &mut impl Write,
    budget: &mut Budget,
) -> Result<u64, MarshalError> {
    let mut total = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let n = reader
            .read(&mut buffer)
            .map_err(|e| MarshalError::io("snapshot input stream", e))?;
        if n == 0 {
            return Ok(total);
        }
        budget.bytes(n as u64)?;
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| error("stream byte overflow"))?;
        writer
            .write_all(&buffer[..n])
            .map_err(|e| MarshalError::io("snapshot output stream", e))?;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    #[test]
    fn counts_empty_directories_and_files_at_each_boundary() {
        for count in [2, 3, 4] {
            let mut budget = Budget::new(Limits {
                entries: 3,
                bytes: 3,
            });
            for i in 0..count {
                let result = budget.entry(&format!("empty{i}/"), true);
                assert_eq!(result.is_ok(), i < 3);
            }
        }
        for length in [2, 3, 4] {
            let mut budget = Budget::new(Limits {
                entries: 1,
                bytes: 3,
            });
            budget.entry("data", false).unwrap();
            let mut output = Vec::new();
            let result = copy(
                &mut std::io::Cursor::new(vec![0u8; length]),
                &mut output,
                &mut budget,
            );
            assert_eq!(result.is_ok(), length <= 3);
            assert!(output.len() <= 3);
        }
    }
    #[test]
    fn growth_and_overflow_never_wrap_or_write_over_limit() {
        struct Growing {
            reads: u8,
        }
        impl Read for Growing {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                self.reads += 1;
                if self.reads <= 2 {
                    b[..2].copy_from_slice(b"xx");
                    Ok(2)
                } else {
                    Ok(0)
                }
            }
        }
        let mut b = Budget::new(Limits {
            entries: 1,
            bytes: 3,
        });
        let mut output = Vec::new();
        assert!(copy(&mut Growing { reads: 0 }, &mut output, &mut b).is_err());
        assert_eq!(output, b"xx");
        let mut b = Budget::new(Limits {
            entries: u64::MAX,
            bytes: u64::MAX,
        });
        b.bytes(u64::MAX).unwrap();
        assert!(b.bytes(1).is_err());
        b.entries = u64::MAX;
        assert!(b.entry("x", false).is_err());
    }
    #[test]
    fn windows_paths_and_namespace_conflicts_are_shared() {
        for path in [
            "../x",
            "a/../x",
            "C:ads",
            "\\\\host/share",
            "/absolute",
            "a//b",
            "x.",
            "NUL",
            "COM¹.txt",
            "x ",
            "a/./b",
        ] {
            assert!(relative(path).is_err(), "{path}");
        }
        for (first, dir, second, dir2) in [
            ("a", false, "a/b", false),
            ("A", false, "a", false),
            ("a/b", false, "a", false),
            ("empty/", true, "EMPTY/", true),
        ] {
            let mut b = Budget::new(Limits::default());
            b.entry(first, dir).unwrap();
            assert!(b.entry(second, dir2).is_err());
        }
    }
}

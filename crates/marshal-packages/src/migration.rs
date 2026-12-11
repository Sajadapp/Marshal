//! Read-only legacy stack detection and copy-only migration into Marshal's portable root.

use std::fs;
use std::path::{Path, PathBuf};

use marshal_core::MarshalError;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyStackInfo {
    pub label: String,
    pub root: PathBuf,
    pub www_dir: Option<PathBuf>,
    pub bin_dir: Option<PathBuf>,
    pub project_count: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationOutcome {
    pub files_copied: usize,
    pub files_skipped: usize,
}

pub fn detect_legacy_stacks() -> Vec<LegacyStackInfo> {
    let candidates = [
        ("Laragon", PathBuf::from(r"C:\laragon")),
        ("Laragon (D:)", PathBuf::from(r"D:\laragon")),
        ("XAMPP", PathBuf::from(r"C:\xampp")),
        ("XAMPP (D:)", PathBuf::from(r"D:\xampp")),
    ];
    detect_legacy_stacks_in(&candidates)
}

pub fn detect_legacy_stacks_in(candidates: &[(&str, PathBuf)]) -> Vec<LegacyStackInfo> {
    let mut found = Vec::new();
    for (name, root) in candidates {
        if !root.is_dir() {
            continue;
        }
        let www_dir = [root.join("www"), root.join("htdocs")]
            .into_iter()
            .find(|p| p.is_dir());
        let bin_dir = Some(root.join("bin")).filter(|p| p.is_dir());
        if www_dir.is_none() && bin_dir.is_none() {
            continue;
        }
        let project_count = www_dir
            .as_ref()
            .and_then(|d| fs::read_dir(d).ok())
            .map(|rd| {
                rd.filter_map(Result::ok)
                    .filter(|e| e.path().is_dir())
                    .count()
            })
            .unwrap_or(0);
        found.push(LegacyStackInfo {
            label: format!("{name} ({})", root.display()),
            root: root.clone(),
            www_dir,
            bin_dir,
            project_count,
        });
    }
    found
}

/// Copy-only migration from `src` into `dst`.
/// Never overwrites existing files in `dst` and never creates symlinks or references back to `src`.
pub fn migrate_legacy_folder(src: &Path, dst: &Path) -> Result<MigrationOutcome, MarshalError> {
    if !src.is_dir() {
        return Err(MarshalError::io(
            src.display().to_string(),
            std::io::Error::new(std::io::ErrorKind::NotFound, "source folder not found"),
        ));
    }
    let mut outcome = MigrationOutcome::default();
    copy_dir_no_overwrite(src, dst, &mut outcome)?;
    Ok(outcome)
}

fn copy_dir_no_overwrite(
    src: &Path,
    dst: &Path,
    outcome: &mut MigrationOutcome,
) -> Result<(), MarshalError> {
    crate::containment::reject_redirects(src)?;
    crate::containment::create_dirs(dst)?;
    let rd = fs::read_dir(src).map_err(|e| MarshalError::io(src.display().to_string(), e))?;
    for entry in rd {
        let entry = entry.map_err(|e| MarshalError::io(src.display().to_string(), e))?;
        let file_type = entry
            .file_type()
            .map_err(|e| MarshalError::io(entry.path().display().to_string(), e))?;
        if file_type.is_symlink() {
            outcome.files_skipped += 1;
            continue;
        }
        let src_path = entry.path();
        crate::containment::reject_redirects(&src_path)?;
        let dst_path = dst.join(entry.file_name());
        crate::containment::reject_redirects(&dst_path)?;
        if file_type.is_dir() {
            copy_dir_no_overwrite(&src_path, &dst_path, outcome)?;
        } else if file_type.is_file() {
            if dst_path.exists() {
                outcome.files_skipped += 1;
            } else {
                let mut source = fs::File::open(&src_path)
                    .map_err(|e| MarshalError::io(src_path.display().to_string(), e))?;
                let mut target = fs::File::create_new(&dst_path)
                    .map_err(|e| MarshalError::io(dst_path.display().to_string(), e))?;
                std::io::copy(&mut source, &mut target)
                    .map_err(|e| MarshalError::io(dst_path.display().to_string(), e))?;
                outcome.files_copied += 1;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn detects_legacy_stacks_and_migrates_copy_only_without_overwrite() {
        let tmp = std::env::temp_dir().join(format!("marshal-migrate-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);

        let laragon = tmp.join("old_laragon");
        let xampp = tmp.join("old_xampp");
        fs::create_dir_all(laragon.join("www/blog")).unwrap();
        fs::create_dir_all(laragon.join("bin/php")).unwrap();
        fs::write(laragon.join("www/blog/index.php"), b"<?php echo 'new';").unwrap();
        fs::write(laragon.join("www/blog/existing.txt"), b"from-old").unwrap();

        fs::create_dir_all(xampp.join("htdocs/shop")).unwrap();

        let detected = detect_legacy_stacks_in(&[
            ("Laragon", laragon.clone()),
            ("XAMPP", xampp.clone()),
            ("Missing", tmp.join("nope")),
        ]);
        assert_eq!(detected.len(), 2);
        assert_eq!(detected[0].project_count, 1);
        assert!(detected[0].bin_dir.is_some());
        assert_eq!(detected[1].project_count, 1);
        assert!(detected[1].bin_dir.is_none());

        let dst = tmp.join("marshal_www");
        fs::create_dir_all(dst.join("blog")).unwrap();
        fs::write(dst.join("blog/existing.txt"), b"keep-marshal").unwrap();

        let out = migrate_legacy_folder(&laragon.join("www"), &dst).unwrap();
        assert_eq!(out.files_copied, 1);
        assert_eq!(out.files_skipped, 1);

        // Delete source entirely and verify Marshal's copy is 100% independent
        fs::remove_dir_all(&laragon).unwrap();
        assert_eq!(
            fs::read_to_string(dst.join("blog/index.php")).unwrap(),
            "<?php echo 'new';"
        );
        assert_eq!(
            fs::read_to_string(dst.join("blog/existing.txt")).unwrap(),
            "keep-marshal"
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}

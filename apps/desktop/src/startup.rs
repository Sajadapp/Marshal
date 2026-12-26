//! Fail-closed desktop startup ordering. No window or worker is created here.
use marshal_core::{MarshalError, PathPolicy, Preferences};
use marshal_platform::WindowsPathPolicy;
use std::path::{Path, PathBuf};

pub struct Startup {
    root: PathBuf,
    preferences: Preferences,
}

impl Startup {
    pub fn root(&self) -> &Path {
        &self.root
    }
    pub fn preferences(&self) -> &Preferences {
        &self.preferences
    }
    pub fn into_parts(self) -> (PathBuf, Preferences) {
        (self.root, self.preferences)
    }
}

pub fn prepare(discovered: Result<PathBuf, MarshalError>) -> Result<Startup, MarshalError> {
    prepare_with(
        discovered,
        |path| WindowsPathPolicy::new().prepare_root(path),
        Preferences::load_for_root,
    )
}

fn prepare_with(
    discovered: Result<PathBuf, MarshalError>,
    validate: impl FnOnce(&Path) -> Result<PathBuf, MarshalError>,
    load: impl FnOnce(&Path) -> Result<Preferences, MarshalError>,
) -> Result<Startup, MarshalError> {
    let root = validate(&discovered?)?;
    let preferences = load(&root)?;
    Ok(Startup { root, preferences })
}

pub fn persist_size(
    root: &Path,
    preferences: &Preferences,
    w: u32,
    h: u32,
) -> Result<Preferences, MarshalError> {
    let root = WindowsPathPolicy::new().validate_root(root)?;
    let mut next = preferences.clone();
    next.general.window_width = Some(w);
    next.general.window_height = Some(h);
    next.save_for_root_checked(&root, &WindowsPathPolicy::new())?;
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn rejected_discovery_or_policy_never_reaches_preferences_or_initialization() {
        for discovery_fails in [true, false] {
            let loaded = Cell::new(false);
            let initialized = Cell::new(false);
            let discovered = if discovery_fails {
                Err(MarshalError::RootResolution("missing".into()))
            } else {
                Ok(PathBuf::from("rejected"))
            };
            let result = prepare_with(
                discovered,
                |_| Err(MarshalError::RootResolution("rejected".into())),
                |_| {
                    loaded.set(true);
                    panic!("preferences must not be read")
                },
            )
            .map(|_| initialized.set(true));
            assert!(matches!(result, Err(MarshalError::RootResolution(_))));
            assert!(!loaded.get());
            assert!(!initialized.get());
        }
    }

    #[test]
    fn traversal_creates_no_directory_and_new_root_is_validated() {
        let base = std::env::temp_dir().join(format!("marshal-startup-{}", std::process::id()));
        assert!(std::fs::create_dir(&base).is_ok());
        let rejected = base.join("never-created").join("..").join("escape");
        let error = prepare(Ok(rejected))
            .err()
            .unwrap_or_else(|| panic!("rejected root initialized"));
        assert_eq!(error.code(), "E_ZIP_SLIP");
        assert!(!base.join("never-created").exists());
        assert!(!base.join("escape").exists());
        let new = base.join("new-root");
        let startup = prepare(Ok(new.clone())).unwrap_or_else(|error| panic!("{error}"));
        assert!(startup.root.is_dir());
        assert!(!Preferences::config_path(&new).exists());
        // A file occupying config prevents persistence and leaves caller state unchanged.
        assert!(std::fs::write(new.join("config"), b"blocked fixture").is_ok());
        assert!(persist_size(&startup.root, &startup.preferences, 800, 600).is_err());
        assert_ne!(startup.preferences.general.window_width, Some(800));
        assert!(std::fs::remove_dir_all(base).is_ok());
    }

    #[test]
    fn invalid_spelling_and_file_roots_have_no_initialization_side_effects() {
        let base =
            std::env::temp_dir().join(format!("marshal-root-rejected-{}", std::process::id()));
        assert!(std::fs::create_dir(&base).is_ok());
        let file = base.join("existing-file");
        assert!(std::fs::write(&file, b"unchanged").is_ok());
        for name in ["trailing.", "trailing ", "NUL", "bad:stream"] {
            assert!(prepare(Ok(base.join(name))).is_err(), "{name}");
        }
        assert!(prepare(Ok(file.clone())).is_err());
        assert_eq!(
            std::fs::read_dir(&base).map(|entries| entries.count()).ok(),
            Some(1)
        );
        assert_eq!(
            std::fs::read(file).ok().as_deref(),
            Some(b"unchanged".as_slice())
        );
        assert!(std::fs::remove_dir_all(base).is_ok());
    }

    #[test]
    fn redirected_root_and_preference_directory_are_refused_before_writes() {
        let base =
            std::env::temp_dir().join(format!("marshal-startup-junction-{}", std::process::id()));
        assert!(std::fs::create_dir(&base).is_ok());
        let real = base.join("real");
        assert!(std::fs::create_dir(&real).is_ok());
        let alias = base.join("alias");
        let output = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&alias)
            .arg(&real)
            .output()
            .unwrap_or_else(|error| panic!("junction fixture prerequisite failed: {error}"));
        assert!(
            output.status.success(),
            "junction fixture prerequisite failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let error = prepare(Ok(alias.join("never-created")))
            .err()
            .unwrap_or_else(|| panic!("redirected root initialized"));
        assert_eq!(error.code(), "E_ZIP_SLIP");
        assert!(!real.join("never-created").exists());
        let startup = prepare(Ok(base.join("valid"))).unwrap_or_else(|error| panic!("{error}"));
        let config = startup.root.join("config");
        let output = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&config)
            .arg(&real)
            .output()
            .unwrap_or_else(|error| {
                panic!("preference junction fixture prerequisite failed: {error}")
            });
        assert!(
            output.status.success(),
            "preference junction fixture prerequisite failed"
        );
        let error = persist_size(&startup.root, &startup.preferences, 800, 600)
            .err()
            .unwrap_or_else(|| panic!("redirected preferences were written"));
        assert_eq!(error.code(), "E_ZIP_SLIP");
        assert_eq!(
            std::fs::read_dir(&real).map(|entries| entries.count()).ok(),
            Some(0)
        );
        // Remove only known junction entries, then the disposable fixture tree.
        assert!(std::fs::remove_dir(config).is_ok());
        assert!(std::fs::remove_dir(alias).is_ok());
        assert!(std::fs::remove_dir_all(base).is_ok());
    }
}

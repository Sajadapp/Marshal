//! Process-scoped environment construction. Never touches registry PATH.

use std::env;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use marshal_core::EnvironmentBuilder;

pub struct WindowsEnvironmentBuilder;

impl Default for WindowsEnvironmentBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsEnvironmentBuilder {
    pub fn new() -> Self {
        Self
    }
}

fn join_paths(paths: &[PathBuf]) -> OsString {
    let mut result = OsString::new();
    for (index, path) in paths.iter().enumerate() {
        if index > 0 {
            result.push(";");
        }
        result.push(path.as_os_str());
    }
    result
}

impl EnvironmentBuilder for WindowsEnvironmentBuilder {
    fn child_environment(
        &self,
        root: &Path,
        project: Option<&Path>,
        runtime_dirs: &[PathBuf],
    ) -> Vec<(String, String)> {
        let mut ordered: Vec<PathBuf> = runtime_dirs.to_vec();
        ordered.push(root.join("bin"));
        if let Some(inherited) = env::var_os("PATH") {
            for entry in env::split_paths(&inherited) {
                ordered.push(entry);
            }
        }
        let mut variables = vec![
            (
                "PATH".to_string(),
                join_paths(&ordered).to_string_lossy().to_string(),
            ),
            (
                "MARSHAL_ROOT".to_string(),
                root.to_string_lossy().to_string(),
            ),
        ];
        if let Some(project) = project {
            variables.push((
                "MARSHAL_PROJECT".to_string(),
                project.to_string_lossy().to_string(),
            ));
        }
        variables
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn managed_runtime_dirs_come_first_and_system_path_is_unchanged() {
        let before = env::var_os("PATH");
        let root = Path::new("C:\\Marshal Root");
        let project = Path::new("D:\\proj ünicode");
        let dirs = vec![root.join("bin").join("node").join("20.0.0")];
        let variables =
            WindowsEnvironmentBuilder::new().child_environment(root, Some(project), &dirs);
        let path = variables
            .iter()
            .find(|(key, _)| key == "PATH")
            .unwrap()
            .1
            .clone();
        assert!(path.starts_with(dirs[0].to_string_lossy().as_ref()));
        assert!(variables
            .iter()
            .any(|(key, value)| key == "MARSHAL_ROOT" && value == &root.to_string_lossy()));
        assert_eq!(env::var_os("PATH"), before);
    }
}

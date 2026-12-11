//! Safe `php.ini` reader/editor for PHP Quick Settings and Extension toggling.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use marshal_core::MarshalError;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhpQuickSettings {
    pub display_errors: String,
    pub memory_limit: String,
    pub upload_max_filesize: String,
    pub post_max_size: String,
    pub max_execution_time: String,
}

impl Default for PhpQuickSettings {
    fn default() -> Self {
        Self {
            display_errors: "On".to_string(),
            memory_limit: "512M".to_string(),
            upload_max_filesize: "128M".to_string(),
            post_max_size: "128M".to_string(),
            max_execution_time: "300".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhpExtensionState {
    pub name: String,
    pub enabled: bool,
    pub dll_present: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhpIniState {
    pub ini_path: PathBuf,
    pub quick_settings: PhpQuickSettings,
    pub extensions: Vec<PhpExtensionState>,
}

pub fn resolve_php_ini_path(php_dir: &Path) -> Result<PathBuf, MarshalError> {
    let ini = php_dir.join("php.ini");
    if ini.is_file() {
        return Ok(ini);
    }
    for template in ["php.ini-development", "php.ini-production"] {
        let candidate = php_dir.join(template);
        if candidate.is_file() {
            fs::copy(&candidate, &ini)
                .map_err(|e| MarshalError::io(ini.display().to_string(), e))?;
            return Ok(ini);
        }
    }
    Err(MarshalError::io(
        php_dir.join("php.ini").display().to_string(),
        std::io::Error::new(std::io::ErrorKind::NotFound, "php.ini not found"),
    ))
}

pub fn read_php_ini_state(php_dir: &Path) -> Result<PhpIniState, MarshalError> {
    let ini_path = resolve_php_ini_path(php_dir)?;
    let text = fs::read_to_string(&ini_path)
        .map_err(|e| MarshalError::io(ini_path.display().to_string(), e))?;

    let mut settings = PhpQuickSettings::default();
    let mut ext_enabled: BTreeMap<String, bool> = BTreeMap::new();

    for raw in text.lines() {
        let trimmed = raw.trim();
        if let Some((is_commented, ext_name)) = parse_extension_line(trimmed) {
            ext_enabled
                .entry(ext_name.to_string())
                .and_modify(|prev| {
                    if !is_commented {
                        *prev = true;
                    }
                })
                .or_insert(!is_commented);
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with(';') || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = strip_inline_comment(v).trim().to_string();
        match key {
            "display_errors" => settings.display_errors = val,
            "memory_limit" => settings.memory_limit = val,
            "upload_max_filesize" => settings.upload_max_filesize = val,
            "post_max_size" => settings.post_max_size = val,
            "max_execution_time" => settings.max_execution_time = val,
            _ => {}
        }
    }

    let mut dll_set: BTreeMap<String, bool> = BTreeMap::new();
    if let Ok(rd) = fs::read_dir(php_dir.join("ext")) {
        for entry in rd.filter_map(Result::ok) {
            let path = entry.path();
            if path.is_file()
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("dll"))
            {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    let norm = normalize_ext_name(stem);
                    dll_set.insert(norm, true);
                }
            }
        }
    }

    let mut all_names: BTreeMap<String, (bool, bool)> = BTreeMap::new();
    for (name, dll_present) in dll_set {
        let enabled = ext_enabled.get(&name).copied().unwrap_or(false);
        all_names.insert(name, (enabled, dll_present));
    }
    for (name, enabled) in ext_enabled {
        all_names.entry(name).or_insert((enabled, false));
    }

    let extensions = all_names
        .into_iter()
        .map(|(name, (enabled, dll_present))| PhpExtensionState {
            name,
            enabled,
            dll_present,
        })
        .collect();

    Ok(PhpIniState {
        ini_path,
        quick_settings: settings,
        extensions,
    })
}

pub fn update_php_ini_settings(
    php_dir: &Path,
    settings: &PhpQuickSettings,
) -> Result<PathBuf, MarshalError> {
    let ini_path = resolve_php_ini_path(php_dir)?;
    let original = fs::read_to_string(&ini_path)
        .map_err(|e| MarshalError::io(ini_path.display().to_string(), e))?;
    backup_ini(&ini_path, &original)?;

    let desired = [
        ("display_errors", settings.display_errors.trim()),
        ("memory_limit", settings.memory_limit.trim()),
        ("upload_max_filesize", settings.upload_max_filesize.trim()),
        ("post_max_size", settings.post_max_size.trim()),
        ("max_execution_time", settings.max_execution_time.trim()),
    ];
    let mut updated_keys = [false; 5];
    let line_ending = if original.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };

    let mut out_lines: Vec<String> = Vec::new();
    for raw in original.lines() {
        let trimmed = raw.trim();
        let active = trimmed.strip_prefix(';').map(str::trim).unwrap_or(trimmed);
        let mut replaced = None;
        if let Some((k, _)) = active.split_once('=') {
            let key = k.trim();
            for (idx, (target_key, target_val)) in desired.iter().enumerate() {
                if key == *target_key {
                    if !updated_keys[idx] {
                        replaced = Some(format!("{target_key} = {target_val}"));
                        updated_keys[idx] = true;
                    }
                    break;
                }
            }
        }
        out_lines.push(replaced.unwrap_or_else(|| raw.to_string()));
    }

    for (idx, (target_key, target_val)) in desired.iter().enumerate() {
        if !updated_keys[idx] {
            out_lines.push(format!("{target_key} = {target_val}"));
        }
    }

    let mut rendered = out_lines.join(line_ending);
    if original.ends_with('\n') {
        rendered.push_str(line_ending);
    }
    atomic_write(&ini_path, rendered.as_bytes())?;
    Ok(ini_path)
}

pub fn toggle_php_extension(
    php_dir: &Path,
    ext_name: &str,
    enable: bool,
) -> Result<PathBuf, MarshalError> {
    let target = normalize_ext_name(ext_name);
    if target.is_empty()
        || !target
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(MarshalError::InvalidInput(format!(
            "invalid PHP extension name: '{ext_name}'"
        )));
    }

    let ini_path = resolve_php_ini_path(php_dir)?;
    let original = fs::read_to_string(&ini_path)
        .map_err(|e| MarshalError::io(ini_path.display().to_string(), e))?;
    backup_ini(&ini_path, &original)?;

    let line_ending = if original.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let mut found = false;
    let mut out_lines: Vec<String> = Vec::new();
    for raw in original.lines() {
        let trimmed = raw.trim();
        if let Some((_, parsed_name)) = parse_extension_line(trimmed) {
            if parsed_name == target {
                found = true;
                let value_part = trimmed
                    .strip_prefix(';')
                    .unwrap_or(trimmed)
                    .split_once('=')
                    .map(|(_, v)| strip_inline_comment(v).trim())
                    .unwrap_or(target.as_str());
                if enable {
                    out_lines.push(format!("extension={value_part}"));
                } else {
                    out_lines.push(format!(";extension={value_part}"));
                }
                continue;
            }
        }
        out_lines.push(raw.to_string());
    }

    if !found && enable {
        out_lines.push(format!("extension={target}"));
    }

    let mut rendered = out_lines.join(line_ending);
    if original.ends_with('\n') {
        rendered.push_str(line_ending);
    }
    atomic_write(&ini_path, rendered.as_bytes())?;
    Ok(ini_path)
}

fn parse_extension_line(trimmed: &str) -> Option<(bool, String)> {
    let (commented, rest) = if let Some(after) = trimmed.strip_prefix(';') {
        (true, after.trim())
    } else {
        (false, trimmed)
    };
    let (k, v) = rest.split_once('=')?;
    if k.trim() != "extension" {
        return None;
    }
    let raw_val = strip_inline_comment(v).trim();
    if raw_val.is_empty() || raw_val.contains(' ') {
        return None;
    }
    Some((commented, normalize_ext_name(raw_val)))
}

fn normalize_ext_name(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    let no_prefix = trimmed.strip_prefix("php_").unwrap_or(trimmed);
    no_prefix
        .strip_suffix(".dll")
        .or_else(|| no_prefix.strip_suffix(".so"))
        .unwrap_or(no_prefix)
        .to_ascii_lowercase()
}

fn strip_inline_comment(raw: &str) -> &str {
    raw.split(';').next().unwrap_or(raw)
}

fn backup_ini(ini_path: &Path, contents: &str) -> Result<(), MarshalError> {
    let bak = ini_path.with_extension("ini.bak");
    fs::write(&bak, contents.as_bytes()).map_err(|e| MarshalError::io(bak.display().to_string(), e))
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), MarshalError> {
    let tmp = path.with_extension("ini.tmp");
    fs::write(&tmp, bytes).map_err(|e| MarshalError::io(tmp.display().to_string(), e))?;
    fs::rename(&tmp, path).map_err(|e| MarshalError::io(path.display().to_string(), e))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn toggles_extensions_and_updates_quick_settings_preserving_unrelated_lines() {
        let tmp = std::env::temp_dir().join(format!("marshal-phpini-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("ext")).unwrap();
        fs::write(tmp.join("ext/php_curl.dll"), b"").unwrap();
        fs::write(tmp.join("ext/php_mbstring.dll"), b"").unwrap();
        fs::write(
            tmp.join("php.ini"),
            "[PHP]\n; keep this comment\nshort_open_tag = Off\ndisplay_errors = Off\nmemory_limit = 128M\n;extension=curl\nextension=mbstring\n",
        )
        .unwrap();

        let state = read_php_ini_state(&tmp).unwrap();
        assert_eq!(state.quick_settings.display_errors, "Off");
        assert_eq!(state.quick_settings.memory_limit, "128M");
        assert_eq!(
            state.extensions,
            vec![
                PhpExtensionState {
                    name: "curl".into(),
                    enabled: false,
                    dll_present: true,
                },
                PhpExtensionState {
                    name: "mbstring".into(),
                    enabled: true,
                    dll_present: true,
                },
            ]
        );

        toggle_php_extension(&tmp, "curl", true).unwrap();
        toggle_php_extension(&tmp, "mbstring", false).unwrap();
        update_php_ini_settings(
            &tmp,
            &PhpQuickSettings {
                display_errors: "On".into(),
                memory_limit: "512M".into(),
                upload_max_filesize: "64M".into(),
                post_max_size: "64M".into(),
                max_execution_time: "120".into(),
            },
        )
        .unwrap();

        let updated = fs::read_to_string(tmp.join("php.ini")).unwrap();
        assert!(updated.contains("; keep this comment"));
        assert!(updated.contains("short_open_tag = Off"));
        assert!(updated.contains("display_errors = On"));
        assert!(updated.contains("memory_limit = 512M"));
        assert!(updated.contains("upload_max_filesize = 64M"));
        assert!(updated.contains("\nextension=curl\n"));
        assert!(updated.contains("\n;extension=mbstring\n"));
        assert!(tmp.join("php.ini.bak").is_file());

        let _ = fs::remove_dir_all(&tmp);
    }
}

//! Safe, atomic MCP client config upserts with `.bak` backups for desktop AI apps.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpAutoConnectTarget {
    Codex,
    ClaudeDesktop,
    Cursor,
    OpenCode,
}

impl McpAutoConnectTarget {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Codex => "Codex Desktop",
            Self::ClaudeDesktop => "Claude Desktop",
            Self::Cursor => "Cursor",
            Self::OpenCode => "OpenCode",
        }
    }

    pub fn config_path(self) -> Result<PathBuf, String> {
        let home = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .ok_or_else(|| "could not determine user home directory".to_string())?;
        match self {
            Self::Codex => Ok(home.join(".codex").join("config.toml")),
            Self::ClaudeDesktop => {
                let appdata = std::env::var_os("APPDATA")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| home.join("AppData").join("Roaming"));
                Ok(appdata.join("Claude").join("claude_desktop_config.json"))
            }
            Self::Cursor => Ok(home.join(".cursor").join("mcp.json")),
            Self::OpenCode => Ok(home.join(".config").join("opencode").join("opencode.json")),
        }
    }
}

fn toml_literal(value: &str) -> String {
    if !value.contains('\'') {
        format!("'{value}'")
    } else {
        serde_json::to_string(value).unwrap_or_else(|_| format!("\"{value}\""))
    }
}

/// Safely adds or updates `[mcp_servers.marshal]` in a Codex `config.toml` while preserving
/// all existing sections, comments, and other `[mcp_servers.*]` entries verbatim.
pub fn upsert_codex_toml(existing: &str, marshal_exe: &str, root: &str) -> String {
    let exe_toml = toml_literal(marshal_exe);
    let root_toml = toml_literal(root);
    let block = format!(
        "[mcp_servers.marshal]\n\
         command = {exe_toml}\n\
         args = ['mcp', '--root', {root_toml}]"
    );

    let mut out_lines: Vec<String> = Vec::new();
    let mut in_marshal_section = false;
    let mut replaced = false;

    for raw in existing.lines() {
        let trimmed = raw.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if trimmed == "[mcp_servers.marshal]" {
                if !replaced {
                    for b_line in block.lines() {
                        out_lines.push(b_line.to_string());
                    }
                    replaced = true;
                }
                in_marshal_section = true;
                continue;
            }
            in_marshal_section = false;
        }
        if !in_marshal_section {
            out_lines.push(raw.to_string());
        }
    }

    if !replaced {
        if !out_lines.is_empty() && !out_lines.last().is_some_and(|l| l.trim().is_empty()) {
            out_lines.push(String::new());
        }
        for b_line in block.lines() {
            out_lines.push(b_line.to_string());
        }
    }

    let mut result = out_lines.join("\n");
    if !result.ends_with('\n') {
        result.push('\n');
    }
    result
}

/// Safely upserts Marshal into a JSON MCP config (`ClaudeDesktop`, `Cursor`, or `OpenCode`),
/// preserving all unrelated top-level keys and sibling MCP servers.
pub fn upsert_json_mcp_config(
    existing: &str,
    target: McpAutoConnectTarget,
    marshal_exe: &str,
    root: &str,
) -> Result<String, String> {
    let mut doc: Value = if existing.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(existing)
            .map_err(|e| format!("existing config is not valid JSON: {e}"))?
    };

    let Some(root_obj) = doc.as_object_mut() else {
        return Err("existing config root must be a JSON object".to_string());
    };

    match target {
        McpAutoConnectTarget::ClaudeDesktop | McpAutoConnectTarget::Cursor => {
            let entry = root_obj
                .entry("mcpServers")
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
            let Some(servers) = entry.as_object_mut() else {
                return Err("'mcpServers' in existing config is not a JSON object".to_string());
            };
            servers.insert(
                "marshal".to_string(),
                json!({
                    "command": marshal_exe,
                    "args": ["mcp", "--root", root]
                }),
            );
        }
        McpAutoConnectTarget::OpenCode => {
            let entry = root_obj
                .entry("mcp")
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
            let Some(servers) = entry.as_object_mut() else {
                return Err("'mcp' in existing config is not a JSON object".to_string());
            };
            servers.insert(
                "marshal".to_string(),
                json!({
                    "type": "local",
                    "command": [marshal_exe, "mcp", "--root", root]
                }),
            );
        }
        McpAutoConnectTarget::Codex => {
            return Err("Codex uses TOML config, not JSON".to_string());
        }
    }

    let mut out = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
    out.push('\n');
    Ok(out)
}

/// Writes `content` atomically to `path`, creating parent dirs and a `.bak` backup if `path` exists.
pub fn write_config_atomically_with_backup(path: &Path, content: &str) -> Result<bool, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create '{}': {e}", parent.display()))?;
    }
    let had_existing = path.is_file();
    if had_existing {
        let bak_path = PathBuf::from(format!("{}.bak", path.display()));
        fs::copy(path, &bak_path)
            .map_err(|e| format!("failed to create backup '{}': {e}", bak_path.display()))?;
    }
    let tmp_path = PathBuf::from(format!("{}.tmp", path.display()));
    fs::write(&tmp_path, content.as_bytes())
        .map_err(|e| format!("failed to write '{}': {e}", tmp_path.display()))?;
    fs::rename(&tmp_path, path)
        .map_err(|e| format!("failed to replace '{}': {e}", path.display()))?;
    Ok(had_existing)
}

/// Auto-connects `target` to Marshal's MCP server, returning `(config_path, backup_created)`.
pub fn auto_connect_client(
    target: McpAutoConnectTarget,
    marshal_exe: &str,
    root: &str,
) -> Result<(PathBuf, bool), String> {
    let path = target.config_path()?;
    let existing = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("failed to read '{}': {e}", path.display())),
    };
    let updated = match target {
        McpAutoConnectTarget::Codex => upsert_codex_toml(&existing, marshal_exe, root),
        McpAutoConnectTarget::ClaudeDesktop
        | McpAutoConnectTarget::Cursor
        | McpAutoConnectTarget::OpenCode => {
            upsert_json_mcp_config(&existing, target, marshal_exe, root)?
        }
    };
    let backup_created = write_config_atomically_with_backup(&path, &updated)?;
    Ok((path, backup_created))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn codex_toml_upsert_is_idempotent_and_preserves_siblings_and_comments() {
        let exe = r"C:\Example Workspace\Marshal\bin\marshal.exe";
        let root = r"C:\Example Workspace\Marshal";

        // Empty file
        let fresh = upsert_codex_toml("", exe, root);
        assert!(fresh.contains("[mcp_servers.marshal]"));
        assert!(fresh.contains(&format!("command = '{exe}'")));

        // Existing file with comments and another server
        let existing = "\
# User Codex config
model = \"gpt-5\"

[mcp_servers.other]
command = \"npx\"
args = [\"-y\", \"other-mcp\"]

[mcp_servers.marshal]
command = 'C:\\old\\marshal.exe'
args = ['mcp']
";
        let updated = upsert_codex_toml(existing, exe, root);
        assert!(updated.contains("# User Codex config"));
        assert!(updated.contains("[mcp_servers.other]"));
        assert!(updated.contains("args = [\"-y\", \"other-mcp\"]"));
        assert!(!updated.contains(r"C:\old\marshal.exe"));
        assert_eq!(updated.matches("[mcp_servers.marshal]").count(), 1);

        // Idempotent second pass
        let second = upsert_codex_toml(&updated, exe, root);
        assert_eq!(second, updated);
    }

    #[test]
    fn json_upsert_preserves_siblings_and_creates_bak_backup() {
        let dir = std::env::temp_dir().join(format!("marshal-mcp-cfg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let exe = r"C:\Example Workspace\Marshal\bin\marshal.exe";
        let root = r"C:\Example Workspace\Marshal";

        // Claude / Cursor JSON preservation
        let cursor_path = dir.join("mcp.json");
        let initial_cursor = r#"{
  "theme": "light",
  "mcpServers": {
    "github": { "command": "npx", "args": ["-y", "gh-mcp"] }
  }
}"#;
        fs::write(&cursor_path, initial_cursor).unwrap();
        let updated_cursor =
            upsert_json_mcp_config(initial_cursor, McpAutoConnectTarget::Cursor, exe, root)
                .unwrap();
        let had_bak = write_config_atomically_with_backup(&cursor_path, &updated_cursor).unwrap();
        assert!(had_bak);
        assert!(dir.join("mcp.json.bak").is_file());

        let parsed: Value =
            serde_json::from_str(&fs::read_to_string(&cursor_path).unwrap()).unwrap();
        assert_eq!(parsed["theme"], "light");
        assert_eq!(parsed["mcpServers"]["github"]["command"], "npx");
        assert_eq!(parsed["mcpServers"]["marshal"]["command"], exe);

        // OpenCode JSON preservation
        let opencode_updated = upsert_json_mcp_config(
            r#"{"$schema":"https://opencode.ai/config.json","mcp":{"other":{"type":"local","command":["node"]}}}"#,
            McpAutoConnectTarget::OpenCode,
            exe,
            root,
        )
        .unwrap();
        let oc_val: Value = serde_json::from_str(&opencode_updated).unwrap();
        assert_eq!(oc_val["$schema"], "https://opencode.ai/config.json");
        assert_eq!(oc_val["mcp"]["other"]["type"], "local");
        assert_eq!(oc_val["mcp"]["marshal"]["type"], "local");
        assert_eq!(oc_val["mcp"]["marshal"]["command"][0], exe);

        let _ = fs::remove_dir_all(&dir);
    }
}

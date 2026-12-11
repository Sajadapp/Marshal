//! Apache and Nginx virtual host generation with custom-edit preservation.

use std::fs;
use std::path::{Path, PathBuf};

use marshal_core::MarshalError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::domain::{discover_sites, validate_domain, SiteEntry};

const MANAGED_PREFIX: &str = "# MARSHAL-MANAGED sha256:";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VhostAction {
    Created,
    Updated,
    Unchanged,
    PreservedCustom,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VhostWriteOutcome {
    pub engine: String,
    pub path: PathBuf,
    pub action: VhostAction,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteSyncReport {
    pub sites: Vec<SiteEntry>,
    pub vhosts: Vec<VhostWriteOutcome>,
    pub planned_hosts_block: String,
    pub warnings: Vec<String>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn wrap_managed(body: &str) -> String {
    let hash = sha256_hex(body.as_bytes());
    format!("{MANAGED_PREFIX}{hash}\n{body}")
}

pub fn is_unmodified_managed(content: &str) -> bool {
    let Some((first_line, body)) = content.split_once('\n') else {
        return false;
    };
    let Some(expected_hash) = first_line.trim().strip_prefix(MANAGED_PREFIX) else {
        return false;
    };
    sha256_hex(body.as_bytes()).eq_ignore_ascii_case(expected_hash.trim())
}

fn slash_path(path: &Path) -> String {
    marshal_core::display_clean_path(path).replace('\\', "/")
}

fn localhost_alias(domain: &str) -> Option<String> {
    let label = domain.split('.').next()?.trim();
    if label.is_empty() || domain.ends_with(".localhost") {
        None
    } else {
        Some(format!("{label}.localhost"))
    }
}

pub fn render_apache_vhost(root: &Path, site: &SiteEntry) -> Result<String, MarshalError> {
    let domain = validate_domain(&site.domain)?;
    let doc_root = slash_path(&site.doc_root);
    let alias_line = match localhost_alias(&domain) {
        Some(alias) => format!("    ServerAlias www.{domain} {alias}\n"),
        None => format!("    ServerAlias www.{domain}\n"),
    };
    let cert_file = root
        .join("data")
        .join("certs")
        .join(format!("{domain}.crt"));
    let key_file = root
        .join("data")
        .join("certs")
        .join(format!("{domain}.key"));
    let mut body = format!(
        "<VirtualHost *:80>\n\
         \x20   ServerName {domain}\n\
         {alias_line}\
         \x20   DocumentRoot \"{doc_root}\"\n\
         \x20   <Directory \"{doc_root}\">\n\
         \x20       AllowOverride All\n\
         \x20       Require all granted\n\
         \x20   </Directory>\n\
         </VirtualHost>\n"
    );
    if cert_file.is_file() && key_file.is_file() {
        let cert_path = slash_path(&cert_file);
        let key_path = slash_path(&key_file);
        body.push_str(&format!(
            "\n<VirtualHost *:443>\n\
             \x20   ServerName {domain}\n\
             {alias_line}\
             \x20   DocumentRoot \"{doc_root}\"\n\
             \x20   SSLEngine on\n\
             \x20   SSLCertificateFile \"{cert_path}\"\n\
             \x20   SSLCertificateKeyFile \"{key_path}\"\n\
             \x20   <Directory \"{doc_root}\">\n\
             \x20       AllowOverride All\n\
             \x20       Require all granted\n\
             \x20   </Directory>\n\
             </VirtualHost>\n"
        ));
    }
    Ok(wrap_managed(&body))
}

pub fn render_nginx_vhost(root: &Path, site: &SiteEntry) -> Result<String, MarshalError> {
    let domain = validate_domain(&site.domain)?;
    let doc_root = slash_path(&site.doc_root);
    let server_names = match localhost_alias(&domain) {
        Some(alias) => format!("{domain} www.{domain} {alias}"),
        None => format!("{domain} www.{domain}"),
    };
    let cert_path = slash_path(
        &root
            .join("data")
            .join("certs")
            .join(format!("{domain}.crt")),
    );
    let key_path = slash_path(
        &root
            .join("data")
            .join("certs")
            .join(format!("{domain}.key")),
    );
    let body = format!(
        "server {{\n\
         \x20   listen 80;\n\
         \x20   server_name {server_names};\n\
         \x20   root \"{doc_root}\";\n\
         \x20   index index.html;\n\
         \x20   # PHP execution is unsupported until FastCGI is configured.\n\
         \x20   location ~* \\.(php|phtml|phar) {{ return 403; }}\n\
         \x20   location / {{\n\
         \x20       try_files $uri $uri/ =404;\n\
         \x20   }}\n\
         }}\n\
         \n\
         server {{\n\
         \x20   listen 443 ssl;\n\
         \x20   server_name {server_names};\n\
         \x20   root \"{doc_root}\";\n\
         \x20   index index.html;\n\
         \x20   # PHP execution is unsupported until FastCGI is configured.\n\
         \x20   location ~* \\.(php|phtml|phar) {{ return 403; }}\n\
         \x20   ssl_certificate \"{cert_path}\";\n\
         \x20   ssl_certificate_key \"{key_path}\";\n\
         \x20   location / {{\n\
         \x20       try_files $uri $uri/ =404;\n\
         \x20   }}\n\
         }}\n"
    );
    Ok(wrap_managed(&body))
}

fn write_managed_file(
    engine: &str,
    path: &Path,
    rendered: &str,
) -> Result<VhostWriteOutcome, MarshalError> {
    if path.exists() {
        let existing = fs::read_to_string(path)
            .map_err(|e| MarshalError::io(path.display().to_string(), e))?;
        if !is_unmodified_managed(&existing) {
            return Ok(VhostWriteOutcome {
                engine: engine.to_string(),
                path: path.to_path_buf(),
                action: VhostAction::PreservedCustom,
                warning: Some(format!(
                    "preserved custom {engine} vhost '{}' (modified or missing # MARSHAL-MANAGED marker)",
                    path.display()
                )),
            });
        }
        if existing == rendered {
            return Ok(VhostWriteOutcome {
                engine: engine.to_string(),
                path: path.to_path_buf(),
                action: VhostAction::Unchanged,
                warning: None,
            });
        }
        atomic_write(path, rendered)?;
        return Ok(VhostWriteOutcome {
            engine: engine.to_string(),
            path: path.to_path_buf(),
            action: VhostAction::Updated,
            warning: None,
        });
    }

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| MarshalError::io(parent.display().to_string(), e))?;
    }
    atomic_write(path, rendered)?;
    Ok(VhostWriteOutcome {
        engine: engine.to_string(),
        path: path.to_path_buf(),
        action: VhostAction::Created,
        warning: None,
    })
}

fn atomic_write(path: &Path, content: &str) -> Result<(), MarshalError> {
    let tmp = path.with_extension("conf.tmp");
    fs::write(&tmp, content.as_bytes())
        .map_err(|e| MarshalError::io(tmp.display().to_string(), e))?;
    fs::rename(&tmp, path).map_err(|e| MarshalError::io(path.display().to_string(), e))
}

pub fn sync_sites(root: &Path, tld: &str) -> Result<SiteSyncReport, MarshalError> {
    let www_dir = root.join("www");
    let sites = discover_sites(&www_dir, tld)?;
    let apache_dir = root.join("etc").join("apache2").join("sites-enabled");
    let nginx_dir = root.join("etc").join("nginx").join("sites-enabled");

    let mut vhosts = Vec::new();
    let mut warnings = Vec::new();
    let mut domains = Vec::with_capacity(sites.len());

    for site in &sites {
        domains.push(site.domain.clone());
        let apache_path = apache_dir.join(format!("{}.conf", site.name));
        let apache_conf = render_apache_vhost(root, site)?;
        let a_out = write_managed_file("apache", &apache_path, &apache_conf)?;
        if let Some(w) = &a_out.warning {
            warnings.push(w.clone());
        }
        vhosts.push(a_out);

        let nginx_path = nginx_dir.join(format!("{}.conf", site.name));
        let nginx_conf = render_nginx_vhost(root, site)?;
        let n_out = write_managed_file("nginx", &nginx_path, &nginx_conf)?;
        if let Some(w) = &n_out.warning {
            warnings.push(w.clone());
        }
        vhosts.push(n_out);
    }

    let planned_hosts_block = crate::hosts::render_managed_block(&domains)?;
    Ok(SiteSyncReport {
        sites,
        vhosts,
        planned_hosts_block,
        warnings,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn nginx_http_and_https_deny_php_before_static_fallback() {
        let root = Path::new("C:/Marshal");
        let site = SiteEntry {
            name: "demo".into(),
            domain: "demo.test".into(),
            doc_root: root.join("www/demo"),
        };
        let config = render_nginx_vhost(root, &site).unwrap();
        let servers: Vec<_> = config.split("server {\n").skip(1).collect();
        assert_eq!(servers.len(), 2);
        for server in servers {
            // Unanchored, case-insensitive matching also denies .PHP/path,
            // .php5, .phps, .php.bak and Windows trailing-dot/space variants.
            let deny = server
                .find("location ~* \\.(php|phtml|phar) { return 403; }")
                .unwrap();
            assert!(deny < server.find("location / {").unwrap());
            assert!(server.contains("index index.html;"));
            assert!(server.contains("try_files $uri $uri/ =404;"));
            assert!(!server.contains("index.php"));
            assert!(!server.contains("fastcgi_pass"));
            assert!(!server.contains("^~"));
        }
    }

    #[test]
    fn sync_upgrades_managed_nginx_but_preserves_custom_nginx() {
        let root = std::env::temp_dir().join(format!("marshal-nginx-sync-{}", std::process::id()));
        fs::create_dir_all(root.join("www/demo")).unwrap();
        let path = root.join("etc/nginx/sites-enabled/demo.conf");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let old = wrap_managed("server { index index.php; }\n");
        fs::write(&path, old).unwrap();
        let updated = sync_sites(&root, "test").unwrap();
        assert_eq!(
            updated
                .vhosts
                .iter()
                .find(|v| v.engine == "nginx")
                .unwrap()
                .action,
            VhostAction::Updated
        );
        let config = fs::read_to_string(&path).unwrap();
        assert_eq!(
            config
                .matches("location ~* \\.(php|phtml|phar) { return 403; }")
                .count(),
            2
        );
        let custom = format!("{config}# User edit\n");
        fs::write(&path, &custom).unwrap();
        let preserved = sync_sites(&root, "test").unwrap();
        assert_eq!(
            preserved
                .vhosts
                .iter()
                .find(|v| v.engine == "nginx")
                .unwrap()
                .action,
            VhostAction::PreservedCustom
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), custom);
        assert_eq!(preserved.warnings.len(), 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn generates_apache_and_nginx_and_preserves_custom_edits() {
        let root = std::env::temp_dir().join(format!("marshal-vhost-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("www").join("myapp")).unwrap();

        let first = sync_sites(&root, "test").unwrap();
        assert_eq!(first.sites.len(), 1);
        assert_eq!(first.vhosts.len(), 2);
        assert!(first.warnings.is_empty());

        let apache_path = root.join("etc/apache2/sites-enabled/myapp.conf");
        let nginx_path = root.join("etc/nginx/sites-enabled/myapp.conf");
        assert!(apache_path.is_file());
        assert!(nginx_path.is_file());
        assert!(fs::read_to_string(&apache_path)
            .unwrap()
            .contains("myapp.localhost"));
        assert!(fs::read_to_string(&nginx_path)
            .unwrap()
            .contains("myapp.localhost"));

        // Manually edit Apache vhost -> must NEVER be overwritten on subsequent sync
        let custom_content =
            "# Custom user config\n<VirtualHost *:80>\nServerName myapp.test\n</VirtualHost>\n";
        fs::write(&apache_path, custom_content).unwrap();

        let second = sync_sites(&root, "test").unwrap();
        assert_eq!(fs::read_to_string(&apache_path).unwrap(), custom_content);
        assert_eq!(second.warnings.len(), 1);
        let apache_outcome = second.vhosts.iter().find(|v| v.engine == "apache").unwrap();
        assert_eq!(apache_outcome.action, VhostAction::PreservedCustom);

        let _ = fs::remove_dir_all(root);
    }
}

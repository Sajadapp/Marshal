//! Zero-config portable Auto-Bootstrap for PHP, Apache, Nginx, MySQL, and Mailpit.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use marshal_core::{display_clean_path, MarshalError, Preferences};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::scanner::ScanResult;

const MANAGED_PREFIX: &str = "# MARSHAL-MANAGED sha256:";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootstrapAction {
    Created,
    Updated,
    Unchanged,
    PreservedCustom,
    Ready,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapOutcome {
    pub service: String,
    pub config_path: Option<PathBuf>,
    pub action: BootstrapAction,
    pub detail: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn wrap_managed(body: &str) -> String {
    let hash = sha256_hex(body.as_bytes());
    format!("{MANAGED_PREFIX}{hash}\n{body}")
}

pub fn is_unmodified_managed(content: &str) -> bool {
    let Some((first_line, body)) = content.split_once('\n') else {
        return false;
    };
    let Some(expected) = first_line.trim().strip_prefix(MANAGED_PREFIX) else {
        return false;
    };
    sha256_hex(body.as_bytes()).eq_ignore_ascii_case(expected.trim())
}

fn write_managed_file(path: &Path, body: &str) -> Result<BootstrapAction, MarshalError> {
    crate::containment::reject_redirects(path)?;
    if let Some(parent) = path.parent() {
        crate::containment::create_dirs(parent)?;
    }
    let wrapped = wrap_managed(body);
    match fs::read_to_string(path) {
        Ok(existing) => {
            if existing == wrapped {
                return Ok(BootstrapAction::Unchanged);
            }
            if !is_unmodified_managed(&existing) {
                return Ok(BootstrapAction::PreservedCustom);
            }
            atomic_write(path, wrapped.as_bytes())?;
            Ok(BootstrapAction::Updated)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            atomic_write(path, wrapped.as_bytes())?;
            Ok(BootstrapAction::Created)
        }
        Err(e) => Err(MarshalError::io(path.display().to_string(), e)),
    }
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), MarshalError> {
    let tmp = path.with_extension("marshal.tmp");
    crate::containment::reject_redirects(path)?;
    crate::containment::reject_redirects(&tmp)?;
    fs::write(&tmp, bytes).map_err(|e| MarshalError::io(tmp.display().to_string(), e))?;
    fs::rename(&tmp, path).map_err(|e| MarshalError::io(path.display().to_string(), e))
}

fn slash_path(path: &Path) -> String {
    display_clean_path(path).replace('\\', "/")
}

pub fn bootstrap_service(
    root: &Path,
    service: &str,
    prefs: &Preferences,
    scan: &ScanResult,
) -> Result<BootstrapOutcome, MarshalError> {
    let logs_dir = root.join("logs");
    crate::containment::create_dirs(&logs_dir)?;
    crate::containment::create_dirs(&prefs.general.document_root)?;

    match service {
        "php" => bootstrap_php(root, prefs, scan),
        "apache" => bootstrap_apache(root, prefs, scan),
        "nginx" => bootstrap_nginx(root, prefs, scan),
        "mysql" | "mariadb" => bootstrap_database(root, service, prefs, scan),
        "mailpit" => Ok(BootstrapOutcome {
            service: "mailpit".into(),
            config_path: None,
            action: BootstrapAction::Ready,
            detail: "Mailpit requires no extra config and is ready.".into(),
        }),
        "nodejs" | "python" | "cloudflared" => Ok(BootstrapOutcome {
            service: service.to_string(),
            config_path: None,
            action: BootstrapAction::Ready,
            detail: format!("{service} runtime requires no extra config."),
        }),
        other => Err(MarshalError::InvalidInput(format!(
            "unknown bootstrap service '{other}'"
        ))),
    }
}

fn bootstrap_php(
    root: &Path,
    prefs: &Preferences,
    scan: &ScanResult,
) -> Result<BootstrapOutcome, MarshalError> {
    let Some(php_bin) = scan.active("php", prefs.active_versions.get("php").map(String::as_str))
    else {
        return Err(MarshalError::MissingRuntime("php".into()));
    };
    let ini = php_bin.root_dir.join("php.ini");
    if ini.is_file() {
        return Ok(BootstrapOutcome {
            service: "php".into(),
            config_path: Some(ini),
            action: BootstrapAction::PreservedCustom,
            detail: "Existing php.ini preserved.".into(),
        });
    }
    let dev = php_bin.root_dir.join("php.ini-development");
    if !dev.is_file() {
        return Ok(BootstrapOutcome {
            service: "php".into(),
            config_path: None,
            action: BootstrapAction::Skipped,
            detail: "php.ini and php.ini-development not found.".into(),
        });
    }
    let mut text =
        fs::read_to_string(&dev).map_err(|e| MarshalError::io(dev.display().to_string(), e))?;
    let error_log = slash_path(&root.join("logs").join("php_errors.log"));
    let extensions = slash_path(&php_bin.root_dir.join("ext"));
    text.push_str(&format!("\nextension_dir = \"{extensions}\"\n"));
    for extension in [
        "mysqli",
        "pdo_mysql",
        "openssl",
        "curl",
        "mbstring",
        "fileinfo",
    ] {
        if php_bin
            .root_dir
            .join("ext")
            .join(format!("php_{extension}.dll"))
            .is_file()
        {
            text.push_str(&format!("extension={extension}\n"));
        }
    }
    text.push_str(&format!("error_log = \"{error_log}\"\n"));
    atomic_write(&ini, text.as_bytes())?;
    Ok(BootstrapOutcome {
        service: "php".into(),
        config_path: Some(ini),
        action: BootstrapAction::Created,
        detail: "Created php.ini from php.ini-development with extension_dir and error_log.".into(),
    })
}

fn bootstrap_apache(
    root: &Path,
    prefs: &Preferences,
    scan: &ScanResult,
) -> Result<BootstrapOutcome, MarshalError> {
    let Some(apache_bin) = scan.active(
        "apache",
        prefs.active_versions.get("apache").map(String::as_str),
    ) else {
        return Err(MarshalError::ServiceNotFound("apache".into()));
    };
    let sites_enabled = root.join("etc").join("apache2").join("sites-enabled");
    let alias_dir = root.join("etc").join("apache2").join("alias");
    crate::containment::create_dirs(&sites_enabled)?;
    crate::containment::create_dirs(&alias_dir)?;

    let apache_cfg = prefs.services.iter().find(|s| s.id == "apache");
    let port = apache_cfg.map(|s| s.port).unwrap_or(80);
    let ssl_listen = match apache_cfg {
        Some(s) if s.ssl_enabled && s.ssl_port > 0 && s.ssl_port != port => {
            format!("Listen {}\n", s.ssl_port)
        }
        _ => String::new(),
    };
    let srvroot = slash_path(&apache_bin.root_dir);
    let doc_root = slash_path(&prefs.general.document_root);
    let err_log = slash_path(&root.join("logs").join("apache-error.log"));
    let acc_log = slash_path(&root.join("logs").join("apache-access.log"));
    let vhosts_glob = slash_path(&sites_enabled.join("*.conf"));

    let core_modules = [
        ("access_compat_module", "mod_access_compat.so"),
        ("alias_module", "mod_alias.so"),
        ("authz_core_module", "mod_authz_core.so"),
        ("authz_host_module", "mod_authz_host.so"),
        ("autoindex_module", "mod_autoindex.so"),
        ("dir_module", "mod_dir.so"),
        ("env_module", "mod_env.so"),
        ("headers_module", "mod_headers.so"),
        ("log_config_module", "mod_log_config.so"),
        ("mime_module", "mod_mime.so"),
        ("rewrite_module", "mod_rewrite.so"),
        ("setenvif_module", "mod_setenvif.so"),
        ("socache_shmcb_module", "mod_socache_shmcb.so"),
        ("ssl_module", "mod_ssl.so"),
    ];
    let modules_dir = apache_bin.root_dir.join("modules");
    let has_modules_dir = modules_dir.is_dir();
    let mut modules_block = String::new();
    for (sym, file) in core_modules {
        if !has_modules_dir || modules_dir.join(file).is_file() {
            modules_block.push_str(&format!("LoadModule {sym} modules/{file}\n"));
        }
    }
    let mime_line = if apache_bin
        .root_dir
        .join("conf")
        .join("mime.types")
        .is_file()
    {
        "TypesConfig conf/mime.types\n"
    } else {
        ""
    };

    let mut php_block = String::new();
    if let Some(php_bin) = scan.active("php", prefs.active_versions.get("php").map(String::as_str))
    {
        let dll = php_bin.root_dir.join("php8apache2_4.dll");
        if dll.is_file() {
            let dll_s = slash_path(&dll);
            let php_dir_s = slash_path(&php_bin.root_dir);
            php_block = format!(
                "LoadModule php_module \"{dll_s}\"\n\
                 AddHandler application/x-httpd-php .php\n\
                 PHPIniDir \"{php_dir_s}\"\n"
            );
        }
    }

    let body = format!(
        "Define SRVROOT \"{srvroot}\"\n\
         ServerRoot \"${{SRVROOT}}\"\n\
         Listen {port}\n\
         {ssl_listen}\
         {modules_block}\
         {mime_line}\
         ServerName localhost:{port}\n\
         DirectoryIndex index.php index.html\n\
         LogFormat \"%h %l %u %t \\\"%r\\\" %>s %b\" common\n\
         {php_block}\
         DocumentRoot \"{doc_root}\"\n\
         <Directory \"{doc_root}\">\n\
         \x20   Options Indexes FollowSymLinks\n\
         \x20   AllowOverride All\n\
         \x20   Require all granted\n\
         </Directory>\n\
         ErrorLog \"{err_log}\"\n\
         CustomLog \"{acc_log}\" common\n\
         IncludeOptional \"{vhosts_glob}\"\n"
    );
    let conf_path = root.join("etc").join("apache2").join("httpd.conf");
    let action = write_managed_file(&conf_path, &body)?;
    Ok(BootstrapOutcome {
        service: "apache".into(),
        config_path: Some(conf_path),
        action,
        detail: format!("Apache httpd.conf ready (SRVROOT={srvroot}, Listen {port})."),
    })
}

fn bootstrap_nginx(
    root: &Path,
    prefs: &Preferences,
    scan: &ScanResult,
) -> Result<BootstrapOutcome, MarshalError> {
    let _nginx_bin = scan
        .active(
            "nginx",
            prefs.active_versions.get("nginx").map(String::as_str),
        )
        .ok_or_else(|| MarshalError::ServiceNotFound("nginx".into()))?;
    let sites_enabled = root.join("etc").join("nginx").join("sites-enabled");
    crate::containment::create_dirs(&sites_enabled)?;

    let port = prefs
        .services
        .iter()
        .find(|s| s.id == "nginx")
        .map(|s| s.port)
        .unwrap_or(8080);
    let doc_root = slash_path(&prefs.general.document_root);
    let err_log = slash_path(&root.join("logs").join("nginx-error.log"));
    let acc_log = slash_path(&root.join("logs").join("nginx-access.log"));
    let vhosts_glob = slash_path(&sites_enabled.join("*.conf"));

    let body = format!(
        "worker_processes 1;\n\
         error_log \"{err_log}\";\n\
         events {{ worker_connections 1024; }}\n\
         http {{\n\
         \x20   access_log \"{acc_log}\";\n\
         \x20   server {{\n\
         \x20       listen {port};\n\
         \x20       server_name localhost;\n\
         \x20       root \"{doc_root}\";\n\
         \x20       index index.html;\n\
         \x20       # PHP execution is unsupported until FastCGI is configured.\n\
         \x20       location ~* \\.(php|phtml|phar) {{ return 403; }}\n\
         \x20   }}\n\
         \x20   include \"{vhosts_glob}\";\n\
         }}\n"
    );
    let conf_path = root.join("etc").join("nginx").join("nginx.conf");
    let action = write_managed_file(&conf_path, &body)?;
    Ok(BootstrapOutcome {
        service: "nginx".into(),
        config_path: Some(conf_path),
        action,
        detail: format!("Nginx nginx.conf ready (listen {port})."),
    })
}

fn bootstrap_database(
    root: &Path,
    kind: &str,
    prefs: &Preferences,
    scan: &ScanResult,
) -> Result<BootstrapOutcome, MarshalError> {
    let Some(mysql_bin) = scan.active(kind, prefs.active_versions.get(kind).map(String::as_str))
    else {
        return Err(MarshalError::ServiceNotFound(kind.into()));
    };
    let port = prefs
        .services
        .iter()
        .find(|s| s.id == kind)
        .map(|s| s.port)
        .unwrap_or(if kind == "mariadb" { 3307 } else { 3306 });
    crate::containment::component(&mysql_bin.version)?;
    let datadir = root.join("data").join(kind).join(&mysql_bin.version);
    crate::containment::create_dirs(&datadir)?;

    let basedir_s = slash_path(&mysql_bin.root_dir);
    let datadir_s = slash_path(&datadir);
    let extra = if kind == "mysql" { "mysqlx=0\n" } else { "" };
    let body = format!(
        "[mysqld]\n\
         basedir=\"{basedir_s}\"\n\
         datadir=\"{datadir_s}\"\n\
         port={port}\n\
         bind-address=127.0.0.1\n\
         {extra}"
    );
    let ini_path = root
        .join("data")
        .join("db")
        .join(kind)
        .join("default")
        .join("my.ini");
    let action = write_managed_file(&ini_path, &body)?;
    Ok(BootstrapOutcome {
        service: kind.into(),
        config_path: Some(ini_path),
        action,
        detail: format!(
            "{kind} my.ini ready (basedir={basedir_s}, datadir={datadir_s}, port={port})."
        ),
    })
}

/// Safely initialize a MySQL `datadir` using `--initialize-insecure` ONLY if it is empty.
/// Refuses to touch a non-empty `datadir` and returns `Ok(false)`.
pub fn initialize_mysql_datadir_if_empty(
    mysqld_exe: &Path,
    my_ini: &Path,
    datadir: &Path,
) -> Result<bool, MarshalError> {
    crate::containment::reject_redirects(my_ini)?;
    crate::containment::create_dirs(datadir)?;
    let mut rd =
        fs::read_dir(datadir).map_err(|e| MarshalError::io(datadir.display().to_string(), e))?;
    if rd
        .next()
        .transpose()
        .map_err(|e| MarshalError::io(datadir.display().to_string(), e))?
        .is_some()
    {
        return Ok(false);
    }
    let output = Command::new(mysqld_exe)
        .arg(format!("--defaults-file={}", my_ini.display()))
        .arg("--initialize-insecure")
        .output()
        .map_err(|e| MarshalError::io(mysqld_exe.display().to_string(), e))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(MarshalError::Platform {
            operation: "mysqld --initialize-insecure".into(),
            detail: stderr,
        });
    }
    Ok(true)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::scanner::BinScanner;

    fn touch(path: &Path, contents: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, contents).unwrap();
    }

    #[test]
    fn nginx_bootstrap_default_server_denies_php_and_preserves_custom_config() {
        let root = std::env::temp_dir().join(format!("marshal-nginx-boot-{}", std::process::id()));
        let bin = root.join("bin");
        touch(&bin.join("nginx/nginx-1.26.2/nginx.exe"), b"");
        let scan = BinScanner::scan(&bin).unwrap();
        let prefs = Preferences::defaults_for_root(&root);
        let out = bootstrap_service(&root, "nginx", &prefs, &scan).unwrap();
        let path = out.config_path.unwrap();
        let config = fs::read_to_string(&path).unwrap();
        assert!(config.contains("server_name localhost;"));
        assert!(config.contains("location ~* \\.(php|phtml|phar) { return 403; }"));
        assert!(config.contains("index index.html;"));
        assert!(config.contains("sites-enabled/*.conf"));
        assert!(!config.contains("index.php"));
        assert!(!config.contains("fastcgi_pass"));
        // Previous unmodified generated configs receive the same protection.
        fs::write(
            &path,
            wrap_managed("events {}\nhttp { server { index index.php; } }\n"),
        )
        .unwrap();
        let upgraded = bootstrap_service(&root, "nginx", &prefs, &scan).unwrap();
        assert_eq!(upgraded.action, BootstrapAction::Updated);
        assert_eq!(fs::read_to_string(&path).unwrap(), config);
        let custom = format!("{config}# User edit\n");
        fs::write(&path, &custom).unwrap();
        let preserved = bootstrap_service(&root, "nginx", &prefs, &scan).unwrap();
        assert_eq!(preserved.action, BootstrapAction::PreservedCustom);
        assert_eq!(fs::read_to_string(&path).unwrap(), custom);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn bootstrap_creates_configs_preserves_custom_edits_and_refuses_nonempty_mysql_datadir() {
        let tmp = std::env::temp_dir().join(format!("marshal-boot-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let bin = tmp.join("bin");

        touch(&bin.join("apache/httpd-2.4.66/bin/httpd.exe"), b"");
        touch(&bin.join("php/php-8.3.30/php.exe"), b"");
        touch(&bin.join("php/php-8.3.30/php8apache2_4.dll"), b"");
        touch(
            &bin.join("php/php-8.3.30/php.ini-development"),
            b"[PHP]\nshort_open_tag = Off\n",
        );
        touch(&bin.join("mysql/mysql-8.4.3/bin/mysqld.exe"), b"");

        let scan = BinScanner::scan(&bin).unwrap();
        let prefs = Preferences::defaults_for_root(&tmp);

        let apache_out = bootstrap_service(&tmp, "apache", &prefs, &scan).unwrap();
        assert_eq!(apache_out.action, BootstrapAction::Created);
        let httpd_conf = fs::read_to_string(apache_out.config_path.as_ref().unwrap()).unwrap();
        assert!(httpd_conf.contains("Define SRVROOT"));
        assert!(httpd_conf.contains("httpd-2.4.66"));
        assert!(httpd_conf.contains("sites-enabled/*.conf"));
        assert!(httpd_conf.contains("LoadModule authz_core_module modules/mod_authz_core.so"));
        assert!(httpd_conf.contains("LoadModule ssl_module modules/mod_ssl.so"));
        assert!(httpd_conf.contains("Listen 443"));
        assert!(httpd_conf.contains("LoadModule php_module"));
        assert!(httpd_conf.contains("AddHandler application/x-httpd-php .php"));

        // Manual edit must be preserved on re-bootstrap
        fs::write(
            apache_out.config_path.as_ref().unwrap(),
            "# custom user edit\nListen 80\n",
        )
        .unwrap();
        let preserved = bootstrap_service(&tmp, "apache", &prefs, &scan).unwrap();
        assert_eq!(preserved.action, BootstrapAction::PreservedCustom);

        let php_out = bootstrap_service(&tmp, "php", &prefs, &scan).unwrap();
        assert_eq!(php_out.action, BootstrapAction::Created);
        let php_ini = fs::read_to_string(php_out.config_path.unwrap()).unwrap();
        assert!(php_ini.contains("/php/php-8.3.30/ext\""));
        assert!(php_ini.contains("php_errors.log"));

        let mysql_out = bootstrap_service(&tmp, "mysql", &prefs, &scan).unwrap();
        assert_eq!(mysql_out.action, BootstrapAction::Created);
        let non_empty_data = tmp.join("data/mysql/mysql-8.4.3");
        touch(&non_empty_data.join("ibdata1"), b"existing");
        let initialized = initialize_mysql_datadir_if_empty(
            &bin.join("mysql/mysql-8.4.3/bin/mysqld.exe"),
            mysql_out.config_path.as_ref().unwrap(),
            &non_empty_data,
        )
        .unwrap();
        assert!(!initialized);

        let _ = fs::remove_dir_all(&tmp);
    }
}

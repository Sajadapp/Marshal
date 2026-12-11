//! Opt-in official-archive acceptance through the public production installer.
use marshal_packages::{install_wordpress, WordpressInstallRequest, WORDPRESS_LATEST_URL};
use std::{error::Error, fs, path::PathBuf};

#[test]
#[ignore = "requires official WordPress archive/network; retains isolated evidence under target"]
#[allow(clippy::panic_in_result_fn)] // Test assertions deliberately panic on acceptance failures.
fn official_wordpress_installation() -> Result<(), Box<dyn Error>> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .canonicalize()?
        .join(format!("mission03-wordpress-{}", std::process::id()));
    fs::create_dir(&root)?;
    if let Some(archive) = std::env::var_os("MARSHAL_WORDPRESS_ARCHIVE") {
        let catalog: serde_json::Value =
            serde_json::from_str(include_str!("../src/wordpress-releases.json"))?;
        let version = catalog[0]["version"].as_str().ok_or("missing version")?;
        let digest = catalog[0]["sha256"].as_str().ok_or("missing digest")?;
        fs::create_dir(root.join("tmp"))?;
        fs::copy(
            archive,
            root.join(format!("tmp/wordpress-{version}-{digest}.zip")),
        )?;
        println!("SOURCE: independently acquired official archive; production cache verification enabled");
    } else {
        println!("SOURCE: production HTTPS downloader (empty cache)");
    }
    println!("ISOLATED_ROOT: {}", root.display());
    let request = WordpressInstallRequest {
        root: &root,
        project_name: "official-acceptance",
        download_url: WORDPRESS_LATEST_URL,
        db_name: "mission03_fixture",
        db_user: "fixture",
        db_password: "not-a-real-credential",
        db_host: "127.0.0.1",
    };
    let outcome = install_wordpress(&request, &mut |bytes, total| {
        println!("VERIFIED_BYTES: {bytes} / {total:?}");
    })?;
    assert!(outcome.files_extracted > 4000);
    assert!(outcome.wp_config_written);
    let version = fs::read_to_string(outcome.project_dir.join("wp-includes/version.php"))?;
    assert!(version
        .lines()
        .any(|line| line.trim() == "$wp_version = '7.2';"));
    let config = fs::read_to_string(outcome.project_dir.join("wp-config.php"))?;
    assert!(config.contains("'mission03_fixture'"));
    println!("OUTCOME: {}", serde_json::to_string(&outcome)?);
    let error = install_wordpress(&request, &mut |_, _| {})
        .err()
        .ok_or("overwrite accepted")?;
    assert_eq!(error.code(), "E_PROJECT_EXISTS");
    println!("OVERWRITE_REFUSED: {}", error.code());
    Ok(())
}

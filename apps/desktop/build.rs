//! Embed the authoritative Windows icon without a new build dependency.
use std::{env, error::Error, fs, path::PathBuf, process::Command};

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed=../../resources/branding/marshal.ico");
    println!("cargo:rerun-if-env-changed=MARSHAL_RC");
    println!("cargo:rerun-if-env-changed=MARSHAL_CONTROLLED_BUILD");
    if env::var("CARGO_CFG_TARGET_OS")? != "windows" {
        return Ok(());
    }
    let icon = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?)
        .join("../../resources/branding/marshal.ico")
        .canonicalize()?;
    let out = PathBuf::from(env::var("OUT_DIR")?);
    let source = out.join("marshal.rc");
    let resource = out.join("marshal.res");
    fs::write(
        &source,
        format!(
            "1 ICON \"{}\"\n",
            icon.display().to_string().replace('\\', "/")
        ),
    )?;
    if env::var_os("MARSHAL_CONTROLLED_BUILD").is_some() {
        let selected = env::var_os("MARSHAL_RC")
            .map(PathBuf::from)
            .ok_or("controlled build requires explicit MARSHAL_RC from build_control.py")?;
        if !selected.is_absolute() || !selected.is_file() {
            return Err("controlled resource compiler must be an existing absolute file; rerun controlled tool discovery".into());
        }
    }
    let compiler = env::var_os("MARSHAL_RC")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let base = PathBuf::from(env::var_os("ProgramFiles(x86)").unwrap_or_default())
                .join("Windows Kits/10/bin");
            let mut candidates: Vec<_> = fs::read_dir(base)
                .into_iter()
                .flatten()
                .filter_map(Result::ok)
                .map(|e| e.path().join("x64/rc.exe"))
                .filter(|p| p.is_file())
                .collect();
            candidates.sort();
            candidates.pop().unwrap_or_else(|| PathBuf::from("rc.exe"))
        });
    let status = Command::new(&compiler).arg("/nologo").arg("/fo")
        .arg(&resource).arg(&source).status().map_err(|e| {
            format!("Cannot run Windows resource compiler '{}': {e}; install Windows SDK or set MARSHAL_RC to rc.exe", compiler.display())
        })?;
    if !status.success() {
        return Err(format!(
            "Windows icon compilation failed for '{}': {status}; inspect SDK diagnostics and retry",
            source.display()
        )
        .into());
    }
    println!("cargo:rustc-link-arg-bins={}", resource.display());
    Ok(())
}

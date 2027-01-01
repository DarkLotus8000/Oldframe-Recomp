use oldframe_tools::{compare_report, lua_api_evidence, write_report};
use sha2::{Digest, Sha256};
use std::{env, fs, path::{Path, PathBuf}, process::Command, time::Instant};

fn collect_scripts(root: &Path, directory: &Path, scripts: &mut Vec<(String, String)>) -> Result<(), Box<dyn std::error::Error>> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() { collect_scripts(root, &path, scripts)?; }
        else if path.is_file() && path.extension().and_then(|s| s.to_str()).is_some_and(|s|
            if cfg!(windows) { s.eq_ignore_ascii_case("lua") } else { s == "lua" }) {
            let name = path.strip_prefix(root)?.to_string_lossy().replace('\\', "/");
            scripts.push((name, fs::read_to_string(path)?));
        }
    }
    Ok(())
}

fn ensure_scripts(root: &Path, installation: &Path, directory: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let default = root.join("target/lua-scripts");
    let absolute = |path: &Path| -> std::io::Result<PathBuf> {
        path.canonicalize().or_else(|_| std::path::absolute(path))
    };
    if absolute(directory)? != absolute(&default)? { return Ok(()); }
    let binary = root.join("target").join(if cfg!(windows) { "extract-lua.exe" } else { "extract-lua" });
    let stamp = binary.with_extension("sha256");
    let source = root.join("tools/extract-lua.rs");
    let mut digest = Sha256::new();
    digest.update(fs::read(&source)?);
    digest.update(fs::read(root.join("src/cache.rs"))?);
    let digest = format!("{:x}", digest.finalize());
    fs::create_dir_all(binary.parent().unwrap())?;
    if !binary.is_file() || fs::read_to_string(&stamp).ok().as_deref() != Some(digest.as_str()) {
        if !Command::new("rustc").args(["--crate-name","extract_lua","--edition=2021"]).arg("-O").arg(&source).arg("-o").arg(&binary).status()?.success() {
            return Err("Lua extractor compilation failed".into());
        }
        fs::write(stamp, digest)?;
    }
    if !Command::new(binary).arg(installation).arg(directory).status()?.success() {
        return Err("Lua extraction failed".into());
    }
    Ok(())
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let started = Instant::now();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let root = root.canonicalize()?;
    let mut args = env::args_os().skip(1);
    let installation = PathBuf::from(args.next().ok_or("missing installation directory")?);
    let catalog = PathBuf::from(args.next().ok_or("missing Lua catalog")?);
    let mut scripts_path = root.join("target/lua-scripts");
    let mut output = oldframe_tools::logging::native_path("target/lua-api-evidence.json");
    let mut compare = None;
    let mut modern_contracts = None;
    while let Some(flag) = args.next() {
        let value = PathBuf::from(args.next().ok_or("missing option value")?);
        match flag.to_str() {
            Some("--scripts") => scripts_path = value,
            Some("--output") => output = value,
            Some("--compare") => compare = Some(value),
            Some("--modern-contracts") => modern_contracts = Some(value),
            _ => return Err(format!("unknown option: {}", flag.to_string_lossy()).into()),
        }
    }
    ensure_scripts(&root, &installation, &scripts_path)?;
    let mut scripts = Vec::new();
    collect_scripts(&scripts_path, &scripts_path, &mut scripts)?;
    if scripts.is_empty() { return Err("no readable Lua script files found under --scripts".into()); }
    let mut report = lua_api_evidence::report(&fs::read(installation.join("Warframe.exe"))?, &fs::read(catalog)?, &scripts)?;
    if let Some(path) = modern_contracts {
        let modern = lua_api_evidence::modern_contract_evidence(&report, &fs::read(path)?)?;
        println!("Modern API name overlaps: {}", modern["matched_names"]);
        report["modern_api_evidence"] = modern;
    }
    if let Some(reference) = compare {
        compare_report(&reference, &report)?;
        println!("Rust/reference Lua API evidence: MATCH");
    }
    write_report(&output, &report)?;
    for key in ["status", "catalog", "types", "file_offsets", "script_calls", "modern_api_evidence"] {
        report.as_object_mut().unwrap().remove(key);
    }
    println!("{}", serde_json::to_string_pretty(&report)?);
    println!("Elapsed: {:.3}s", started.elapsed().as_secs_f64());
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        oldframe_tools::logging::error(error);
        std::process::exit(1);
    }
}

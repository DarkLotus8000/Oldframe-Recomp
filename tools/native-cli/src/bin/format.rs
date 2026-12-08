use oldframe_tools::formatting::{formatted,is_formatted};
use std::{collections::BTreeSet, env, fs, path::{Path, PathBuf}, process::Command};

fn repository_paths(root: &Path) -> Result<BTreeSet<PathBuf>, Box<dyn std::error::Error>> {
    let output = Command::new("git").args(["ls-files", "--cached", "--others", "--exclude-standard", "-z"])
        .current_dir(root).output()?;
    if !output.status.success() {
        return Err("git ls-files failed".into());
    }
    let mut paths = BTreeSet::new();
    for raw in output.stdout.split(|byte| *byte == 0).filter(|raw| !raw.is_empty()) {
        let relative = PathBuf::from(String::from_utf8(raw.to_vec())?);
        if relative.starts_with("tools/unicorn") {
            continue;
        }
        let path = root.join(&relative);
        let suffix = path.extension().and_then(|value| value.to_str()).unwrap_or("").to_ascii_lowercase();
        if path.is_file() && (["cmd", "md", "rs", "toml", "txt"].contains(&suffix.as_str())
            || path.file_name().and_then(|value| value.to_str()) == Some(".gitignore"))
        {
            paths.insert(relative);
        }
    }
    for relative in ["src/lifted.rs", "src/startup_lifted.rs"] {
        if root.join(relative).is_file() {
            paths.insert(relative.into());
        }
    }
    let generated = root.join("src/startup_lifted");
    if generated.is_dir() {
        for entry in fs::read_dir(generated)? {
            let path = entry?.path();
            if path.extension().and_then(|value| value.to_str()) == Some("rs") {
                paths.insert(path.strip_prefix(root)?.to_path_buf());
            }
        }
    }
    Ok(paths)
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let arguments: Vec<_> = env::args().skip(1).collect();
    if let Some(argument) = arguments.iter().find(|argument| argument.as_str() != "--fix") {
        return Err(format!("unknown argument {argument}").into());
    }
    let fix = arguments.iter().any(|argument| argument == "--fix");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().and_then(Path::parent)
        .ok_or("native tool manifest is outside the repository")?;
    let mut failures = Vec::new();
    for relative in repository_paths(root)? {
        let path = root.join(&relative);
        let original = fs::read_to_string(&path)?;
        if !is_formatted(&path,&original) {
            failures.push(relative);
            if fix {
                fs::write(&path,formatted(&path,&original))?;
            }
        }
    }
    if !fix && !failures.is_empty() {
        return Err(format!("formatting violations: {}", failures.iter()
            .map(|path| oldframe_tools::logging::path_text(&path).to_string()).collect::<Vec<_>>().join(", ")).into());
    }
    if fix {
        println!("formatted {} files", failures.len());
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        oldframe_tools::logging::error(error);
        std::process::exit(1);
    }
}

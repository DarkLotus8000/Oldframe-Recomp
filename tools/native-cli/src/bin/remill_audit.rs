use oldframe_tools::{remill_audit, write_compact_report};
use serde_json::Value;
use std::{env,fs,path::{Path,PathBuf},time::Instant};

fn run() -> Result<(),Box<dyn std::error::Error>> {
    let started = Instant::now();
    let mut args = env::args_os().skip(1);
    let installation = PathBuf::from(args.next().ok_or("missing installation directory")?);
    let mut manifest = oldframe_tools::logging::native_path("target/remill-frontier/manifest.json");
    let mut output = oldframe_tools::logging::native_path("target/remill-audit.json");
    let mut opt = None;
    let mut compare = None;
    let mut limit = 0;
    let mut workers = std::thread::available_parallelism().map_or(1,usize::from).min(12);
    while let Some(flag) = args.next() {
        let value = args.next().ok_or("missing option value")?;
        match flag.to_str() {
            Some("--manifest") => manifest = value.into(),
            Some("--output") => output = value.into(),
            Some("--opt") => opt = Some(PathBuf::from(value)),
            Some("--compare") => compare = Some(PathBuf::from(value)),
            Some("--limit") => limit = value.to_str().ok_or("invalid limit")?.parse()?,
            Some("--workers") => workers = value.to_str().ok_or("invalid worker count")?.parse()?,
            _ => return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    let opt = opt.or_else(remill_audit::find_opt);
    if opt.as_ref().is_some_and(|path| !path.is_file()) { return Err("LLVM opt executable not found".into()); }
    let image = fs::read(installation.join("Warframe.exe"))?;
    let input: Value = serde_json::from_slice(&fs::read(&manifest)?)?;
    let mut previous: Value = fs::read(&output).ok().and_then(|bytes| serde_json::from_slice(&bytes).ok()).unwrap_or_default();
    let cached=match previous.as_object_mut().and_then(|report|report.remove("inspections")){
        Some(Value::Object(rows))=>rows,
        _=>Default::default(),
    };
    drop(previous);
    let report = remill_audit::audit(&image,&input,manifest.parent().unwrap_or(Path::new(".")),
        opt.as_deref(),cached,limit,workers)?;
    if let Some(reference) = compare {
        let reference: Value = serde_json::from_slice(&fs::read(reference)?)?;
        let expected = remill_audit::comparable(reference)?;
        let actual = remill_audit::comparable(report.clone())?;
        if expected != actual {
            eprintln!("reference summary: {}\nRust summary: {}",expected["summary"],actual["summary"]);
            if let (Some(a),Some(b)) = (expected["entries"].as_array(),actual["entries"].as_array()) {
                if let Some(i) = a.iter().zip(b).position(|(a,b)| a != b) {
                    eprintln!("first differing entry {i}: reference {}, Rust {}",a[i],b[i]);
                }
            }
            return Err("Remill audit report mismatch".into());
        }
        println!("Rust/reference Remill audit: MATCH");
    }
    write_compact_report(&output,&report)?;
    println!("{}",serde_json::to_string_pretty(&report["summary"])?);
    println!("Elapsed: {:.3}s",started.elapsed().as_secs_f64());
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

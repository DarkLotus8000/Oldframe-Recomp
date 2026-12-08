use oldframe_tools::{remill_compile, write_compact_report};
use serde_json::Value;
use std::{env,fs,path::{Path,PathBuf},time::Instant};

fn run() -> Result<(),Box<dyn std::error::Error>> {
    let started = Instant::now();
    let mut args = env::args_os().skip(1);
    let mut manifest = Path::new("target").join("remill-frontier").join("manifest.json");
    let mut audit = Path::new("target").join("remill-audit.json");
    let mut output = Path::new("target").join("remill-objects");
    let mut llc = None;
    let mut nm = None;
    let mut compare = None;
    let mut limit = 64;
    let mut workers = std::thread::available_parallelism().map_or(1,usize::from);
    while let Some(flag) = args.next() {
        let value = args.next().ok_or("missing option value")?;
        match flag.to_str() {
            Some("--manifest") => manifest = value.into(),
            Some("--audit") => audit = value.into(),
            Some("--output") => output = value.into(),
            Some("--llc") => llc = Some(PathBuf::from(value)),
            Some("--nm") => nm = Some(PathBuf::from(value)),
            Some("--compare") => compare = Some(PathBuf::from(value)),
            Some("--limit") => limit = value.to_str().ok_or("invalid limit")?.parse()?,
            Some("--workers") => workers = value.to_str().ok_or("invalid workers")?.parse()?,
            _ => return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    let input: Value = serde_json::from_slice(&fs::read(&manifest)?)?;
    let audit: Value = serde_json::from_slice(&fs::read(audit)?)?;
    let opt = audit["summary"]["llvm_opt"].as_str().map(Path::new);
    let llc = llc.or_else(|| remill_compile::find_tool("llc",opt)).filter(|p| p.is_file()).ok_or("LLVM llc not found")?;
    let nm = nm.or_else(|| remill_compile::find_tool("llvm-nm",opt)).filter(|p| p.is_file()).ok_or("llvm-nm not found")?;
    let _writer=oldframe_tools::lock_output(&output)?;
    let path = output.join("manifest.json");
    let mut previous: Value = fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let cached=match previous.as_object_mut().and_then(|report|report.remove("objects")){
        Some(Value::Object(rows))=>rows,
        _=>Default::default(),
    };
    drop(previous);
    let report = remill_compile::compile(&input,&audit,manifest.parent().unwrap_or(Path::new(".")),
        &output,&llc,&nm,cached,limit,workers)?;
    if let Some(reference) = compare {
        let expected: Value = serde_json::from_slice(&fs::read(reference)?)?;
        let count = report["entries"].as_array().unwrap().len();
        let expected = remill_compile::comparable(expected,count)?;
        let actual = remill_compile::comparable(report.clone(),count)?;
        if expected != actual {
            if let Some(i) = expected["entries"].as_array().unwrap().iter().zip(actual["entries"].as_array().unwrap()).position(|(a,b)| a != b) {
                eprintln!("First differing object {i}: reference {}, Rust {}",expected["entries"][i],actual["entries"][i]);
            }
            eprintln!("reference summary: {}\nRust summary: {}",expected["summary"],actual["summary"]);
            return Err("Remill object report mismatch".into());
        }
        println!("Rust/reference Remill compile: MATCH");
    }
    write_compact_report(&path,&report)?;
    if env::var("OLDFRAME_COMPACT_LOG").ok().as_deref()==Some("1"){
        let mut summary=report["summary"].clone();
        if let Some(fields)=summary.as_object_mut(){
            fields.remove("top_repeated_definitions");
            fields.remove("top_undefined_symbols");
        }
        println!("{}",serde_json::to_string(&summary)?);
        println!("Full LLVM object report: {}",oldframe_tools::logging::path_text(&path));
    }else{
        println!("{}",serde_json::to_string_pretty(&report["summary"])?);
    }
    println!("Elapsed: {:.3}s",started.elapsed().as_secs_f64());
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

use oldframe_tools::{compare_report, winapi_abi, write_report};
use serde_json::Value;
use std::{env, fs, path::PathBuf, time::Instant};

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let started = Instant::now();
    let mut args = env::args_os().skip(1);
    let mut input = PathBuf::from("target/bulk-translation-report.json");
    let mut output = PathBuf::from("target/winapi-abi-rust.json");
    let mut dirs = Vec::new();
    let mut extra = Vec::new();
    let mut compare = None;
    while let Some(flag) = args.next() {
        let value = PathBuf::from(args.next().ok_or("missing option value")?);
        match flag.to_str() {
            Some("--report") => input = value,
            Some("--output") => output = value,
            Some("--lib-dir") => dirs.push(value),
            Some("--library") => extra.push(value),
            Some("--compare") => compare = Some(value),
            _ => return Err(format!("unknown option: {}", flag.to_string_lossy()).into()),
        }
    }
    if dirs.is_empty() { dirs = winapi_abi::sdk_lib_dirs(); }
    let libraries = winapi_abi::sdk_libraries(&dirs, &extra)?;
    if libraries.is_empty() { return Err("no x86 SDK import libraries found; supply --lib-dir or --library".into()); }
    let input: Value = serde_json::from_slice(&fs::read(input)?)?;
    let mut report = winapi_abi::report(&input, &libraries)?;
    if let Some(reference) = compare {
        if let Err(error) = compare_report(&reference, &report) {
            let expected: Value = serde_json::from_slice(&fs::read(&reference)?)?;
            let a = expected["imports_detail"].as_array().ok_or("missing reference imports")?;
            let b = report["imports_detail"].as_array().ok_or("missing Rust imports")?;
            if let Some(i) = a.iter().zip(b).position(|(a,b)| a != b) {
                let left = a[i].as_object().unwrap();
                let right = b[i].as_object().unwrap();
                let keys: std::collections::BTreeSet<_> = left.keys().chain(right.keys()).collect();
                eprintln!("First differing import {i}: {} {}", a[i]["dll"], a[i]["name"]);
                for key in keys {
                    if left.get(key) != right.get(key) {
                        eprintln!("{key}: reference {}, Rust {}", a[i][key], b[i][key]);
                    }
                }
            }
            write_report(&output, &report)?;
            return Err(error);
        }
        println!("Rust/reference WinAPI ABI: MATCH");
    }
    write_report(&output, &report)?;
    report.as_object_mut().unwrap().remove("imports_detail");
    println!("{}", serde_json::to_string_pretty(&report)?);
    println!("Elapsed: {:.3}s", started.elapsed().as_secs_f64());
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

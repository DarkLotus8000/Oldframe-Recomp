use oldframe_tools::winmd_export;
use serde_json::{json, Value};
use std::{env, fs, path::PathBuf, time::Instant};

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let started = Instant::now();
    let mut args = env::args_os().skip(1);
    let input = PathBuf::from(args.next().ok_or("missing WinMD input")?);
    let output = PathBuf::from(args.next().ok_or("missing JSON output")?);
    let compare = match args.next() {
        None => None,
        Some(flag) if flag == "--compare" => Some(PathBuf::from(args.next().ok_or("missing reference path")?)),
        _ => return Err("expected --compare PATH".into()),
    };
    if args.next().is_some() {
        return Err("unexpected extra argument".into());
    }
    let result = winmd_export::export(&fs::read(input)?)?;
    let methods = result["methods"].as_array().ok_or("missing methods")?;
    if let Some(reference) = compare {
        let reference: Value = serde_json::from_slice(&fs::read(reference)?)?;
        if reference != result {
            let expected = reference["methods"].as_array().ok_or("missing reference methods")?;
            if let Some(i) = expected.iter().zip(methods).position(|(a, b)| a != b) {
                return Err(format!("WinMD mismatch at method {i}: reference {}, Rust {}", expected[i], methods[i]).into());
            }
            return Err(format!("WinMD report mismatch: reference {} methods, Rust {}", expected.len(), methods.len()).into());
        }
        println!("Rust/reference WinMD export: MATCH");
    }
    let mut rendered = serde_json::to_vec(&result)?;
    rendered.push(b'\n');
    if let Some(parent) = output.parent().filter(|path| !path.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    fs::write(output, rendered)?;
    println!("{}", json!({"methods": methods.len()}));
    println!("Elapsed: {:.3}s", started.elapsed().as_secs_f64());
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

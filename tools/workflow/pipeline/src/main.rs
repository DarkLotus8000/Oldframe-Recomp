use oldframe_pipeline::{run, Stage, State};
use std::{env, ffi::OsString, fs, io::{BufRead, BufReader, Write}, path::{Path, PathBuf},
    process::{Command, Stdio}, time::Instant};

#[path = "../../../../src/logging.rs"]
mod logging;

struct Task {
    program: OsString,
    args: Vec<OsString>,
    environment: Vec<(OsString, OsString)>,
}

fn task(name: &'static str, dependencies: &[&'static str], program: impl Into<OsString>, args: Vec<OsString>) -> Stage<Task> {
    Stage { name, dependencies: dependencies.to_vec(), task: Task { program: program.into(), args, environment: Vec::new() } }
}

fn args(values: &[&str]) -> Vec<OsString> { values.iter().map(OsString::from).collect() }

fn tool(name: &'static str, dependencies: &[&'static str], binary: &str, args: Vec<OsString>) -> Stage<Task> {
    task(name, dependencies, format!("target/native-cli/release/oldframe-{binary}.exe"), args)
}

fn plan(game: &Path, reuse: bool) -> Vec<Stage<Task>> {
    let mut build = args(&["build", "--release", "--offline", "--locked", "--manifest-path", "tools/native-cli/Cargo.toml",
        "--target-dir", "target/native-cli"]);
    for name in ["format", "startup-verification", "startup-generate", "log", "bulk-translation",
        "index-coverage", "remill-frontier", "translation-ir", "remill-audit", "remill-compile",
        "remill-link-dependencies", "remill-integration-evidence", "ir-probe", "remill-bridge-probe", "discovery-frontier"] {
        build.extend(args(&["--bin", &format!("oldframe-{name}")]));
    }
    let game_args = || vec![game.as_os_str().to_owned()];
    let mut validation = task("validation", &["build"], "cmd.exe", args(&["/D", "/C", "tools\\verify-all.cmd"]));
    validation.task.environment = vec![
        ("OLDFRAME_PIPELINE_GAME_ROOT".into(), game.as_os_str().to_owned()),
        ("OLDFRAME_PIPELINE_PREBUILT".into(), "1".into()),
        ("OLDFRAME_PIPELINE_REUSE".into(), if reuse { "1" } else { "0" }.into()),
    ];
    let mut coverage = game_args();
    coverage.extend(args(&["--output", "target/index-coverage.json"]));
    let mut frontier = game_args();
    frontier.push("--limit".into());
    frontier.push(env::var_os("REMILL_LIMIT").unwrap_or_else(|| "0".into()));
    let compile = vec!["--limit".into(), env::var_os("REMILL_COMPILE_LIMIT").unwrap_or_else(|| "0".into())];
    let mut ir_probe = game_args();
    ir_probe.extend(args(&["--group", "all"]));
    if reuse { ir_probe.push("--reuse-evidence".into()); }
    vec![
        task("build", &[], "cargo", build),
        validation,
        tool("semantic", &["validation"], "bulk-translation", game_args()),
        tool("coverage", &["validation"], "index-coverage", coverage),
        tool("remill", &["semantic"], "remill-frontier", frontier),
        tool("ir", &["remill"], "translation-ir", game_args()),
        tool("audit", &["remill"], "remill-audit", game_args()),
        tool("objects", &["audit"], "remill-compile", compile),
        tool("link", &["objects"], "remill-link-dependencies", vec![]),
        tool("integration", &["link", "ir"], "remill-integration-evidence", vec![]),
        tool("ir-probe", &["ir"], "ir-probe", ir_probe),
        tool("bridge", &["objects", "ir"], "remill-bridge-probe", game_args()),
        tool("production", &["coverage", "integration", "ir-probe", "bridge"], "discovery-frontier",
            args(&["target/startup-discovery.json", "target/ida-analysis.json", "--agent-limit", "12",
                "--probe-production", "target/debug/oldframe-game.exe"])),
    ]
}

fn execute(stage: &Stage<Task>, directory: &Path) -> Result<(), String> {
    let path = directory.join(format!("{}.log", stage.name));
    let file = fs::File::create(&path).map_err(|error| error.to_string())?;
    let stderr = file.try_clone().map_err(|error| error.to_string())?;
    let mut command = Command::new(&stage.task.program);
    command.args(&stage.task.args).envs(stage.task.environment.iter().map(|(key, value)| (key, value)))
        .env("OLDFRAME_COMPACT_LOG", "1").stdin(Stdio::null()).stdout(file).stderr(stderr);
    let status = command.status().map_err(|error| format!("{}: {error}", stage.task.program.to_string_lossy()))?;
    if status.success() { Ok(()) } else { Err(format!("{} exited with {status}", stage.name)) }
}

fn replay(path: &Path, compact: bool) -> std::io::Result<()> {
    for line in BufReader::new(fs::File::open(path)?).split(b'\n') {
        let bytes = line?;
        let line = String::from_utf8_lossy(&bytes);
        let line = line.trim_end_matches('\r');
        if compact && line.starts_with("LLVM objects: ") { continue; }
        if let Some(message) = line.strip_prefix("ERROR: ") { logging::error(message); }
        else if let Some(message) = line.strip_prefix("WARNING: ") { logging::warning(message); }
        else if let Some(message) = line.strip_prefix("PASS: ") { logging::pass(message); }
        else { println!("{line}"); }
    }
    Ok(())
}

fn main_result() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = env::args_os().skip(1);
    let mut game = PathBuf::from(r"D:\Warframe 2012");
    let mut explicit_game = false;
    let mut jobs = 2;
    let mut reuse = true;
    let mut show_plan = false;
    while let Some(arg) = input.next() {
        match arg.to_str() {
            Some("--jobs") => jobs = input.next().ok_or("missing job count")?.to_str().ok_or("invalid job count")?.parse()?,
            Some("--fresh") => reuse = false,
            Some("--plan") => show_plan = true,
            Some(value) if !value.starts_with("--") && !explicit_game => { game = arg.into(); explicit_game = true; }
            _ => return Err(format!("unknown option: {}", arg.to_string_lossy()).into()),
        }
    }
    if !(1..=4).contains(&jobs) { return Err("--jobs must be 1..4 (individual tools also use workers)".into()); }
    let stages = plan(&game, reuse);
    if show_plan {
        for stage in &stages { println!("{}: {}", stage.name, stage.dependencies.join(", ")); }
        return Ok(());
    }
    if !cfg!(windows) { return Err("the current recompilation pipeline requires Windows".into()); }
    for path in [Path::new("tools/native-cli/Cargo.toml"), Path::new("target/ida-analysis.json"),
        Path::new("target/winapi-bindings.json"), &game.join("Warframe.exe")] {
        if !path.is_file() { return Err(format!("missing {}; run the initial automation first", path.display()).into()); }
    }
    let directory = Path::new("target/pipeline");
    fs::create_dir_all(directory)?;
    let lock = fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(directory.join(".writer.lock"))?;
    lock.try_lock().map_err(|error| format!("pipeline already running: {error}"))?;
    let started = Instant::now();
    let rows = run(&stages, jobs, |stage| execute(stage, directory), |stage, row| {
        let log = directory.join(format!("{}.log", stage.name));
        println!("--- {}: {} ({:.3}s) ---", stage.name, row.state.label(), row.elapsed.as_secs_f64());
        if let Err(error) = replay(&log, row.state == State::Passed) { logging::warning(error); }
        if let Some(error) = &row.error { logging::error(error); }
        println!("Stage log: {}", log.display());
    })?;
    let mut report = fs::File::create(directory.join("timings.tsv"))?;
    writeln!(report, "stage\tstatus\twall_seconds")?;
    for (stage, row) in stages.iter().zip(&rows) {
        writeln!(report, "{}\t{}\t{:.6}", stage.name, row.state.label(), row.elapsed.as_secs_f64())?;
    }
    writeln!(report, "total\t{}\t{:.6}", if rows.iter().all(|row| row.state == State::Passed) { "passed" } else { "failed" }, started.elapsed().as_secs_f64())?;
    report.flush()?;
    println!("Pipeline timings: target/pipeline/timings.tsv");
    if rows.iter().any(|row| row.state != State::Passed) { return Err("pipeline failed; downstream stages were blocked".into()); }
    logging::pass("scheduled verification and production blocker discovery");
    Ok(())
}

fn main() {
    if let Err(error) = main_result() { logging::error(error); std::process::exit(1); }
}

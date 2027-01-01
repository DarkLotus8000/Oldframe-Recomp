use oldframe_pipeline::{run_budgeted_adaptive, Stage, State};
#[cfg(test)]
use oldframe_pipeline::{run,run_budgeted};
use std::{env, ffi::OsString, fs, io::{BufRead, BufReader, BufWriter, Write}, path::{Path, PathBuf},
    process::{Command, Stdio}, time::{Duration,Instant,SystemTime,UNIX_EPOCH}};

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

use logging::native_path;

// Observe system memory rather than guessing from allocated worker slots.
// This does not impose a RAM limit or change the pipeline's concurrency.
#[derive(Clone, Copy)]
struct MemorySample {
    total: u64,
    available: u64,
    commit_available: u64,
}

#[cfg(windows)]
fn system_memory() -> Option<MemorySample> {
    #[repr(C)]
    struct Status {
        length: u32,
        load: u32,
        total_phys: u64,
        avail_phys: u64,
        total_page_file: u64,
        avail_page_file: u64,
        total_virtual: u64,
        avail_virtual: u64,
        avail_extended_virtual: u64,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GlobalMemoryStatusEx(status: *mut Status) -> i32;
    }
    let mut status: Status = unsafe { std::mem::zeroed() };
    status.length = std::mem::size_of::<Status>() as u32;
    (unsafe { GlobalMemoryStatusEx(&mut status) } != 0).then_some(MemorySample {
        total: status.total_phys,
        available: status.avail_phys,
        commit_available: status.avail_page_file,
    })
}

#[cfg(not(windows))]
fn system_memory() -> Option<MemorySample> { None }

struct MemoryPeak {
    total: u64,
    initial_available: u64,
    min_available: u64,
    min_commit_available: u64,
}

impl MemoryPeak {
    fn new(sample: MemorySample) -> Self {
        Self { total: sample.total, initial_available: sample.available,
            min_available: sample.available, min_commit_available: sample.commit_available }
    }

    fn observe(&mut self, sample: MemorySample) {
        self.min_available = self.min_available.min(sample.available);
        self.min_commit_available = self.min_commit_available.min(sample.commit_available);
    }

    fn summary(&self) -> String {
        let gib = |bytes: u64| bytes as f64 / 1073741824.0;
        format!("System RAM: {:.2}/{:.2} GiB initially used; {:.2} GiB peak used; {:.2} GiB minimum available; {:.2} GiB minimum available commit",
            gib(self.total.saturating_sub(self.initial_available)), gib(self.total),
            gib(self.total.saturating_sub(self.min_available)), gib(self.min_available),
            gib(self.min_commit_available))
    }
}

struct MemoryMonitor {
    stop: std::sync::mpsc::Sender<()>,
    worker: Option<std::thread::JoinHandle<MemoryPeak>>,
}

impl MemoryMonitor {
    fn start() -> Option<Self> {
        let mut peak = MemoryPeak::new(system_memory()?);
        let (stop, receiver) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            loop {
                match receiver.recv_timeout(Duration::from_millis(250)) {
                    Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        if let Some(sample) = system_memory() { peak.observe(sample); }
                    }
                }
            }
            if let Some(sample) = system_memory() { peak.observe(sample); }
            peak
        });
        Some(Self { stop, worker: Some(worker) })
    }

    fn finish(mut self) -> Option<MemoryPeak> {
        let _ = self.stop.send(());
        self.worker.take()?.join().ok()
    }
}

impl Drop for MemoryMonitor {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(worker) = self.worker.take() { let _ = worker.join(); }
    }
}

fn args(values: &[&str]) -> Vec<OsString> {
    values.iter().map(|&value|if value.starts_with("target/")||value.starts_with("tools/"){
        native_path(value).into_os_string()
    }else{OsString::from(value)}).collect()
}

fn tool(name: &'static str, dependencies: &[&'static str], binary: &str, args: Vec<OsString>) -> Stage<Task> {
    task(name, dependencies, native_path("target/native-cli/release").join(format!("oldframe-{binary}.exe")).into_os_string(), args)
}

fn plan(game: &Path, reuse: bool, _jobs: usize) -> Vec<Stage<Task>> {
    let mut build = args(&["build", "--release", "--offline", "--locked", "--manifest-path", "tools/native-cli/Cargo.toml",
        "--target-dir", "target/native-cli"]);
    for name in ["format", "startup-verification", "startup-generate", "startup-index", "log", "bulk-translation",
        "index-coverage", "remill-frontier", "translation-ir", "remill-audit", "remill-compile",
        "remill-link-dependencies", "remill-integration-evidence", "ir-probe", "remill-bridge-probe", "discovery-frontier"] {
        build.extend(args(&["--bin", &format!("oldframe-{name}")]));
    }
    let game_args = || vec![game.as_os_str().to_owned()];
    let mut runtime_build=task("runtime-build",&["test-build"],"cmd.exe",args(&["/D","/C","tools\\verify-all.cmd"]));
    runtime_build.task.environment=vec![
        ("OLDFRAME_PIPELINE_GAME_ROOT".into(), game.as_os_str().to_owned()),
        ("OLDFRAME_PIPELINE_PREBUILT".into(), "1".into()),
        ("OLDFRAME_PIPELINE_PREFLIGHT".into(), "1".into()),
        ("OLDFRAME_PIPELINE_TOOL_TESTS".into(), "1".into()),
        ("OLDFRAME_PIPELINE_REUSE".into(), if reuse { "1" } else { "0" }.into()),
    ];
    // Optimized translated checkpoints execute substantially more efficiently
    // than the debug fixture binary. Honor an explicit profile override.
    runtime_build.task.environment.push(("OLDFRAME_VERIFY_PROFILE".into(),
        verification_profile(reuse,env::var_os("OLDFRAME_VERIFY_PROFILE")).into()));
    let mut validation=task("validation",&["runtime-build"],"cmd.exe",args(&["/D","/C","tools\\verify-all.cmd"]));
    validation.task.environment=runtime_build.task.environment.clone();
    runtime_build.task.environment.push(("OLDFRAME_PIPELINE_PHASE".into(),"build".into()));
    validation.task.environment.push(("OLDFRAME_PIPELINE_PHASE".into(),"checkpoints".into()));
    let mut test_build=task("test-build",&["preflight"],"cmd.exe",args(&["/D","/C","tools\\verify-tooling.cmd"]));
    test_build.task.environment.push(("OLDFRAME_PIPELINE_COMPILE_TESTS".into(),"1".into()));
    let mut tooling_tests=task("tooling-tests",&["test-build"],"cmd.exe",args(&["/D","/C","tools\\verify-tooling.cmd"]));
    tooling_tests.task.environment.push(("OLDFRAME_PIPELINE_PREBUILT".into(),"1".into()));
    let mut coverage = game_args();
    coverage.extend(args(&["--output", "target/index-coverage.json"]));
    let mut frontier = game_args();
    frontier.push("--limit".into());
    frontier.push(env::var_os("REMILL_LIMIT").unwrap_or_else(|| "0".into()));
    let mut audit=game_args();
    if reuse{audit.push("--reuse-report".into());}
    let mut compile = vec!["--limit".into(), env::var_os("REMILL_COMPILE_LIMIT").unwrap_or_else(|| "0".into())];
    if reuse{compile.push("--reuse-report".into());}
    let mut ir_args=game_args();
    if reuse{ir_args.push("--reuse-generation".into());}
    let mut ir_probe = game_args();
    ir_probe.extend(args(&["--group", "all"]));
    if reuse { ir_probe.push("--reuse-evidence".into()); }
    let mut bridge = game_args();
    bridge.push("--x64-experimental".into());
    let mut production=args(&["target/startup-discovery.json", "target/ida-analysis.json", "--agent-limit", "12", "--agent-text",
        "--probe-production", "target/debug/oldframe-game.exe"]);
    if reuse{production.push("--reuse-report".into());}
    let stages=vec![
        task("build", &[], "cargo", build),
        test_build,
        tool("preflight", &["build"], "format", vec![]),
        runtime_build,
        validation,
        tooling_tests,
        // Cargo test compilation cannot resize its worker pool once started.
        // Complete it with the full budget before independent analysis fans out.
        tool("semantic", &["test-build"], "bulk-translation", game_args()),
        tool("coverage", &["test-build"], "index-coverage", coverage),
        tool("remill", &["semantic"], "remill-frontier", frontier),
        tool("ir", &["remill"], "translation-ir", ir_args),
        tool("audit", &["remill"], "remill-audit", audit),
        tool("objects", &["audit"], "remill-compile", compile),
        tool("link", &["objects"], "remill-link-dependencies", vec![]),
        tool("integration", &["link", "ir"], "remill-integration-evidence", vec![]),
        tool("ir-probe", &["ir"], "ir-probe", ir_probe),
        tool("bridge", &["objects", "ir"], "remill-bridge-probe", bridge),
        tool("production", &["validation", "tooling-tests", "coverage", "integration", "ir-probe", "bridge"], "discovery-frontier",
            production),
    ];
    stages
}

// Fresh reference execution is much more expensive than a warm comparison.
// Finish independent analysis first so the verifier can use the entire pool.
fn defer_validation(stages:&mut [Stage<Task>]){
    let validation=stages.iter_mut().find(|stage|stage.name=="validation").unwrap();
    for dependency in ["tooling-tests","coverage","integration","ir-probe","bridge"]{
        if !validation.dependencies.contains(&dependency){validation.dependencies.push(dependency);}
    }
}

// Scheduling hint only. A costly runtime build must not compete with large
// semantic/IR inventories for RAM or start with a permanently undersized pool.
fn prioritize_runtime_build(stages: &mut [Stage<Task>]) {
    for stage in stages {
        if matches!(stage.name, "semantic"|"coverage"|"tooling-tests") {
            stage.dependencies.push("runtime-build");
        }
    }
}

// Rotating disks can become dramatically slower when separate stages scan
// the same artifact tree while other large inventories are resident.
fn serialize_cold_artifact_scans(stages: &mut [Stage<Task>]) {
    for stage in stages {
        // One small-file scanner is preferable to competing seeks on a HDD.
        // Honor an explicit override and retain the CPU worker budget.
        if env::var_os("OLDFRAME_ARTIFACT_IO_WORKERS").is_none(){
            stage.task.environment.push(("OLDFRAME_ARTIFACT_IO_WORKERS".into(),"1".into()));
        }
        let dependencies: &[&str] = match stage.name {
            "semantic" => &["runtime-build"],
            "coverage" => &["semantic"],
            "remill" => &["coverage"],
            "ir" => &["objects","link"],
            "bridge" => &["ir-probe"],
            "integration" => &["bridge","ir-probe"],
            "tooling-tests" => &["ir","ir-probe","integration"],
            "validation" => &["ir","integration","tooling-tests"],
            _ => &[],
        };
        for &dependency in dependencies {
            if !stage.dependencies.contains(&dependency) { stage.dependencies.push(dependency); }
        }
    }
}

fn slow_artifact_history(history: &str, jobs: usize, reuse: bool, capacity: usize) -> bool {
    // Use observed wall times rather than worker-slot estimates. Only the
    // latest comparable completed slow scan is relevant for a cold rebuild.
    let mut run = None;
    let mut slow = false;
    let mut cold = false;
    let mut scanned = false;
    let mut latest = false;
    for line in history.lines().skip(1) {
        let mut fields=line.split('\t');
        let (Some(id),Some(j),Some(r),Some(stage),Some(status),Some(seconds),Some(_start),Some(_workers),Some(budget))=
            (fields.next(),fields.next(),fields.next(),fields.next(),fields.next(),fields.next(),fields.next(),fields.next(),fields.next())
            else{continue;};
        if j.parse::<usize>().ok()!=Some(jobs)||r.parse::<bool>().ok()!=Some(reuse)||
            budget.parse::<usize>().ok()!=Some(capacity){continue;}
        if run!=Some(id){run=Some(id);slow=false;cold=false;scanned=false;}
        // A later production failure must not discard successful disk-scan measurements.
        if stage=="total"{
            if cold&&scanned&&matches!(status,"passed"|"failed"){latest=slow;}
            continue;
        }
        if status!="passed"{continue;}
        let Ok(seconds)=seconds.parse::<f64>()else{continue;};
        if !seconds.is_finite()||seconds<0.0{continue;}
        if stage=="build"&&seconds>=2.0{cold=true;}
        if matches!(stage,"remill"|"objects"|"ir"|"audit"|"integration"){
            scanned=true;
            slow|=seconds>=15.0;
        }
    }
    latest
}

fn runtime_generation_inputs_changed() -> bool {
    let Ok(saved) = fs::metadata("target/startup-discovery.generation.json").and_then(|row| row.modified()) else { return true; };
    ["tools/native-cli/src/fallback_lower.rs", "tools/native-cli/src/semantic.rs",
        "tools/native-lower.rs", "tools/native-cli/src/startup_generate.rs",
        "tools/native-cli/src/startup_emit.rs", "tools/native-cli/src/startup_scan.rs",
        "tools/native-cli/src/startup_discovery.rs", "tools/native-cli/src/worklist.rs",
        "tools/native-cli/src/bin/startup_generate.rs", "tools/native-cli/src/generation_cache.rs",
        "tools/native-cli/src/startup_index.rs", "tools/native-cli/src/startup_policy.rs",
        "tools/fixture-imports.json", "target/ida-analysis.json"]
        .iter().any(|path| fs::metadata(path).and_then(|row| row.modified()).is_ok_and(|modified| modified > saved))
}

fn reference_available(directory:&Path)->bool{
    directory.join("reference-evidence.json").is_file()&&directory.join("reference-evidence.payload.json").is_file()
}

// Scheduling hint only. The verifier still checks the exact content identity
// and receipt; timestamps never authorize evidence reuse.
fn reference_sources_changed(directory:&Path)->bool{
    let Ok(saved)=fs::metadata(directory.join("reference-evidence.json")).and_then(|row|row.modified())else{return true;};
    ["tools/native-cli/build.rs","tools/native-cli/Cargo.toml","tools/native-cli/Cargo.lock",
        "tools/native-cli/src/startup_verify_run.rs","tools/native-cli/src/startup_reference.rs",
        "tools/native-cli/src/startup_constructor_evidence.rs","tools/native-cli/src/startup_trace.rs",
        "tools/native-cli/src/startup_checkpoints.rs","tools/native-cli/src/startup_verification.rs",
        "tools/native-cli/src/unicorn_probe.rs","tools/native-cli/src/pe.rs",
        "src/dirty_pages.rs","tools/fixture-imports.json",
        "tools/startup-checkpoints.json","tools/startup-specialized.json","tools/startup-fixture-inputs.json"]
        .iter().any(|path|fs::metadata(path).and_then(|row|row.modified()).is_ok_and(|modified|modified>saved))
}

fn verification_profile(reuse:bool,explicit:Option<std::ffi::OsString>)->std::ffi::OsString{
    explicit.unwrap_or_else(||if reuse{"release".into()}else{"debug".into()})
}

fn worker_limit(name:&str,capacity:usize)->usize{
    match name{
        "preflight"|"evidence"=>1,
        "coverage"=>capacity.min(2),
        // Link evidence hashes exactly three independent input files.
        "link"=>capacity.min(3),
        _=>capacity,
    }
}

fn configure_workers(command:&mut Command,name:&str,workers:usize){
    let value=workers.to_string();
    // The generation and metadata helpers also respect the same budget.
    command.env("OLDFRAME_WORKER_BUDGET",&value);
    match name{
        "build"|"test-build"|"tooling-tests"|"runtime-build"|"validation"=>{
            command.env("CARGO_BUILD_JOBS",&value).env("RUST_TEST_THREADS",&value);
            if name=="tooling-tests"{
                // Cargo's test harness already runs independent IR regression
                // groups concurrently. Avoid a full reference pool per test.
                command.env("OLDFRAME_IR_JOBS","1");
            }
            if name=="validation"{
                command.env("OLDFRAME_VERIFY_JOBS",&value)
                    .env("OLDFRAME_VERIFY_NATIVE_JOBS",workers.min(32).to_string());
            }
        }
        "semantic"|"remill"|"ir"|"audit"|"objects"|"integration"=>{
            command.args(["--workers",&value]);
        }
        "ir-probe"=>{command.env("OLDFRAME_IR_JOBS",workers.min(32).to_string());}
        "bridge"=>{command.env("OLDFRAME_BRIDGE_JOBS",workers.min(32).to_string());}
        _=>{}
    }
}

fn execute(stage: &Stage<Task>, directory: &Path,workers:usize) -> Result<(), String> {
    let path = directory.join(format!("{}.log", stage.name));
    let file = fs::File::create(&path).map_err(|error| error.to_string())?;
    let stderr = file.try_clone().map_err(|error| error.to_string())?;
    let mut command = Command::new(&stage.task.program);
    command.args(&stage.task.args).envs(stage.task.environment.iter().map(|(key, value)| (key, value)))
        .env("OLDFRAME_COMPACT_LOG", "1").env("CARGO_TERM_COLOR", "never")
        .stdin(Stdio::null()).stdout(file).stderr(stderr);
    configure_workers(&mut command,stage.name,workers);
    let mut child=command.spawn().map_err(|error|format!("{}: {error}",stage.task.program.to_string_lossy()))?;
    let status=if stage.name=="objects"{wait_with_progress(&mut child,&path)}else{child.wait()}
        .map_err(|error|error.to_string())?;
    if status.success() { Ok(()) } else { Err(format!("{} exited with {status}", stage.name)) }
}

// Wake immediately when the tool exits instead of adding a fixed polling delay.
// Retain partial lines so a concurrent writer cannot lose a progress message.
// Progress summaries share the test harness's semicolon delimiter. Do not
// alter diagnostic source snippets, paths, or structured JSON.
fn progress_text(line: &str) -> std::borrow::Cow<'_, str> {
    if line.starts_with("LLVM objects: ") || line.starts_with("Remill blocks: ") ||
        line.starts_with("Remill outside instructions: ") {
        if line.contains(" | ") {
            return std::borrow::Cow::Owned(line.replace(" | ", "; ").replace(", unavailable ", "; unavailable ")
                .replace(", reused ", "; reused ").replace(", failed ", "; failed "));
        }
    }
    std::borrow::Cow::Borrowed(line)
}

fn wait_with_progress(child:&mut std::process::Child,path:&Path)->std::io::Result<std::process::ExitStatus>{
    let Ok(file)=fs::File::open(path)else{return child.wait();};
    let mut reader=BufReader::new(file);
    let mut pending=Vec::new();
    let mut last=String::new();
    let (send,receive)=std::sync::mpsc::channel();
    std::thread::scope(|scope|{
        scope.spawn(move||{let _=send.send(child.wait());});
        loop{
            // Keep complete progress in the stage log; sample the console less often.
            match receive.recv_timeout(std::time::Duration::from_secs(8)){
                Ok(status)=>return status,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected)=>return Err(std::io::Error::other("process waiter disconnected")),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)=>{}
            }
            let mut latest=None;
            loop{
                match reader.read_until(b'\n',&mut pending){
                    Ok(0)=>break,
                    Ok(_) if pending.last()==Some(&b'\n')=>{
                        let line=String::from_utf8_lossy(&pending);
                        if line.starts_with("LLVM objects: ")&&!line.starts_with("LLVM objects: reused complete"){
                            latest=Some(line.trim_end().to_owned());
                        }
                        pending.clear();
                    }
                    Ok(_)=>break,
                    Err(error)=>{
                        logging::warning(format!("progress log unavailable: {error}"));
                        return receive.recv().map_err(|_|std::io::Error::other("process waiter disconnected"))?;
                    }
                }
            }
            if let Some(progress)=latest.filter(|value|value!=&last){
                println!("{}", progress_text(&progress));
                last=progress;
            }
        }
    })
}

// Keep actionable diagnostics and verification results, not full successful
// inventories or Cargo harness chatter. Failed stages always replay in full.
fn agent_line(line:&str)->bool{
    let line=line.trim_start();
    logging::error_message(line).is_some() || logging::warning_message(line).is_some() ||
    ["ERROR:","WARNING:","error:","error[","warning:","warning[","PASS:","\x1b[32mPASS:","Info:",
        "Timing:","Bridge timing:","Integration timing:","LLVM object timing:","Remill timing:","Remill selection:","IR case selection:","Worklist:","0x","Observed direct dependencies","Dependency closure:","Nearest dependency evidence:",
        "Shared failure ","Instruction priority:","Production budget:","Production indirect evidence:","Production checkpoint:","Production stack:","Production import stack:","Production fixture boundary:",
        "Rust original-x86 ","Dispatch observations:","Native checkpoint plans:",
        "test result:","LLVM audit: reused","LLVM objects: reused complete",
        "Remill: reused","Translation IR: reused","Semantic census: reused","Startup generation: reused","Startup coverage:",
        "Remill link dependencies: reused","Index coverage: reused",
        "LLVM signatures:","Bridge ABI inspections:","Bridge selection:","Remill bridge executable:",
        "Native x64 objects:","Native x64 bridge executable:"]
        .into_iter().any(|prefix|line.starts_with(prefix))||
        line.contains(" passed, 0 failed, ")
}

// Keep a small set of progress counters that were previously hidden with
// the full JSON inventories. These are log fields, not verification inputs.
fn agent_metric(stage:&str,line:&str)->bool{
    let keys:&[&str]=match stage{
        "semantic"=>&["recognized_functions","cache_hits","cache_misses","blocked_basic_blocks"],
        "coverage"=>&["indexed_instruction_instances","unique_indexed_instruction_addresses","duplicate_instruction_instances"],
        "remill"=>&["generated_blocks","reused_blocks","failed_blocks","failed_outside_instructions"],
        "audit"=>&["audited_entries","reused_llvm_inspections"],
        "ir"=>&["generated_functions","generated_instruction_instances","remaining_nonempty_blocked_ranges","changed_shards","reused_shards","unchanged_regenerated_shards"],
        "integration"=>&["guest_dispatch_targets","entry_artifact_not_found","llvm_sample_errors","library_scan_errors"],
        "bridge"=>&["entries","passed","failed"],
        _=>&[],
    };
    let line=line.trim_start();
    if stage=="objects"&&line.starts_with("{\"distinct_undefined_symbols\":"){return true;}
    line.strip_prefix('"').and_then(|line|line.split_once("\":")).is_some_and(|(key,value)|
        keys.contains(&key)&&value.trim().trim_end_matches(',').parse::<u64>().is_ok())
}

// Normalize Cargo and rustc diagnostics at replay time. Keep error codes,
// compiler spans and the original raw stage logs intact.
fn diagnostic(line: &str) -> Option<(&'static str, String)> {
    let line = line.trim_start();
    if let Some(message) = logging::error_message(line) {
        return Some(("ERROR", message.to_owned()));
    }
    if let Some(message) = logging::warning_message(line) {
        return Some(("WARNING", message.to_owned()));
    }
    for (prefix, label) in [("error: ", "ERROR"), ("warning: ", "WARNING"),
        ("PASS: ", "PASS"), ("\x1b[32mPASS:\x1b[0m ", "PASS"), ("\x1b[32mPASS: ", "PASS")] {
        if let Some(message) = line.strip_prefix(prefix) {
            return Some((label, message.strip_suffix("\x1b[0m").unwrap_or(message).to_owned()));
        }
    }
    for (prefix, label) in [("error[", "ERROR"), ("warning[", "WARNING")] {
        if let Some((code, message)) = line.strip_prefix(prefix).and_then(|line| line.split_once("]: ")) {
            return Some((label, format!("[{code}] {message}")));
        }
    }
    None
}

fn keep_console_line(line:&str,previous_blank:&mut bool)->bool{
    let blank=line.trim().is_empty();
    let repeated=std::mem::replace(previous_blank,blank);
    !blank||!repeated
}

fn replay(path: &Path, stage:&str, compact: bool, agent:bool) -> std::io::Result<()> {
    let mut reader=BufReader::with_capacity(65536,fs::File::open(path)?);
    let mut bytes=Vec::new();
    let mut previous_blank=false;
    let mut test_failed=false;
    loop {
        bytes.clear();
        if reader.read_until(b'\n',&mut bytes)?==0{break;}
        let line = String::from_utf8_lossy(&bytes);
        let line = line.trim_end_matches(['\r','\n']);
        if stage=="pipeline-tests"&&line.trim().is_empty(){continue;}
        if line.starts_with("test result: FAILED."){test_failed=true;}
        if test_failed&&line.trim_start().starts_with("error: test failed, to rerun pass"){continue;}
        if compact && line.starts_with("LLVM objects: ") && !line.starts_with("LLVM objects: reused complete") { continue; }
        if compact&&agent&&stage!="evidence"&&!agent_line(line)&&!agent_metric(stage,line){continue;}
        if agent&&line.starts_with("Oldframe production startup:"){continue;}
        if !keep_console_line(line,&mut previous_blank){continue;}
        if let Some((label, message)) = diagnostic(line) {
            match label {
                "ERROR" => logging::error(message),
                "WARNING" => logging::warning(message),
                _ => logging::pass(message),
            }
        }
        else if logging::rust_test_result(line){}
        else if cfg!(windows)&&["Running unittests ","Executable unittests "].into_iter().any(|prefix|line.trim_start().starts_with(prefix)){
            // Cargo itself may print a mixture of native and portable path separators.
            println!("{}",line.replace('/',"\\"));
        }
        else { println!("{}", progress_text(line)); }
    }
    Ok(())
}

// A paused console or suspended scheduler can inflate wall time far beyond
// the sum of all stage durations. Preserve raw timings but exclude such runs
// from adaptive estimates and the ordinary comparison baseline.
fn interrupted_timing(total:f64,summed:f64)->bool{
    summed>0.0&&total>2.0*summed+5.0
}

fn capacity_text(jobs:usize,capacity:usize)->String{
    let mut text=format!("Pipeline: {capacity} workers");
    if jobs<capacity{text.push_str(&format!(", at most {jobs} concurrent stages"));}
    text
}

// Extract the latest passed run with the same scheduler mode. History is
// informational: changing source and cache state can affect comparability.
fn comparable_history(history:&str,jobs:usize,reuse:bool,capacity:usize)->std::collections::BTreeMap<&str,f64>{
    let mut previous=std::collections::BTreeMap::new();
    let mut current=std::collections::BTreeMap::new();
    let mut run=None;
    for line in history.lines().skip(1){
        let mut fields=line.split('\t');
        let (Some(id),Some(j),Some(r),Some(stage),Some(status),Some(seconds))=
            (fields.next(),fields.next(),fields.next(),fields.next(),fields.next(),fields.next())else{continue;};
        if j.parse::<usize>().ok()!=Some(jobs)||r.parse::<bool>().ok()!=Some(reuse)
            ||fields.nth(2).and_then(|value|value.parse::<usize>().ok())!=Some(capacity){continue;}
        if run!=Some(id){current.clear();run=Some(id);}
        let Ok(seconds)=seconds.parse::<f64>()else{continue;};
        if !seconds.is_finite()||seconds<0.0{continue;}
        if stage=="total"{
            if status=="passed"&&!interrupted_timing(seconds,current.values().copied().sum()){
                current.insert(stage,seconds);
                previous=std::mem::take(&mut current);
            }else{current.clear();}
        }else if status=="passed"{current.insert(stage,seconds);}
    }
    previous
}

// Retain a small window of completed, comparable runs. Cold compilation and
// evidence refreshes can be much slower than ordinary warm iterations. Use the
// lower recent work estimate for focused scheduling, not as verification evidence.
fn recent_work(history:&str,jobs:usize,reuse:bool,capacity:usize)->std::collections::BTreeMap<&str,Duration>{
    recent_work_mode(history,jobs,reuse,capacity,false)
}

// A longer tool build is only a scheduling hint that complete report
// receipts may need refreshing. It never authorizes or rejects cache reuse.
fn rebuilt(elapsed:Duration)->bool{elapsed>=Duration::from_secs(2)}

fn recent_work_mode(history:&str,jobs:usize,reuse:bool,capacity:usize,cold_only:bool)->std::collections::BTreeMap<&str,Duration>{
    use std::collections::{BTreeMap,VecDeque};
    let mut runs=VecDeque::new();
    let mut cold_runs=VecDeque::new();
    let mut runtime_rebuilds=VecDeque::new();
    let mut current=BTreeMap::new();
    let mut summed=0.0;
    let mut cold=false;
    let mut run=None;
    for line in history.lines().skip(1){
        let mut fields=line.split('\t');
        let (Some(id),Some(j),Some(r),Some(stage),Some(status),Some(seconds),Some(_start),Some(workers),Some(budget))=
            (fields.next(),fields.next(),fields.next(),fields.next(),fields.next(),fields.next(),fields.next(),fields.next(),fields.next())
            else{continue;};
        if j.parse::<usize>().ok()!=Some(jobs)||r.parse::<bool>().ok()!=Some(reuse)
            ||budget.parse::<usize>().ok()!=Some(capacity){continue;}
        if run!=Some(id){current.clear();summed=0.0;cold=false;run=Some(id);}
        let (Ok(seconds),Ok(workers))=(seconds.parse::<f64>(),workers.parse::<usize>())else{continue;};
        if !seconds.is_finite()||!(0.0..=86400.0).contains(&seconds)||!(1..=capacity).contains(&workers){continue;}
        if stage=="total"{
            // A completed runtime rebuild remains a useful scheduling sample
            // even if an independent tooling test failed later in that run.
            if cold&&!interrupted_timing(seconds,summed){
                if let Some(&work)=current.get("runtime-build"){
                    runtime_rebuilds.push_back(work);
                    if runtime_rebuilds.len()>5{runtime_rebuilds.pop_front();}
                }
            }
            if status=="passed"&&!interrupted_timing(seconds,summed){
                let completed=std::mem::take(&mut current);
                if cold{
                    cold_runs.push_back(completed);
                    if cold_runs.len()>5{cold_runs.pop_front();}
                }
                else if !cold_only{
                    runs.push_back(completed);
                    if runs.len()>4{runs.pop_front();}
                }
            }else{current.clear();}
            summed=0.0;
        }else if status=="passed"{
            summed+=seconds;
            if stage=="build"{cold=rebuilt(Duration::from_secs_f64(seconds));}
            current.insert(stage, recorded_work(fields.next(), seconds, workers));
        }
    }
    // Cold and warm samples have different work profiles. Do not mix
    // them merely because they share the same command-line settings.
    if cold_only||runs.is_empty(){
        // Use the median of recent cold runs rather than treating the most
        // recent wall time as a stable measure of work on an actively used PC.
        let mut samples=BTreeMap::<&str,Vec<Duration>>::new();
        for run in cold_runs{
            for (stage,work) in run{samples.entry(stage).or_default().push(work);}
        }
        let mut estimates:BTreeMap<_,_>=samples.into_iter().map(|(stage,mut values)|{
            values.sort_unstable();
            (stage,values[values.len()/2])
        }).collect();
        if cold_only&&!runtime_rebuilds.is_empty(){
            let samples=runtime_rebuilds.make_contiguous();
            samples.sort_unstable();
            // The median resists unusually slow, interrupted or cached builds.
            let estimate=samples[samples.len()/2];
            estimates.entry("runtime-build").and_modify(|previous|*previous=(*previous).max(estimate)).or_insert(estimate);
        }
        return estimates;
    }
    let mut costs=BTreeMap::<&str,Duration>::new();
    for run in runs{
        for (stage,work) in run{
            costs.entry(stage).and_modify(|previous|*previous=(*previous).min(work)).or_insert(work);
        }
    }
    costs
}

// A stage can reserve more slots than its cached I/O path actually uses.
// Keep the allocation in the report, but use the observed bounded phase
// for future marginal-work estimates. Do not restrict genuine compilation.
fn estimated_work_seconds(stage: &str, wall: f64, workers: usize, log: &str) -> f64 {
    let reserved = wall * workers as f64;
    let mut discount = 0.0;
    let mut observed_io_workers = None;
    let mut object_elapsed = 0.0f64;
    for line in log.lines() {
        if stage == "remill" || stage == "objects" && line.starts_with("LLVM object timing: ") {
            let prefix = if stage=="remill" {"Remill timing: "} else {"LLVM object timing: "};
            let Some(timing) = line.strip_prefix(prefix) else { continue; };
            let Some((_, tail)) = timing.split_once(" cached path; ") else { continue; };
            let Some((count, seconds)) = tail.split_once(" I/O workers; ") else { continue; };
            let (Ok(count), Some(seconds)) = (count.parse::<usize>(),
                seconds.strip_suffix('s').and_then(|value| value.parse::<f64>().ok())) else { continue; };
            if (1..=workers).contains(&count) && seconds.is_finite() && (0.0..=wall).contains(&seconds) {
                discount += seconds * (workers - count) as f64;
            }
        } else if stage == "objects" {
            let Some(line) = line.strip_prefix("LLVM objects: ") else { continue; };
            if let Some((count, _)) = line.split_once(" workers; previous report content checked: true; all selected keys cached: true") {
                observed_io_workers = count.parse::<usize>().ok().filter(|count| (1..=workers).contains(count));
            }
            if let Some(value) = line.strip_suffix("s elapsed").and_then(|line| line.split_whitespace().last()) {
                if let Ok(seconds) = value.parse::<f64>() {
                    if seconds.is_finite() && (0.0..=wall).contains(&seconds) {
                        object_elapsed = object_elapsed.max(seconds);
                    }
                }
            }
        }
    }
    if discount == 0.0 {
        if let Some(count) = observed_io_workers {
            discount = object_elapsed * (workers - count) as f64;
        }
    }
    (reserved - discount).clamp(wall, reserved.max(wall))
}

fn recorded_work(value: Option<&str>, wall: f64, workers: usize) -> Duration {
    let reserved = wall * workers as f64;
    let work = value.and_then(|value| value.parse::<f64>().ok())
        .filter(|value| value.is_finite() && *value >= 0.0 && *value <= reserved + 0.001)
        .unwrap_or(reserved);
    Duration::from_secs_f64(work)
}

// Historical timings are hints only. Ignore failed, malformed or missing rows.
fn estimates(stages:&[Stage<Task>],previous:&str)->Vec<Duration>{
    let mut times=std::collections::BTreeMap::new();
    for line in previous.lines().skip(1){
        let mut fields=line.split('\t');
        let (Some(name),Some("passed"),Some(seconds))=(fields.next(),fields.next(),fields.next())else{continue;};
        let Ok(seconds)=seconds.parse::<f64>()else{continue;};
        if seconds.is_finite()&&(0.0..=86400.0).contains(&seconds){
            // Approximate work rather than reusing a wall time measured with
            // a different number of workers. This reduces allocation oscillation.
            let workers=fields.nth(1).and_then(|value|value.parse::<usize>().ok())
                .unwrap_or(1).clamp(1,256);
            times.insert(name, recorded_work(fields.next(), seconds, workers));
        }
    }
    stages.iter().map(|stage|times.get(stage.name).copied().unwrap_or_else(||
        Duration::from_secs(match stage.name{
            "build"|"test-build"|"validation"=>30,
            "runtime-build"=>10,
            "tooling-tests"=>20,
            "audit"|"objects"=>5,
            "bridge"=>4,
            _=>1,
        }))).collect()
}

fn parse_startup_budget(value:&str)->Result<usize,String>{
    let budget=if let Some(hex)=value.strip_prefix("0x").or_else(||value.strip_prefix("0X")){
        usize::from_str_radix(hex,16)
    }else{value.parse()}.map_err(|error|format!("invalid startup budget: {error}"))?;
    if !(524288..=16777216).contains(&budget){return Err("startup budget must be 524288..16777216".into());}
    Ok(budget)
}

fn disk_mode(value:&str)->Result<Option<bool>,String>{
    match value{
        "auto"=>Ok(None),"hdd"=>Ok(Some(true)),"ssd"=>Ok(Some(false)),
        _=>Err("--disk must be auto, hdd or ssd".into()),
    }
}

fn timing_directory(root:PathBuf,startup_only:bool,unbenchmarked:bool)->PathBuf{
    let root=if startup_only{root.join("startup-only")}else{root};
    if unbenchmarked{root.join("unbenchmarked")}else{root}
}

fn add_next_evidence(stages:&mut Vec<Stage<Task>>,game:&Path,count:usize){
    let mut arguments=vec![game.as_os_str().to_owned()];
    arguments.extend(args(&["--worklist","target/agent-worklist.json","--worklist-limit",&count.to_string(),
        "--output","target/function-evidence.json"]));
    stages.push(tool("evidence",&["production"],"startup-index",arguments));
}

fn focus_startup(stages:&mut Vec<Stage<Task>>){
    stages.retain(|stage|matches!(stage.name,"build"|"preflight"|"runtime-build"|"validation"|"production"|"evidence"));
    let names:Vec<_>=stages.iter().map(|stage|stage.name).collect();
    for stage in stages.iter_mut(){
        stage.dependencies.retain(|dependency|names.contains(dependency));
        if stage.name=="runtime-build"{
            if !stage.dependencies.contains(&"preflight"){stage.dependencies.push("preflight");}
        }
        if stage.name=="production"{stage.task.args.push("--startup-only".into());}
        if stage.name=="build"{
            // The focused workflow needs only startup and evidence tools.
            let keep=["oldframe-format","oldframe-startup-verification","oldframe-startup-generate",
                "oldframe-startup-index","oldframe-log","oldframe-discovery-frontier"];
            let mut original=std::mem::take(&mut stage.task.args).into_iter();
            while let Some(argument)=original.next(){
                if argument=="--bin"{
                    let binary=original.next().expect("build plan bin");
                    if binary.to_str().is_some_and(|name|keep.contains(&name)){
                        stage.task.args.extend([argument,binary]);
                    }
                }else{stage.task.args.push(argument);}
            }
        }
    }
}

fn main_result() -> Result<(), Box<dyn std::error::Error>> {
    if let Some(path)=env::var_os("OLDFRAME_PIPELINE_TEST_LOG"){
        replay(Path::new(&path),"pipeline-tests",false,false)?;
        println!();
    }
    // Check the architecture of the actual Cargo-built executable, not
    // localized or line-ending-sensitive rustc command output in CMD.
    #[cfg(windows)]
    {
        if !cfg!(all(target_arch = "x86_64", target_env = "msvc")) {
            return Err(format!("scheduled verification requires x86-64 MSVC; actual pipeline architecture: {}; run rustc -vV and rustup show active-toolchain", env::consts::ARCH).into());
        }
        if env::var_os("CARGO_BUILD_TARGET").is_some_and(|target| !target.is_empty()) {
            return Err("unset CARGO_BUILD_TARGET; the pipeline uses host-default Cargo output paths".into());
        }
        println!("Architecture: x86-64 Windows host; original PE32 x86 guest; i686 Remill reference");
    }
    let mut input = env::args_os().skip(1);
    let mut game = PathBuf::from(r"D:\Warframe 2012");
    let mut explicit_game = false;
    let cpus=std::thread::available_parallelism().map_or(1,usize::from);
    let mut jobs=cpus;
    let mut capacity=cpus;
    let mut repeat=1usize;
    let mut reuse = true;
    let mut show_plan = false;
    let mut agent=false;
    let mut disk_override=None;
    let mut startup_budget=None;
    let mut unbenchmarked=false;
    let mut io_workers=None;
    let mut startup_only=false;
    let mut next_evidence=false;
    let mut evidence_count=None;
    while let Some(arg) = input.next() {
        match arg.to_str() {
            Some("--jobs") => jobs = input.next().ok_or("missing job count")?.to_str().ok_or("invalid job count")?.parse()?,
            Some("--cpu-budget")=>capacity=input.next().ok_or("missing CPU budget")?.to_str().ok_or("invalid CPU budget")?.parse()?,
            Some("--repeat")=>repeat=input.next().ok_or("missing repeat count")?.to_str().ok_or("invalid repeat count")?.parse()?,
            Some("--fresh") => reuse = false,
            Some("--plan") => show_plan = true,
            Some("--agent")=>agent=true,
            Some("--disk")=>disk_override=Some(disk_mode(input.next().ok_or("missing disk mode")?.to_str().ok_or("invalid disk mode")?)?),
            Some("--startup-budget")=>startup_budget=Some(parse_startup_budget(input.next().ok_or("missing startup budget")?.to_str().ok_or("invalid startup budget")?)?),
            Some("--io-workers")=>io_workers=Some(input.next().ok_or("missing I/O worker count")?.to_str().ok_or("invalid I/O worker count")?.parse::<usize>()?),
            Some("--startup-only")=>startup_only=true,
            Some("--unbenchmarked")=>unbenchmarked=true,
            Some("--next-evidence")=>next_evidence=true,
            Some("--evidence-count")=>{
                next_evidence=true;
                evidence_count=Some(input.next().ok_or("missing evidence count")?.to_str().ok_or("invalid evidence count")?.parse::<usize>()?);
            }
            Some("--help"|"-h")=>{
                println!("Usage: oldframe-pipeline [game-root] [--agent] [--disk auto|hdd|ssd] [--io-workers N] [--startup-budget N] [--jobs N] [--cpu-budget N] [--repeat N] [--fresh] [--plan] [--startup-only] [--unbenchmarked] [--next-evidence] [--evidence-count N]");
                return Ok(());
            }
            Some(value) if !value.starts_with("--") && !explicit_game => { game = arg.into(); explicit_game = true; }
            Some(value) if explicit_game&&evidence_count.is_none()&&!value.starts_with("--")=>{
                evidence_count=Some(value.parse::<usize>().map_err(|_|format!("unknown argument: {value}"))?);
            }
            _ => return Err(format!("unknown option: {}", arg.to_string_lossy()).into()),
        }
    }
    if jobs==0||capacity==0||capacity>cpus{return Err("--jobs must be positive and --cpu-budget must be within available logical CPUs".into());}
    if !(1..=10).contains(&repeat){return Err("--repeat must be 1..10".into());}
    if io_workers.is_some_and(|workers|workers==0||workers>capacity){return Err("--io-workers must be within the CPU budget".into());}
    if evidence_count.is_some()&&!next_evidence{return Err("evidence count requires --next-evidence or --evidence-count".into());}
    let evidence_count=evidence_count.unwrap_or(3);
    if !(1..=64).contains(&evidence_count){return Err("evidence count must be 1..64".into());}
    let make_plan=||{
        let mut stages=plan(&game,reuse,jobs);
        // A cheap previous runtime generation can conceal a costly future
        // rebuild in historical estimates. A changed runtime source is a
        // stronger scheduling signal than the median of mixed cache hits.
        let runtime_source_changed = fs::metadata("target/debug/oldframe-game.exe")
            .and_then(|row| row.modified()).map_or(true, |built|
                ["src/startup.rs","src/lib.rs","src/main.rs","src/runtime.rs","src/guest.rs","src/bin/oldframe-game.rs","src/dirty_pages.rs","Cargo.toml","Cargo.lock"]
                    .iter().any(|path| fs::metadata(path).and_then(|row| row.modified())
                        .is_ok_and(|modified| modified > built)));
        let runtime_rebuild = runtime_source_changed || runtime_generation_inputs_changed();
        if reuse && runtime_rebuild {
            prioritize_runtime_build(&mut stages);
        }
        let disk_serial = disk_override.unwrap_or_else(||match env::var("OLDFRAME_DISK_SERIAL").as_deref(){
            Ok("1")=>Some(true),Ok("0")=>Some(false),_=>None,
        }).unwrap_or_else(|| slow_artifact_history(
                &fs::read_to_string("target/pipeline/timings-budgeted-history.tsv").unwrap_or_default(),jobs,reuse,capacity));
        if disk_serial { serialize_cold_artifact_scans(&mut stages); }
        let reference=native_path("target/startup-verification");
        let fresh_reference=!reuse||!reference_available(&reference)||reference_sources_changed(&reference)||
            env::var("OLDFRAME_VERIFY_TRACE_DETAIL").ok().as_deref()==Some("1");
        if fresh_reference{defer_validation(&mut stages);}
        if next_evidence{add_next_evidence(&mut stages,&game,evidence_count);}
        if startup_only{focus_startup(&mut stages);}
        for stage in &mut stages{
            if let Some(workers)=io_workers.or(if disk_override==Some(Some(true)){Some(1)}else{None}){
                stage.task.environment.retain(|(key,_)|key!="OLDFRAME_ARTIFACT_IO_WORKERS");
                stage.task.environment.push(("OLDFRAME_ARTIFACT_IO_WORKERS".into(),workers.to_string().into()));
            }
            if stage.name=="production"{
                if let Some(budget)=startup_budget.or_else(||env::var_os("OLDFRAME_PRODUCTION_STARTUP_BUDGET").is_none().then_some(16777216)){
                    stage.task.environment.push(("OLDFRAME_PRODUCTION_STARTUP_BUDGET".into(),budget.to_string().into()));
                }
            }
        }
        (stages,reuse&&runtime_rebuild,disk_serial,fresh_reference)
    };
    if show_plan {
        let (stages,_,_,_)=make_plan();
        let limits:Vec<_>=stages.iter().map(|stage|worker_limit(stage.name,capacity)).collect();
        println!("{}",capacity_text(jobs,capacity));
        for (stage,limit) in stages.iter().zip(&limits){println!("{} (up to {limit} workers): {}",stage.name,stage.dependencies.join(", "));}
        return Ok(());
    }
    if !cfg!(windows) { return Err("the current recompilation pipeline requires Windows".into()); }
    let executable=game.join("Warframe.exe");
    let mut required=vec![Path::new("tools/native-cli/Cargo.toml"),Path::new("target/ida-analysis.json"),executable.as_path()];
    if !startup_only{required.push(Path::new("target/winapi-bindings.json"));}
    for path in required {
        if !path.is_file() { return Err(format!("missing {}; run the initial automation first", logging::path_text(path)).into()); }
    }
    let directory = native_path("target/pipeline");
    fs::create_dir_all(&directory)?;
    let lock = fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(directory.join(".writer.lock"))?;
    lock.try_lock().map_err(|error| format!("pipeline already running: {error}"))?;
    // Keep focused timing samples separate from complete verification runs.
    let directory=timing_directory(directory,startup_only,unbenchmarked);
    fs::create_dir_all(&directory)?;
    let directory=directory.as_path();
    if unbenchmarked{println!("Timing history: isolated run (external disk activity); verification unchanged");}
    if startup_only{println!("Focused startup verification: runtime tests and independent checkpoints only; not full pipeline");}
    println!("{}",capacity_text(jobs,capacity));
    let mut elapsed=Vec::with_capacity(repeat);
    for pass in 1..=repeat{
        if repeat>1{println!("=== Pipeline run {pass}/{repeat} ===");}
        let (stages,runtime_rebuild,disk_serial,fresh_reference)=make_plan();
        let limits:Vec<_>=stages.iter().map(|stage|worker_limit(stage.name,capacity)).collect();
        if runtime_rebuild&&!startup_only {
            println!("Scheduling: expected runtime rebuild; finish compilation before memory-intensive analysis");
        }
        if disk_serial {
            println!("Scheduling: HDD contention detected or requested; serialize large artifact scans");
        }
        if fresh_reference&&!startup_only{
            println!("Fresh reference scheduling: full worker budget after independent analysis");
        }
        elapsed.push(run_once(&stages,&limits,directory,jobs,capacity,reuse,agent)?);
    }
    if repeat>1{
        println!("Repeated pipeline timings (seconds): {}",elapsed.iter().map(|time|format!("{:.3}",time.as_secs_f64())).collect::<Vec<_>>().join(", "));
        if reuse{println!("First run may include compilation or cache refresh; subsequent runs retain all artifacts.");}
    }
    Ok(())
}

fn run_once(stages:&[Stage<Task>],limits:&[usize],directory:&Path,jobs:usize,capacity:usize,reuse:bool,agent:bool)
    ->Result<Duration,Box<dyn std::error::Error>>{
    let previous=fs::read_to_string(directory.join("timings.tsv")).unwrap_or_default();
    let mut costs=estimates(stages,&previous);
    let history_path=directory.join("timings-budgeted-history.tsv");
    let previous_history=fs::read_to_string(&history_path).unwrap_or_default();
    let baseline=comparable_history(&previous_history,jobs,reuse,capacity);
    if reuse{
        let history=recent_work(&previous_history,jobs,reuse,capacity);
        for (stage,cost) in stages.iter().zip(&mut costs){
            if let Some(&work)=history.get(stage.name){*cost=work;}
        }
    }
    let cold=if reuse{recent_work_mode(&previous_history,jobs,reuse,capacity,true)}else{Default::default()};
    let reference=native_path("target/startup-verification");
    if reuse&&reference_sources_changed(&reference){
        if let Some(&estimate)=cold.get("validation"){
            if let Some(index)=stages.iter().position(|stage|stage.name=="validation"){
                if estimate>costs[index]{
                    costs[index]=estimate;
                    println!("Scheduling: reference inputs changed; using fresh checkpoint estimates");
                }
            }
        }
    }
    let run_id=SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
    let started = Instant::now();
    let memory = MemoryMonitor::start();
    let rows=run_budgeted_adaptive(stages,jobs,capacity,limits,&costs,|stage,workers|execute(stage,directory,workers),|stage,row|{
        let log = directory.join(format!("{}.log", stage.name));
        println!("--- {}: {} ({:.3}s, {}w) ---", stage.name, row.state.label(), row.elapsed.as_secs_f64(),row.workers);
        if let Err(error) = replay(&log,stage.name,row.state == State::Passed,agent) { logging::warning(error); }
        if let Some(error) = &row.error {
            logging::error(error);
            println!("Stage log: {}",logging::path_text(&log));
        }
    },|stage,row,costs|{
        if stage.name!="build"||!rebuilt(row.elapsed){return false;}
        // Source-bound reference/probe evidence can survive unrelated builds.
        // Adjust the report-producing stages whose receipts may need refreshing.
        let mut changed=false;
        for (stage,cost) in stages.iter().zip(costs){
            if stage.name=="test-build"{
                let estimate=row.elapsed.saturating_mul(row.workers as u32);
                if estimate>*cost{*cost=estimate;changed=true;}
            }
            if matches!(stage.name,"test-build"|"tooling-tests"|"runtime-build"|"coverage"|"semantic"|"ir"|"audit"|"objects"|"link"|"production"){
                if let Some(&estimate)=cold.get(stage.name){
                    if estimate>*cost{*cost=estimate;changed=true;}
                }
            }
        }
        if changed{println!("Scheduling: tooling rebuild detected; using recent cold-cache work estimates");}
        changed
    })?;
    let total=started.elapsed();
    let memory = memory.and_then(MemoryMonitor::finish);
    let passed=rows.iter().all(|row|row.state==State::Passed);
    let mut report=BufWriter::new(fs::File::create(directory.join("timings.tsv"))?);
    writeln!(report,"stage\tstatus\twall_seconds\tstart_seconds\tworkers\testimated_work_seconds")?;
    const HISTORY_HEADER: &str = "run_id\tjobs\treuse\tstage\tstatus\twall_seconds\tstart_seconds\tworkers\tcpu_budget";
    if previous_history.starts_with(&format!("{HISTORY_HEADER}\n")) {
        // Old rows remain valid without the optional trailing work estimate.
        fs::write(&history_path, previous_history.replacen(&format!("{HISTORY_HEADER}\n"),
            &format!("{HISTORY_HEADER}\testimated_work_seconds\n"), 1))?;
    }
    let history_file=fs::OpenOptions::new().create(true).append(true).open(&history_path)?;
    let empty=history_file.metadata()?.len()==0;
    let mut history=BufWriter::new(history_file);
    if empty{
        writeln!(history,"{HISTORY_HEADER}\testimated_work_seconds")?;
    }
    for (stage,row) in stages.iter().zip(&rows){
        let offset=row.started.map_or_else(String::new,|value|format!("{:.6}",value.as_secs_f64()));
        let line=format!("{}\t{}\t{:.6}\t{offset}\t{}",stage.name,row.state.label(),row.elapsed.as_secs_f64(),row.workers);
        let wall = row.elapsed.as_secs_f64();
        let log = if matches!(stage.name, "objects"|"remill") && row.state == State::Passed {
            fs::read_to_string(directory.join(format!("{}.log", stage.name))).unwrap_or_default()
        } else { String::new() };
        let work = estimated_work_seconds(stage.name, wall, row.workers, &log);
        writeln!(report,"{line}\t{work:.6}")?;
        writeln!(history,"{run_id}\t{jobs}\t{reuse}\t{line}\t{capacity}\t{work:.6}")?;
    }
    let status=if passed{"passed"}else{"failed"};
    let line=format!("total\t{status}\t{:.6}\t0\t{capacity}",total.as_secs_f64());
    let work = total.as_secs_f64() * capacity as f64;
    writeln!(report,"{line}\t{work:.6}")?;
    writeln!(history,"{run_id}\t{jobs}\t{reuse}\t{line}\t{capacity}\t{work:.6}")?;
    report.flush()?;
    history.flush()?;
    let work:Duration=rows.iter().map(|row|row.elapsed).sum();
    println!("Pipeline total: {:.3}s wall; {:.3}s summed stage time",total.as_secs_f64(),work.as_secs_f64());
    if let Some(memory) = memory { println!("{}", memory.summary()); }
    let slot_seconds:f64=rows.iter().map(|row|row.elapsed.as_secs_f64()*row.workers as f64).sum();
    let occupancy=slot_seconds/(total.as_secs_f64().max(f64::EPSILON)*capacity as f64);
    if interrupted_timing(total.as_secs_f64(),work.as_secs_f64()){
        logging::warning("Wall timing suggests a pause outside stage execution; excluded from timing estimates.");
    }else{
        println!("Worker-slot occupancy: {:.1}% (allocated, not CPU utilization)",100.0*occupancy);
    }
    let mut slowest:Vec<_>=stages.iter().zip(&rows).filter(|(_,row)|row.started.is_some()).collect();
    slowest.sort_by_key(|(_,row)|std::cmp::Reverse(row.elapsed));
    let summary:Vec<_>=slowest.iter().take(3).map(|(stage,row)|format!("{} {:.3}s ({}w)",stage.name,row.elapsed.as_secs_f64(),row.workers)).collect();
    println!("Slowest stages: {}",summary.join(", "));
    if passed&&!interrupted_timing(total.as_secs_f64(),work.as_secs_f64()){
        if let Some(&before)=baseline.get("total"){
            println!("Previous successful run (same mode; cache state may differ): {:.3}s; change {:+.3}s",
                before,total.as_secs_f64()-before);
        }
        let mut changes:Vec<_>=stages.iter().zip(&rows).filter_map(|(stage,row)|{
            let before=*baseline.get(stage.name)?;
            let after=row.elapsed.as_secs_f64();
            let delta=after-before;
            (delta.abs()>=1.0&&delta.abs()>=before*0.15).then_some((stage.name,before,after,delta))
        }).collect();
        changes.sort_by(|a,b|b.3.abs().total_cmp(&a.3.abs()));
        for (stage,before,after,delta) in changes.into_iter().take(5){
            println!("Timing change: {stage} {before:.3}s -> {after:.3}s ({delta:+.3}s)");
        }
    }
    if rows.iter().any(|row| row.state != State::Passed) { return Err("pipeline failed; downstream stages were blocked".into()); }
    logging::pass("scheduled verification and production blocker discovery");
    Ok(total)
}

fn main() {
    if let Err(error) = main_result() { logging::error(error); std::process::exit(1); }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn public_options_and_focused_graph_preserve_verification_dependencies(){
        let root=PathBuf::from("fixture");
        assert_eq!(timing_directory(root.clone(),false,false),root);
        assert_eq!(timing_directory(root.clone(),true,false),root.join("startup-only"));
        assert_eq!(timing_directory(root.clone(),false,true),root.join("unbenchmarked"));
        assert_eq!(timing_directory(root.clone(),true,true),root.join("startup-only").join("unbenchmarked"));
        assert_eq!(parse_startup_budget("0x1000000").unwrap(),16777216);
        assert!(parse_startup_budget("16777217").is_err());
        assert!(parse_startup_budget("0").is_err());
        assert_eq!(disk_mode("auto").unwrap(),None);
        assert_eq!(disk_mode("hdd").unwrap(),Some(true));
        assert_eq!(disk_mode("ssd").unwrap(),Some(false));
        assert!(disk_mode("invalid").is_err());
        let mut stages=plan(Path::new("fixture"),true,12);
        let bridge = stages.iter().find(|stage|stage.name=="bridge").unwrap();
        assert!(bridge.task.args.iter().any(|arg|arg=="--x64-experimental"));
        assert!(!bridge.task.args.iter().any(|arg|arg=="--prepare-production"));
        serialize_cold_artifact_scans(&mut stages);
        defer_validation(&mut stages);
        add_next_evidence(&mut stages,Path::new("fixture"),3);
        focus_startup(&mut stages);
        assert_eq!(stages.len(),6);
        assert!(stages.iter().all(|stage|stage.name!="bridge"));
        assert_eq!(stages.iter().find(|stage|stage.name=="runtime-build").unwrap().dependencies,["preflight"]);
        assert_eq!(stages.iter().find(|stage|stage.name=="production").unwrap().dependencies,["validation"]);
        assert_eq!(stages.iter().find(|stage|stage.name=="evidence").unwrap().dependencies,["production"]);
        assert!(stages[0].task.args.iter().any(|arg|arg=="oldframe-startup-index"));
        assert!(!stages[0].task.args.iter().any(|arg|arg=="oldframe-remill-audit"));
        assert!(stages.iter().find(|stage|stage.name=="production").unwrap().task.args.iter().any(|arg|arg=="--startup-only"));
        assert!(run(&stages,12,|_|Ok(()),|_,_|{}).unwrap().iter().all(|row|row.state==State::Passed));
    }

    #[test]
    fn cold_disk_schedule_keeps_artifact_scans_disjoint_without_cycles() {
        let mut stages=plan(Path::new("fixture"),true,12);
        prioritize_runtime_build(&mut stages);
        serialize_cold_artifact_scans(&mut stages);
        defer_validation(&mut stages);
        assert!(stages.iter().find(|stage|stage.name=="ir").unwrap().dependencies.contains(&"objects"));
        assert!(stages.iter().find(|stage|stage.name=="integration").unwrap().dependencies.contains(&"bridge"));
        assert!(stages.iter().find(|stage|stage.name=="bridge").unwrap().dependencies.contains(&"ir-probe"));
        assert!(stages.iter().find(|stage|stage.name=="semantic").unwrap().dependencies.contains(&"runtime-build"));
        assert!(stages.iter().find(|stage|stage.name=="coverage").unwrap().dependencies.contains(&"semantic"));
        assert!(stages.iter().find(|stage|stage.name=="remill").unwrap().dependencies.contains(&"coverage"));
        assert!(stages.iter().find(|stage|stage.name=="integration").unwrap().dependencies.contains(&"ir-probe"));
        for name in ["validation","tooling-tests"] {
            assert!(stages.iter().find(|stage|stage.name==name).unwrap().dependencies.contains(&"ir"));
        }
        let rows=run(&stages,12,|_|Ok(()),|_,_|{}).unwrap();
        assert!(rows.iter().all(|row|row.state==State::Passed));
        let history="header\n1\t12\ttrue\tbuild\tpassed\t30\t0\t12\t12\n1\t12\ttrue\tobjects\tpassed\t71\t30\t4\t12\n1\t12\ttrue\ttotal\tpassed\t140\t0\t12\t12\n2\t12\ttrue\tbuild\tpassed\t0.1\t0\t12\t12\n2\t12\ttrue\ttotal\tpassed\t8\t0\t12\t12";
        assert!(slow_artifact_history(history,12,true,12));
        assert!(slow_artifact_history(&history.replace("total\tpassed\t140","total\tfailed\t140"),12,true,12));
        assert!(!agent_line("Full worklist: target\\agent-worklist.json"));
        assert!(!agent_line("Oldframe production startup: D:\\game.exe"));
        assert!(agent_line("Instruction priority: fadd mem:4; 1306 blocks; 15 functions; sample 0x00401884"));
        assert!(agent_line("Production stack: 0x00000000"));
        assert!(agent_line("Production import stack: slot 0x50050; dispatch 0x418bfd; ecx 0x00000000; 0x80000010"));
        assert!(slow_artifact_history(&format!("{history}\n3\t12\ttrue\tbuild\tpassed\t30\t0\t12\t12\n3\t12\ttrue\ttotal\tfailed\t31\t0\t12\t12"),12,true,12));
        assert!(!slow_artifact_history(history,12,false,12));
        assert!(!slow_artifact_history(&history.replace("\t71\t","\t3\t"),12,true,12));
    }

    #[test]
    fn agent_metrics_keep_counts_without_full_inventories(){
        assert!(agent_metric("bridge","  \"passed\": 1536,"));
        assert!(agent_metric("coverage","  \"unique_indexed_instruction_addresses\": 100,"));
        assert!(agent_line("Startup coverage: 100 generated unique addresses"));
        assert!(agent_metric("ir","  \"remaining_nonempty_blocked_ranges\": 0,"));
        assert!(agent_metric("objects","{\"distinct_undefined_symbols\":1565}"));
        assert!(!agent_metric("bridge","  \"passed\": \"unknown\","));
        assert!(!agent_metric("bridge","  \"executable_sha256\": \"digest\","));
        assert!(!agent_metric("semantic","  \"passed\": 1536,"));
    }

    #[test]
    fn progress_summaries_use_consistent_delimiters() {
        assert_eq!(progress_text("LLVM objects: 512/10332 | reused 512, unavailable 0 | 2.8s elapsed"),
            "LLVM objects: 512/10332; reused 512; unavailable 0; 2.8s elapsed");
        assert_eq!(progress_text("Remill blocks: 1/2 | new 0, reused 1, failed 0 (0 cached) | 1.0s elapsed | ETA 1s"),
            "Remill blocks: 1/2; new 0; reused 1; failed 0 (0 cached); 1.0s elapsed; ETA 1s");
        assert_eq!(progress_text("    | compiler source |"), "    | compiler source |");
    }

    #[test]
    fn console_replay_keeps_at_most_one_blank_line(){
        let mut blank=false;
        let lines=["first",""," ","\t","second","","","third"];
        let kept:Vec<_>=lines.into_iter().filter(|line|keep_console_line(line,&mut blank)).collect();
        assert_eq!(kept,["first","","second","","third"]);
    }

    #[test]
    fn cargo_diagnostics_share_project_log_style() {
        assert_eq!(diagnostic("error: test failed"), Some(("ERROR", "test failed".into())));
        assert_eq!(diagnostic("error[E0624]: private method"), Some(("ERROR", "[E0624] private method".into())));
        assert_eq!(diagnostic("  warning: unused import"), Some(("WARNING", "unused import".into())));
        assert_eq!(diagnostic("ERROR: build failed"), Some(("ERROR", "build failed".into())));
        assert_eq!(diagnostic("  \x1b[31mERROR:\x1b[0m build failed"), Some(("ERROR", "build failed".into())));
        assert_eq!(diagnostic("\x1b[33mWARNING: stale report\x1b[0m"), Some(("WARNING", "stale report".into())));
        assert_eq!(diagnostic("[Error] missing report"), Some(("ERROR", "missing report".into())));
        assert_eq!(diagnostic("\x1b[32mPASS:\x1b[0m checks complete"), Some(("PASS", "checks complete".into())));
        assert_eq!(diagnostic("  --> src/ir_probe.rs:171:32"), None);
        assert_eq!(diagnostic("error count: 3"), None);
    }

    #[test]
    fn agent_output_retains_diagnostics_and_verification(){
        for line in ["ERROR: unresolved startup address 0x44a690","  warning: unused import",
            "\x1b[31mERROR:\x1b[0m missing report","\x1b[33mWARNING: stale report\x1b[0m",
            "[Error] missing report","\x1b[32mPASS:\x1b[0m checks complete",
            "PASS: runtime validation","Info: 606 translated instructions are explicitly not execution-verified",
            "Timing: native startup checkpoints 1.417s (4 worker(s))",
            "0x0044a690 | 66 instructions | unresolved call","integer: 10240 passed, 0 failed, 76 forms",
            "test result: ok. 193 passed; 0 failed","LLVM objects: reused complete content-checked report",
            "Dependency closure: 5 indexed; 1 leaves; 2 missing; 0 indirect; 0 unknown","Nearest dependency evidence: fixture",
            "Startup generation: reused content-checked source files and discovery report",
            "Native x64 objects: 0 compiled; 10 content-checked reused",
            "Native x64 bridge executable: reused content-checked build",
            "Integration timing: signatures 0.1s; headers 0.2s; dispatch 0.3s; libraries 0.4s"]{
            assert!(agent_line(line),"{line}");
        }
        for line in ["{","  \"executable_sha256\": \"digest\",","    Finished release profile",
            "running 193 tests",".......................................",""]{
            assert!(!agent_line(line),"{line}");
        }
    }

    #[test]
    fn focused_checkpoints_default_to_optimized_execution(){
        assert_eq!(verification_profile(true,None),"release");
        assert_eq!(verification_profile(false,None),"debug");
        assert_eq!(verification_profile(true,Some("debug".into())),"debug");
        assert_eq!(verification_profile(false,Some("release".into())),"release");
    }

    #[test]
    fn worker_budget_is_forwarded_to_tools(){
        let mut command=Command::new("fixture");
        configure_workers(&mut command,"objects",12);
        assert_eq!(command.get_args().collect::<Vec<_>>(),["--workers","12"]);
        let mut command=Command::new("fixture");
        configure_workers(&mut command,"validation",7);
        assert!(command.get_envs().any(|(key,value)|key=="CARGO_BUILD_JOBS"&&value==Some(std::ffi::OsStr::new("7"))));
        assert!(command.get_envs().any(|(key,value)|key=="OLDFRAME_WORKER_BUDGET"&&value==Some(std::ffi::OsStr::new("7"))));
        let mut command=Command::new("fixture");
        configure_workers(&mut command,"tooling-tests",4);
        assert!(command.get_envs().any(|(key,value)|key=="OLDFRAME_IR_JOBS"&&value==Some(std::ffi::OsStr::new("1"))));
        assert_eq!(worker_limit("coverage",12),2);
        assert_eq!(worker_limit("coverage",1),1);
        assert_eq!(worker_limit("objects",12),12);
        assert_eq!(worker_limit("link",12),3);
        assert_eq!(worker_limit("link",1),1);
        assert_eq!(worker_limit("production",12),12);
        assert_eq!(worker_limit("evidence",12),1);
    }

    #[test]
    fn scheduler_work_estimates_account_for_bounded_cached_io() {
        let objects = "LLVM objects: 2 workers; previous report content checked: true; all selected keys cached: true\nLLVM objects: 100/100 | reused 100, unavailable 0 | 12.0s elapsed";
        assert_eq!(estimated_work_seconds("objects", 15.0, 8, objects), 48.0);
        let frontier = "Remill timing: blocks cached path; 2 I/O workers; 30.000s\nRemill timing: outside instructions cached path; 2 I/O workers; 1.000s";
        assert_eq!(estimated_work_seconds("remill", 38.0, 4, frontier), 90.0);
        assert_eq!(estimated_work_seconds("objects", 15.0, 8, ""), 120.0);
        let complete = "LLVM object timing: bitcode cached path; 2 I/O workers; 5.000s\nLLVM object timing: object cached path; 2 I/O workers; 7.000s";
        assert_eq!(estimated_work_seconds("objects", 15.0, 8, complete),48.0);
        assert_eq!(recorded_work(Some("48.0"), 15.0, 8), Duration::from_secs(48));
        assert_eq!(recorded_work(None, 15.0, 8), Duration::from_secs(120));
        assert_eq!(recorded_work(Some("NaN"), 15.0, 8), Duration::from_secs(120));
    }

    #[test]
    fn memory_summary_retains_peak_usage_and_minimum_commit() {
        let gib = 1073741824u64;
        let mut peak = MemoryPeak::new(MemorySample { total: 16*gib, available: 8*gib, commit_available: 12*gib });
        peak.observe(MemorySample { total: 16*gib, available: gib, commit_available: 3*gib });
        peak.observe(MemorySample { total: 16*gib, available: 6*gib, commit_available: 5*gib });
        assert_eq!(peak.min_available, gib);
        assert_eq!(peak.min_commit_available, 3*gib);
        assert!(peak.summary().contains("15.00 GiB peak used"));
    }

    #[test]
    fn expensive_runtime_build_can_finish_before_memory_intensive_analysis() {
        let mut stages = plan(Path::new("fixture"), true, 12);
        prioritize_runtime_build(&mut stages);
        for name in ["semantic", "coverage", "tooling-tests"] {
            assert!(stages.iter().find(|stage| stage.name == name).unwrap().dependencies.contains(&"runtime-build"));
        }
        assert_eq!(stages.iter().find(|stage| stage.name == "runtime-build").unwrap().dependencies, ["test-build"]);
        let rows = run(&stages, 12, |_| Ok(()), |_, _| {}).unwrap();
        assert!(rows.iter().all(|row| row.state == State::Passed));
    }

    #[test]
    fn production_depends_on_every_verification_branch(){
        let stages=plan(Path::new("fixture"),true,2);
        let production=stages.iter().find(|stage|stage.name=="production").unwrap();
        assert_eq!(production.dependencies,["validation","tooling-tests","coverage","integration","ir-probe","bridge"]);
        let semantic=stages.iter().find(|stage|stage.name=="semantic").unwrap();
        let validation=stages.iter().find(|stage|stage.name=="validation").unwrap();
        assert_eq!(semantic.dependencies,["test-build"]);
        assert_eq!(stages.iter().find(|stage|stage.name=="coverage").unwrap().dependencies,["test-build"]);
        assert_eq!(validation.dependencies,["runtime-build"]);
        let runtime=stages.iter().find(|stage|stage.name=="runtime-build").unwrap();
        assert_eq!(runtime.dependencies,["test-build"]);
        assert!(runtime.task.environment.iter().any(|(key,value)|key=="OLDFRAME_PIPELINE_PHASE"&&value=="build"));
        assert!(validation.task.environment.iter().any(|(key,value)|key=="OLDFRAME_PIPELINE_PHASE"&&value=="checkpoints"));
        let tests=stages.iter().find(|stage|stage.name=="tooling-tests").unwrap();
        assert_eq!(tests.dependencies,["test-build"]);
        let test_build=stages.iter().find(|stage|stage.name=="test-build").unwrap();
        assert_eq!(test_build.dependencies,["preflight"]);
        assert!(test_build.task.environment.iter().any(|(key,value)|key=="OLDFRAME_PIPELINE_COMPILE_TESTS"&&value=="1"));
        assert_eq!(stages.iter().find(|stage|stage.name=="preflight").unwrap().dependencies,["build"]);
        let mut command=Command::new("fixture");
        configure_workers(&mut command,"test-build",12);
        assert!(command.get_envs().any(|(key,value)|key=="CARGO_BUILD_JOBS"&&value==Some(std::ffi::OsStr::new("12"))));
        assert!(validation.task.environment.iter().any(|(key,value)|key=="OLDFRAME_PIPELINE_TOOL_TESTS"&&value=="1"));
        let rows=run(&stages,2,|_|Ok(()),|_,_|{}).unwrap();
        assert!(rows.iter().all(|row|row.state==State::Passed));
    }

    #[test]
    fn focused_estimates_keep_recent_warm_work_and_ignore_failed_runs(){
        let history=concat!("run_id\tjobs\treuse\tstage\tstatus\twall_seconds\tstart_seconds\tworkers\tcpu_budget\n",
            "1\t12\ttrue\ttooling-tests\tpassed\t0.5\t0\t4\t12\n",
            "1\t12\ttrue\tvalidation\tpassed\t15\t0\t4\t12\n",
            "1\t12\ttrue\ttotal\tpassed\t20\t0\t12\t12\n",
            "2\t12\ttrue\ttooling-tests\tpassed\t30\t0\t4\t12\n",
            "2\t12\ttrue\tvalidation\tpassed\t10\t0\t8\t12\n",
            "2\t12\ttrue\ttotal\tpassed\t40\t0\t12\t12\n",
            "3\t12\ttrue\tvalidation\tpassed\t0.1\t0\t1\t12\n",
            "3\t12\ttrue\ttotal\tfailed\t1\t0\t12\t12\n",
            "4\t12\tfalse\tvalidation\tpassed\t1\t0\t1\t12\n",
            "4\t12\tfalse\ttotal\tpassed\t1\t0\t12\t12\n");
        let costs=recent_work(history,12,true,12);
        assert_eq!(costs["tooling-tests"],Duration::from_secs(2));
        assert_eq!(costs["validation"],Duration::from_secs(60));
        assert_eq!(recent_work(history,12,false,12)["validation"],Duration::from_secs(1));
    }

    #[test]
    fn cold_estimates_ignore_warm_and_failed_builds(){
        let history=concat!("run_id\tjobs\treuse\tstage\tstatus\twall_seconds\tstart_seconds\tworkers\tcpu_budget\n",
            "1\t12\ttrue\tbuild\tpassed\t20\t0\t12\t12\n",
            "1\t12\ttrue\tobjects\tpassed\t18\t20\t4\t12\n",
            "1\t12\ttrue\ttotal\tpassed\t40\t0\t12\t12\n",
            "2\t12\ttrue\tbuild\tpassed\t0.1\t0\t12\t12\n",
            "2\t12\ttrue\tobjects\tpassed\t2\t0.1\t4\t12\n",
            "2\t12\ttrue\ttotal\tpassed\t3\t0\t12\t12\n",
            "3\t12\ttrue\tbuild\tpassed\t20\t0\t12\t12\n",
            "3\t12\ttrue\tobjects\tpassed\t1\t20\t4\t12\n",
            "3\t12\ttrue\ttotal\tfailed\t22\t0\t12\t12\n");
        assert_eq!(recent_work(history,12,true,12)["objects"],Duration::from_secs(8));
        assert_eq!(recent_work_mode(history,12,true,12,true)["objects"],Duration::from_secs(72));
        assert!(recent_work_mode(history,12,false,12,true).is_empty());
        let runtime=history.replace("1\t12\ttrue\ttotal\tpassed\t40",
            "1\t12\ttrue\truntime-build\tpassed\t1\t20\t4\t12\n1\t12\ttrue\ttotal\tpassed\t40")
            .replace("3\t12\ttrue\ttotal\tfailed\t22",
            "3\t12\ttrue\truntime-build\tpassed\t20\t20\t4\t12\n3\t12\ttrue\ttotal\tfailed\t42");
        assert_eq!(recent_work_mode(&runtime,12,true,12,true)["runtime-build"],Duration::from_secs(80));
        // A cheap cold sample must not replace the actual warm estimate.
        let faster_cold=history.replace("objects\tpassed\t18\t20\t4","objects\tpassed\t0.5\t20\t4");
        assert_eq!(recent_work(&faster_cold,12,true,12)["objects"],Duration::from_secs(8));
        assert_eq!(recent_work_mode(&faster_cold,12,true,12,true)["objects"],Duration::from_secs(2));
    }

    #[test]
    fn cold_scheduler_estimates_resist_background_activity_outliers(){
        let mut history=String::from("run_id\tjobs\treuse\tstage\tstatus\twall_seconds\tstart_seconds\tworkers\tcpu_budget\n");
        for (id,objects) in [(1,10),(2,12),(3,11),(4,9),(5,100)]{
            history.push_str(&format!("{id}\t12\ttrue\tbuild\tpassed\t20\t0\t12\t12\n"));
            history.push_str(&format!("{id}\t12\ttrue\tobjects\tpassed\t{objects}\t20\t2\t12\n"));
            history.push_str(&format!("{id}\t12\ttrue\ttotal\tpassed\t{}\t0\t12\t12\n",20+objects));
        }
        assert_eq!(recent_work_mode(&history,12,true,12,true)["objects"],Duration::from_secs(22));
        // The raw timing comparison still reports the actual latest run.
        assert_eq!(comparable_history(&history,12,true,12)["objects"],100.0);
    }

    #[test]
    fn capacity_summary_omits_redundant_stage_limit(){
        assert_eq!(capacity_text(12,12),"Pipeline: 12 workers");
        assert_eq!(capacity_text(24,12),"Pipeline: 12 workers");
        assert_eq!(capacity_text(3,12),"Pipeline: 12 workers, at most 3 concurrent stages");
    }

    #[test]
    fn interrupted_runs_do_not_replace_normal_timing_history(){
        let history=concat!("run_id\tjobs\treuse\tstage\tstatus\twall_seconds\tstart_seconds\tworkers\tcpu_budget\n",
            "1\t12\ttrue\tvalidation\tpassed\t10\t0\t8\t12\n",
            "1\t12\ttrue\ttotal\tpassed\t12\t0\t12\t12\n",
            "2\t12\ttrue\tvalidation\tpassed\t1\t0\t1\t12\n",
            "2\t12\ttrue\ttotal\tpassed\t500\t0\t12\t12\n");
        assert_eq!(comparable_history(history,12,true,12).get("total"),Some(&12.0));
        assert_eq!(recent_work(history,12,true,12)["validation"],Duration::from_secs(80));
        assert!(interrupted_timing(528.906,141.990));
        assert!(!interrupted_timing(18.703,44.178));
    }

    #[test]
    fn timing_baseline_uses_last_complete_matching_run(){
        let history=concat!("run_id\tjobs\treuse\tstage\tstatus\twall_seconds\tstart_seconds\n",
            "1\t2\ttrue\tbuild\tpassed\t4\t0\t12\t12\n",
            "1\t2\ttrue\ttotal\tpassed\t10\t0\t12\t12\n",
            "2\t1\ttrue\ttotal\tpassed\t20\t0\t12\t12\n",
            "3\t2\ttrue\tbuild\tpassed\t9\t0\t12\t12\n",
            "3\t2\ttrue\ttotal\tfailed\t9\t0\t12\t12\n",
            "4\t2\tfalse\ttotal\tpassed\t25\t0\t12\t12\n");
        let baseline=comparable_history(history,2,true,12);
        assert_eq!(baseline.get("total"),Some(&10.0));
        assert_eq!(baseline.get("build"),Some(&4.0));
        assert_eq!(comparable_history(history,2,false,12).get("total"),Some(&25.0));
    }

    #[test]
    fn estimates_use_only_valid_successful_history(){
        let stages=plan(Path::new("fixture"),true,2);
        let previous="stage\tstatus\twall_seconds\tstart_seconds\nbuild\tpassed\t1.5\t0\nvalidation\tfailed\t0.1\t1.5\nobjects\tpassed\tNaN\t0\n";
        let costs=estimates(&stages,previous);
        let cost=|name|costs[stages.iter().position(|stage|stage.name==name).unwrap()];
        assert_eq!(cost("build"),Duration::from_millis(1500));
        assert_eq!(cost("validation"),Duration::from_secs(30));
        assert_eq!(cost("objects"),Duration::from_secs(5));
        let measured=estimates(&stages,"stage\tstatus\twall_seconds\tstart_seconds\tworkers\nvalidation\tpassed\t15.0\t0\t4\n");
        assert_eq!(measured[stages.iter().position(|stage|stage.name=="validation").unwrap()],Duration::from_secs(60));
    }

    #[test]
    fn deferred_validation_receives_full_worker_budget(){
        let mut stages=plan(Path::new("fixture"),false,12);
        defer_validation(&mut stages);
        let limits:Vec<_>=stages.iter().map(|stage|worker_limit(stage.name,12)).collect();
        let costs=vec![Duration::from_secs(3);stages.len()];
        let rows=run_budgeted(&stages,12,12,&limits,&costs,|_,_|Ok(()),|_,_|{}).unwrap();
        assert!(rows.iter().all(|row|row.state==State::Passed));
        let validation=stages.iter().position(|stage|stage.name=="validation").unwrap();
        assert_eq!(rows[validation].workers,12);
        assert!(stages[validation].dependencies.contains(&"runtime-build"));
        assert!(stages[validation].dependencies.contains(&"bridge"));
        assert!(stages[validation].dependencies.contains(&"integration"));
    }

    #[test]
    fn fresh_plan_does_not_request_evidence_reuse(){
        let stages=plan(Path::new("fixture"),false,1);
        let ir=stages.iter().find(|stage|stage.name=="ir-probe").unwrap();
        assert!(!ir.task.args.iter().any(|arg|arg=="--reuse-evidence"));
        let generator=stages.iter().find(|stage|stage.name=="ir").unwrap();
        assert!(!generator.task.args.iter().any(|arg|arg=="--reuse-generation"));
        let objects=stages.iter().find(|stage|stage.name=="objects").unwrap();
        assert!(!objects.task.args.iter().any(|arg|arg=="--reuse-report"));
        assert!(!stages.iter().find(|stage|stage.name=="audit").unwrap().task.args.iter().any(|arg|arg=="--reuse-report"));
        let focused=plan(Path::new("fixture"),true,1);
        assert!(focused.iter().find(|stage|stage.name=="objects").unwrap().task.args.iter().any(|arg|arg=="--reuse-report"));
        assert!(focused.iter().find(|stage|stage.name=="audit").unwrap().task.args.iter().any(|arg|arg=="--reuse-report"));
        for (plan,reuse) in [(&stages,false),(&focused,true)]{
            let production=plan.iter().find(|stage|stage.name=="production").unwrap();
            assert!(production.task.args.iter().any(|arg|arg=="--probe-production"));
            assert_eq!(production.task.args.iter().any(|arg|arg=="--reuse-report"),reuse);
        }
        let validation=stages.iter().find(|stage|stage.name=="validation").unwrap();
        assert!(validation.task.environment.iter().any(|(key,value)|key=="OLDFRAME_PIPELINE_REUSE"&&value=="0"));
    }
}

//! Bounded experimental leaf admission. The last accepted manifest is never replaced by a failed trial.
use oldframe_tools::{discovery_frontier,production_admission as admission,remill_bridge_select,write_report};
use serde_json::{json,Value};
use std::{collections::BTreeSet,env,fs,path::{Path,PathBuf},process::Command};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;

fn read(path:&Path)->Result<Value>{Ok(serde_json::from_slice(&fs::read(path)?)?)}

fn checked(command:&mut Command)->Result<()>{
    let status=command.status()?;
    if !status.success(){return Err(format!("command failed ({status}): {command:?}").into());}
    Ok(())
}

fn cargo()->Command{Command::new(env::var_os("CARGO").unwrap_or_else(||"cargo".into()))}

fn tool(name:&str)->Command{
    let mut command=cargo();
    command.args(["run","--quiet","--release","--offline","--locked","--manifest-path","tools/native-cli/Cargo.toml",
        "--target-dir","target/native-cli","--bin",name,"--"]);
    command
}

fn build_trial(executable:&Path,manifest:&Path,expand:usize)->Result<()>{
    checked(tool("oldframe-startup-generate").arg(executable)
        .args(["--analysis-index","target/ida-analysis.json","--analysis-cache","target/analysis-worklist-cache.json",
            "--analysis-expand",&expand.to_string(),"--admissions"]).arg(manifest))?;
    checked(cargo().args(["build","--quiet","--offline","--locked","--bins"]))?;
    Ok(())
}

fn checkpoints(executable:&Path)->Result<()>{
    checked(tool("oldframe-startup-verification").arg("--verify").arg(executable)
        .args(["--native","target/debug/warframe-u51-decoder-recomp.exe","--summary"])
        .env_remove("OLDFRAME_VERIFY_ONLY_CHECKPOINT")
        .env_remove("OLDFRAME_VERIFY_DIRTY_CHECKPOINT"))
}

fn blocker(path:&Path)->Result<(u64,String)>{
    match discovery_frontier::production_outcome(Path::new("target/debug/oldframe-game.exe"),path)?{
        discovery_frontier::ProductionOutcome::Blocked{address,kind}=>Ok((address,kind)),
        other=>Err(format!("production outcome {other:?}; no new recognized blocker (see {})",oldframe_tools::logging::path_text(&path)).into()),
    }
}

fn persist(path:&Path,manifest:&Value)->Result<()>{
    // Publish only a fully written manifest; Windows rename does not replace an existing destination.
    let backup=path.with_extension("previous.json");
    let pending=path.with_extension("pending.json");
    write_report(&pending,manifest)?;
    if path.exists(){
        if backup.exists(){fs::remove_file(&backup)?;}
        fs::rename(path,&backup)?;
    }
    if let Err(error)=fs::rename(&pending,path){
        if backup.exists(){fs::rename(&backup,path)?;}
        return Err(error.into());
    }
    Ok(())
}

fn run()->Result<()>{
    let mut args=env::args_os().skip(1);
    let installation=PathBuf::from(args.next().ok_or("missing installation directory")?);
    let mut steps=4usize;
    let mut expand=256usize;
    while let Some(flag)=args.next(){
        let value=args.next().ok_or("missing option value")?;
        match flag.to_str(){
            Some("--steps")=>steps=value.to_str().ok_or("invalid steps")?.parse()?,
            Some("--analysis-expand")=>expand=value.to_str().ok_or("invalid expansion")?.parse()?,
            _=>return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    if !(1..=32).contains(&steps)||expand==0{return Err("steps must be 1..32 and expansion must be positive".into());}
    if oldframe_tools::remill_bridge_build::TARGET!=admission::PRODUCTION_TARGET{
        return Err("experimental production leaf admission requires the x64 bridge; use the normal iterate-next pipeline or verify-leaf for x86 reference evidence".into());
    }
    for key in ["OLDFRAME_COMPARE_STARTUP","OLDFRAME_COMPARE_STARTUP_STAGES","OLDFRAME_COMPARE_STARTUP_POLICY"]{
        if env::var_os(key).is_some_and(|v|!v.is_empty()){return Err(format!("clear {key} before experimental iteration").into());}
    }
    let executable=installation.join("Warframe.exe").canonicalize()?;
    let image=fs::read(&executable)?;
    let index=admission::digest(&fs::read("target/ida-analysis.json")?);
    let ir=Path::new("target/translation-ir");
    oldframe_tools::ir_probe::checked_manifest(&image,ir,Path::new("target/ida-analysis.json"))?;
    let directory=oldframe_tools::logging::native_path("target/production-iteration");
    let _writer=oldframe_tools::lock_output(&directory)?;
    let accepted_path=directory.join("accepted.json");
    let trial_path=directory.join("trial.json");
    let backup=accepted_path.with_extension("previous.json");
    if !accepted_path.exists()&&backup.exists(){
        fs::rename(&backup,&accepted_path)?;
        println!("Recovered last accepted manifest from interrupted publication");
    }
    let mut accepted=if accepted_path.exists(){read(&accepted_path)?}else{admission::empty(&image,&index)};
    admission::validated_addresses(&image,&index,ir,&accepted)?;
    if !accepted_path.exists(){persist(&accepted_path,&accepted)?;}
    // Always reconstruct accepted generated source and binaries first, including after interrupted trials.
    build_trial(&executable,&accepted_path,expand)?;
    checkpoints(&executable)?;
    let(mut pc,mut kind)=blocker(&directory.join("baseline.log"))?;
    let mut seen=BTreeSet::new();
    let history_path=directory.join("history.json");
    let history_identity=admission::proof_identity(&image,&index);
    let mut history:Vec<Value>=if history_path.exists(){
        let saved=read(&history_path)?;
        if saved["identity"]==history_identity &&
            saved["sha256"]==admission::digest(&serde_json::to_vec(&saved["rows"])?){
            serde_json::from_value(saved["rows"].clone())?
        }else{
            // Preserve incompatible history for investigation, never reuse it as proof.
            let archive=directory.join(format!("history-{}.json",admission::digest(&fs::read(&history_path)?)));
            fs::copy(&history_path,archive)?;
            Vec::new()
        }
    }else{Vec::new()};
    let save_history=|rows:&[Value]|->Result<()>{
        write_report(&history_path,&json!({"identity":history_identity,"rows":rows,
            "sha256":admission::digest(&serde_json::to_vec(rows)?)}))
    };
    let unicorn=oldframe_tools::unicorn_location::resolve(None)?;
    for step in 1..=steps{
        println!("Production iteration {step}/{steps}: {pc:#x} ({kind})");
        if kind!="untranslated_address"||!seen.insert(pc){
            println!("Stopped: host import, indirect control flow or repeated blocker requires investigation.");
            break;
        }
        let selection=match remill_bridge_select::select_leaf(&image,ir,pc){
            Ok(selection) if selection["native_leaves"][0]["memory"].is_null()=>selection,
            Ok(_)=>{println!("Stopped: candidate requires a memory-access contract.");break;}
            Err(error)=>{println!("Stopped: {error}");break;}
        };
        let proof=directory.join(format!("leaf-{pc:x}"));
        let attempt=(||->Result<(Value,u64,String)>{
            checked(tool("oldframe-remill-bridge-probe").arg(&installation)
                .args(["--leaf",&format!("{pc:#x}"),"--cases","256","--output"]).arg(&proof).arg("--unicorn").arg(&unicorn))?;
            let report=read(&proof.join("report.json"))?;
            if report["targeted_leaf"]["candidate"]!=selection["native_leaves"][0]{return Err("targeted proof changed candidate".into());}
            let mut candidate=accepted.clone();
            admission::append(&mut candidate,report)?;
            admission::validated_addresses(&image,&index,ir,&candidate)?;
            write_report(&trial_path,&candidate)?;
            build_trial(&executable,&trial_path,expand)?;
            checkpoints(&executable)?;
            let (next,next_kind)=blocker(&directory.join(format!("trial-{pc:x}.log")))?;
            if next==pc||seen.contains(&next){return Err("trial did not reach a new observed blocker".into());}
            Ok((candidate,next,next_kind))
        })();
        match attempt{
            Ok((candidate,next,next_kind))=>{
                if let Err(error)=persist(&accepted_path,&candidate){
                    build_trial(&executable,&accepted_path,expand)?;
                    checkpoints(&executable)?;
                    return Err(error);
                }
                accepted=candidate;
                history.push(json!({"sequence":history.len()+1,"step":step,"address":format!("{pc:#x}"),"status":"experimental_admitted",
                    "next":format!("{next:#x}"),"next_kind":next_kind}));
                save_history(&history)?;
                println!("Accepted bounded leaf {pc:#x}; next observed blocker {next:#x}");
                pc=next;
                kind=next_kind;
            }
            Err(error)=>{
                history.push(json!({"sequence":history.len()+1,"step":step,"address":format!("{pc:#x}"),"status":"rejected","reason":error.to_string()}));
                save_history(&history)?;
                println!("Rejected {pc:#x}: {error}. Restoring accepted generated source and binaries.");
                build_trial(&executable,&accepted_path,expand)?;
                checkpoints(&executable)?;
                break;
            }
        }
    }
    println!("Experimental iteration stopped at {pc:#x} ({kind}); accepted manifest: {}",oldframe_tools::logging::path_text(&accepted_path));
    checked(tool("oldframe-discovery-frontier").args(["target/startup-discovery.json","target/ida-analysis.json","--agent-limit","12","--blocker",&format!("{pc:#x}")]))?;
    Ok(())
}

fn main(){if let Err(error)=run(){eprintln!("{error}");std::process::exit(1);}}

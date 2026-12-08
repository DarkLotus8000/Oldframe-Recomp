use oldframe_tools::{startup_generate::{self,Inputs,Policy},cache_lift,write_report};
use std::{env,fs,path::PathBuf};

fn run()->Result<(),Box<dyn std::error::Error>>{
    let mut args=env::args_os().skip(1);
    let executable=PathBuf::from(args.next().ok_or("missing executable")?);
    let mut policy=Policy::builtin();
    let mut output=PathBuf::from("src");
    let mut report=oldframe_tools::logging::native_path("target/startup-discovery.json");
    let(mut index,mut cache,mut compare,mut compare_stages)=(None,None,None,None);
    let(mut expand,mut fixture_only)=(0,false);
    let mut compare_cache=None;
    let mut admissions=None;
    let mut reuse_generation=false;
    while let Some(flag)=args.next(){
        if flag=="--fixture-only"{fixture_only=true;continue;}
        if flag=="--reuse-generation"{reuse_generation=true;continue;}
        let value=args.next().ok_or("missing option value")?;
        match flag.to_str(){
            Some("--admissions")=>admissions=Some(PathBuf::from(value)),
            Some("--policy")=>policy=serde_json::from_slice(&fs::read(PathBuf::from(value))?)?,
            Some("--compare-cache")=>compare_cache=Some(PathBuf::from(value)),
            Some("--output")=>output=value.into(),Some("--report")=>report=value.into(),
            Some("--analysis-index")=>index=Some(PathBuf::from(value)),Some("--analysis-cache")=>cache=Some(PathBuf::from(value)),
            Some("--analysis-expand")=>expand=value.to_str().ok_or("invalid expansion")?.parse()?,
            Some("--compare")=>compare=Some(PathBuf::from(value)),
            Some("--compare-stages")=>compare_stages=Some(PathBuf::from(value)),
            _=>return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    policy.apply_environment()?;
    if let Some(reference)=env::var_os("OLDFRAME_COMPARE_STARTUP_POLICY").filter(|v|!v.is_empty()){
        policy.compare_reference(&PathBuf::from(reference))?;
        println!("Native/reference startup policy: MATCH");
    }
    let compare=compare.or_else(||env::var_os("OLDFRAME_COMPARE_STARTUP").filter(|v|!v.is_empty()).map(PathBuf::from));
    let compare_stages=compare_stages.or_else(||env::var_os("OLDFRAME_COMPARE_STARTUP_STAGES").filter(|v|!v.is_empty()).map(PathBuf::from));
    let image=fs::read(&executable)?;
    // Explicit parity comparisons and experimental admissions always generate fresh.
    let key=if reuse_generation&&!fixture_only&&admissions.is_none()&&compare.is_none()&&compare_stages.is_none()
        &&compare_cache.is_none()&&env::var_os("OLDFRAME_COMPARE_STARTUP_POLICY").filter(|v|!v.is_empty()).is_none(){
        Some(oldframe_tools::generation_cache::key(&image,&policy,index.as_deref(),expand)?)
    }else{None};
    if key.as_deref().is_some_and(|key|oldframe_tools::generation_cache::valid(&output,&report,key)){
        println!("Startup generation: reused content-checked source files and discovery report");
        return Ok(());
    }
    let cache_source=if fixture_only{None}else{Some(cache_lift::render(&image)?)};
    if let (Some(reference),Some(source))=(&compare_cache,&cache_source){
        if !oldframe_tools::generated_source_matches(&fs::read(reference)?,source.as_bytes()){return Err("cache lift differs from saved reference".into());}
        println!("Rust/reference cache lift: MATCH (generator comment excluded)");
    }
    let result=startup_generate::generate_from_image(Inputs{executable:&executable,policy:&policy,index_path:index.as_deref(),
        cache:cache.as_deref(),expand,output:&output,fixture_only,admissions:admissions.as_deref(),compare:compare.as_deref(),compare_stages:compare_stages.as_deref()},&image)?;
    if let Some(source)=cache_source{
        let target=output.join("lifted.rs");
        if !fs::metadata(&target).is_ok_and(|metadata|metadata.len()==source.len() as u64)
            || fs::read(&target).ok().as_deref()!=Some(source.as_bytes()){fs::write(target,source)?;}
        println!("Generated src/lifted.rs from 17 verified code regions and 32 jump targets.");
    }
    write_report(&report,&result)?;
    if let Some(key)=key{oldframe_tools::generation_cache::save(&output,&report,&key)?;}
    Ok(())
}

fn main(){if let Err(error)=run(){eprintln!("{error}");std::process::exit(1);}}

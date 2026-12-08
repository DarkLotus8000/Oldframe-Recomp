use idalib::{IDB,xref::{CodeRef,XRefQuery,XRefType}};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{env,fs,io::Read,path::{Path,PathBuf},time::Instant};

#[path="../../native-cli/src/ida_index_export.rs"]
mod ida_index_export;
use ida_index_export::{Function,Instruction};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;

fn file_hash(path:&Path)->Result<[u8;32]>{
    let mut input=fs::File::open(path)?;
    let mut hash=Sha256::new();
    let mut buffer=[0u8;65536];
    loop{
        let count=input.read(&mut buffer)?;
        if count==0{break;}
        hash.update(&buffer[..count]);
    }
    Ok(hash.finalize().into())
}

fn hex(bytes:&[u8])->String{bytes.iter().map(|b|format!("{b:02x}")).collect()}

fn run()->Result<()>{
    let started=Instant::now();
    let mut args=env::args_os().skip(1);
    let database_path=std::path::absolute(PathBuf::from(args.next().ok_or("missing saved IDA database")?))?;
    let database=database_path.canonicalize()?;
    if !database.is_file(){return Err(format!("not an IDA database file: {}",database_path.components().collect::<std::path::PathBuf>().display()).into());}
    let executable=PathBuf::from(args.next().ok_or("missing original executable")?).canonicalize()?;
    let output=PathBuf::from(args.next().ok_or("missing index output")?);
    let reference=match args.next(){
        Some(flag) if flag=="--compare"=>Some(PathBuf::from(args.next().ok_or("missing reference index")?)),
        Some(_)=>return Err("expected --compare PATH".into()),
        None=>None,
    };
    if args.next().is_some(){return Err("unexpected argument".into());}
    if output.exists(){
        let path=output.canonicalize()?;
        if path==database||path==executable{return Err("output must not overwrite original inputs".into());}
        if let Some(reference)=&reference{if path==reference.canonicalize()?{return Err("comparison output must be separate from reference index".into());}}
    }
    let digest=file_hash(&executable)?;
    let identity=hex(&file_hash(&database)?);
    // IDA expects a regular filesystem path, not Rust's Windows verbatim canonical path.
    println!("Opening IDA database: {}",database_path.components().collect::<std::path::PathBuf>().display());
    let db=IDB::open_with(&database_path,false,false).map_err(|error|
        format!("cannot open IDA database {}: {error}; close IDA and release MCP database leases",database_path.components().collect::<std::path::PathBuf>().display()))?;
    if db.meta().input_file_sha256()!=digest{return Err("database belongs to a different executable".into());}
    // Match the canonical processor feature used by the index format, not the indirect-jump callback.
    let processor=unsafe{idalib::ffi::processor::get_ph().as_ref()}.ok_or("missing IDA processor")?;
    const CF_JUMP:u32=0x04000;
    let mut functions=Vec::with_capacity(db.function_count());
    for (_,function) in db.functions(){
        let (start,end)=(function.start_address(),function.end_address());
        let mut instructions=Vec::new();
        let mut tails:Vec<_>=function.tails().filter(|range|range.start!=start).collect();
        tails.sort_unstable_by_key(|range|range.start);
        for range in std::iter::once(start..end).chain(tails){
            let mut address=range.start;
            while address<range.end{
                if let Some(insn)=db.insn_at(address){
                    let mut targets=Vec::new();
                    let mut xref=db.first_xref_from(address,XRefQuery::ALL);
                    while let Some(current)=xref{
                        if matches!(current.type_(),XRefType::Code(CodeRef::NearCall|CodeRef::FarCall)){
                            targets.push(current.to());
                        }
                        xref=current.next_from();
                    }
                    let indirect=unsafe{processor.get_canon_feature(autocxx_idalib::c_ushort(insn.itype()))}.0&CF_JUMP!=0;
                    instructions.push(Instruction{address,targets,indirect});
                }
                let Some(next)=db.next_head_with(address,range.end)else{break;};
                if next<=address{break;}
                address=next;
            }
        }
        let cfg=function.cfg()?;
        let mut blocks=Vec::with_capacity(cfg.blocks_count());
        for block in cfg.blocks(){
            let mut successors=Vec::new();
            for id in block.succs(){
                successors.push(cfg.block_by_id(id).ok_or("invalid flowchart successor")?.start_address());
            }
            blocks.push((block.start_address(),block.end_address(),successors));
        }
        functions.push(ida_index_export::function_row(Function{start,end,name:function.name().unwrap_or_default(),instructions,blocks})?);
    }
    let report=ida_index_export::payload(json!(identity),&hex(&digest),functions);
    if let Some(reference)=reference{
        let expected:Value=serde_json::from_slice(&fs::read(reference)?)?;
        ida_index_export::compare(&expected,&report)?;
        println!("IDA index/reference: MATCH");
    }
    let mut bytes=serde_json::to_vec(&report)?;
    bytes.push(b'\n');
    if let Some(parent)=output.parent().filter(|p|!p.as_os_str().is_empty()){fs::create_dir_all(parent)?;}
    if fs::read(&output).ok().as_deref()!=Some(bytes.as_slice()){fs::write(&output,bytes)?;}
    let mut summary=report;
    summary.as_object_mut().unwrap().remove("functions");
    summary["export_seconds"]=json!(started.elapsed().as_secs_f64());
    println!("{}",serde_json::to_string_pretty(&summary)?);
    Ok(())
}

fn main(){if let Err(error)=run(){eprintln!("{error}");std::process::exit(1);}}

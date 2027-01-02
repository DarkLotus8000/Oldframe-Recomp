use oldframe_tools::{logging,pdb_identity};
use serde_json::json;
use std::{env,fs,io::Write,path::PathBuf};

fn run()->Result<(),Box<dyn std::error::Error>>{
    let mut args=env::args_os().skip(1);
    let executable=PathBuf::from(args.next().ok_or("missing executable")?);
    let pdb=PathBuf::from(args.next().ok_or("missing PDB")?);
    let output=PathBuf::from(args.next().ok_or("missing new JSON report path")?);
    if args.next().is_some(){return Err("unexpected extra argument".into());}
    let(machine,public)=pdb_identity::inspect_native_functions(&fs::read(executable)?,&mut fs::File::open(pdb)?)?;
    let count=public.symbols.len();
    let report=json!({"architecture":if machine==0x8664{"x86-64"}else{"x86"},
        "guid_bytes":public.guid_bytes,"age":public.age,"public_function_addresses":count,"symbols":public.symbols});
    let mut file=fs::OpenOptions::new().write(true).create_new(true).open(&output)?;
    serde_json::to_writer_pretty(&mut file,&report)?;
    file.write_all(b"\n")?;
    logging::pass(format!("{count} public function addresses; report: {}",logging::path_text(&output)));
    Ok(())
}

fn main(){
    if let Err(error)=run(){logging::error(error);std::process::exit(1);}
}

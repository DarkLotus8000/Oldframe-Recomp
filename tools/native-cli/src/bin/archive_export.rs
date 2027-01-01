use oldframe_tools::{archive_export,logging};
use std::{env,path::PathBuf};

fn run()->Result<(),Box<dyn std::error::Error>>{
    let mut args=env::args_os().skip(1);
    let first=args.next().ok_or("missing TOC path, --directory or --reorganize")?;
    if first=="--directory"||first=="--reorganize"{
        let directory=PathBuf::from(args.next().ok_or("missing archive directory")?);
        let output=PathBuf::from(args.next().ok_or("missing new output directory")?);
        if args.next().is_some(){return Err("usage: oldframe-archive-export --directory|--reorganize SOURCE OUTPUT".into());}
        let report=if first=="--reorganize"{archive_export::reorganize(&directory,&output)?}else{archive_export::export_directory(&directory,&output)?};
        if report["complete"]!=true{return Err(format!("{} archive pairs failed; manifest: {}",report["failed_archives"],logging::path_text(&output.join("manifest.json"))).into());}
        logging::pass(format!("Exported {} entries; {} of {} archive pairs; {} fallback entries; manifest: {}",report["entry_count"],
            report["completed_archives"],report["archive_count"],report["fallback_entries"],logging::path_text(&output.join("manifest.json"))));
        return Ok(());
    }
    let toc=PathBuf::from(first);
    let data=PathBuf::from(args.next().ok_or("missing archive data path")?);
    let output=PathBuf::from(args.next().ok_or("missing new output directory")?);
    if args.next().is_some(){return Err("usage: oldframe-archive-export TOC DATA OUTPUT".into());}
    let report=archive_export::export(&toc,&data,&output)?;
    logging::pass(format!("Exported {} entries; manifest: {}",report["entry_count"],logging::path_text(&output.join("manifest.json"))));
    Ok(())
}

fn main(){
    if let Err(error)=run(){logging::error(error);std::process::exit(1);}
}

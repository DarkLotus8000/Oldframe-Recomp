use oldframe_tools::{archive_export,logging,write_report};
use oldframe_tools::archive_export::metadata_export;
use std::{env,path::PathBuf};

fn run()->Result<(),Box<dyn std::error::Error>>{
    let mut args=env::args_os().skip(1);
    let first=args.next().ok_or("missing TOC path, --directory, --reorganize, --inspect or --convert-metadata")?;
    if first=="--convert-metadata"{
        let directory=PathBuf::from(args.next().ok_or("missing merged export directory")?);
        let output=PathBuf::from(args.next().ok_or("missing new metadata output directory")?);
        if args.next().is_some(){return Err("usage: oldframe-archive-export --convert-metadata SOURCE OUTPUT".into());}
        let report=metadata_export::convert(&directory,&output)?;
        if report["failed_variants"].as_u64().unwrap_or(0)!=0{
            return Err(format!("{} metadata variants failed; manifest: {}",report["failed_variants"],logging::path_text(&output.join("manifest.json"))).into());
        }
        logging::pass(format!("Converted {} package records; {} language entries; output: {}",
            report["package_records"],report["language_entries"],logging::path_text(&output)));
        return Ok(());
    }
    if first=="--inspect"{
        let directory=PathBuf::from(args.next().ok_or("missing merged export directory")?);
        let output=PathBuf::from(args.next().ok_or("missing inspection report path")?);
        if args.next().is_some(){return Err("usage: oldframe-archive-export --inspect SOURCE REPORT".into());}
        let report=archive_export::inspect(&directory)?;
        write_report(&output,&report)?;
        println!("Fallback entries: {}; reasons: {}",report["fallback_entries"],report["fallback_reasons"]);
        logging::pass(format!("Inspection: {}",logging::path_text(&output)));
        return Ok(());
    }
    if first=="--directory"||first=="--reorganize"{
        let directory=PathBuf::from(args.next().ok_or("missing archive directory")?);
        let output=PathBuf::from(args.next().ok_or("missing new output directory")?);
        let workers=if let Some(flag)=args.next(){
            if first!="--directory"||flag!="--workers"{return Err("expected --workers N or auto for directory extraction".into());}
            let value=args.next().ok_or("missing worker count")?;
            let workers=if value=="auto"{archive_export::default_workers()}
                else{value.to_str().ok_or("invalid worker count")?.parse::<usize>()?};
            if !(1..=1024).contains(&workers){return Err("workers must be 1..1024".into());}
            workers
        }else{archive_export::default_workers()};
        if args.next().is_some(){return Err("unexpected extra argument".into());}
        let report=if first=="--reorganize"{archive_export::reorganize(&directory,&output)?}
            else{archive_export::export_directory_with_workers(&directory,&output,workers)?};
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

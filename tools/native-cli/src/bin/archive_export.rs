use oldframe_tools::{archive_export,logging,write_report};
use oldframe_tools::archive_export::{asset_inventory,audio_batch,metadata_export,model_inventory,texture_batch,texture_blocks};
use std::{env,path::PathBuf};

fn run()->Result<(),Box<dyn std::error::Error>>{
    let mut args=env::args_os().skip(1);
    let first=args.next().ok_or("missing archive action or input path")?;
    if first=="--inventory"{
        let directory=PathBuf::from(args.next().ok_or("missing merged export directory")?);
        let output=PathBuf::from(args.next().ok_or("missing inventory report path")?);
        let probe=match args.next(){None=>false,Some(flag) if flag=="--probe"=>true,
            _=>return Err("expected --probe or no additional argument".into())};
        if args.next().is_some(){return Err("unexpected extra argument".into());}
        let report=asset_inventory::inventory(&directory,probe)?;
        write_report(&output,&report)?;
        if report["probe_errors"].as_u64().unwrap_or(0)!=0{
            return Err(format!("{} asset probes failed; report: {}",report["probe_errors"],logging::path_text(&output)).into());
        }
        logging::pass(format!("{} extensions; {} extensionless entries; {} total entries; report: {}",
            report["extension_count"],report["extensionless_count"],report["entries"],logging::path_text(&output)));
        return Ok(());
    }
    if first=="--extension-summary"||first=="--preview-textures"{
        let source=PathBuf::from(args.next().ok_or("missing merged export directory")?);
        let output=PathBuf::from(args.next().ok_or("missing output path")?);
        let chunks=match args.next(){
            None=>None,
            Some(flag) if first=="--preview-textures"&&flag=="--chunk-evidence"=>
                Some(PathBuf::from(args.next().ok_or("missing chunk evidence report")?)),
            _=>return Err("unexpected extra argument".into()),
        };
        if args.next().is_some(){return Err("unexpected extra argument".into());}
        if first=="--extension-summary"{
            let report=asset_inventory::extension_summary(&source)?;
            write_report(&output,&report)?;
            logging::pass(format!("{} extensions; {} extensionless entries; {} total entries; report: {}",
                report["extension_count"],report["extensionless_entries"],report["total_entries"],logging::path_text(&output)));
        }else{
            let report=if let Some(chunks)=chunks.as_deref(){texture_batch::preview_with_chunks(&source,&output,Some(chunks))?}
                else{texture_batch::preview(&source,&output)?};
            if report["errors"]!=0{return Err(format!("{} texture preview errors; report: {}",report["errors"],logging::path_text(&output.join("manifest.json"))).into());}
            let evidence=if chunks.is_some(){format!("; {} chunk-evidence previews; {} with mip-filter differences (diagnostic only)",
                report["chunk_evidence_previews"],report["chunk_previews_with_spatial_differences"])}else{String::new()};
            logging::pass(format!("{}/{} texture assets usable; {} generated previews; {} already standard; {} additional mip payloads unverified{evidence}; {} organized variant previews; {} unmapped previews; report: {}",
                report["usable"],report["assets"],report["previews"],report["standard_assets"],report["unverified_additional_mips"],
                report["organized_fallback_previews"],report["unmapped_previews"],logging::path_text(&output.join("manifest.json"))));
        }
        return Ok(());
    }
    if first=="--inspect-models"{
        let source=PathBuf::from(args.next().ok_or("missing merged export directory")?);
        let output=PathBuf::from(args.next().ok_or("missing model report path")?);
        if args.next().is_some(){return Err("unexpected extra argument".into());}
        let report=model_inventory::inspect(&source)?;
        write_report(&output,&report)?;
        if report["probe_errors"]!=0{return Err(format!("{} model probes failed; report: {}",report["probe_errors"],logging::path_text(&output)).into());}
        logging::pass(format!("{} model candidate entries inspected; {} unique logical paths; {} standard format signatures; {} header/base families; report: {}",
            report["candidate_entries"],report["logical_paths"],report["standard_signatures"],report["header_base_families"],logging::path_text(&output)));
        return Ok(());
    }
    if first=="--texture-chunks"{
        let source=PathBuf::from(args.next().ok_or("missing merged export directory")?);
        let original=PathBuf::from(args.next().ok_or("missing original cache directory")?);
        let output=PathBuf::from(args.next().ok_or("missing report path")?);
        if args.next().is_some(){return Err("unexpected extra argument".into());}
        let report=texture_batch::chunk_evidence(&source,&original)?;
        write_report(&output,&report)?;
        logging::pass(format!("{} original texture entries inspected; report: {}",report["entries"],logging::path_text(&output)));
        return Ok(());
    }
    if first=="--preview-audio"{
        let source=PathBuf::from(args.next().ok_or("missing merged export directory")?);
        let output=PathBuf::from(args.next().ok_or("missing new audio output directory")?);
        if args.next().is_some(){return Err("unexpected extra argument".into());}
        let report=audio_batch::preview(&source,&output)?;
        if report["errors"]!=0{return Err(format!("{} audio preview errors; report: {}",report["errors"],logging::path_text(&output.join("manifest.json"))).into());}
        let standard=if report["standard_copies"]==0{String::new()}else{format!("; {} standard audio copies",report["standard_copies"])};
        logging::pass(format!("{}/{} audio assets exported; {} PCM WAV; {} XWMA{standard}; report: {}",
            report["exported"],report["assets"],report["pcm_wav"],report["xwma"],logging::path_text(&output.join("manifest.json"))));
        return Ok(());
    }
    if first=="--inspect-file"{
        let input=PathBuf::from(args.next().ok_or("missing input file")?);
        let output=PathBuf::from(args.next().ok_or("missing report path")?);
        if args.next().is_some(){return Err("unexpected extra argument".into());}
        let report=asset_inventory::probe_file(&input)?;
        write_report(&output,&report)?;
        logging::pass(format!("File signature: {}; report: {}",report["kind"],logging::path_text(&output)));
        return Ok(());
    }
    use texture_blocks::{BlockFormat,OutputFormat};
    let texture=match first.to_str(){
        Some("--bc1-png")=>Some((BlockFormat::Bc1,OutputFormat::ColorPng)),
        Some("--bc1-dds")=>Some((BlockFormat::Bc1,OutputFormat::Dds)),
        Some("--reordered-bc1-png")=>Some((BlockFormat::ReorderedBc1,OutputFormat::ColorPng)),
        Some("--reordered-bc1-dds")=>Some((BlockFormat::ReorderedBc1,OutputFormat::Dds)),
        Some("--bc5-normal-png")=>Some((BlockFormat::Bc5,OutputFormat::NormalPng)),
        Some("--bc5-dds")=>Some((BlockFormat::Bc5,OutputFormat::Dds)),
        Some("--reordered-dxt3-png")=>Some((BlockFormat::ReorderedDxt3,OutputFormat::ColorPng)),
        Some("--reordered-dxt3-dds")=>Some((BlockFormat::ReorderedDxt3,OutputFormat::Dds)),
        Some("--reordered-dxt5-normal-png")=>Some((BlockFormat::ReorderedDxt5,OutputFormat::NormalPng)),
        Some("--reordered-dxt5-png")=>Some((BlockFormat::ReorderedDxt5,OutputFormat::ColorPng)),
        Some("--reordered-dxt5-dds")=>Some((BlockFormat::ReorderedDxt5,OutputFormat::Dds)),
        _=>None,
    };
    if let Some((format,output_format))=texture{
        let input=PathBuf::from(args.next().ok_or("missing texture input")?);
        let output=PathBuf::from(args.next().ok_or("missing output file")?);
        let width=args.next().ok_or("missing width")?.to_str().ok_or("invalid width")?.parse::<u32>()?;
        let height=args.next().ok_or("missing height")?.to_str().ok_or("invalid height")?.parse::<u32>()?;
        let order=args.next().ok_or("missing mip order")?;
        if args.next().is_some(){return Err("unexpected extra argument".into());}
        let count=texture_blocks::convert(&input,&output,width,height,order.to_str().ok_or("invalid mip order")?,format,output_format)?;
        logging::pass(format!("Converted {width}x{height} {}; {count} input mip level(s); output: {}",format.name(),logging::path_text(&output)));
        return Ok(());
    }
    if first=="--convert-metadata"{
        let directory=PathBuf::from(args.next().ok_or("missing merged export directory")?);
        let output=PathBuf::from(args.next().ok_or("missing new metadata output directory")?);
        if args.next().is_some(){return Err("usage: oldframe-archive-export --convert-metadata SOURCE OUTPUT".into());}
        let report=metadata_export::convert(&directory,&output)?;
        if report["failed_variants"].as_u64().unwrap_or(0)!=0{
            return Err(format!("{} metadata variants failed; manifest: {}",report["failed_variants"],logging::path_text(&output.join("manifest.json"))).into());
        }
        let counts=[("package_paths","package paths"),("language_entries","language entries"),
            ("dependency_paths","dependency paths"),("dependency_references","dependency references")]
            .into_iter().filter_map(|(key,label)|report[key].as_u64().map(|count|format!("{count} {label}")))
            .collect::<Vec<_>>();
        let mut summary=if counts.is_empty(){"Converted metadata".to_owned()}else{format!("Converted {}",counts.join("; "))};
        if report.get("preprocess_metadata").is_some(){summary.push_str("; preprocess strings");}
        logging::pass(format!("{summary}; output: {}",logging::path_text(&output)));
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

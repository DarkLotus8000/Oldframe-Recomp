//! Conservative batch previews of locally supplied block-compressed files.
use super::{asset_inventory,texture_blocks};
use super::texture_blocks::BlockFormat;
use serde_json::{json,Value};
use std::{collections::{BTreeMap,BTreeSet},fs,io::{Read,Seek,SeekFrom},path::Path};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;

fn image_extension(path:&str)->bool{
    matches!(asset_inventory::extension(path).as_str(),
        ".png"|".bmp"|".tga"|".dds"|".jpg"|".jpeg"|".tif"|".tiff"|".gif"|".webp"|".ico")
}

fn metadata_codec_matches(format:BlockFormat,kind:Option<u64>,code:Option<u64>)->bool{
    if kind==Some(171){return format==BlockFormat::ReorderedYCoCg&&code==Some(3);}
    (matches!(kind,Some(163|184))||kind==Some(164)&&format==BlockFormat::ReorderedDxt3)&&match format{
        BlockFormat::Bc1|BlockFormat::ReorderedBc1=>matches!(code,Some(0|1)),
        BlockFormat::Dxt5|BlockFormat::ReorderedDxt5=>code==Some(3),
        BlockFormat::ReorderedDxt3=>code==Some(2),
        BlockFormat::Bgra8=>code==Some(10),
        _=>false,
    }
}

// Use exact metadata to disambiguate equal-size rectangular mip chains
// before evaluating their spatial agreement. BC1 still tests both layouts.
fn metadata_candidates(signature:&Value,size:usize)->Option<Vec<(BlockFormat,u32,u32)>>{
    let layout=&signature["texture_layout_candidate"];
    if layout.get("faces").is_some()||layout.get("depth").is_some(){return None;}
    let code=layout["format_code"].as_u64()?;
    let count=usize::try_from(layout["base_mip_count"].as_u64()?).ok()?;
    let formats:&[BlockFormat]=match code{
        0|1=>&[BlockFormat::Bc1,BlockFormat::ReorderedBc1],
        2=>&[BlockFormat::ReorderedDxt3],
        3 if signature["type"]==171=>&[BlockFormat::ReorderedYCoCg],
        3=>&[BlockFormat::Dxt5,BlockFormat::ReorderedDxt5],
        10=>&[BlockFormat::Bgra8],
        _=>return None,
    };
    let w=u32::try_from(layout["base_width"].as_u64()?).ok()?;
    let h=u32::try_from(layout["base_height"].as_u64()?).ok()?;
    let dims:Vec<_>=formats.iter().copied().filter(|&format|
        metadata_codec_matches(format,signature["type"].as_u64(),Some(code)))
        .flat_map(|format|texture_blocks::metadata_dimensions(format,w,h,count,size)).collect();
    // Preserve the established inference path for BC1/DXT5
    // when the metadata cannot describe the complete payload.
    if dims.is_empty()&&signature["type"]!=171&&matches!(code,0|1|3){None}else{Some(dims)}
}

fn preview_count(stats:&BTreeMap<String,usize>)->usize{
    ["bc1_candidate","dxt5_candidate","reordered_dxt5_candidate","reordered_dxt3_candidate","bgra_candidate","cube_candidate","volume_candidate","ycocg_candidate"]
        .into_iter().map(|name|stats.get(name).copied().unwrap_or(0)).sum()
}

fn write_preview(output:&Path,physical:&str,bytes:&[u8])->Result<String>{
    let filename=format!("{physical}.preview.png");
    let destination=output.join(&filename);
    fs::create_dir_all(destination.parent().ok_or("missing output parent")?)?;
    let mut file=fs::OpenOptions::new().write(true).create_new(true).open(destination)?;
    std::io::Write::write_all(&mut file,bytes)?;
    Ok(filename)
}

pub fn preview(source:&Path,output:&Path)->Result<Value>{
    super::check_source(source,true)?;
    let root=super::read_manifest(&source.join("manifest.json"))?;
    if root["version"]!=3||root["complete"]!=true{return Err("expected a complete merged version 3 export".into());}
    super::check_source(&source.join("_oldframe"),true)?;
    let mut entries=Vec::new();
    let mut count=0usize;
    for (i,archive) in root["archives"].as_array().ok_or("missing archive inventory")?.iter().enumerate(){
        let manifest=super::archive_manifest(i);
        if archive["manifest"]!=manifest||archive["status"]!="exported"{return Err("invalid merged archive manifest".into());}
        let table=super::read_manifest(&source.join(manifest))?;
        let rows=table["entries"].as_array().ok_or("missing archived entries")?;
        if archive["entry_count"]!=rows.len(){return Err("inconsistent merged entry count".into());}
        for (ordinal,row) in rows.iter().enumerate(){
            let logical=row["path"].as_str().ok_or("missing logical path")?;
            if row["ordinal"]!=ordinal{return Err("invalid entry ordinal".into());}
            count+=1;
            if !image_extension(logical){continue;}
            entries.push(json!({"path":logical,"file":row["file"],"archive":archive["toc"],"size":row["size"]}));
        }
    }
    if root["entry_count"]!=count{return Err("inconsistent merged export entry count".into());}
    let parent=output.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    if fs::canonicalize(parent)?.starts_with(fs::canonicalize(source)?){
        return Err("preview output must be outside the source directory".into());
    }
    fs::create_dir(output)?;
    // Match variants using the archive category as well as the logical path.
    // Keep duplicate variants for exact size-based metadata matching.
    let mut lookup=BTreeMap::<(String,String),Vec<Value>>::new();
    for row in &entries{
        let archive=row["archive"].as_str().ok_or("missing archive name")?.to_owned();
        let logical=row["path"].as_str().ok_or("missing logical path")?.to_owned();
        lookup.entry((archive,logical)).or_default().push(row.clone());
    }
    let mut consumed=BTreeSet::new();
    let mut additional_checks=BTreeMap::<String,&str>::new();
    let mut diagnostic_previews=0usize;
    let mut standard_copies=0usize;
    let mut header_cache=BTreeMap::<String,Value>::new();
    let total=entries.len();
    let is_asset=|row:&Value|{
        let name=row["archive"].as_str().unwrap_or("");
        if name.starts_with("H."){return false;}
        !name.strip_prefix("F.").is_some_and(|suffix|
            lookup.get(&(format!("B.{suffix}"),row["path"].as_str().unwrap_or("").to_owned())).is_some_and(|rows|rows.len()==1))
    };
    let assets=entries.iter().filter(|row|is_asset(row)).count();
    let(mut inspected,mut usable)=(0usize,0usize);
    let mut stats=BTreeMap::<String,usize>::new();
    let mut checked=BTreeSet::new();
    let mut layouts=BTreeMap::new();
    println!("Texture previews: 0/{assets} texture assets inspected");
    for row in &mut entries{
        let asset=is_asset(row);
        let result=(||->Result<()>{
            let physical=row["file"].as_str().ok_or("missing exported filename")?.to_owned();
            let input=super::legacy_file(source,&physical,&mut checked)?;
            let signature=if let Some(header)=header_cache.get(&physical){header.clone()}else{
                let signature=asset_inventory::probe_file(&input)?;
                if row["archive"].as_str().is_some_and(|archive|archive.starts_with("H.")){
                    header_cache.insert(physical.clone(),signature.clone());
                }
                signature
            };
            if signature["size"]!=row["size"]{return Err("exported size differs from manifest".into());}
            let status=match signature["kind"].as_str().unwrap_or("unknown"){
                "png"|"dds"|"jpeg"|"gif"|"webp"=>"already_standard",
                kind@("ico"|"bmp")=>{
                    let filename=format!("{physical}.preview.{kind}");
                    let destination=output.join(&filename);
                    fs::create_dir_all(destination.parent().ok_or("missing output parent")?)?;
                    let mut file=fs::OpenOptions::new().write(true).create_new(true).open(destination)?;
                    std::io::copy(&mut fs::File::open(&input)?,&mut file)?;
                    row["preview"]=json!(filename);
                    standard_copies+=1;
                    "already_standard"
                },
                "common_header_candidate"=>{
                    if let Some(layout)=signature.get("texture_layout_candidate"){
                        row["texture_layout_candidate"]=layout.clone();
                        row["metadata_type"]=signature["type"].clone();
                    }
                    "metadata_candidate"
                },
                "unknown"=>{
                    let archive=row["archive"].as_str().ok_or("missing archive name")?.to_owned();
                    let logical=row["path"].as_str().ok_or("missing logical path")?.to_owned();
                    let variants=|prefix:&str,suffix:&str|lookup.get(&(format!("{prefix}.{suffix}"),logical.to_owned()));
                    let companion=|prefix:&str,suffix:&str|variants(prefix,suffix).filter(|rows|rows.len()==1).map(|rows|&rows[0]);
                    if let Some(suffix)=archive.strip_prefix("F."){
                        if companion("B",suffix).is_some(){
                            row["status"]=json!("additional_payload");
                            return Ok(());
                        }
                    }
                    let size=usize::try_from(row["size"].as_u64().ok_or("missing asset size")?)?;
                    // Metadata distinguishes codecs with identical block sizes.
                    // Cache H probes for their own manifest rows and F checks.
                    let header=if let Some(suffix)=archive.strip_prefix("B."){
                        let mut selected=None;
                        if let (Some(bases),Some(headers))=(variants("B",suffix),variants("H",suffix)){
                            let duplicate=bases.len()!=1||headers.len()!=1;
                            if bases.iter().filter(|base|base["size"]==row["size"]).count()==1{
                                for h in headers{
                                    let name=h["file"].as_str().ok_or("missing metadata filename")?.to_owned();
                                    if !header_cache.contains_key(&name){
                                        let signature=asset_inventory::probe_file(&super::legacy_file(source,&name,&mut checked)?)?;
                                        header_cache.insert(name.clone(),signature);
                                    }
                                    let signature=header_cache.get(&name).ok_or("missing metadata probe")?;
                                    if signature["size"]!=h["size"]{return Err("exported metadata size differs from manifest".into());}
                                    // Do not guess the association when two variants could both
                                    // describe the same base payload.
                                    if duplicate&&!metadata_candidates(signature,size).is_some_and(|dims|!dims.is_empty()){continue;}
                                    if selected.is_some(){selected=None;break;}
                                    selected=Some(name);
                                }
                            }
                        }
                        selected.map(|name|{
                            let signature=&header_cache[&name];
                            (name,signature)
                        })
                    }else{None};
                    if let Some((header_file,signature))=&header{
                        row["metadata_file"]=json!(header_file);
                        let layout=&signature["texture_layout_candidate"];
                        if layout.get("faces").is_some()||layout.get("depth").is_some(){
                            row["status"]=json!("unresolved_layout");
                            let data=fs::read(&input)?;
                            if data.len()!=size{return Err("exported size changed during preview".into());}
                            let w=u32::try_from(layout["base_width"].as_u64().ok_or("missing texture width")?)?;
                            let h=u32::try_from(layout["base_height"].as_u64().ok_or("missing texture height")?)?;
                            if layout["faces"]==6&&matches!(layout["format_code"].as_u64(),Some(0|10)){
                                let format=if layout["format_code"]==0{BlockFormat::ReorderedBc1}else{BlockFormat::Bgra8};
                                let count=usize::try_from(layout["base_mip_count"].as_u64().ok_or("missing cube mip count")?)?;
                                if let Some((mut png,score,raw_tail))=texture_blocks::preview_cube(&data,w,h,count,format)?{
                                    let(mut width,mut height,mut mip_count)=(w,h,count);
                                    let mut used=None;
                                    if let Some(extra)=archive.strip_prefix("B.").and_then(|suffix|companion("F",suffix)){
                                        let name=extra["file"].as_str().ok_or("missing additional mip filename")?;
                                        let extra_count=layout["additional_mip_count"].as_u64().unwrap_or(0) as usize;
                                        let reason=additional_checks.entry(name.to_owned()).or_insert("metadata_dimensions_mismatch");
                                        if let Some((full_w,full_h,expected))=texture_blocks::cube_additional_size(w,h,extra_count,format){
                                            if layout["width"]==full_w&&layout["height"]==full_h{
                                                *reason="payload_size_mismatch";
                                                if extra["size"]==expected{
                                                    *reason="payload_read_failed";
                                                    let mut high=fs::read(super::legacy_file(source,name,&mut checked)?)?;
                                                    *reason=if high.len()==expected{"mip_agreement_failed"}else{"payload_size_mismatch"};
                                                    if let Some((image,error))=texture_blocks::extend_cube_mips(&data,&mut high,w,h,extra_count,format)?{
                                                        png=image;
                                                        (width,height,mip_count)=(full_w,full_h,count+extra_count);
                                                        row["additional_mip_count"]=json!(extra_count);
                                                        row["additional_mip_file"]=json!(name);
                                                        row["additional_mip_error_ratio"]=json!(error);
                                                        row["additional_mip_layout"]=json!("reordered BC1; per-face");
                                                        used=Some(name.to_owned());
                                                        *reason="verified";
                                                    }
                                                }
                                            }
                                        }
                                        row["additional_mip_status"]=json!(*reason);
                                    }
                                    row["preview"]=json!(write_preview(output,&physical,&png)?);
                                    if let Some(file)=used{consumed.insert(file);}
                                    row["status"]=json!("cube_candidate");
                                    row["block_layout"]=json!(format!("{} cubemap",format.name()));
                                    if raw_tail{row["raw_final_chunk"]=json!(true);}
                                    row["faces"]=json!(6);
                                    row["face_width"]=json!(width);row["face_height"]=json!(height);
                                    row["width"]=json!(width*3);row["height"]=json!(height*2);
                                    row["mip_count"]=json!(mip_count);
                                    row["mip_order"]=json!("smallest-first; mip-major");
                                    row["mip_error_ratio"]=json!(score);
                                }
                            }else if let Some(depth)=layout["depth"].as_u64(){
                                let depth=u32::try_from(depth)?;
                                let metadata=fs::read(super::legacy_file(source,header_file,&mut checked)?)?;
                                let start=usize::try_from(signature["header_bytes"].as_u64().ok_or("missing volume header size")?)?
                                    .checked_add(165).ok_or("volume header overflow")?;
                                let end=start.checked_add(data.len()).ok_or("volume size overflow")?;
                                if let Some(reference)=metadata.get(start..end){
                                    if let Some((png,columns))=texture_blocks::preview_volume(&data,reference,w,h,depth)?{
                                        row["preview"]=json!(write_preview(output,&physical,&png)?);
                                        row["status"]=json!("volume_candidate");
                                        row["block_layout"]=json!("BGRA8 volume");
                                        row["slice_width"]=json!(w);row["slice_height"]=json!(h);
                                        row["depth"]=json!(depth);
                                        row["width"]=json!(w*columns);row["height"]=json!(h*depth.div_ceil(columns));
                                        row["mip_count"]=json!(1);
                                        row["layout_evidence"]=json!("exact embedded RGB reference");
                                    }
                                }
                            }
                            return Ok(());
                        }
                    }
                    let special=header.as_ref().and_then(|(_,signature)|metadata_candidates(signature,size));
                    let dims=if let Some(dimensions)=&special{dimensions}else{
                        layouts.entry(size).or_insert_with(||texture_blocks::candidate_dimensions(size))
                    };
                    if dims.is_empty(){"unsupported_size"}
                    else{
                        let data=fs::read(&input)?;
                        if data.len()!=size{return Err("exported size changed during preview".into());}
                        let single=header.as_ref().is_some_and(|(_,h)|special.is_some()&&h["texture_layout_candidate"]["base_mip_count"]==1);
                        let ycocg=header.as_ref().is_some_and(|(_,h)|h["type"]==171);
                        let mut preview=if ycocg{
                            let (_,h)=header.as_ref().ok_or("missing YCoCg metadata")?;
                            match (dims.first(),serde_json::from_value::<[[f64;4];4]>(h["texture_statistics"].clone())){
                                (Some(&(BlockFormat::ReorderedYCoCg,w,hgt)),Ok(stats))=>{
                                    let count=h["texture_layout_candidate"]["base_mip_count"].as_u64().unwrap_or(0) as usize;
                                    texture_blocks::preview_ycocg(&data,w,hgt,count,&stats)?
                                },
                                _=>None,
                            }
                        }else if single{
                            let (_,h)=header.as_ref().ok_or("missing metadata")?;
                            let(format,w,hgt)=dims[0];
                            match serde_json::from_value::<[[f64;4];4]>(h["texture_statistics"].clone()){
                                Ok(stats)=>texture_blocks::preview_single_level(&data,format,w,hgt,&stats)?,
                                Err(_)=>None,
                            }
                        }else{texture_blocks::preview_candidate(&data,dims)?};
                        let mut statistics_verified=single&&preview.is_some();
                        let mut ambiguous_order=false;
                        if preview.is_none()&&special.is_some()&&!ycocg{
                            if let Some((_,h))=&header{
                                if let Ok(stats)=serde_json::from_value::<[[f64;4];4]>(h["texture_statistics"].clone()){
                                    if let Some((candidate,ambiguous))=texture_blocks::preview_metadata_statistics(&data,dims,&stats,h["type"]==184)?{
                                        preview=Some(candidate);
                                        statistics_verified=true;
                                        ambiguous_order=ambiguous;
                                    }
                                }
                            }
                        }
                        if preview.is_none()&&special.is_some()&&!ycocg{
                            if let Some((_,h))=&header{
                                if h["type"]==163&&h["texture_layout_candidate"]["additional_mip_count"]==0{
                                    if let Ok(stats)=serde_json::from_value::<[[f64;4];4]>(h["texture_statistics"].clone()){
                                        if let Some(candidate)=texture_blocks::preview_small_texture(&data,dims,&stats)?{
                                            preview=Some(candidate);
                                            row["layout_evidence"]=json!("matching small-texture statistics and adjacent mip");
                                        }
                                    }
                                }
                            }
                        }
                        if ycocg&&preview.is_none(){row["reason"]=json!("ycocg_layout_or_statistics_unverified");}
                        if let Some(mut candidate)=preview{
                            let mut extra_evidence=None;
                            if let Some(suffix)=archive.strip_prefix("B."){
                                if let Some(extra)=companion("F",suffix){
                                    let name=extra["file"].as_str().ok_or("missing additional mip filename")?;
                                    let reason=additional_checks.entry(name.to_owned()).or_insert("base_order_unsupported");
                                    if candidate.smallest_first&&!ambiguous_order&&companion("B",suffix).is_some(){
                                        *reason="missing_or_ambiguous_metadata";
                                        if let Some((header_file,header))=&header{
                                            let layout=&header["texture_layout_candidate"];
                                            let extra_count=layout["additional_mip_count"].as_u64().unwrap_or(0) as usize;
                                            let codec_matches=metadata_codec_matches(candidate.format,header["type"].as_u64(),layout["format_code"].as_u64());
                                            *reason=if layout.is_null(){"unsupported_metadata_layout"}else{"metadata_codec_mismatch"};
                                            if codec_matches{
                                                *reason="metadata_dimensions_mismatch";
                                                if let Some((width,height,expected))=texture_blocks::additional_size(&candidate,extra_count){
                                                    if layout["base_mip_count"]==candidate.mip_count&&
                                                        layout["base_width"]==candidate.width&&layout["base_height"]==candidate.height&&
                                                        layout["width"]==width&&layout["height"]==height{
                                                        *reason="payload_size_mismatch";
                                                        if extra["size"]==expected{
                                                            *reason="payload_read_failed";
                                                            let mut high=fs::read(super::legacy_file(source,name,&mut checked)?)?;
                                                            *reason=if high.len()==expected{"mip_agreement_failed"}else{"payload_size_mismatch"};
                                                            let extended=if candidate.format==BlockFormat::ReorderedYCoCg{
                                                                let stats=serde_json::from_value::<[[f64;4];4]>(header["texture_statistics"].clone()).ok();
                                                                texture_blocks::extend_mips_with_statistics(&data,&mut high,&mut candidate,extra_count,stats.as_ref())?
                                                            }else{
                                                                texture_blocks::extend_mips(&data,&mut high,&mut candidate,extra_count)?
                                                            };
                                                            if let Some((score,encoding))=extended{
                                                                extra_evidence=Some((name.to_owned(),header_file.clone(),score,extra_count,encoding));
                                                                *reason="verified";
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    row["additional_mip_status"]=json!(*reason);
                                }
                            }
                            if let Some((file,metadata,error,count,encoding))=extra_evidence{
                                row["additional_mip_count"]=json!(count);
                                row["additional_mip_file"]=json!(file);
                                row["metadata_file"]=json!(metadata);
                                row["additional_mip_error_ratio"]=json!(error);
                                row["additional_mip_layout"]=json!(encoding);
                            }
                            row["preview"]=json!(write_preview(output,&physical,&candidate.png)?);
                            if let Some(file)=row["additional_mip_file"].as_str(){consumed.insert(file.to_owned());}
                            row["block_layout"]=json!(candidate.format.name());
                            if let Some((rgb,alpha))=candidate.diagnostics{
                                for (kind,bytes) in [("rgb",rgb),("alpha",alpha)]{
                                    let name=format!("{physical}.{kind}-preview.png");
                                    let mut file=fs::OpenOptions::new().write(true).create_new(true).open(output.join(&name))?;
                                    std::io::Write::write_all(&mut file,&bytes)?;
                                    row[format!("{kind}_preview")]=json!(name);
                                    diagnostic_previews+=1;
                                }
                            }
                            row["width"]=json!(candidate.width);
                            row["height"]=json!(candidate.height);
                            row["mip_count"]=json!(candidate.mip_count);
                            row["mip_order"]=json!(if ambiguous_order{"undetermined; identical preview"}else if candidate.smallest_first{"smallest-first"}else{"largest-first"});
                            if statistics_verified{row["layout_evidence"]=json!("matching channel statistics");}
                            else{row["mip_error_ratio"]=json!(candidate.mip_error);}
                            row["interpretation"]=json!(if candidate.format==BlockFormat::ReorderedYCoCg{"YCoCg; gamma-encoded RGB"}else if candidate.normal_like{"normal-like alpha/green"}else{"raw RGBA"});
                            if candidate.format==BlockFormat::ReorderedYCoCg{row["layout_evidence"]=json!("matching linear RGB statistics and adjacent mips");}
                            if let Some(stats)=candidate.channels{
                                row["rgba_channels"]=json!({"min":stats.min,"max":stats.max,
                                    "transparent_pixels":stats.transparent_pixels,"black_rgb_pixels":stats.black_rgb_pixels});
                            }
                            match candidate.format{
                                BlockFormat::Bc1|BlockFormat::ReorderedBc1=>"bc1_candidate",
                                BlockFormat::ReorderedDxt3=>"reordered_dxt3_candidate",
                                BlockFormat::Bgra8=>"bgra_candidate",
                                BlockFormat::ReorderedYCoCg=>"ycocg_candidate",
                                BlockFormat::Dxt5=>"dxt5_candidate",
                                _=>"reordered_dxt5_candidate",
                            }
                        }else{"unresolved_layout"}
                    }
                }
                _=>"unsupported_signature",
            };
            row["status"]=json!(status);
            Ok(())
        })();
        if let Err(error)=result{
            row["status"]=json!("error");
            row["error"]=json!(error.to_string());
        }
        let status=row["status"].as_str().unwrap_or("error");
        *stats.entry(status.to_owned()).or_default()+=1;
        if asset{
            inspected+=1;
            usable+=usize::from(matches!(status,"already_standard"|"bc1_candidate"|"dxt5_candidate"|"reordered_dxt5_candidate"|
                "reordered_dxt3_candidate"|"bgra_candidate"|"cube_candidate"|"volume_candidate"|"ycocg_candidate"));
            if inspected%100==0||inspected==assets{
                println!("Texture previews: {inspected}/{assets} texture assets inspected; {usable} usable");
            }
        }
    }
    let mut unused_mips=BTreeMap::<String,usize>::new();
    for row in &mut entries{
        if row["status"]!="additional_payload"{continue;}
        let file=row["file"].as_str().ok_or("missing additional mip filename")?;
        if consumed.contains(file){
            if let Some(count)=stats.get_mut("additional_payload"){*count-=1;}
            row["status"]=json!("used_additional_mip");
            *stats.entry("used_additional_mip".to_owned()).or_default()+=1;
        }else{
            let reason=additional_checks.get(file).copied().unwrap_or("base_preview_unavailable");
            let reason=if reason=="verified"{"base_preview_write_failed"}else{reason};
            row["reason"]=json!(reason);
            *unused_mips.entry(reason.to_owned()).or_default()+=1;
        }
    }
    stats.retain(|_,count|*count!=0);
    let report=json!({"entries":total,"assets":assets,"usable":usable,"previews":preview_count(&stats),
        "standard_assets":stats.get("already_standard").copied().unwrap_or(0),"unverified_additional_mips":stats.get("additional_payload").copied().unwrap_or(0),
        "unused_additional_mips":unused_mips,"diagnostic_previews":diagnostic_previews,"standard_copies":standard_copies,"errors":stats.get("error").copied().unwrap_or(0),"statuses":stats,"textures":entries});
    crate::write_report(&output.join("manifest.json"),&report)?;
    Ok(report)
}

// Read only the original archive block headers. An uncompressed entry has
// no block headers; individual stored and compressed blocks must be kept
// distinct. The report does not yet assert a texture reorder rule.
fn chunk_records(input:&mut (impl Read+Seek),offset:u64,packed:u64,size:u64,length:u64)->Result<Vec<[u16;2]>>{
    let end=offset.checked_add(packed).ok_or("texture entry offset overflow")?;
    if end>length{return Err("texture entry outside cache".into());}
    if packed==size{return Ok(Vec::new());}
    let(mut pos,mut remaining)=(offset,size);
    let mut records=Vec::new();
    while remaining!=0{
        if pos.checked_add(4).is_none_or(|next|next>end){return Err("truncated texture block header".into());}
        input.seek(SeekFrom::Start(pos))?;
        let mut header=[0;4];input.read_exact(&mut header)?;
        let stored=u16::from_be_bytes([header[0],header[1]]);
        let decoded=u16::from_be_bytes([header[2],header[3]]);
        if stored==0||decoded==0||u64::from(decoded)>remaining{return Err("invalid texture block lengths".into());}
        pos=pos.checked_add(4+u64::from(stored)).ok_or("texture block offset overflow")?;
        if pos>end{return Err("texture block outside packed entry".into());}
        remaining-=u64::from(decoded);
        records.push([stored,decoded]);
    }
    if pos!=end{return Err("texture block headers do not cover the packed entry".into());}
    Ok(records)
}

pub fn chunk_evidence(source:&Path,original:&Path)->Result<Value>{
    super::check_source(source,true)?;
    super::check_source(original,true)?;
    let root=super::read_manifest(&source.join("manifest.json"))?;
    if root["version"]!=3||root["complete"]!=true{return Err("expected a complete merged version 3 export".into());}
    let mut rows=Vec::new();
    let mut archives=Vec::new();
    for (i,archive) in root["archives"].as_array().ok_or("missing archive inventory")?.iter().enumerate(){
        let name=archive["toc"].as_str().ok_or("missing archive name")?;
        if !name.starts_with("B.TextureDx9")&&!name.starts_with("F.TextureDx9"){continue;}
        if !super::safe_component(name)||archive["manifest"]!=super::archive_manifest(i)||archive["status"]!="exported"{
            return Err("invalid texture archive manifest".into());
        }
        let table=super::read_manifest(&source.join(super::archive_manifest(i)))?;
        let entries=table["entries"].as_array().ok_or("missing texture archive entries")?;
        let toc=original.join(name);
        let cache=toc.with_extension("cache");
        super::check_source(&toc,false)?;
        super::check_source(&cache,false)?;
        let toc_rows=super::cache::read_toc(&toc)?;
        let digest=crate::report_cache::digest_hex(&crate::report_cache::file_digest(&toc)?);
        if table["toc_sha256"]!=digest||entries.len()!=toc_rows.len()||archive["entry_count"]!=entries.len(){
            return Err(format!("original TOC differs from merged export: {name}").into());
        }
        let mut input=fs::File::open(&cache)?;
        let length=input.metadata()?.len();
        if table["archive_length"]!=length{return Err(format!("original cache size differs from merged export: {name}").into());}
        let mut order:Vec<_>=(0..entries.len()).collect();
        order.sort_unstable_by_key(|&ordinal|(toc_rows[ordinal].offset,ordinal));
        let before=rows.len();
        for ordinal in order{
            let entry=&entries[ordinal];
            let toc_row=&toc_rows[ordinal];
            if entry["ordinal"]!=ordinal||entry["path"]!=toc_row.path||entry["source_offset"]!=toc_row.offset||
                entry["source_packed_size"]!=toc_row.packed_size||entry["size"]!=toc_row.size{
                return Err(format!("original TOC entry differs from merged export: {name}:{ordinal}").into());
            }
            if !image_extension(&toc_row.path){continue;}
            let blocks=chunk_records(&mut input,toc_row.offset,u64::from(toc_row.packed_size),u64::from(toc_row.size),length)?;
            rows.push(json!({"archive":name,"ordinal":ordinal,"path":toc_row.path,"file":entry["file"],
                "size":toc_row.size,"packed_size":toc_row.packed_size,"blocks":blocks}));
        }
        archives.push(json!({"toc":name,"toc_sha256":digest,"archive_length":length,"entries":rows.len()-before}));
        println!("Texture block evidence: {name}; {} entries",rows.len()-before);
    }
    if archives.is_empty(){return Err("no texture data archives found".into());}
    Ok(json!({"version":1,"block_fields":["packed_size","decoded_size"],"entries":rows.len(),"archives":archives,"textures":rows}))
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn original_chunk_headers_distinguish_direct_and_mixed_storage(){
        let mut input=std::io::Cursor::new([0u8,2,0,2,1,2,0,2,0,4,3,4]);
        assert_eq!(chunk_records(&mut input,0,12,6,12).unwrap(),[[2,2],[2,4]]);
        assert!(chunk_records(&mut input,0,12,12,12).unwrap().is_empty());
        assert!(chunk_records(&mut input,0,11,6,12).is_err());
        assert!(chunk_records(&mut input,0,12,5,12).is_err());
        assert!(chunk_records(&mut input,0,13,6,12).is_err());
    }

    #[test]
    fn texture_metadata_types_accept_only_matching_block_codecs(){
        for kind in [163,184]{
            assert!(metadata_codec_matches(BlockFormat::Bc1,Some(kind),Some(0)));
            assert!(metadata_codec_matches(BlockFormat::Bc1,Some(kind),Some(1)));
            assert!(metadata_codec_matches(BlockFormat::ReorderedBc1,Some(kind),Some(0)));
            assert!(metadata_codec_matches(BlockFormat::ReorderedDxt5,Some(kind),Some(3)));
            assert!(metadata_codec_matches(BlockFormat::ReorderedDxt3,Some(kind),Some(2)));
            assert!(metadata_codec_matches(BlockFormat::Bgra8,Some(kind),Some(10)));
            assert!(!metadata_codec_matches(BlockFormat::ReorderedDxt3,Some(kind),Some(3)));
            assert!(!metadata_codec_matches(BlockFormat::ReorderedDxt5,Some(kind),Some(0)));
            assert!(!metadata_codec_matches(BlockFormat::Bc1,Some(kind),Some(3)));
            assert!(!metadata_codec_matches(BlockFormat::Bc1,Some(kind),Some(2)));
            assert!(!metadata_codec_matches(BlockFormat::Bc5,Some(kind),Some(0)));
        }
        assert!(metadata_codec_matches(BlockFormat::ReorderedDxt3,Some(164),Some(2)));
        assert!(!metadata_codec_matches(BlockFormat::Bgra8,Some(164),Some(10)));
        assert!(!metadata_codec_matches(BlockFormat::Bc1,Some(185),Some(0)));
        assert!(!metadata_codec_matches(BlockFormat::Bc1,None,Some(0)));
        assert!(!metadata_codec_matches(BlockFormat::Bc1,Some(184),None));
        assert!(metadata_codec_matches(BlockFormat::ReorderedYCoCg,Some(171),Some(3)));
        assert!(!metadata_codec_matches(BlockFormat::ReorderedDxt5,Some(171),Some(3)));
    }

    #[test]
    fn exact_metadata_limits_rectangular_chain_candidates(){
        let mut header=json!({"type":163,"texture_layout_candidate":{
            "format_code":3,"base_width":128,"base_height":256,"base_mip_count":9}});
        let candidates=metadata_candidates(&header,43728).unwrap();
        assert_eq!(candidates.len(),2);
        assert!(candidates[0].0==BlockFormat::Dxt5&&candidates[1].0==BlockFormat::ReorderedDxt5);
        assert_eq!((candidates[0].1,candidates[0].2),(128,256));
        assert!(metadata_candidates(&header,43729).is_none());
        header["texture_layout_candidate"]["format_code"]=json!(0);
        let candidates=metadata_candidates(&header,21864).unwrap();
        assert_eq!(candidates.len(),2);
        assert!(candidates.iter().all(|&(f,w,h)|matches!(f,BlockFormat::Bc1|BlockFormat::ReorderedBc1)&&w==128&&h==256));
    }

    #[test]
    fn duplicate_paths_pair_by_unique_exact_base_size(){
        let root=crate::test_scratch("texture-duplicate-variants");
        let source=root.join("source");
        fs::create_dir_all(source.join("_oldframe")).unwrap();
        let header=|codec:u8,mean:[f32;4]|{
            let name=b"/duplicate.png";
            let mut data=vec![0;16];
            data.extend(1u32.to_le_bytes());
            data.extend((name.len() as u32).to_le_bytes());
            data.extend(name);
            data.extend(0u32.to_le_bytes());
            data.extend(163u32.to_le_bytes());
            let mut body=[0;164];
            body[0]=1;body[2]=1;body[3]=codec;
            for at in [17,19,21,23]{body[at..at+2].copy_from_slice(&4u16.to_le_bytes());}
            for (i,value) in [mean,[0.0;4],mean,mean].iter().flatten().enumerate(){
                body[96+i*4..100+i*4].copy_from_slice(&value.to_le_bytes());
            }
            data.extend(body);
            data
        };
        let headers=[header(10,[1.0,0.0,0.0,1.0]),header(0,[0.0,0.0,0.0,1.0])];
        let bases=[vec![0;8],[0,0,255,255].repeat(16)];
        for (i,files) in [bases.as_slice(),headers.as_slice()].into_iter().enumerate(){
            let mut rows=Vec::new();
            for (ordinal,data) in files.iter().enumerate(){
                let file=format!("variant-{i}-{ordinal}.bin");
                fs::write(source.join(&file),data).unwrap();
                rows.push(json!({"ordinal":ordinal,"path":"/duplicate.png","file":file,"size":data.len()}));
            }
            crate::write_report(&source.join(super::super::archive_manifest(i)),&json!({"entries":rows})).unwrap();
        }
        crate::write_report(&source.join("manifest.json"),&json!({"version":3,"complete":true,"entry_count":4,
            "archives":[{"toc":"B.TextureDx9.toc","manifest":super::super::archive_manifest(0),"status":"exported","entry_count":2},
                {"toc":"H.TextureDx9.toc","manifest":super::super::archive_manifest(1),"status":"exported","entry_count":2}]})).unwrap();
        let report=preview(&source,&root.join("previews")).unwrap();
        assert_eq!(report["usable"],2);
        assert_eq!(report["textures"][0]["metadata_file"],"variant-1-1.bin");
        assert_eq!(report["textures"][1]["metadata_file"],"variant-1-0.bin");
        assert_eq!(report["textures"][0]["status"],"bc1_candidate");
        assert_eq!(report["textures"][1]["status"],"bgra_candidate");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn reports_standard_and_unresolved_inputs_without_overwriting(){
        let root=crate::test_scratch("texture-batch");
        let source=root.join("source");
        fs::create_dir_all(source.join("_oldframe")).unwrap();
        fs::write(source.join("a.png"),b"\x89PNG\r\n\x1a\n").unwrap();
        fs::write(source.join("b.bmp"),b"unknown").unwrap();
        fs::write(source.join("other.txt"),b"ignored").unwrap();
        let manifest="_oldframe/archive-0000.json";
        crate::write_report(&source.join(manifest),&json!({"entries":[
            {"ordinal":0,"path":"/a.png","file":"a.png","size":8},
            {"ordinal":1,"path":"/b.BMP","file":"b.bmp","size":7},
            {"ordinal":2,"path":"/other.txt","file":"other.txt","size":7}
        ]})).unwrap();
        crate::write_report(&source.join("manifest.json"),&json!({"version":3,"complete":true,"entry_count":3,
            "archives":[{"toc":"Fixture.toc","manifest":manifest,"status":"exported","entry_count":3}]})).unwrap();
        let output=root.join("previews");
        let report=preview(&source,&output).unwrap();
        assert_eq!(report["entries"],2);
        assert_eq!(report["assets"],2);
        assert_eq!(report["usable"],1);
        assert_eq!(report["statuses"]["already_standard"],1);
        assert_eq!(report["statuses"]["unsupported_size"],1);
        assert_eq!(report["previews"],0);
        assert_eq!(report["errors"],0);
        assert!(preview(&source,&output).is_err());
        assert!(preview(&source,&source.join("previews")).is_err());
        assert_eq!(fs::read(source.join("b.bmp")).unwrap(),b"unknown");
        fs::remove_dir_all(root).unwrap();
    }
}

//! Conservative batch previews of locally supplied block-compressed files.
use super::{asset_inventory,texture_blocks};
use super::texture_blocks::BlockFormat;
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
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
    ["bc1_candidate","dxt5_candidate","reordered_dxt5_candidate","dxt3_candidate","reordered_dxt3_candidate","bgra_candidate","cube_candidate","volume_candidate","ycocg_candidate"]
        .into_iter().map(|name|stats.get(name).copied().unwrap_or(0)).sum()
}

// The merged export must retain duplicate payloads under unique source names.
// Preview files can instead use their original logical directory and a variant
// suffix. Reserve actual output names in a case-insensitive namespace; never
// rename the source, discard a variant, or overwrite an existing preview.
#[derive(Default)]
struct PreviewNames{
    planner:super::PathPlanner,
    stems:BTreeMap<(u64,u64),String>,
}

impl PreviewNames{
    fn reserve(&mut self,stem:&str)->Option<String>{
        let stem=stem.strip_prefix('/').unwrap_or(stem);
        let parts:Vec<_>=stem.split(['/','\\']).collect();
        if !parts.iter().all(|part|super::safe_component(part)){return None;}
        let key=parts.iter().map(|part|part.to_uppercase()).collect::<Vec<_>>().join("/");
        let suffixes=[".preview.png",".preview.bmp",".preview.ico",".rgb-preview.png",".alpha-preview.png"];
        // Preflight every sibling before reserving any, so diagnostic images
        // always keep the same variant name as their main preview.
        for suffix in suffixes{
            let name=format!("{}{suffix}",parts.last()?);
            let key=format!("{key}{}",suffix.to_uppercase());
            if !super::safe_component(&name)||self.planner.files.contains(&key)||self.planner.directories.contains_key(&key){return None;}
        }
        let mut canonical=None;
        for suffix in suffixes{
            let path=format!("{stem}{suffix}");
            let parts:Vec<_>=path.split(['/','\\']).collect();
            let path=self.planner.logical(&parts).ok()?;
            canonical=Some(path.strip_suffix(suffix)?.to_owned());
        }
        canonical
    }

    fn filename(&mut self,row:&Value,suffix:&str)->Result<String>{
        let physical=row["file"].as_str().ok_or("missing exported filename")?;
        let archive=row["archive"].as_str().ok_or("missing archive name")?;
        let logical=row["path"].as_str().ok_or("missing logical path")?;
        let index=row["archive_index"].as_u64().ok_or("missing archive index")?;
        let ordinal=row["ordinal"].as_u64().ok_or("missing entry ordinal")?;
        if let Some(stem)=self.stems.get(&(index,ordinal)){return Ok(format!("{stem}{suffix}"));}
        let primary=if physical.starts_with("_oldframe/"){None}else{self.reserve(physical)};
        let stem=primary.or_else(||{
            let locale=archive.strip_suffix(".toc")?.rsplit_once('_')?.1;
            if locale.is_empty()||!locale.bytes().all(|byte|byte.is_ascii_lowercase()){return None;}
            self.reserve(&format!("{logical}.{locale}"))
        }).or_else(||self.reserve(&format!("{logical}.variant-{index:04}-{ordinal:08}")))
            .unwrap_or_else(||format!("_oldframe/previews/{index:04}/{ordinal:08}"));
        let name=format!("{stem}{suffix}");
        self.stems.insert((index,ordinal),stem);
        Ok(name)
    }
}

fn write_preview(output:&Path,names:&mut PreviewNames,row:&Value,bytes:&[u8])->Result<String>{
    let filename=names.filename(row,".preview.png")?;
    let destination=output.join(&filename);
    fs::create_dir_all(destination.parent().ok_or("missing output parent")?)?;
    let mut file=fs::OpenOptions::new().write(true).create_new(true).open(destination)?;
    std::io::Write::write_all(&mut file,bytes)?;
    Ok(filename)
}

fn texture_data_archive(name:&str)->bool{
    name.starts_with("B.TextureDx9")||name.starts_with("F.TextureDx9")
}

struct ChunkReport{
    archives:BTreeMap<String,Value>,textures:BTreeMap<String,Value>,
}

fn read_chunk_report(path:&Path)->Result<ChunkReport>{
    super::check_source(path,false)?;
    let report=super::read_manifest(path)?;
    if report["version"]!=1||report["block_fields"]!=json!(["packed_size","decoded_size"]){
        return Err("unsupported texture chunk evidence report".into());
    }
    let mut archives=BTreeMap::new();
    for row in report["archives"].as_array().ok_or("missing chunk evidence archives")?{
        let name=row["toc"].as_str().ok_or("missing chunk evidence archive name")?;
        if !texture_data_archive(name)||archives.insert(name.to_owned(),row.clone()).is_some(){
            return Err("duplicate or unexpected chunk evidence archive".into());
        }
    }
    let mut textures=BTreeMap::new();
    for row in report["textures"].as_array().ok_or("missing chunk evidence textures")?{
        let file=row["file"].as_str().ok_or("missing chunk evidence filename")?;
        if textures.insert(file.to_owned(),row.clone()).is_some(){return Err("duplicate chunk evidence filename".into());}
    }
    if report["entries"]!=textures.len()||archives.is_empty(){return Err("inconsistent texture chunk evidence totals".into());}
    Ok(ChunkReport{archives,textures})
}

struct VerifiedChunks{
    blocks:Vec<[u16;2]>,digest:String,
}

fn verified_chunk_layout(record:&Value,row:&Value,archive:&str)->Result<VerifiedChunks>{
    if record["archive"]!=archive||record["ordinal"]!=row["ordinal"]||record["path"]!=row["path"]||
        record["file"]!=row["file"]||record["size"]!=row["size"]||record["packed_size"]!=row["source_packed_size"]{
        return Err(format!("chunk evidence differs from merged entry: {}",row["file"]).into());
    }
    let size=row["size"].as_u64().ok_or("missing decoded entry size")?;
    let packed=row["source_packed_size"].as_u64().ok_or("missing packed entry size")?;
    let blocks=serde_json::from_value::<Vec<[u16;2]>>(record["blocks"].clone())?;
    if packed==size{
        if !blocks.is_empty(){return Err("direct texture entry contains chunk headers".into());}
    }else{
        let(mut stored,mut decoded)=(0u64,0u64);
        for &[p,d] in &blocks{
            if p==0||d==0||d>16_384{return Err("invalid texture chunk evidence lengths".into());}
            stored=stored.checked_add(4+u64::from(p)).ok_or("packed chunk size overflow")?;
            decoded=decoded.checked_add(u64::from(d)).ok_or("decoded chunk size overflow")?;
        }
        if blocks.is_empty()||stored!=packed||decoded!=size{return Err("texture chunk evidence does not cover the entry".into());}
    }
    let digest=row["sha256"].as_str().ok_or("missing exported texture digest")?;
    if digest.len()!=64||!digest.bytes().all(|byte|byte.is_ascii_hexdigit()){return Err("invalid exported texture digest".into());}
    Ok(VerifiedChunks{blocks,digest:digest.to_owned()})
}

fn read_verified_texture(input:&Path,size:usize,chunks:&VerifiedChunks)->Result<Vec<u8>>{
    let data=fs::read(input)?;
    if data.len()!=size||!format!("{:x}",Sha256::digest(&data)).eq_ignore_ascii_case(&chunks.digest){
        return Err(format!("exported texture differs from its manifest: {}",input.display()).into());
    }
    Ok(data)
}

fn exact_metadata_layout(signature:&Value)->Option<texture_blocks::ExactLayout>{
    let layout=&signature["texture_layout_candidate"];
    if layout.get("depth").is_some(){return None;}
    let kind=signature["type"].as_u64()?;
    let code=layout["format_code"].as_u64()?;
    let faces=match layout.get("faces"){Some(value)=>usize::try_from(value.as_u64()?).ok()?,None=>1};
    let format=match code{
        0|1=>BlockFormat::ReorderedBc1,
        2=>BlockFormat::ReorderedDxt3,
        3 if kind==171=>BlockFormat::ReorderedYCoCg,
        3=>BlockFormat::ReorderedDxt5,
        10=>BlockFormat::Bgra8,
        _=>return None,
    };
    if faces==6{
        if kind!=175||!matches!(code,0|10){return None;}
    }else if faces!=1||!metadata_codec_matches(format,Some(kind),Some(code)){return None;}
    let exact=texture_blocks::exact_layout(format,
        u32::try_from(layout["base_width"].as_u64()?).ok()?,u32::try_from(layout["base_height"].as_u64()?).ok()?,
        usize::try_from(layout["base_mip_count"].as_u64()?).ok()?,usize::try_from(layout["additional_mip_count"].as_u64()?).ok()?,faces)?;
    if layout["width"]!=exact.width||layout["height"]!=exact.height{return None;}
    Some(exact)
}

fn chunk_layout_name(format:BlockFormat,blocks:&[[u16;2]],faces:usize)->String{
    let codec=match format{
        BlockFormat::Bc1|BlockFormat::ReorderedBc1=>"BC1",
        BlockFormat::Dxt5|BlockFormat::ReorderedDxt5=>"DXT5",
        BlockFormat::ReorderedDxt3=>"DXT3",
        BlockFormat::ReorderedYCoCg=>"YCoCg DXT5",
        BlockFormat::Bgra8=>"BGRA8",
        _=>format.name(),
    };
    let prefix=if format==BlockFormat::Bgra8||blocks.iter().all(|b|b[0]==b[1]){""}
        else if blocks.iter().any(|b|b[0]==b[1]){"mixed raw/reordered "}else{"reordered "};
    format!("{prefix}{codec}{}",if faces==6{" cubemap"}else{""})
}

fn exact_status(format:BlockFormat,blocks:&[[u16;2]],faces:usize)->&'static str{
    if faces==6{return "cube_candidate";}
    let raw=blocks.iter().all(|block|block[0]==block[1]);
    match format{
        BlockFormat::Bc1|BlockFormat::ReorderedBc1=>"bc1_candidate",
        BlockFormat::ReorderedDxt3 if raw=>"dxt3_candidate",
        BlockFormat::ReorderedDxt3=>"reordered_dxt3_candidate",
        BlockFormat::Dxt5|BlockFormat::ReorderedDxt5 if raw=>"dxt5_candidate",
        BlockFormat::ReorderedYCoCg=>"ycocg_candidate",
        BlockFormat::Bgra8=>"bgra_candidate",
        _=>"reordered_dxt5_candidate",
    }
}

fn spatial_report(evidence:&texture_blocks::SpatialEvidence)->Value{
    json!({"comparisons":evidence.compared,"above_box_filter_threshold":evidence.above_threshold,
        "low_variance":evidence.low_variance,"insufficient_samples":evidence.insufficient_samples,
        "max_error_ratio":evidence.max_error_ratio})
}

fn write_diagnostics(output:&Path,names:&mut PreviewNames,row:&mut Value,diagnostics:Option<(Vec<u8>,Vec<u8>)>)->Result<usize>{
    let Some((rgb,alpha))=diagnostics else{return Ok(0);};
    for (kind,bytes) in [("rgb",rgb),("alpha",alpha)]{
        let name=names.filename(row,&format!(".{kind}-preview.png"))?;
        let mut file=fs::OpenOptions::new().write(true).create_new(true).open(output.join(&name))?;
        std::io::Write::write_all(&mut file,&bytes)?;
        row[format!("{kind}_preview")]=json!(name);
    }
    Ok(2)
}

pub fn preview(source:&Path,output:&Path)->Result<Value>{
    preview_with_chunks(source,output,None)
}

pub fn preview_with_chunks(source:&Path,output:&Path,evidence:Option<&Path>)->Result<Value>{
    super::check_source(source,true)?;
    let root=super::read_manifest(&source.join("manifest.json"))?;
    if root["version"]!=3||root["complete"]!=true{return Err("expected a complete merged version 3 export".into());}
    super::check_source(&source.join("_oldframe"),true)?;
    let mut entries=Vec::new();
    let mut count=0usize;
    let mut chunk_report=evidence.map(read_chunk_report).transpose()?;
    let mut chunk_maps=BTreeMap::<String,VerifiedChunks>::new();
    for (i,archive) in root["archives"].as_array().ok_or("missing archive inventory")?.iter().enumerate(){
        let manifest=super::archive_manifest(i);
        if archive["manifest"]!=manifest||archive["status"]!="exported"{return Err("invalid merged archive manifest".into());}
        let table=super::read_manifest(&source.join(manifest))?;
        let rows=table["entries"].as_array().ok_or("missing archived entries")?;
        if archive["entry_count"]!=rows.len(){return Err("inconsistent merged entry count".into());}
        let archive_name=archive["toc"].as_str().ok_or("missing archive name")?;
        let evidence_count=if let Some(report)=&mut chunk_report{
            if texture_data_archive(archive_name){
                let item=report.archives.remove(archive_name).ok_or("missing original chunk evidence archive")?;
                if item["toc_sha256"]!=table["toc_sha256"]||item["archive_length"]!=table["archive_length"]||
                    item["toc_sha256"].as_str().is_none()||item["archive_length"].as_u64().is_none(){
                    return Err(format!("chunk evidence archive differs from merged export: {archive_name}").into());
                }
                Some(item["entries"].as_u64().ok_or("missing chunk evidence archive count")?)
            }else{None}
        }else{None};
        let before=chunk_maps.len();
        for (ordinal,row) in rows.iter().enumerate(){
            let logical=row["path"].as_str().ok_or("missing logical path")?;
            if row["ordinal"]!=ordinal{return Err("invalid entry ordinal".into());}
            count+=1;
            if !image_extension(logical){continue;}
            if evidence_count.is_some(){
                let file=row["file"].as_str().ok_or("missing exported filename")?;
                let record=chunk_report.as_mut().ok_or("missing chunk report")?.textures.remove(file)
                    .ok_or_else(||format!("missing original chunk evidence: {file}"))?;
                let blocks=verified_chunk_layout(&record,row,archive_name)?;
                if chunk_maps.insert(file.to_owned(),blocks).is_some(){return Err("duplicate exported texture filename".into());}
            }
            entries.push(json!({"path":logical,"file":row["file"],"archive":archive["toc"],"archive_index":i,"ordinal":ordinal,"size":row["size"]}));
        }
        if evidence_count.is_some_and(|expected|expected!=(chunk_maps.len()-before) as u64){
            return Err(format!("chunk evidence count differs from merged export: {archive_name}").into());
        }
    }
    if chunk_report.as_ref().is_some_and(|report|!report.archives.is_empty()||!report.textures.is_empty()){
        return Err("chunk evidence contains entries outside the merged export".into());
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
    let(mut chunk_previews,mut chunk_additional,mut spatial_differences)=(0usize,0usize,0usize);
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
    let mut preview_names=PreviewNames::default();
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
                    let filename=preview_names.filename(row,&format!(".preview.{kind}"))?;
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
                        if let (Some(chunks),Some(exact))=(chunk_maps.get(&physical),exact_metadata_layout(signature)){
                            let blocks=&chunks.blocks;
                            // The original chunk records and exact metadata independently
                            // establish the codec and memory layout. Keep spatial
                            // differences in the manifest rather than guessing another order.
                            if exact.base_sizes.iter().sum::<usize>()!=size{
                                row["status"]=json!("unresolved_layout");
                                row["reason"]=json!("metadata_payload_size_mismatch");
                                return Ok(());
                            }
                            let mut data=read_verified_texture(&input,size,chunks)?;
                            texture_blocks::apply_chunk_layout(&mut data,exact.format,blocks)?;
                            let mut high=None;
                            let mut extra_file=None;
                            let mut extra_layout=None;
                            if let Some(suffix)=archive.strip_prefix("B."){
                                if let Some(extra)=companion("F",suffix){
                                    let name=extra["file"].as_str().ok_or("missing additional mip filename")?;
                                    let reason=additional_checks.entry(name.to_owned()).or_insert("metadata_dimensions_mismatch");
                                    let expected=exact.high_sizes.iter().sum::<usize>();
                                    if expected!=0&&companion("B",suffix).is_some(){
                                        *reason="payload_size_mismatch";
                                        if extra["size"]==expected{
                                            *reason="missing_original_chunk_evidence";
                                            if let Some(high_chunks)=chunk_maps.get(name){
                                                *reason="payload_read_failed";
                                                let mut bytes=read_verified_texture(&super::legacy_file(source,name,&mut checked)?,expected,high_chunks)?;
                                                texture_blocks::apply_chunk_layout(&mut bytes,exact.format,&high_chunks.blocks)?;
                                                high=Some(bytes);
                                                extra_file=Some(name.to_owned());
                                                extra_layout=Some(chunk_layout_name(exact.format,&high_chunks.blocks,exact.faces));
                                                *reason="verified";
                                            }
                                        }
                                    }
                                    row["additional_mip_status"]=json!(*reason);
                                }else if !exact.high_sizes.is_empty(){
                                    row["additional_mip_status"]=json!("missing_or_ambiguous_additional_payload");
                                }
                            }
                            let Some(preview)=texture_blocks::preview_exact(&data,high.as_deref(),&exact)?else{
                                row["status"]=json!("unresolved_layout");
                                row["reason"]=json!("exact_mip_layout_mismatch");
                                return Ok(());
                            };
                            let candidate=preview.candidate;
                            row["preview"]=json!(write_preview(output,&mut preview_names,row,&candidate.png)?);
                            diagnostic_previews+=write_diagnostics(output,&mut preview_names,row,candidate.diagnostics)?;
                            row["block_layout"]=json!(chunk_layout_name(exact.format,blocks,exact.faces));
                            row["layout_evidence"]=json!("original cache chunk headers and exact texture metadata");
                            row["base_mip_spatial_evidence"]=spatial_report(&preview.base_evidence);
                            if let Some(ratio)=preview.base_evidence.max_error_ratio{row["mip_error_ratio"]=json!(ratio);}
                            row["mip_order"]=json!(if exact.faces==6{"smallest-first; mip-major"}else{"smallest-first"});
                            row["mip_count"]=json!(candidate.mip_count);
                            if let Some(file)=extra_file{
                                consumed.insert(file.clone());
                                row["additional_mip_count"]=json!(exact.high_sizes.len());
                                row["additional_mip_file"]=json!(file);
                                row["additional_mip_layout"]=json!(extra_layout);
                                row["additional_mip_evidence"]=json!("original cache chunk headers and exact texture metadata");
                                row["additional_mip_spatial_evidence"]=spatial_report(&preview.high_evidence);
                                if let Some(ratio)=preview.high_evidence.max_error_ratio{row["additional_mip_error_ratio"]=json!(ratio);}
                                chunk_additional+=1;
                            }
                            if exact.faces==6{
                                row["faces"]=json!(6);
                                row["face_width"]=json!(candidate.width);row["face_height"]=json!(candidate.height);
                                row["width"]=json!(candidate.width*3);row["height"]=json!(candidate.height*2);
                            }else{
                                row["width"]=json!(candidate.width);row["height"]=json!(candidate.height);
                                row["interpretation"]=json!(if candidate.format==BlockFormat::ReorderedYCoCg{"YCoCg; gamma-encoded RGB"}else if candidate.normal_like{"normal-like alpha/green"}else{"raw RGBA"});
                            }
                            if let Some(stats)=candidate.channels{
                                row["rgba_channels"]=json!({"min":stats.min,"max":stats.max,
                                    "transparent_pixels":stats.transparent_pixels,"black_rgb_pixels":stats.black_rgb_pixels});
                            }
                            row["status"]=json!(exact_status(exact.format,blocks,exact.faces));
                            chunk_previews+=1;
                            spatial_differences+=usize::from(preview.base_evidence.above_threshold!=0||preview.high_evidence.above_threshold!=0);
                            return Ok(());
                        }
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
                                    row["preview"]=json!(write_preview(output,&mut preview_names,row,&png)?);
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
                                        row["preview"]=json!(write_preview(output,&mut preview_names,row,&png)?);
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
                            row["preview"]=json!(write_preview(output,&mut preview_names,row,&candidate.png)?);
                            if let Some(file)=row["additional_mip_file"].as_str(){consumed.insert(file.to_owned());}
                            row["block_layout"]=json!(candidate.format.name());
                            diagnostic_previews+=write_diagnostics(output,&mut preview_names,row,candidate.diagnostics)?;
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
                "dxt3_candidate"|"reordered_dxt3_candidate"|"bgra_candidate"|"cube_candidate"|"volume_candidate"|"ycocg_candidate"));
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
    let(mut organized,mut unmapped)=(0usize,0usize);
    for row in &entries{
        if let Some(preview)=row["preview"].as_str(){
            if preview.starts_with("_oldframe/"){unmapped+=1;}
            else if row["file"].as_str().is_some_and(|file|file.starts_with("_oldframe/")){organized+=1;}
        }
    }
    let report=json!({"entries":total,"assets":assets,"usable":usable,"previews":preview_count(&stats),
        "organized_fallback_previews":organized,"unmapped_previews":unmapped,
        "standard_assets":stats.get("already_standard").copied().unwrap_or(0),"unverified_additional_mips":stats.get("additional_payload").copied().unwrap_or(0),
        "unused_additional_mips":unused_mips,"chunk_evidence_entries":chunk_maps.len(),"chunk_evidence_previews":chunk_previews,
        "chunk_evidence_additional_mips":chunk_additional,"chunk_previews_with_spatial_differences":spatial_differences,"diagnostic_previews":diagnostic_previews,"standard_copies":standard_copies,"errors":stats.get("error").copied().unwrap_or(0),"statuses":stats,"textures":entries});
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
        if !texture_data_archive(name){continue;}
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
    fn preview_names_keep_colliding_sources_in_logical_directories(){
        let mut names=PreviewNames::default();
        let primary=json!({"path":"Fonts/Menu/F_en_f.bmp","file":"Fonts/Menu/F_en_f.bmp",
            "archive":"B.TextureDx9_en.toc","archive_index":10,"ordinal":2});
        let alternate=json!({"path":"fonts/menu/F_en_f.bmp","file":"_oldframe/unmapped/0011/00000002.bin",
            "archive":"B.TextureDx9_ru.toc","archive_index":11,"ordinal":2});
        assert_eq!(names.filename(&primary,".preview.png").unwrap(),"Fonts/Menu/F_en_f.bmp.preview.png");
        assert_eq!(names.filename(&alternate,".preview.png").unwrap(),"Fonts/Menu/F_en_f.bmp.ru.preview.png");
        assert_eq!(names.filename(&alternate,".rgb-preview.png").unwrap(),"Fonts/Menu/F_en_f.bmp.ru.rgb-preview.png");
        let mut duplicate=alternate.clone();
        duplicate["ordinal"]=json!(3);
        assert_eq!(names.filename(&duplicate,".preview.png").unwrap(),"Fonts/Menu/F_en_f.bmp.variant-0011-00000003.preview.png");
        assert_eq!(names.filename(&duplicate,".alpha-preview.png").unwrap(),"Fonts/Menu/F_en_f.bmp.variant-0011-00000003.alpha-preview.png");
        duplicate["path"]=json!("../invalid.png");
        duplicate["ordinal"]=json!(4);
        assert_eq!(names.filename(&duplicate,".preview.png").unwrap(),"_oldframe/previews/0011/00000004.preview.png");
        duplicate["path"]=json!("_oldframe/reserved.png");
        duplicate["ordinal"]=json!(5);
        assert_eq!(names.filename(&duplicate,".preview.png").unwrap(),"_oldframe/previews/0011/00000005.preview.png");
    }

    #[test]
    fn chunk_layout_must_match_export_identity_and_totals(){
        let row=json!({"ordinal":1,"path":"/fixture.png","file":"fixture.bin","size":48,
            "source_packed_size":44,"sha256":"a".repeat(64)});
        let mut record=json!({"archive":"B.TextureDx9.toc","ordinal":1,"path":"/fixture.png","file":"fixture.bin",
            "size":48,"packed_size":44,"blocks":[[20,32],[16,16]]});
        assert_eq!(verified_chunk_layout(&record,&row,"B.TextureDx9.toc").unwrap().blocks,[[20,32],[16,16]]);
        record["blocks"][0][1]=json!(31);
        assert!(verified_chunk_layout(&record,&row,"B.TextureDx9.toc").is_err());
        record["blocks"][0][1]=json!(32);
        record["ordinal"]=json!(2);
        assert!(verified_chunk_layout(&record,&row,"B.TextureDx9.toc").is_err());
    }

    #[test]
    fn chunk_evidence_preview_checks_identity_and_uses_exact_additional_mips(){
        let root=crate::test_scratch("texture-chunk-evidence");
        let source=root.join("source");
        fs::create_dir_all(source.join("_oldframe")).unwrap();
        let path="/fixture.png";
        let base:Vec<u8>=[1usize,2,4,8].into_iter().flat_map(|n|[0,0,255,255].repeat(n*n)).collect();
        let high=[255,0,0,255].repeat(16*16);
        let mut header=vec![0;16];
        header.extend(1u32.to_le_bytes());
        header.extend((path.len() as u32).to_le_bytes());
        header.extend(path.as_bytes());
        header.extend(0u32.to_le_bytes());
        header.extend(163u32.to_le_bytes());
        let mut body=[0;164];
        body[0]=4;body[1]=1;body[2]=1;body[3]=10;
        for at in [17,19]{body[at..at+2].copy_from_slice(&16u16.to_le_bytes());}
        for at in [21,23]{body[at..at+2].copy_from_slice(&8u16.to_le_bytes());}
        header.extend(body);
        let mut archives=Vec::new();
        let mut evidence_archives=Vec::new();
        let mut evidence_rows=Vec::new();
        for (i,(toc,file,data)) in [("B.TextureDx9.toc","base.bin",base),("F.TextureDx9.toc","high.bin",high),
            ("H.TextureDx9.toc","header.bin",header)].into_iter().enumerate(){
            fs::write(source.join(file),&data).unwrap();
            let manifest=super::super::archive_manifest(i);
            let digest=format!("{:x}",Sha256::digest(&data));
            let row=json!({"ordinal":0,"path":path,"file":file,"size":data.len(),"source_packed_size":data.len(),
                "sha256":digest});
            crate::write_report(&source.join(&manifest),&json!({"entries":[row],"toc_sha256":"fixture","archive_length":data.len()})).unwrap();
            archives.push(json!({"toc":toc,"manifest":manifest,"status":"exported","entry_count":1}));
            if i<2{
                evidence_archives.push(json!({"toc":toc,"toc_sha256":"fixture","archive_length":data.len(),"entries":1}));
                evidence_rows.push(json!({"archive":toc,"ordinal":0,"path":path,"file":file,"size":data.len(),
                    "packed_size":data.len(),"blocks":[]}));
            }
        }
        crate::write_report(&source.join("manifest.json"),&json!({"version":3,"complete":true,"entry_count":3,"archives":archives})).unwrap();
        let evidence_path=root.join("chunks.json");
        let mut evidence=json!({"version":1,"entries":2,"block_fields":["packed_size","decoded_size"],
            "archives":evidence_archives,"textures":evidence_rows});
        crate::write_report(&evidence_path,&evidence).unwrap();
        let output=root.join("previews");
        let report=preview_with_chunks(&source,&output,Some(&evidence_path)).unwrap();
        assert_eq!(report["assets"],1);
        assert_eq!(report["usable"],1);
        assert_eq!(report["chunk_evidence_previews"],1);
        assert_eq!(report["chunk_evidence_additional_mips"],1);
        assert_eq!(report["chunk_previews_with_spatial_differences"],1);
        assert_eq!(report["textures"][0]["width"],16);
        assert_eq!(report["textures"][1]["status"],"used_additional_mip");
        assert!(output.join("base.bin.preview.png").is_file());
        evidence["archives"][0]["archive_length"]=json!(1);
        crate::write_report(&evidence_path,&evidence).unwrap();
        let invalid=root.join("invalid");
        assert!(preview_with_chunks(&source,&invalid,Some(&evidence_path)).is_err());
        assert!(!invalid.exists());
        fs::remove_dir_all(root).unwrap();
    }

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

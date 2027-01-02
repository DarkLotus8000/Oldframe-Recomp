//! Convert independently supplied, metadata-verified audio to standard PCM WAV.
use super::asset_inventory;
use serde_json::{json,Value};
use std::{collections::{BTreeMap,BTreeSet},fs,io::Write,path::Path};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct Layout{
    rate:u32,frames:u32,prefix:usize,data:usize,
}

fn word(bytes:&[u8],at:usize)->u32{u32::from_le_bytes(bytes[at..at+4].try_into().unwrap())}
fn short(bytes:&[u8],at:usize)->u16{u16::from_le_bytes(bytes[at..at+2].try_into().unwrap())}

// Observed type 135/version 5, codec 4, mono MS ADPCM. The leading
// auxiliary bytes are not audio. Validate the redundant sizes and the
// standard relation between block alignment, frame count and byte rate.
fn layout(metadata:&[u8],logical:&str,size:usize)->Option<Layout>{
    let header=asset_inventory::common_header(metadata)?;
    if header["raw_type"]!=135||header["source_paths"]!=1{return None;}
    let path_len=word(metadata,20) as usize;
    let path=std::str::from_utf8(metadata.get(24..24+path_len)?).ok()?;
    if path.trim_start_matches('/')!=logical.trim_start_matches('/'){return None;}
    let body=metadata.get(header["header_bytes"].as_u64()? as usize..)?;
    if body.len()!=183||word(body,0)!=5||word(body,4)!=1||body[40]!=4||body[41]!=1||
        short(body,50)!=70||short(body,52)!=128{return None;}
    let rate=word(body,36);
    let frames=word(body,42);
    let prefix=word(body,8) as usize;
    let data=word(body,66) as usize;
    if !(8000..=192000).contains(&rate)||frames==0||frames%128!=0||
        u64::from(frames/128)*70!=data as u64||word(body,46)!=rate*70/128||
        word(body,119) as usize!=data||word(body,99) as usize!=size||
        prefix.checked_add(data)?!=size{return None;}
    Some(Layout{rate,frames,prefix,data})
}

const COEFFICIENTS:[(i64,i64);7]=[(256,0),(512,-256),(0,0),(192,64),(240,0),(460,-208),(392,-232)];
const ADAPT:[i64;16]=[230,230,230,230,307,409,512,614,768,614,512,409,307,230,230,230];

// Standard mono Microsoft ADPCM: two initial signed samples, a predictor,
// unsigned delta and high-nibble-first residuals. Use widened arithmetic;
// reject pathological adaptive deltas instead of overflowing on bad input.
fn decode_block(block:&[u8],output:&mut Vec<u8>)->Result<()>{
    if block.len()!=70{return Err("invalid MS ADPCM block length".into());}
    let &(a,b)=COEFFICIENTS.get(block[0] as usize).ok_or("invalid MS ADPCM predictor")?;
    let mut delta=i64::from(short(block,1));
    if delta<16{return Err("invalid MS ADPCM initial delta".into());}
    let mut first=i64::from(short(block,3) as i16);
    let mut second=i64::from(short(block,5) as i16);
    for value in [second,first]{output.extend((value as i16).to_le_bytes());}
    for &byte in &block[7..]{
        for nibble in [byte>>4,byte&15]{
            let signed=if nibble<8{i64::from(nibble)}else{i64::from(nibble)-16};
            let sample=((first*a+second*b)/256+signed*delta).clamp(-32768,32767);
            output.extend((sample as i16).to_le_bytes());
            second=first;
            first=sample;
            delta=(ADAPT[nibble as usize]*delta/256).max(16);
            if delta>i64::from(i32::MAX){return Err("MS ADPCM adaptive delta overflow".into());}
        }
    }
    Ok(())
}

fn pcm_wave(bytes:&[u8],layout:Layout)->Result<Vec<u8>>{
    if bytes.len()!=layout.prefix.checked_add(layout.data).ok_or("audio size overflow")?{
        return Err("audio payload size mismatch".into());
    }
    let size=layout.frames.checked_mul(2).filter(|&n|n<=u32::MAX-36).ok_or("PCM WAV size exceeds RIFF limit")?;
    let mut result=Vec::new();
    result.try_reserve_exact(44usize.checked_add(size as usize).ok_or("PCM WAV allocation overflow")?)?;
    result.extend(b"RIFF");
    result.extend((size+36).to_le_bytes());
    result.extend(b"WAVEfmt ");
    result.extend(16u32.to_le_bytes());
    result.extend(1u16.to_le_bytes());
    result.extend(1u16.to_le_bytes());
    result.extend(layout.rate.to_le_bytes());
    result.extend((layout.rate*2).to_le_bytes());
    result.extend(2u16.to_le_bytes());
    result.extend(16u16.to_le_bytes());
    result.extend(b"data");
    result.extend(size.to_le_bytes());
    for block in bytes[layout.prefix..].chunks(70){decode_block(block,&mut result)?;}
    if result.len()!=44+size as usize{return Err("decoded PCM frame count mismatch".into());}
    Ok(result)
}

fn standard_wave(bytes:&[u8])->bool{
    if bytes.len()<12||!bytes.starts_with(b"RIFF")||&bytes[8..12]!=b"WAVE"||
        u64::from(word(bytes,4))+8!=bytes.len() as u64{return false;}
    let mut offset=12usize;
    let(mut fmt,mut data)=(false,false);
    while offset<bytes.len(){
        let Some(header)=bytes.get(offset..offset.saturating_add(8))else{return false;};
        let size=word(header,4) as usize;
        let Some(end)=offset.checked_add(8).and_then(|v|v.checked_add(size)).and_then(|v|v.checked_add(size%2))else{return false;};
        if end>bytes.len(){return false;}
        match &header[..4]{
            b"fmt " if size>=16=>fmt=true,
            b"data" if size!=0=>data=true,
            _=>{},
        }
        offset=end;
    }
    fmt&&data
}

fn write_wave(output:&Path,physical:&str,bytes:&[u8])->Result<String>{
    let filename=if asset_inventory::extension(physical)==".wav"{physical.to_owned()}else{format!("{physical}.wav")};
    let destination=output.join(&filename);
    fs::create_dir_all(destination.parent().ok_or("missing audio output parent")?)?;
    let mut file=fs::OpenOptions::new().write(true).create_new(true).open(destination)?;
    file.write_all(bytes)?;
    Ok(filename)
}

pub fn preview(source:&Path,output:&Path)->Result<Value>{
    super::check_source(source,true)?;
    let root=super::read_manifest(&source.join("manifest.json"))?;
    if root["version"]!=3||root["complete"]!=true{return Err("expected a complete merged version 3 export".into());}
    super::check_source(&source.join("_oldframe"),true)?;
    let mut rows=Vec::new();
    let mut count=0usize;
    let mut lookup=BTreeMap::<(String,String),Option<usize>>::new();
    for (i,archive) in root["archives"].as_array().ok_or("missing archive inventory")?.iter().enumerate(){
        let manifest=super::archive_manifest(i);
        if archive["manifest"]!=manifest||archive["status"]!="exported"{return Err("invalid merged archive manifest".into());}
        let table=super::read_manifest(&source.join(manifest))?;
        let entries=table["entries"].as_array().ok_or("missing archived entries")?;
        if archive["entry_count"]!=entries.len(){return Err("inconsistent merged entry count".into());}
        let name=archive["toc"].as_str().ok_or("missing archive name")?;
        for (ordinal,row) in entries.iter().enumerate(){
            if row["ordinal"]!=ordinal{return Err("invalid entry ordinal".into());}
            count+=1;
            let logical=row["path"].as_str().ok_or("missing logical path")?;
            if asset_inventory::extension(logical)!=".wav"{continue;}
            lookup.entry((name.to_owned(),logical.to_owned())).and_modify(|v|*v=None).or_insert(Some(rows.len()));
            rows.push(json!({"path":logical,"file":row["file"],"archive":name,"size":row["size"]}));
        }
    }
    if root["entry_count"]!=count{return Err("inconsistent merged export entry count".into());}
    let parent=output.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    if fs::canonicalize(parent)?.starts_with(fs::canonicalize(source)?){return Err("audio output must be outside the source directory".into());}
    fs::create_dir(output)?;
    let inputs=rows.clone();
    let total=rows.len();
    let mut counts=BTreeMap::<String,usize>::new();
    let mut checked=BTreeSet::new();
    println!("Audio previews: 0/{total} entries inspected");
    for (i,row) in rows.iter_mut().enumerate(){
        let result=(||->Result<&str>{
            let archive=row["archive"].as_str().ok_or("missing archive name")?;
            if archive.starts_with("H."){return Ok("metadata");}
            if archive.starts_with("F."){return Ok("additional_payload");}
            let logical=row["path"].as_str().ok_or("missing logical path")?.to_owned();
            let physical=row["file"].as_str().ok_or("missing audio filename")?.to_owned();
            let input=super::legacy_file(source,&physical,&mut checked)?;
            let bytes=fs::read(input)?;
            if row["size"]!=bytes.len(){return Err("audio file size differs from manifest".into());}
            if standard_wave(&bytes){
                row["output"]=json!(write_wave(output,&physical,&bytes)?);
                return Ok("already_standard");
            }
            let Some(suffix)=archive.strip_prefix("B.")else{return Ok("unsupported_archive");};
            let lookup_key=|prefix:&str|(format!("{prefix}.{suffix}"),logical.clone());
            if lookup.get(&lookup_key("B"))!=Some(&Some(i)){return Ok("ambiguous_payload");}
            if lookup.contains_key(&lookup_key("F")){return Ok("split_payload_unverified");}
            let Some(Some(header))=lookup.get(&lookup_key("H"))else{return Ok("missing_or_ambiguous_metadata");};
            let metadata=&inputs[*header];
            let metadata_file=metadata["file"].as_str().ok_or("missing audio metadata filename")?;
            let metadata_bytes=fs::read(super::legacy_file(source,metadata_file,&mut checked)?)?;
            if metadata["size"]!=metadata_bytes.len(){return Err("audio metadata size differs from manifest".into());}
            row["metadata_file"]=json!(metadata_file);
            let Some(layout)=layout(&metadata_bytes,&logical,bytes.len())else{return Ok("unsupported_layout");};
            let wave=pcm_wave(&bytes,layout)?;
            row["output"]=json!(write_wave(output,&physical,&wave)?);
            row["sample_rate"]=json!(layout.rate);
            row["channels"]=json!(1);
            row["frames"]=json!(layout.frames);
            Ok("converted")
        })();
        let status=match result{
            Ok(status)=>status,
            Err(error)=>{row["error"]=json!(error.to_string());"error"}
        };
        row["status"]=json!(status);
        *counts.entry(status.to_owned()).or_default()+=1;
        if (i+1)%100==0||i+1==total{
            println!("Audio previews: {}/{total} entries inspected; {} converted",i+1,counts.get("converted").copied().unwrap_or(0));
        }
    }
    let report=json!({"entries":total,"converted":counts.get("converted").copied().unwrap_or(0),
        "standard_copies":counts.get("already_standard").copied().unwrap_or(0),
        "errors":counts.get("error").copied().unwrap_or(0),"statuses":counts,"audio":rows});
    crate::write_report(&output.join("manifest.json"),&report)?;
    Ok(report)
}

#[cfg(test)]
mod tests{
    use super::*;
    fn header(logical:&str)->Vec<u8>{
        let mut bytes=vec![0;16];
        bytes.extend(1u32.to_le_bytes());
        bytes.extend((logical.len() as u32).to_le_bytes());
        bytes.extend(logical.as_bytes());
        bytes.extend(0u32.to_le_bytes());
        bytes.extend(135u32.to_le_bytes());
        let mut body=[0;183];
        for (at,value) in [(0,5u32),(4,1),(8,2),(36,44100),(42,128),(46,24117),(66,70),(99,72),(119,70)]{
            body[at..at+4].copy_from_slice(&value.to_le_bytes());
        }
        body[40]=4;body[41]=1;
        body[50..52].copy_from_slice(&70u16.to_le_bytes());
        body[52..54].copy_from_slice(&128u16.to_le_bytes());
        bytes.extend(body);
        bytes
    }
    #[test]
    fn mono_adpcm_requires_matching_header_and_payload(){
        let bytes=header("/Fixture/a.wav");
        let layout=layout(&bytes,"Fixture/a.wav",72).unwrap();
        assert_eq!(layout,Layout{rate:44100,frames:128,prefix:2,data:70});
        assert!(super::layout(&bytes,"Fixture/b.wav",72).is_none());
        assert!(super::layout(&bytes,"Fixture/a.wav",71).is_none());
        let mut payload=vec![0;72];
        payload[3]=16;
        payload[5..7].copy_from_slice(&(-2i16).to_le_bytes());
        payload[7..9].copy_from_slice(&1i16.to_le_bytes());
        payload[9]=0x1f;
        let wave=pcm_wave(&payload,layout).unwrap();
        assert!(standard_wave(&wave));
        assert_eq!(&wave[44..52],&[1,0,254,255,14,0,254,255]);
        assert_eq!(wave.len(),44+256);
        payload[2]=7;
        assert!(pcm_wave(&payload,layout).is_err());
    }
    #[test]
    fn batch_matches_only_unique_audio_pairs_and_preserves_input(){
        let root=crate::test_scratch("audio-preview");
        let source=root.join("source");
        fs::create_dir_all(source.join("_oldframe")).unwrap();
        let mut payload=vec![0;72];payload[3]=16;
        let header=header("/a.wav");
        fs::write(source.join("a.wav"),&payload).unwrap();
        fs::write(source.join("a-header.bin"),&header).unwrap();
        let mut archives=Vec::new();
        for (i,(toc,file,size)) in [("B.Misc.toc","a.wav",payload.len()),("H.Misc.toc","a-header.bin",header.len())].into_iter().enumerate(){
            let manifest=super::super::archive_manifest(i);
            crate::write_report(&source.join(&manifest),&json!({"entries":[{"ordinal":0,"path":"/a.wav","file":file,"size":size}]})).unwrap();
            archives.push(json!({"toc":toc,"manifest":manifest,"status":"exported","entry_count":1}));
        }
        crate::write_report(&source.join("manifest.json"),&json!({"version":3,"complete":true,"entry_count":2,"archives":archives})).unwrap();
        let output=root.join("output");
        let report=preview(&source,&output).unwrap();
        assert_eq!(report["converted"],1);
        assert!(standard_wave(&fs::read(output.join("a.wav")).unwrap()));
        assert_eq!(fs::read(source.join("a.wav")).unwrap(),payload);
        assert!(preview(&source,&output).is_err());
        assert!(preview(&source,&source.join("output")).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}

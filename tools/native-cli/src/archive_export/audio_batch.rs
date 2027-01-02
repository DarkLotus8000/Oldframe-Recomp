//! Convert independently supplied, metadata-verified audio to standard PCM WAV.
use super::asset_inventory;
use serde_json::{json,Value};
use std::{collections::{BTreeMap,BTreeSet},fs,io::Write,path::Path};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Codec{Adpcm,Wma2}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct Layout{
    codec:Codec,rate:u32,channels:u16,frames:u32,prefix:usize,data:usize,block:usize,packets:usize,
}

fn word(bytes:&[u8],at:usize)->u32{u32::from_le_bytes(bytes[at..at+4].try_into().unwrap())}
fn short(bytes:&[u8],at:usize)->u16{u16::from_le_bytes(bytes[at..at+2].try_into().unwrap())}

// The localized archive can retain the English logical key while its
// metadata lists the actual localized filename. Only use a name present
// in the header; validate all lengths through the shared header parser.
fn source_name(metadata:&[u8],count:usize,logical:&str,suffix:&str)->Option<String>{
    let logical=logical.trim_start_matches('/');
    let localized=suffix.strip_prefix("Misc_").and_then(|s|s.strip_suffix(".toc"))
        .filter(|s|s.len()==2&&s.bytes().all(|c|c.is_ascii_lowercase()))
        .and_then(|locale|logical.strip_suffix("_en.wav").map(|stem|format!("{stem}_{locale}.wav")));
    let mut at=20;
    let mut original=None;
    for _ in 0..count{
        let n=word(metadata,at) as usize;
        at+=4;
        let path=std::str::from_utf8(metadata.get(at..at+n)?).ok()?.trim_start_matches('/');
        at+=n;
        if localized.as_deref()==Some(path){return Some(path.to_owned());}
        if path==logical{original=Some(path.to_owned());}
    }
    original
}

// Observed version-5 codec 4 is MS ADPCM. Version 1 codec 16 carries
// WMA2 packets with a cumulative decoded-byte table, suitable for XWMA.
fn layout(metadata:&[u8],logical:&str,suffix:&str,base:usize,extra:usize)->Option<(Layout,String)>{
    let header=asset_inventory::common_header(metadata)?;
    if header["raw_type"]!=135{return None;}
    let count=header["source_paths"].as_u64()? as usize;
    let name=source_name(metadata,count,logical,suffix)?;
    let body=metadata.get(header["header_bytes"].as_u64()? as usize..)?;
    if body.len()!=183||word(body,4)!=1{return None;}
    let rate=word(body,36);
    let channels=u16::from(body[41]);
    let frames=word(body,42);
    let prefix=word(body,8) as usize;
    let data=word(body,66) as usize;
    let block=short(body,50) as usize;
    let recorded_base=word(body,99) as usize;
    if !(8000..=192000).contains(&rate)||frames==0||word(body,119) as usize!=data{return None;}
    let (codec,packets)=match (word(body,0),body[40]){
        (5,4)=>{
            if !matches!(channels,1|2)||block!=70*channels as usize||short(body,52)!=128||
                frames%128!=0||u64::from(frames/128)*block as u64!=data as u64||
                word(body,46)!=rate*block as u32/128||recorded_base!=base||
                prefix>base||(base-prefix)%block!=0||extra%block!=0||
                prefix.checked_add(data)?!=base.checked_add(extra)?||
                (extra!=0&&!matches!(word(body,28),1|2)){return None;}
            (Codec::Adpcm,data/block)
        },
        (1,16)=>{
            // Only the observed mono 32 kbit/s WMA2 layout is admitted.
            let packets=word(body,62) as usize;
            if channels!=1||rate!=44100||word(body,46)!=4000||block!=1487||short(body,52)!=0||
                extra!=0||packets==0||packets.checked_mul(block)?!=data||
                prefix.checked_add(packets.checked_mul(4)?)?.checked_add(data)?!=base||
                (count==1&&recorded_base!=base){return None;}
            (Codec::Wma2,packets)
        },
        _=>return None,
    };
    Some((Layout{codec,rate,channels,frames,prefix,data,block,packets},name))
}

const COEFFICIENTS:[(i64,i64);7]=[(256,0),(512,-256),(0,0),(192,64),(240,0),(460,-208),(392,-232)];
const ADAPT:[i64;16]=[230,230,230,230,307,409,512,614,768,614,512,409,307,230,230,230];

#[derive(Clone,Copy)]
struct AdpcmState{a:i64,b:i64,delta:i64,first:i64,second:i64}

impl AdpcmState{
    fn new(block:&[u8],channels:usize,index:usize)->Result<Self>{
        let &(a,b)=COEFFICIENTS.get(block[index] as usize).ok_or("invalid MS ADPCM predictor")?;
        let delta=i64::from(short(block,channels+2*index));
        if delta<16{return Err("invalid MS ADPCM initial delta".into());}
        Ok(Self{a,b,delta,first:i64::from(short(block,3*channels+2*index) as i16),
            second:i64::from(short(block,5*channels+2*index) as i16)})
    }

    fn sample(&mut self,nibble:u8)->Result<i16>{
        let signed=if nibble<8{i64::from(nibble)}else{i64::from(nibble)-16};
        let sample=((self.first*self.a+self.second*self.b)/256+signed*self.delta).clamp(-32768,32767);
        self.second=self.first;
        self.first=sample;
        self.delta=(ADAPT[nibble as usize]*self.delta/256).max(16);
        if self.delta>i64::from(i32::MAX){return Err("MS ADPCM adaptive delta overflow".into());}
        Ok(sample as i16)
    }
}

// Stereo blocks store per-channel headers followed by one residual nibble
// per channel per byte. Mono stores two sequential residuals per byte.
fn decode_block(block:&[u8],channels:usize,output:&mut Vec<u8>)->Result<()>{
    if !matches!(channels,1|2)||block.len()!=70*channels{return Err("invalid MS ADPCM block length".into());}
    let first=AdpcmState::new(block,channels,0)?;
    let mut states=[first,first];
    if channels==2{states[1]=AdpcmState::new(block,channels,1)?;}
    for state in &states[..channels]{output.extend((state.second as i16).to_le_bytes());}
    for state in &states[..channels]{output.extend((state.first as i16).to_le_bytes());}
    for &byte in &block[7*channels..]{
        output.extend(states[0].sample(byte>>4)?.to_le_bytes());
        output.extend(states[channels-1].sample(byte&15)?.to_le_bytes());
    }
    Ok(())
}

fn pcm_wave(bytes:&[u8],layout:Layout)->Result<Vec<u8>>{
    if layout.codec!=Codec::Adpcm||bytes.len()!=layout.prefix.checked_add(layout.data).ok_or("audio size overflow")?{
        return Err("audio payload size mismatch".into());
    }
    let align=layout.channels*2;
    let size=layout.frames.checked_mul(u32::from(align)).filter(|&n|n<=u32::MAX-36).ok_or("PCM WAV size exceeds RIFF limit")?;
    let mut result=Vec::new();
    result.try_reserve_exact(44usize.checked_add(size as usize).ok_or("PCM WAV allocation overflow")?)?;
    result.extend(b"RIFF");
    result.extend((size+36).to_le_bytes());
    result.extend(b"WAVEfmt ");
    result.extend(16u32.to_le_bytes());
    result.extend(1u16.to_le_bytes());
    result.extend(layout.channels.to_le_bytes());
    result.extend(layout.rate.to_le_bytes());
    result.extend((layout.rate*u32::from(align)).to_le_bytes());
    result.extend(align.to_le_bytes());
    result.extend(16u16.to_le_bytes());
    result.extend(b"data");
    result.extend(size.to_le_bytes());
    for block in bytes[layout.prefix..].chunks(layout.block){decode_block(block,layout.channels as usize,&mut result)?;}
    if result.len()!=44+size as usize{return Err("decoded PCM frame count mismatch".into());}
    Ok(result)
}

// Wrap the original WMA2 packets and seek table without re-encoding them.
// RIFF uses even-byte chunk alignment, including a final odd data chunk.
fn xwma(bytes:&[u8],layout:Layout)->Result<Vec<u8>>{
    let offset=layout.prefix.checked_add(layout.packets.checked_mul(4).ok_or("seek table overflow")?).ok_or("seek table overflow")?;
    if layout.codec!=Codec::Wma2||offset.checked_add(layout.data)!=Some(bytes.len()){
        return Err("XWMA payload size mismatch".into());
    }
    let table=&bytes[layout.prefix..offset];
    let mut last=0;
    // The final packet can contribute no additional decoded bytes.
    // Preserve that terminal duplicate but reject interior duplicates.
    for (i,value) in table.chunks_exact(4).enumerate(){
        let size=word(value,0);
        if size<last||size%2!=0||(size==last&&(last==0||i+1!=layout.packets)){
            return Err("invalid XWMA seek table".into());
        }
        last=size;
    }
    if layout.frames.checked_mul(2)!=Some(last){return Err("XWMA seek table frame count mismatch".into());}
    let data=&bytes[offset..];
    if data.chunks_exact(layout.block).enumerate().any(|(i,packet)|usize::from(packet[0]>>4)!=i%16){
        return Err("invalid WMA2 packet sequence".into());
    }
    let riff_size=38usize.checked_add(table.len()).and_then(|n|n.checked_add(8+data.len()+data.len()%2))
        .and_then(|n|u32::try_from(n).ok()).ok_or("XWMA exceeds RIFF size limit")?;
    let mut result=Vec::new();
    result.try_reserve_exact(riff_size as usize+8)?;
    result.extend(b"RIFF");result.extend(riff_size.to_le_bytes());result.extend(b"XWMAfmt ");
    result.extend(18u32.to_le_bytes());result.extend(0x161u16.to_le_bytes());
    result.extend(layout.channels.to_le_bytes());result.extend(layout.rate.to_le_bytes());
    result.extend(4000u32.to_le_bytes());result.extend((layout.block as u16).to_le_bytes());
    result.extend(16u16.to_le_bytes());result.extend(0u16.to_le_bytes());
    result.extend(b"dpds");result.extend((table.len() as u32).to_le_bytes());result.extend(table);
    result.extend(b"data");result.extend((data.len() as u32).to_le_bytes());result.extend(data);
    if data.len()%2!=0{result.push(0);}
    if result.len()!=riff_size as usize+8{return Err("XWMA RIFF size mismatch".into());}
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

fn write_audio(output:&Path,physical:&str,extension:&str,bytes:&[u8])->Result<String>{
    let filename=if asset_inventory::extension(physical)==".wav"{format!("{}.{}",physical.rsplit_once('.').unwrap().0,extension)}else{format!("{physical}.{extension}")};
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
    let mut consumed=BTreeSet::new();
    println!("Audio previews: 0/{total} entries inspected");
    for (i,row) in rows.iter_mut().enumerate(){
        let result=(||->Result<&str>{
            let archive=row["archive"].as_str().ok_or("missing archive name")?.to_owned();
            if archive.starts_with("H."){return Ok("metadata");}
            if archive.starts_with("F."){return Ok("additional_payload");}
            let logical=row["path"].as_str().ok_or("missing logical path")?.to_owned();
            let physical=row["file"].as_str().ok_or("missing audio filename")?.to_owned();
            let input=super::legacy_file(source,&physical,&mut checked)?;
            let mut bytes=fs::read(input)?;
            if row["size"]!=bytes.len(){return Err("audio file size differs from manifest".into());}
            if standard_wave(&bytes){
                row["output"]=json!(write_audio(output,&physical,"wav",&bytes)?);
                return Ok("already_standard");
            }
            let Some(suffix)=archive.strip_prefix("B.")else{return Ok("unsupported_archive");};
            let lookup_key=|prefix:&str|(format!("{prefix}.{suffix}"),logical.clone());
            if lookup.get(&lookup_key("B"))!=Some(&Some(i)){return Ok("ambiguous_payload");}
            let extra=match lookup.get(&lookup_key("F")){
                Some(Some(index))=>Some((*index,&inputs[*index])),
                Some(None)=>return Ok("ambiguous_payload"),
                None=>None,
            };
            let extra_size=if let Some((_,entry))=extra{
                usize::try_from(entry["size"].as_u64().ok_or("missing split audio size")?)?
            }else{0};
            let Some(Some(header))=lookup.get(&lookup_key("H"))else{return Ok("missing_or_ambiguous_metadata");};
            let metadata=&inputs[*header];
            let metadata_file=metadata["file"].as_str().ok_or("missing audio metadata filename")?;
            let metadata_bytes=fs::read(super::legacy_file(source,metadata_file,&mut checked)?)?;
            if metadata["size"]!=metadata_bytes.len(){return Err("audio metadata size differs from manifest".into());}
            row["metadata_file"]=json!(metadata_file);
            let Some((layout,source_name))=layout(&metadata_bytes,&logical,suffix,bytes.len(),extra_size)else{
                return Ok(if extra.is_some(){"split_payload_unverified"}else{"unsupported_layout"});
            };
            if let Some((_,entry))=extra{
                let file=entry["file"].as_str().ok_or("missing split audio filename")?;
                let data=fs::read(super::legacy_file(source,file,&mut checked)?)?;
                if data.len()!=extra_size{return Err("split audio size differs from manifest".into());}
                bytes.extend(data);
                row["additional_file"]=json!(file);
            }
            // Store the genuine localized path when it differs from the TOC
            // key. Keep collision-safe physical names for output files.
            if source_name!=logical.trim_start_matches('/'){row["source_path"]=json!(source_name);}
            let (wave,extension,status)=match layout.codec{
                Codec::Adpcm=>(pcm_wave(&bytes,layout)?,"wav","converted"),
                Codec::Wma2=>(xwma(&bytes,layout)?,"xwma","xwma"),
            };
            row["output"]=json!(write_audio(output,&physical,extension,&wave)?);
            row["sample_rate"]=json!(layout.rate);
            row["channels"]=json!(layout.channels);
            row["frames"]=json!(layout.frames);
            if let Some((index,_))=extra{consumed.insert(index);}
            Ok(status)
        })();
        let status=match result{
            Ok(status)=>status,
            Err(error)=>{row["error"]=json!(error.to_string());"error"}
        };
        row["status"]=json!(status);
        *counts.entry(status.to_owned()).or_default()+=1;
        if (i+1)%100==0||i+1==total{
            println!("Audio previews: {}/{total} entries inspected; {} converted",i+1,counts.get("converted").copied().unwrap_or(0)+counts.get("xwma").copied().unwrap_or(0));
        }
    }
    for index in consumed{
        rows[index]["status"]=json!("used_additional_payload");
        *counts.get_mut("additional_payload").unwrap()-=1;
        *counts.entry("used_additional_payload".to_owned()).or_default()+=1;
    }
    counts.retain(|_,count|*count!=0);
    let pcm=counts.get("converted").copied().unwrap_or(0);
    let wma=counts.get("xwma").copied().unwrap_or(0);
    let report=json!({"entries":total,"converted":pcm+wma,"pcm_wav":pcm,"xwma":wma,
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
        let (layout,_)=layout(&bytes,"Fixture/a.wav","Misc.toc",72,0).unwrap();
        assert_eq!(layout,Layout{codec:Codec::Adpcm,rate:44100,channels:1,frames:128,prefix:2,data:70,block:70,packets:1});
        assert!(super::layout(&bytes,"Fixture/b.wav","Misc.toc",72,0).is_none());
        assert!(super::layout(&bytes,"Fixture/a.wav","Misc.toc",71,0).is_none());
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
    fn stereo_split_header_and_interleaved_pcm(){
        let mut bytes=header("/Fixture/stereo.wav");
        let body=bytes.len()-183;
        for (at,value) in [(28,2u32),(46,48234),(66,140),(99,2),(119,140)]{
            bytes[body+at..body+at+4].copy_from_slice(&value.to_le_bytes());
        }
        bytes[body+41]=2;
        bytes[body+50..body+52].copy_from_slice(&140u16.to_le_bytes());
        let (layout,_)=layout(&bytes,"Fixture/stereo.wav","Misc.toc",2,140).unwrap();
        assert_eq!(layout.channels,2);
        assert!(super::layout(&bytes,"Fixture/stereo.wav","Misc.toc",2,139).is_none());
        let mut payload=vec![0;142];
        let block=&mut payload[2..];
        block[2]=16;block[4]=16;
        block[6..8].copy_from_slice(&5i16.to_le_bytes());
        block[8..10].copy_from_slice(&(-5i16).to_le_bytes());
        block[10..12].copy_from_slice(&3i16.to_le_bytes());
        block[12..14].copy_from_slice(&(-3i16).to_le_bytes());
        block[14]=0x1f;
        let wave=pcm_wave(&payload,layout).unwrap();
        assert_eq!(short(&wave,22),2);
        assert_eq!(&wave[44..56],&[3,0,253,255,5,0,251,255,21,0,235,255]);
        assert_eq!(wave.len(),44+512);
    }

    #[test]
    fn wma_packets_and_localized_source_path_are_preserved(){
        let mut bytes=header("/Fixture/speech_ru.wav");
        let body=bytes.len()-183;
        for (at,value) in [(0,1u32),(42,12288),(46,4000),(62,1),(66,1487),(99,1493),(119,1487)]{
            bytes[body+at..body+at+4].copy_from_slice(&value.to_le_bytes());
        }
        bytes[body+40]=16;
        bytes[body+50..body+52].copy_from_slice(&1487u16.to_le_bytes());
        bytes[body+52..body+54].fill(0);
        let (layout,name)=layout(&bytes,"Fixture/speech_en.wav","Misc_ru.toc",1493,0).unwrap();
        assert_eq!(name,"Fixture/speech_ru.wav");
        assert_eq!(layout.codec,Codec::Wma2);
        assert!(super::layout(&bytes,"Fixture/speech_en.wav","Misc_en.toc",1493,0).is_none());
        let mut payload=vec![0;1493];
        payload[2..6].copy_from_slice(&24576u32.to_le_bytes());
        payload[6]=8;
        let wrapped=xwma(&payload,layout).unwrap();
        assert_eq!(&wrapped[8..12],b"XWMA");
        assert_eq!(word(&wrapped,4) as usize+8,wrapped.len());
        assert_eq!(&wrapped[58..58+1487],&payload[6..]);
        payload[2]=1;
        assert!(xwma(&payload,layout).is_err());
    }

    #[test]
    fn wma_terminal_seek_duplicate_preserves_packet_and_table(){
        let layout=Layout{codec:Codec::Wma2,rate:44100,channels:1,frames:2048,prefix:2,data:4461,block:1487,packets:3};
        let offset=layout.prefix+layout.packets*4;
        let mut payload=vec![0;offset+layout.data];
        for i in 0..layout.packets{payload[offset+i*layout.block]=(i as u8)<<4;}
        for (values,valid) in [
            ([2048u32,4096,4096],true),
            ([1024,2048,4096],true),
            ([2048,2048,4096],false),
            ([4096,2048,4096],false),
            ([0,2048,4096],false),
            ([2049,4096,4096],false),
            ([1024,2048,2048],false),
        ]{
            for (slot,value) in payload[layout.prefix..offset].chunks_exact_mut(4).zip(values){
                slot.copy_from_slice(&value.to_le_bytes());
            }
            if valid{
                let wrapped=xwma(&payload,layout).unwrap();
                assert_eq!(&wrapped[46..46+layout.packets*4],&payload[layout.prefix..offset]);
                assert_eq!(&wrapped[66..66+layout.data],&payload[offset..]);
            }else{
                assert!(xwma(&payload,layout).is_err());
            }
        }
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

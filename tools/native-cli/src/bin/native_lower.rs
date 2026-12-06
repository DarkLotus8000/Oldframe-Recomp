use base64::{engine::general_purpose::STANDARD,Engine};
use oldframe_tools::native_lower::{self,Lowered,Rendered,Section};
use serde::Deserialize;
use serde_json::{json,Value};
use std::io::{self,BufRead,Write};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;

#[derive(Deserialize)]
struct Request{
    operation:String,
    #[serde(default)] image:String,
    #[serde(default)] encoded:String,
    #[serde(default)] base:u64,
    #[serde(default)] root:u64,
    #[serde(default)] mappings:Vec<[u64;3]>,
    #[serde(default)] addresses:Vec<u64>,
    #[serde(default)] imports:Vec<u32>,
    #[serde(default)] blocks:Vec<(i64,i64,Vec<i64>)>,
    #[serde(default)] kinds:Vec<u8>,
    #[serde(default)] unsupported:Vec<(usize,String)>,
    function:Option<Value>,
    statuses:Option<Vec<String>>,
}

fn sections(rows:&[[u64;3]])->Vec<Section>{
    rows.iter().map(|row|Section{rva:row[0],size:row[1],raw:row[2]}).collect()
}

fn image(request:&Request)->Result<Vec<u8>>{Ok(STANDARD.decode(&request.image)?)}

fn batch(request:&Request,classify:bool)->Result<Value>{
    let image=image(request)?;
    let sections=sections(&request.mappings);
    if classify{
        let mut output=vec![0u8;request.addresses.len()];
        unsafe{native_lower::classify_batch(image.as_ptr(),image.len(),request.base,sections.as_ptr(),sections.len(),
            request.addresses.as_ptr(),request.addresses.len(),request.imports.as_ptr(),request.imports.len(),output.as_mut_ptr());}
        return Ok(json!(output));
    }
    let mut output:Vec<Lowered>=(0..request.addresses.len()).map(|_|unsafe{std::mem::zeroed()}).collect();
    unsafe{native_lower::lower_batch(image.as_ptr(),image.len(),request.base,sections.as_ptr(),sections.len(),
        request.addresses.as_ptr(),request.addresses.len(),request.imports.as_ptr(),request.imports.len(),output.as_mut_ptr());}
    Ok(Value::Array(output.into_iter().map(|row|json!({"size":row.size,"kind":row.kind,
        "text":String::from_utf8_lossy(&row.text[..usize::from(row.length)]).into_owned()})).collect()))
}

fn summarize(request:&Request)->Result<Value>{
    if request.kinds.len()!=request.addresses.len(){return Err("instruction kind count mismatch".into());}
    let bounds:Vec<_>=request.blocks.iter().flat_map(|(start,end,_)|[
        request.root.checked_add_signed(*start),request.root.checked_add_signed(*end)]).collect::<Option<_>>().ok_or("block address overflow")?;
    let mut names=Vec::<String>::new();
    let mut blockers=vec![0u32;request.addresses.len()];
    for (index,name) in &request.unsupported{
        let id=if let Some(id)=names.iter().position(|old|old==name){id}else{names.push(name.clone());names.len()-1};
        *blockers.get_mut(*index).ok_or("unsupported index out of range")?=u32::try_from(id+1)?;
    }
    let mut output=vec![0u32;request.blocks.len()*2];
    unsafe{native_lower::summarize_blocks(request.addresses.as_ptr(),request.addresses.len(),request.kinds.as_ptr(),
        blockers.as_ptr(),bounds.as_ptr(),request.blocks.len(),output.as_mut_ptr());}
    let statuses=output.chunks_exact(2).map(|row|row[0]).collect::<Vec<_>>();
    let mut unlockable=serde_json::Map::new();
    for row in output.chunks_exact(2).filter(|row|row[1]!=0){
        let name=names.get(row[1] as usize-1).ok_or("invalid blocker id")?;
        let count=unlockable.entry(name.clone()).or_insert(json!(0));
        *count=json!(count.as_u64().unwrap()+1);
    }
    Ok(json!({"statuses":statuses,"unlockable":unlockable}))
}

fn render(request:&Request)->Result<Value>{
    let image=image(request)?;
    let sections=sections(&request.mappings);
    let function=request.function.as_ref().ok_or("missing function")?;
    let statuses=request.statuses.as_ref().ok_or("missing statuses")?;
    let callees=function["direct_callees"].as_array().into_iter().flatten().map(|v|v.as_u64().ok_or("invalid callee")).collect::<std::result::Result<Vec<_>,_>>()?;
    let blocks=function["basic_blocks"].as_array().ok_or("missing basic blocks")?;
    if blocks.len()!=statuses.len(){return Err("status count mismatch".into());}
    let mut words=Vec::new();
    for (block,status) in blocks.iter().zip(statuses){
        let block=block.as_array().ok_or("invalid basic block")?;
        if block.len()!=3{return Err("invalid basic block length".into());}
        let start=request.root.checked_add_signed(block[0].as_i64().ok_or("invalid block start")?).ok_or("block start overflow")?;
        let end=request.root.checked_add_signed(block[1].as_i64().ok_or("invalid block end")?).ok_or("block end overflow")?;
        let code=["blocked","fully_supported","supported_with_unresolved_exit","translated_trap"].iter().position(|name|name==status).ok_or("invalid block status")?;
        let mut successors=Vec::new();
        for value in block[2].as_array().ok_or("invalid successors")?{
            successors.push(request.root.checked_add_signed(value.as_i64().ok_or("invalid successor")?).ok_or("successor overflow")?);
        }
        words.extend([start,end,code as u64,successors.len() as u64]);
        words.extend(successors);
    }
    let mut output:Rendered=unsafe{std::mem::zeroed()};
    let ok=unsafe{native_lower::render_ir_function(image.as_ptr(),image.len(),request.base,sections.as_ptr(),sections.len(),
        request.addresses.as_ptr(),request.addresses.len(),request.imports.as_ptr(),request.imports.len(),request.root,
        callees.as_ptr(),callees.len(),words.as_ptr(),words.len(),&mut output)};
    if !ok{return Ok(Value::Null);}
    let data=unsafe{std::slice::from_raw_parts(output.data,output.len).to_vec()};
    unsafe{native_lower::free_ir(output.data,output.len);}
    Ok(json!({"data":STANDARD.encode(data),"blocks":output.blocks,"instructions":output.instructions,
        "unresolved":output.unresolved,"traps":output.traps}))
}

fn execute(request:&Request)->Result<Value>{
    match request.operation.as_str(){
        "lower"=>batch(request,false),"classify"=>batch(request,true),"summarize"=>summarize(request),"render"=>render(request),
        "decode"=>Ok(json!(oldframe_tools::coverage::decode(&request.encoded,request.base)?)),
        _=>Err("unknown operation".into()),
    }
}

fn main()->Result<()>{
    let input=io::stdin().lock();
    let mut output=io::BufWriter::new(io::stdout().lock());
    for line in input.lines(){
        let response=match serde_json::from_str::<Request>(&line?).and_then(|request|execute(&request).map_err(|error|serde_json::Error::io(io::Error::other(error.to_string())))){
            Ok(value)=>json!({"ok":value}),Err(error)=>json!({"error":error.to_string()}),
        };
        serde_json::to_writer(&mut output,&response)?;
        output.write_all(b"\n")?;
        output.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(value:Value)->Result<Value>{
        execute(&serde_json::from_value(value)?)
    }

    #[test]
    fn protocol_preserves_unsupported_encodings(){
        for body in [&[][..],&[0x89],&[0xb8,1],&[0xc2,0],&[0x66,0x50],&[0x8b,5],
            &[0x8b,4,0x4d,0x78,0x56,0x34,0x12],&[0x0f,0xa2],&[0xe8,0,0,0,0x80],&[0x70,0],
            &[0x66,0x83,0xc0,0xff],&[0x66,0xb8,0xff,0xff],&[0xd1,0xc0],&[0x64,0x8a,0]]{
            let result=request(json!({"operation":"lower","image":STANDARD.encode(body),"base":0x400000,
                "mappings":[[0,body.len(),0]],"addresses":[0x400000]})).unwrap();
            assert_eq!(result[0]["kind"],0,"{body:02x?}");
        }
    }

    #[test]
    fn protocol_rejects_mismatched_metadata(){
        assert!(request(json!({"operation":"summarize","addresses":[1],"kinds":[],"blocks":[[0,1,[]]]})).is_err());
        assert!(request(json!({"operation":"render","function":{"basic_blocks":[[]]},
            "statuses":["blocked"]})).is_err());
        assert!(request(json!({"operation":"decode","encoded":"gA=="})).is_err());
    }

    #[test]
    fn protocol_block_summary_preserves_priorities_and_blocker_counts(){
        let result=request(json!({"operation":"summarize","root":0x401000,
            "addresses":[0x401000,0x401003,0x401006,0x401009,0x40100c,0x40100f],
            "kinds":[0,3,7,1,0,0],"unsupported":[[0,"cpuid"],[4,"xsave"],[5,"xsave"]],
            "blocks":[[0,0,[]],[0,6,[]],[3,6,[]],[3,9,[]],[9,12,[]],[12,18,[]],[0,18,[]]]})).unwrap();
        assert_eq!(result,json!({"statuses":[0,0,3,2,1,0,0],"unlockable":{"cpuid":1,"xsave":1}}));
    }
}

//! Native parsing, fixture planning and comparison of all startup checkpoints.
use serde::{Deserialize,Serialize};
use serde_json::{json,Value};
use std::collections::BTreeMap;

type Result<T>=std::result::Result<T,String>;

const BATCHED_CONSTRUCTORS:&[u32]=&[
    456,457,458,459,460,465,466,471,473,476,478,479,
    480,483,487,491,494,500,506,512,526,555,585,625,
    675,688,690,724,725,736,754,778,798,807,808,847,
    852,854,855,864,870,880,897,916,919,928,933,940,
    947,952,959,968,978,999,1009,1021,1072,1125,1126,1130,
    1154,1155,1159,1195,1196,1197,1199,1200,1202,1210,1213,1214,
    1234,1256,1265,1268,1278,1301,1373,1395,1526,1600,1650,1886,
    1887,1891,1892,1986,1987,2037,2144,2213,2290,
];

#[derive(Debug,Deserialize)]
struct Contract{
    selector:String,
    description:String,
    kind:String,
    #[serde(default)]
    globals:Vec<u32>,
    #[serde(default)]
    stack_ranges:Vec<[u32;2]>,
    #[serde(default)]
    stack_fields:Vec<String>,
    #[serde(default)]
    register_fields:Vec<String>,
    #[serde(default)]
    pointer_ranges:Vec<[u32;2]>,
    #[serde(default)]
    eax_size:u32,
}

#[derive(Debug,Serialize,Deserialize)]
pub struct Plan{
    pub label:String,
    pub description:String,
    pub arguments:Value,
    pub actual:Vec<Value>,
    pub fields:Vec<String>,
    pub count:Option<String>,
    pub message:String,
    pub batch:Option<u32>,
}

#[derive(Deserialize)]
struct Specialized{
    count:String,
    arguments:BTreeMap<String,Value>,
    fields:Vec<String>,
}

pub struct Contracts(BTreeMap<String,Contract>,BTreeMap<String,Specialized>);

impl Contracts{
    pub fn load()->Self{
        Self(serde_json::from_str(include_str!("../../startup_checkpoints.json")).expect("invalid checkpoint contracts"),
            serde_json::from_str(include_str!("../../startup_specialized.json")).expect("invalid specialized checkpoint contracts"))
    }

    pub fn validate_inventory(&self,plans:&[Option<Plan>])->Result<()>{
        let mut counts=BTreeMap::new();
        let mut continuous=std::collections::BTreeSet::new();
        let mut cases=std::collections::BTreeSet::new();
        let mut batches=std::collections::BTreeSet::new();
        for plan in plans.iter().flatten(){
            if let Some(name)=&plan.count{
                if !cases.insert((plan.label.as_str(),plan.arguments.to_string())){
                    return Err(format!("duplicate fixture checkpoint {}: {}",plan.label,plan.arguments));
                }
                if let Some(number)=plan.batch{
                    if !batches.insert(number){return Err(format!("duplicate batched constructor {number}"));}
                }
                *counts.entry(name.clone()).or_default()+=1;
            }else if !continuous.insert(plan.label.as_str()){
                return Err(format!("duplicate continuous checkpoint {}",plan.label));
            }
        }
        let missing:Vec<_>=self.0.keys().filter(|label|!continuous.contains(label.as_str())).collect();
        if !missing.is_empty(){return Err(format!("missing continuous checkpoints: {missing:?}"));}
        crate::startup_verification::validate_counts(&counts)?;
        let missing:Vec<_>=BATCHED_CONSTRUCTORS.iter().filter(|n|!batches.contains(*n)).collect();
        if !missing.is_empty(){return Err(format!("missing batched constructors: {missing:?}"));}
        Ok(())
    }

    pub fn plan(&self,line:&str,dirty_selector:&str)->Result<Option<Plan>>{
        let mut words=line.split_whitespace();
        let Some(label)=words.next() else{return Ok(None);};
        let batch=label.strip_prefix("STARTUP_CONSTRUCTOR_").and_then(|v|v.strip_suffix("_READY"))
            .and_then(|v|v.parse::<u32>().ok()).filter(|n|BATCHED_CONSTRUCTORS.contains(n));
        if batch.is_none()&&!self.0.contains_key(label)&&!self.1.contains_key(label){return Ok(None);}
        let mut fields=BTreeMap::new();
        for word in words{
            let (key,value)=word.split_once('=').ok_or_else(||format!("{label}: invalid field {word}"))?;
            if fields.insert(key,value).is_some(){return Err(format!("{label}: duplicate field {key}"));}
        }
        let get=|key:&str|fields.get(key).copied().ok_or_else(||format!("{label}: missing {key}"));
        let hex=|key:&str|->Result<u32>{
            u32::from_str_radix(get(key)?,16).map_err(|e|format!("{label}: {key}: {e}"))
        };
        let list=|key:&str|->Result<Vec<u32>>{
            get(key)?.split(',').filter(|v|!v.is_empty()).map(|v|u32::from_str_radix(v,16).map_err(|e|format!("{label}: {key}: {e}"))).collect()
        };
        if let Some(contract)=self.1.get(label){
            let mut arguments=serde_json::Map::new();
            for (name,value) in &contract.arguments{
                let decoded=if let Some(spec)=value.as_str(){
                    let (kind,key)=spec.split_once(':').ok_or("invalid argument contract")?;
                    match kind{
                        "hex"=>json!(hex(key)?),
                        "decimal"|"decimal+1"=>{
                            let value=get(key)?.parse::<u32>().map_err(|e|format!("{label}: {key}: {e}"))?;
                            json!(if kind=="decimal+1"{value.checked_add(1).ok_or("variant overflow")?}else{value})
                        }
                        _=>return Err(format!("invalid argument type {kind}")),
                    }
                }else{value.clone()};
                arguments.insert(name.clone(),decoded);
            }
            let mut actual=Vec::new();
            let mut names=Vec::new();
            for spec in &contract.fields{
                let (kind,key)=spec.split_once(':').ok_or("invalid field contract")?;
                let value=match kind{
                    "hex"=>json!(hex(key)?),
                    "decimal"=>json!(get(key)?.parse::<u32>().map_err(|e|format!("{label}: {key}: {e}"))?),
                    "hex-first8"|"hex-rest8"=>{
                        let value=get(key)?;
                        let part=(if kind=="hex-first8"{value.get(..8)}else{value.get(8..)}).ok_or("short timer field")?;
                        json!(u32::from_str_radix(part,16).map_err(|e|format!("{label}: {key}: {e}"))?)
                    }
                    "text"=>json!(get(key)?),
                    "list"=>json!(list(key)?),
                    "strict-list"=>json!(get(key)?.split(',').map(|v|u32::from_str_radix(v,16)
                        .map_err(|e|format!("{label}: {key}: {e}"))).collect::<Result<Vec<_>>>()?),
                    _=>return Err(format!("invalid specialized field type {kind}")),
                };
                actual.push(value);names.push(key.to_owned());
            }
            let message=match label{
                "STARTUP_COOKIE_READY"=>line.to_owned(),
                "STARTUP_ENVP_READY"=>format!("{label} envp={:08x}",hex("envp")?),
                "STARTUP_ARGV_READY"=>format!("{label} argc={} argv={:08x}",hex("argc")?,hex("argv")?),
                "STARTUP_ENVIRONMENT_READY"=>format!("{label} variant={} environment={:08x}",hex("variant")?,hex("environment")?),
                "STARTUP_ALLOCATOR_READY"=>format!("{label} variant={} eax={:08x} attempts={}",arguments["allocator_variant"],hex("eax")?,actual[4]),
                "STARTUP_RUNTIME_READY"=>{
                    let eax=actual[2].as_array().and_then(|v|v.first()).and_then(Value::as_u64).ok_or("empty runtime state")?;
                    format!("{label} variant={} stop={:08x} eax={eax:08x} calls={}",hex("variant")?,hex("stop")?,actual[3].as_array().unwrap().len())
                }
                "STARTUP_FRAME_READY"=>format!("{label} stop={:08x} variant={} stack={:08x} frame={:08x} head={:08x}",
                    hex("stop")?,hex("variant")?,hex("stack")?,hex("frame")?,hex("head")?),
                _=>label.to_owned(),
            };
            return Ok(Some(Plan{label:label.into(),description:label.into(),arguments:Value::Object(arguments),
                actual,fields:names,count:Some(contract.count.clone()),message,batch:None}));
        }
        let contract=self.0.get(label);
        let mut actual=Vec::new();
        let mut names=Vec::new();
        for key in ["stack","frame","eax","next"]{
            actual.push(json!(hex(key)?));names.push(key.to_owned());
        }
        for (key,name) in [("state","state@01327000"),("heap","heap@00080000"),("callbacks","callbacks"),("dirty","dirty-pages")]{
            actual.push(json!(get(key)?));names.push(name.to_owned());
        }
        actual.push(json!(list("calls")?));names.push("calls".into());
        let mut arguments=json!({"stop":hex("stop")?,"runtime_variant":34,"constructor_batch_case":true,
            "dirty_memory":if let Some(number)=batch{dirty_selector.parse::<u32>().unwrap_or_default()==number}
                else{dirty_selector==contract.ok_or("missing checkpoint contract")?.selector}});
        if let Some(number)=batch{
            return Ok(Some(Plan{label:label.into(),description:format!("constructor batch {number}"),
                arguments,actual,fields:names,count:Some("batched_constructor_cases".into()),
                message:label.to_owned(),batch:Some(number)}));
        }
        let contract=contract.ok_or("missing checkpoint contract")?;
        match contract.kind.as_str(){
            "continuous"=>{},
            "global"|"pointer"=>{
                let mut values=list("winmain")?;
                if values.len()<contract.globals.len(){return Err(format!("{label}: missing global values"));}
                values.truncate(contract.globals.len());
                actual.push(json!(values));names.push("globals".into());
                arguments["checkpoint_globals"]=json!(contract.globals);
                if contract.kind=="pointer"{
                    actual.push(json!([[hex("arg0")?,get("arg0bytes")?]]));names.push("pointer-ranges".into());
                    arguments["checkpoint_pointer_ranges"]=json!(contract.pointer_ranges);
                }else{
                    arguments["checkpoint_stack_ranges"]=json!(contract.stack_ranges);
                    arguments["checkpoint_registers"]=json!(contract.register_fields);
                    arguments["checkpoint_eax_size"]=json!(contract.eax_size);
                    if contract.eax_size!=0{actual.push(json!(get("eaxbytes")?));names.push("eax-memory".into());}
                    if !contract.stack_fields.is_empty(){
                        let values=contract.stack_fields.iter().map(|key|get(key)).collect::<Result<Vec<_>>>()?;
                        actual.push(json!(values));names.push("stack-fields".into());
                    }
                    if !contract.register_fields.is_empty(){
                        let values=contract.register_fields.iter().map(|key|hex(key)).collect::<Result<Vec<_>>>()?;
                        actual.push(json!(values));names.push("registers".into());
                    }
                }
            }
            _=>return Err(format!("{label}: unknown checkpoint kind")),
        }
        Ok(Some(Plan{label:label.into(),description:contract.description.clone(),arguments,actual,fields:names,count:None,message:label.to_owned(),batch:None}))
    }
}

pub fn validate_fixture_inputs(plans:&[Option<Plan>],complete:bool)->Result<()>{
    let inventory:BTreeMap<String,Vec<BTreeMap<String,Value>>>=serde_json::from_str(include_str!("../../startup_fixture_inputs.json")).map_err(|e|e.to_string())?;
    let mut seen=std::collections::BTreeSet::new();
    for plan in plans.iter().flatten(){
        let allowed=inventory.get(&plan.label).ok_or_else(||format!("missing fixed fixture input contract {}",plan.label))?;
        let mut matched=allowed.iter().enumerate().filter(|(_,row)|row.iter().all(|(key,value)|plan.arguments[key]==*value));
        let (index,_)=matched.next().ok_or_else(||format!("{}: unexpected fixture inputs {}",plan.label,plan.arguments))?;
        if matched.next().is_some()||!seen.insert((plan.label.as_str(),index)){return Err(format!("ambiguous or repeated fixture input: {}",plan.label));}
    }
    if complete&&seen.len()!=inventory.values().map(Vec::len).sum::<usize>(){return Err("incomplete fixed fixture input inventory".into());}
    Ok(())
}

impl Plan{
    pub fn compare(&self,expected:&Value)->Result<String>{
        let expected=expected.as_array().ok_or("reference checkpoint is not an array")?;
        if expected.len()!=self.actual.len(){
            return Err(format!("{} field count: actual={} original={}",self.description,self.actual.len(),expected.len()));
        }
        for ((name,actual),wanted) in self.fields.iter().zip(&self.actual).zip(expected){
            if actual!=wanted{
                return Err(batch_difference(&self.description,name,actual,wanted));
            }
        }
        Ok(format!("{} original-x86=MATCH",self.message))
    }
}

fn first_difference<T:PartialEq>(a:&[T],b:&[T])->usize{
    a.iter().zip(b).position(|(a,b)|a!=b).unwrap_or(a.len().min(b.len()))
}

fn byte_difference(a:&str,b:&str)->(usize,String,String){
    let a:Vec<_>=a.as_bytes().chunks(2).collect();
    let b:Vec<_>=b.as_bytes().chunks(2).collect();
    let offset=first_difference(&a,&b);
    let text=|bytes:Option<&&[u8]>|bytes.map(|v|String::from_utf8_lossy(v).into_owned()).unwrap_or_else(||"<end>".into());
    (offset,text(a.get(offset)),text(b.get(offset)))
}

fn batch_difference(description:&str,name:&str,actual:&Value,expected:&Value)->String{
    let prefix=format!("{description} first divergence:");
    if let (Some(a),Some(b))=(actual.as_str(),expected.as_str()){
        if name=="dirty-pages"{
            let pages=|s:&str|if s=="-"{Vec::<String>::new()}else{s.split(',').map(str::to_owned).collect()};
            let a=pages(a);
            let b=pages(b);
            let offset=first_difference(&a,&b);
            let actual=a.get(offset).map(String::as_str).unwrap_or("<end>");
            let expected=b.get(offset).map(String::as_str).unwrap_or("<end>");
            let ap:Vec<_>=actual.split(':').collect();
            let ep:Vec<_>=expected.split(':').collect();
            if ap.len()==3&&ep.len()==3&&ap[0]==ep[0]&&ap[2]!=ep[2]{
                if let Ok(address)=u64::from_str_radix(ap[0],16){
                    let (offset,a,b)=byte_difference(ap[2],ep[2]);
                    return format!("{prefix} memory[{:08x}] actual={a} original={b}",address+offset as u64);
                }
            }
            return format!("{prefix} dirty-pages[{offset}] actual={actual} original={expected}");
        }
        let (offset,a,b)=byte_difference(a,b);
        return format!("{prefix} {name}+{offset:#x} actual={a} original={b}");
    }
    if let (Some(a),Some(b))=(actual.as_array(),expected.as_array()){
        let offset=first_difference(a,b);
        let a=a.get(offset).map(Value::to_string).unwrap_or_else(||"<end>".into());
        let b=b.get(offset).map(Value::to_string).unwrap_or_else(||"<end>".into());
        return format!("{prefix} {name}[{offset}] actual={a} original={b}");
    }
    format!("{prefix} {name} actual={actual} original={expected}")
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn continuous_checkpoint_parsing_and_strict_comparison(){
        let contracts=Contracts::load();
        assert_eq!(contracts.0.len(),132);
        assert_eq!(contracts.1.len(),92);
        assert_eq!(BATCHED_CONSTRUCTORS.len(),93);
        assert!(contracts.validate_inventory(&[]).is_err());
        let cookie="STARTUP_COOKIE_READY initial=bb40e64e entropy=12345678 cookie=12345678 complement=edcba987 stack=00020000 calls=";
        let duplicate=[contracts.plan(cookie,"0").unwrap(),contracts.plan(cookie,"0").unwrap()];
        assert!(contracts.validate_inventory(&duplicate).unwrap_err().contains("duplicate fixture checkpoint"));
        let line="STARTUP_WINMAIN_ENTERED stop=401000 stack=20000 frame=1 eax=2 next=3 state=ab heap=cd callbacks=ef dirty=- calls=10,20";
        let plan=contracts.plan(line,"winmain").unwrap().unwrap();
        assert_eq!(plan.arguments["dirty_memory"],true);
        assert_eq!(plan.arguments["stop"],0x401000);
        assert_eq!(plan.actual,json!([0x20000,1,2,3,"ab","cd","ef","-",[16,32]]).as_array().unwrap().clone());
        assert_eq!(plan.compare(&json!(plan.actual)).unwrap(),"STARTUP_WINMAIN_ENTERED original-x86=MATCH");
        let mut wrong=json!(plan.actual);
        wrong[2]=json!(5);
        assert!(plan.compare(&wrong).unwrap_err().contains("eax"));
        assert!(plan.compare(&json!([])).is_err());
        assert!(contracts.plan(&format!("{line} eax=2"),"0").is_err());
        assert!(contracts.plan("unrelated output","0").unwrap().is_none());
    }

    #[test]
    fn constructor_variants_preserve_argument_and_count_contracts(){
        let contracts=Contracts::load();
        let line="STARTUP_CONSTRUCTOR_045_READY stop=401000 variant=1 stack=20000 frame=1 eax=2 source=3 object=abcd calls=10,20";
        let plan=contracts.plan(line,"0").unwrap().unwrap();
        assert_eq!(plan.arguments["constructor_forty_five_case"],2);
        assert_eq!(plan.arguments["runtime_variant"],34);
        assert_eq!(plan.count.as_deref(),Some("constructor_forty_five_cases"));
        assert_eq!(plan.actual,json!([0x20000,1,2,3,"abcd",[16,32]]).as_array().unwrap().clone());
        assert_eq!(plan.compare(&json!(plan.actual)).unwrap(),"STARTUP_CONSTRUCTOR_045_READY original-x86=MATCH");
    }

    #[test]
    fn batch_and_cookie_preserve_native_comparison_evidence(){
        let contracts=Contracts::load();
        let line="STARTUP_COOKIE_READY initial=bb40e64e entropy=12345678 cookie=12345678 complement=edcba987 stack=00020000 calls=";
        let plan=contracts.plan(line,"0").unwrap().unwrap();
        assert_eq!(plan.arguments["initial"],0xbb40e64eu32);
        assert_eq!(plan.arguments["entropy"],0x12345678);
        assert_eq!(plan.count.as_deref(),Some("cases"));
        assert_eq!(plan.compare(&json!([0x12345678u32,0xedcba987u32,0x20000,[]])).unwrap(),format!("{line} original-x86=MATCH"));
        let line="STARTUP_CONSTRUCTOR_456_READY stop=401000 stack=20000 frame=1 eax=2 next=3 state=ab heap=cd callbacks=ef dirty=- calls=10";
        let plan=contracts.plan(line,"456").unwrap().unwrap();
        assert_eq!(plan.arguments["dirty_memory"],true);
        assert_eq!(plan.count.as_deref(),Some("batched_constructor_cases"));
        assert_eq!(batch_difference("constructor batch 456","dirty-pages",&json!("00080000:a:0012"),&json!("00080000:b:0034")),
            "constructor batch 456 first divergence: memory[00080001] actual=12 original=34");
        assert!(batch_difference("constructor batch 456","calls",&json!([1,2]),&json!([1,3])).contains("calls[1] actual=2 original=3"));
    }

    #[test]
    fn globals_registers_and_pointer_evidence_are_not_dropped(){
        let contracts=Contracts::load();
        let suffix="stop=401000 stack=20000 frame=1 eax=2 next=3 state=ab heap=cd callbacks=ef dirty=- calls=";
        let globals=(0..39).map(|n|format!("{n:x}")).collect::<Vec<_>>().join(",");
        let line=format!("STARTUP_WINMAIN_CA9110_READY {suffix} winmain={globals} ecx=123 eaxbytes=abcd");
        let plan=contracts.plan(&line,"0").unwrap().unwrap();
        assert_eq!(plan.arguments["checkpoint_eax_size"],0x130);
        assert_eq!(plan.actual[10],"abcd");
        assert_eq!(plan.actual[11],json!([0x123]));
        let line=format!("STARTUP_WINMAIN_NINTH_SUBSYSTEM_ENTERED {suffix} winmain={globals} arg0=123 arg0bytes=abcd");
        let plan=contracts.plan(&line,"0").unwrap().unwrap();
        assert_eq!(plan.actual[9].as_array().unwrap().len(),38);
        assert_eq!(plan.actual[10],json!([[0x123,"abcd"]]));
        assert_eq!(plan.arguments["checkpoint_pointer_ranges"],json!([[4,64]]));
    }
}

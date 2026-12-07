//! Native parsing and fixture planning for continuous startup checkpoints.
use serde::{Deserialize,Serialize};
use serde_json::{json,Value};
use std::collections::BTreeMap;

type Result<T>=std::result::Result<T,String>;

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

    pub fn plan(&self,line:&str,dirty_selector:&str)->Result<Option<Plan>>{
        let mut words=line.split_whitespace();
        let Some(label)=words.next() else{return Ok(None);};
        if !self.0.contains_key(label)&&!self.1.contains_key(label){return Ok(None);}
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
                    "text"=>json!(get(key)?),
                    "list"=>json!(list(key)?),
                    "strict-list"=>json!(get(key)?.split(',').map(|v|u32::from_str_radix(v,16)
                        .map_err(|e|format!("{label}: {key}: {e}"))).collect::<Result<Vec<_>>>()?),
                    _=>return Err(format!("invalid specialized field type {kind}")),
                };
                actual.push(value);names.push(key.to_owned());
            }
            return Ok(Some(Plan{label:label.into(),description:label.into(),arguments:Value::Object(arguments),
                actual,fields:names,count:Some(contract.count.clone())}));
        }
        let contract=&self.0[label];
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
            "dirty_memory":dirty_selector==contract.selector});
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
        Ok(Some(Plan{label:label.into(),description:contract.description.clone(),arguments,actual,fields:names,count:None}))
    }
}

impl Plan{
    pub fn compare(&self,expected:&Value)->Result<String>{
        let expected=expected.as_array().ok_or("reference checkpoint is not an array")?;
        if expected.len()!=self.actual.len(){
            return Err(format!("{} field count: actual={} original={}",self.description,self.actual.len(),expected.len()));
        }
        for ((name,actual),wanted) in self.fields.iter().zip(&self.actual).zip(expected){
            if actual!=wanted{return Err(format!("{} first differing field: {name} actual={actual} original={wanted}",self.description));}
        }
        Ok(format!("{} original-x86=MATCH",self.label))
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn continuous_checkpoint_parsing_and_strict_comparison(){
        let contracts=Contracts::load();
        assert_eq!(contracts.0.len(),132);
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

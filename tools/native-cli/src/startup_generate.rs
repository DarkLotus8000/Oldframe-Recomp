//! Orchestrate the parity-verified startup stages with native discovery and code emission.
use crate::{coverage::Index,pe::FileMappings,startup_discovery,startup_emit,startup_index,startup_scan,worklist,write_report,compare_report};
use serde::{Deserialize,Serialize};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet},fs,path::Path};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;
type Addresses=BTreeSet<u64>;

#[path = "startup_policy.rs"]
mod policy;

#[derive(Deserialize,Serialize)]
pub struct Policy{
    executable_sha256:String,
    entry:u64,
    budget:usize,
    limit:usize,
    byte_limit:usize,
    ranges:Vec<[u64;2]>,
    stops:Addresses,
    production_roots:Vec<u64>,
    #[serde(default)]
    production_resume_stops:Addresses,
    #[serde(default)]
    production_observed_entries:Addresses,
    automatic_roots:Vec<u64>,
    automatic_ends:BTreeMap<u64,u64>,
    returning_call_sites:Addresses,
    #[serde(default)]
    returning_targets:Addresses,
    special_boundaries:Addresses,
    constructor_table:[u64;2],
    assertion_roots:Vec<u64>,
    factory_batches:Value,
    imports:BTreeMap<u64,usize>,
    fixture_imports:BTreeMap<u64,usize>,
    cdecl:Addresses,
    preserve_eax:Addresses,
    compare_ecx_memory:BTreeMap<u64,u64>,
    indirect_targets:BTreeMap<u64,Vec<u64>>,
    indirect_imports:BTreeMap<u64,u64>,
    indirect_expected:BTreeMap<u64,u64>,
    indirect_variants:BTreeMap<u64,Vec<(u64,u64)>>,
    u64_div:Addresses,
    x87_i64:Addresses,
    #[serde(default)]
    translated_unverified:Addresses,
    #[serde(default)]
    translated_unverified_ranges:Vec<[u64;2]>,
}

impl Policy{
    pub fn builtin()->Self{policy::builtin()}

    pub(crate) fn import_sites(&self,sha:&str,slot:u64)->Vec<u64>{
        if self.executable_sha256!=sha{return Vec::new();}
        self.indirect_imports.iter().filter_map(|(&site,&target)|(target==slot).then_some(site)).collect()
    }

    pub(crate) fn fixture_stop_context(&self,sha:&str,pc:u64)->Option<Value>{
        if self.executable_sha256!=sha||!self.stops.contains(&pc){return None;}
        let range=self.ranges.iter().find(|&&[lo,hi]|lo<=pc&&pc<hi);
        Some(json!({"known_fixture_stop":true,"production_resume_requested":self.production_resume_stops.contains(&pc),
            "range":range.map(|&[lo,hi]|[format!("{lo:#010x}"),format!("{hi:#010x}")])}))
    }

    pub fn compare_reference(&self,path:&Path)->Result<()>{
        let expected:Value=serde_json::from_slice(&fs::read(path)?)?;
        let mut actual=serde_json::to_value(self)?;
        // The historical generation policy predates the verification exception fields.
        for key in ["returning_targets","translated_unverified","translated_unverified_ranges","production_resume_stops","production_observed_entries"]{
            if expected.get(key).is_none(){actual.as_object_mut().unwrap().remove(key);}
        }
        crate::compare_values(&expected,&actual)?;
        Ok(())
    }

    pub fn apply_environment(&mut self)->Result<()>{
        fn bound(name:&str,default:usize,min:usize,max:usize)->Result<usize>{
            let Ok(value)=std::env::var(name) else{return Ok(default);};
            let parsed=if let Some(hex)=value.strip_prefix("0x").or_else(||value.strip_prefix("0X")){
                usize::from_str_radix(hex,16)?
            }else{value.parse()?};
            if !(min..=max).contains(&parsed){return Err(format!("{name} must be between {min} and {max}").into());}
            Ok(parsed)
        }
        self.budget=bound("OLDFRAME_TRANSLATED_STARTUP_BUDGET",self.budget,524288,16777216)?;
        self.limit=bound("OLDFRAME_STARTUP_DISCOVERY_LIMIT",self.limit,16384,1048576)?;
        Ok(())
    }
}

fn unique(values:impl IntoIterator<Item=u64>)->Vec<u64>{
    let mut seen=Addresses::new();
    values.into_iter().filter(|&value|seen.insert(value)).collect()
}

fn parse<T:serde::de::DeserializeOwned>(value:&Value)->Result<T>{Ok(T::deserialize(value)?)}

fn config(policy:&Policy,stops:&Addresses,imports:&Addresses,roots:&[u64],targets:&BTreeMap<u64,Vec<u64>>,
    returning:Option<&Addresses>,ends:&BTreeMap<u64,u64>)->Result<startup_discovery::Config>{
    let returning=returning.map(|indexed|policy.returning_targets.union(indexed).copied().collect::<Addresses>()).unwrap_or_default();
    parse(&json!({"executable_sha256":policy.executable_sha256,"entry":policy.entry,"ranges":policy.ranges,
        "stops":stops,"imports":imports,"limit":policy.limit,"byte_limit":policy.byte_limit,
        "indirect_targets":targets,"indirect_imports":policy.indirect_imports.keys().collect::<Vec<_>>(),
        "auto_function_roots":roots,"returning_targets":returning,"function_ends":ends,
        "automatic_ends":policy.automatic_ends,"returning_call_sites":policy.returning_call_sites,
        "special_boundaries":policy.special_boundaries}))
}

fn production_stops(policy:&Policy,mut stops:Addresses,roots:&Addresses,ends:&BTreeMap<u64,u64>)->Addresses{
    // Release specific observed production branches without changing fixture
    // discovery or adding unrelated functions to the expansion worklist.
    for pc in &policy.production_resume_stops{stops.remove(pc);}
    for root in roots{
        // Explicit startup ranges provide an exact fallback for already
        // mapped functions when the optional index has no matching entry.
        if let Some(end)=ends.get(root).copied().or_else(||policy.ranges.iter().find_map(|&[lo,hi]|(lo==*root).then_some(hi))).filter(|end|end>root){
            let removed:Vec<_>=stops.range(*root..end).copied().collect();
            for pc in removed{stops.remove(&pc);}
        }
    }
    stops
}

// The timer initialization calls an absolute IAT slot. The original slot
// contents are not a callable guest function; the loader must bind the import.
const TIMER_FREQUENCY_SLOT:u64 = 0x10a7128;
const SHELL_FOLDER_SLOT:u64 = 0x10a7378;
fn timer_frequency_import(imports: &BTreeMap<u64,Value>) -> bool {
    imports.get(&TIMER_FREQUENCY_SLOT).is_some_and(|row|
        row["name"] == "QueryPerformanceFrequency" &&
        matches!(row["dll"].as_str(), Some("kernel32.dll"|"kernelbase.dll")))
}

fn multimedia_import_evidence(imports:&BTreeMap<u64,Value>,contracts:&BTreeMap<u64,usize>)->Result<Vec<Value>>{
    [(0x10a7558,"timeGetDevCaps",2),(0x10a756c,"timeBeginPeriod",1)].into_iter().map(|(slot,name,argc)|{
        let metadata=imports.get(&slot);
        if !metadata.is_some_and(|row|row["name"]==name&&row["dll"]=="winmm.dll")||contracts.get(&slot)!=Some(&argc){
            return Err(format!("multimedia import identity or ABI mismatch: {slot:#x} {name}; PE metadata: {metadata:?}").into());
        }
        Ok(json!({"slot":format!("{slot:#010x}"),"pe_import":metadata,"contract_confirmed":true,"execution_verified":false}))
    }).collect()
}

fn synchronization_import_evidence(imports:&BTreeMap<u64,Value>,contracts:&BTreeMap<u64,usize>,cdecl:&Addresses)->Result<Vec<Value>>{
    [(0x10a711c,"CreateIoCompletionPort",4),(0x10a71a0,"CreateSemaphoreW",4),
        (0x10a7248,"CreateMutexW",3),(0x10a70d4,"CloseHandle",1),
        (0x10a7110,"InitializeCriticalSection",1),(0x10a710c,"DeleteCriticalSection",1),
        (0x10a7134,"WaitForSingleObject",2),(0x10a7120,"PostQueuedCompletionStatus",4),
        (0x10a70f4,"CreateThread",6),(0x10a71b0,"SetThreadPriority",2),
        (0x10a71ac,"ResumeThread",1),(0x10a71b4,"RaiseException",4)].into_iter().map(|(slot,name,argc)|{
        let metadata=imports.get(&slot);
        if !metadata.is_some_and(|row|row["name"]==name&&row["dll"]=="kernel32.dll")||
            contracts.get(&slot)!=Some(&argc)||cdecl.contains(&slot){
            return Err(format!("synchronization import identity or ABI mismatch: {slot:#x} {name}; PE metadata: {metadata:?}").into());
        }
        Ok(json!({"slot":format!("{slot:#010x}"),"pe_import":metadata,"contract_confirmed":true,"execution_verified":false}))
    }).collect()
}

fn version_import_evidence(imports:&BTreeMap<u64,Value>,contracts:&BTreeMap<u64,usize>,cdecl:&Addresses)->Result<Value>{
    let slot=0x10a7518;
    let metadata=imports.get(&slot);
    if !metadata.is_some_and(|row|row["name"]=="GetFileVersionInfoSizeW"&&row["dll"]=="version.dll")||
        contracts.get(&slot)!=Some(&2)||cdecl.contains(&slot){
        return Err(format!("version import identity or ABI mismatch: {metadata:?}").into());
    }
    Ok(json!({"slot":format!("{slot:#010x}"),"pe_import":metadata,"contract_confirmed":true,"execution_verified":false}))
}

fn path_import_evidence(mapped:&FileMappings<'_>,imports:&BTreeMap<u64,Value>,contracts:&BTreeMap<u64,usize>,cdecl:&Addresses)->Result<Vec<Value>>{
    [(0x10a70b8,"GetFullPathNameW",4,0x418205,[0xff,0x15,0xb8,0x70,0x0a,0x01]),
     (0x10a70b4,"GetLongPathNameW",3,0x41825b,[0xff,0x15,0xb4,0x70,0x0a,0x01])].into_iter().map(|(slot,name,argc,dispatch,bytes)|{
    
    let metadata=imports.get(&slot);
    if !metadata.is_some_and(|row|row["name"]==name&&row["dll"]=="kernel32.dll")||
        contracts.get(&slot)!=Some(&argc)||cdecl.contains(&slot)||
        !mapped.address_bytes(dispatch).starts_with(&bytes){
        return Err(format!("{name} original call or ABI mismatch: {metadata:?}").into());
    }
    Ok(json!({"slot":format!("{slot:#010x}"),"pe_import":metadata,"argument_count":argc,
        "cdecl":false,"observed_dispatch":format!("{dispatch:#010x}"),"contract_confirmed":true,"execution_verified":false}))
    }).collect()
}

fn ole_import_evidence(imports:&BTreeMap<u64,Value>,contracts:&BTreeMap<u64,usize>,cdecl:&Addresses)->Result<Value>{
    let slot=0x10a75f8;
    let metadata=imports.get(&slot);
    if !metadata.is_some_and(|row|row["name"]=="OleInitialize"&&row["dll"]=="ole32.dll")||
        contracts.get(&slot)!=Some(&1)||cdecl.contains(&slot){
        return Err(format!("OLE import identity or ABI mismatch: {slot:#x}; PE metadata: {metadata:?}").into());
    }
    Ok(json!({"slot":format!("{slot:#010x}"),"pe_import":metadata,"contract_confirmed":true,"execution_verified":false}))
}

// The original fallback resolves the module containing a guest image address.
// Confirm the resolver string and call instructions from the hash-checked PE.
pub(crate) const ACTCTX_MODULE_SLOT:u64=0x500a0;
pub(crate) const CREATE_ACTCTX_SLOT:u64=0x500b0;
pub(crate) fn create_actctx_contract(mapped:&FileMappings<'_>)->Result<Value>{
    let name=mapped.region(0x10abc64).and_then(|bytes|{
        let end=bytes.iter().position(|&b|b==0)?;
        std::str::from_utf8(&bytes[..end]).ok()
    }).ok_or("missing CreateActCtx resolver name")?;
    if name!="CreateActCtxW"||
        !mapped.address_bytes(0x418aa9).starts_with(&[0x68,0x64,0xbc,0x0a,0x01])||
        !mapped.address_bytes(0x418acc).starts_with(&[0xff,0xe0])||
        !mapped.address_bytes(0x418ac4).starts_with(&[0xc2,4,0]){
        return Err(format!("activation wrapper original-byte or resolver mismatch: {name}").into());
    }
    Ok(json!({"slot":format!("{CREATE_ACTCTX_SLOT:#010x}"),"name":name,
        "call_site":"0x00418acc","argument_count":1,"cdecl":false,"tail_call":true,"execution_verified":false}))
}

pub(crate) fn activation_fallback_contract(mapped:&FileMappings<'_>,imports:&BTreeMap<u64,Value>)->Result<Value>{
    let name=mapped.region(0x10abce0).and_then(|bytes|{
        let end=bytes.iter().position(|&b|b==0)?;
        std::str::from_utf8(&bytes[..end]).ok()
    }).ok_or("missing activation fallback resolver name")?;
    if !matches!(name,"GetModuleHandleExW"|"GetModuleHandleExA")||
        !mapped.address_bytes(0x418c12).starts_with(&[0x68,0xe0,0xbc,0x0a,0x01])||
        !mapped.address_bytes(0x418c39).starts_with(&[0xff,0xd0])||
        !mapped.address_bytes(0x418c58).starts_with(&[0xff,0x15,0xbc,0x70,0x0a,0x01])||
        !imports.get(&0x10a70bc).is_some_and(|row|row["name"]=="GetModuleFileNameW"&&row["dll"]=="kernel32.dll"){
        return Err(format!("activation fallback original-byte or PE import mismatch: {name}").into());
    }
    Ok(json!({"slot":format!("{ACTCTX_MODULE_SLOT:#010x}"),"name":name,
        "call_site":"0x00418c39","argument_count":3,"cdecl":false,"execution_verified":false}))
}

pub struct Inputs<'a>{
    pub executable:&'a Path,
    pub policy:&'a Policy,
    pub index_path:Option<&'a Path>,
    pub cache:Option<&'a Path>,
    pub expand:usize,
    pub output:&'a Path,
    pub fixture_only:bool,
    pub admissions:Option<&'a Path>,
    pub compare:Option<&'a Path>,
    pub compare_stages:Option<&'a Path>,
}

pub fn generate(input:Inputs<'_>)->Result<Value>{
    let image=fs::read(input.executable)?;
    generate_from_image(input,&image)
}

pub fn generate_from_image(input:Inputs<'_>,image:&[u8])->Result<Value>{
    let Inputs{policy,index_path,cache,expand,output,fixture_only,admissions,compare,compare_stages,..}=input;
    if admissions.is_some()&&(fixture_only||compare.is_some()||compare_stages.is_some()){return Err("experimental admission requires indexed production generation without historical comparison".into());}
    let digest=format!("{:x}",Sha256::digest(image));
    if digest!=policy.executable_sha256{return Err("startup requires the verified U5.1 executable SHA-256".into());}
    let mapped=FileMappings::new(image)?;
    if mapped.entry_point()?!=policy.entry{return Err("unexpected PE entry point".into());}
    // Reject invalid production import contracts before the expensive scans.
    let pe_imports=if !fixture_only&&compare.is_none()&&compare_stages.is_none()&&
        digest=="614c08f25b531d590c5aa6d9cf35b1e406e83d35fbd50e61188f19247fb176ae"{
        Some(crate::pe::imports(image)?)
    }else{None};
    let multimedia_imports=pe_imports.as_ref().map(|imports|multimedia_import_evidence(imports,&policy.imports)).transpose()?.unwrap_or_default();
    let synchronization_imports=pe_imports.as_ref().map(|imports|synchronization_import_evidence(imports,&policy.imports,&policy.cdecl)).transpose()?.unwrap_or_default();
    let ole_import=pe_imports.as_ref().map(|imports|ole_import_evidence(imports,&policy.imports,&policy.cdecl)).transpose()?;
    let version_import=pe_imports.as_ref().map(|imports|version_import_evidence(imports,&policy.imports,&policy.cdecl)).transpose()?;
    let path_imports=pe_imports.as_ref().map(|imports|path_import_evidence(&mapped,imports,&policy.imports,&policy.cdecl)).transpose()?.unwrap_or_default();
    let scan_config:startup_scan::Config=parse(&json!({"executable_sha256":digest,"byte_limit":policy.byte_limit,
        "constructor_table":policy.constructor_table,"ranges":policy.ranges,"assertion_roots":policy.assertion_roots,
        "factory_batches":policy.factory_batches}))?;
    let scan=startup_scan::scan_mapped(&mapped,&digest,&scan_config)?;
    if let Some(directory)=compare_stages{
        compare_report(&directory.join("scan/reference.json"),&scan)?;
        println!("Integrated startup scan: MATCH");
    }
    let mut stops=policy.stops.clone();
    stops.extend(parse::<Addresses>(&scan["assertion_stops"])?);
    let mut roots=unique(policy.automatic_roots.iter().copied().chain(parse::<Vec<u64>>(&scan["factory_roots"])?));
    let mut targets=policy.indirect_targets.clone();
    targets.insert(0xf207eb,parse(&scan["constructor_targets"])?);
    let mut returning=Addresses::new();
    let mut ends=BTreeMap::new();
    let mut fragments=BTreeMap::new();
    let production_roots:Addresses=policy.production_roots.iter().copied().collect();
    let imports:Addresses=policy.imports.keys().copied().collect();
    let mut analysis=Value::Null;
    let mut index=None;
    let mut index_digest=None;
    let mut indexed_indirect_roots=Vec::new();
    if let Some(path)=index_path.filter(|_|!fixture_only){
        let index_bytes=fs::read(path)?;
        let loaded:Index=serde_json::from_slice(&index_bytes)?;
        index_digest=Some(format!("{:x}",Sha256::digest(&index_bytes)));
        if loaded.executable_sha256!=digest{return Err("analysis index belongs to a different executable".into());}
        let metadata_path=cache.map(|p|p.with_extension("metadata.json"));
        let (metadata,metadata_hit)=startup_index::cached_metadata(image,&loaded,index_digest.as_deref().unwrap(),metadata_path.as_deref())?;
        println!("Startup index metadata: {}",if metadata_hit{"reused"}else{"generated"});
        returning=parse(&metadata["returning_functions"])?;
        ends=parse::<Vec<(u64,u64)>>(&metadata["function_ends"])?.into_iter().collect();
        fragments=parse::<Vec<(u64,Addresses)>>(&metadata["indexed_fragments"])?.into_iter().collect();
        let excluded:Addresses=imports.union(&stops).copied().filter(|pc|!production_roots.contains(pc)).collect();
        let limit=(expand!=0).then_some(expand);
        let key=cache.map(|_|worklist::cache_key_hashes(&digest,index_digest.as_deref().unwrap(),&policy.production_roots,&excluded,limit)).transpose()?;
        let cached=cache.zip(key.as_deref()).and_then(|(path,key)|worklist::cached_plan(path,key));
        let cache_hit=cached.is_some();
        let plan=cached.unwrap_or_else(||worklist::plan(&loaded,&policy.production_roots,&excluded,limit));
        if !cache_hit{
            if let (Some(path),Some(key))=(cache,key){
                write_report(path,&serde_json::to_value(worklist::Cache::new(key,plan.clone()))?)?;
            }
        }
        for (address,values) in parse::<Vec<(u64,Vec<u64>)>>(&metadata["indirect_sites"])?{
            targets.entry(address).or_insert(values);
        }
        let entries:Addresses=loaded.functions.iter().map(|function|function.start).collect();
        indexed_indirect_roots=unique(targets.values().flatten().copied().filter(|target|entries.contains(target)));
        if expand!=0{roots=unique(roots.into_iter().chain(plan.work.iter().copied()));}
        analysis=json!({"worklist_functions":plan.work.len(),
            "dependency_cycles":plan.cycles.iter().map(|part|part.iter().map(|pc|format!("{pc:#010x}")).collect::<Vec<_>>()).collect::<Vec<_>>(),
            "missing_index_targets":plan.missing.iter().map(|pc|format!("{pc:#010x}")).collect::<Vec<_>>(),
            "admitted_index_functions":plan.work.len().min(expand),"dependency_cache_hit":cache_hit,
            "returning_functions":returning.union(&policy.returning_targets).count()});
        index=Some(loaded);
    }
    let fixture_roots:Vec<_>=roots.iter().copied().filter(|pc|!production_roots.contains(pc)).collect();
    let fixture_imports:Addresses=imports.iter().copied().chain(policy.fixture_imports.keys().copied()).collect();
    let fixture=startup_discovery::discover_mapped(&mapped,&digest,&config(policy,&stops,&fixture_imports,&fixture_roots,&targets,None,&BTreeMap::new())?)?;
    if fixture_only{
        let mut fixture=fixture;
        fixture["allowed"]=json!(policy.translated_unverified);
        fixture["ranges"]=json!(policy.translated_unverified_ranges);
        return Ok(fixture);
    }
    if let Some(directory)=compare_stages{
        compare_report(&directory.join("discovery/fixture-reference.json"),&fixture)?;
        println!("Integrated fixture discovery: MATCH");
    }
    roots=unique(roots.into_iter().chain(indexed_indirect_roots.iter().copied()));
    let mut production_contracts = policy.imports.clone();
    let activation_fallback=if digest=="614c08f25b531d590c5aa6d9cf35b1e406e83d35fbd50e61188f19247fb176ae"{
        let contract=if let Some(imports)=pe_imports.as_ref(){activation_fallback_contract(&mapped,imports)?}
            else{activation_fallback_contract(&mapped,&crate::pe::imports(image)?)?};
        production_contracts.insert(ACTCTX_MODULE_SLOT,3);
        create_actctx_contract(&mapped)?;
        production_contracts.insert(CREATE_ACTCTX_SLOT,1);
        // The fallback directly calls this original wrapper. Discover it
        // only for production; unsupported descendants remain explicit.
        roots=unique(roots.into_iter().chain([0x418aa0]));
        Some(contract)
    }else{None};
    let mut timer_import = None;
    let mut shell_folder_import = None;
    if let Some(pe_imports)=pe_imports.as_ref(){
        let metadata = pe_imports.get(&TIMER_FREQUENCY_SLOT);
        let confirmed = timer_frequency_import(pe_imports) &&
            mapped.address_bytes(0x41d075).starts_with(&[0xff,0x15,0x28,0x71,0x0a,0x01]);
        if confirmed {
            production_contracts.insert(TIMER_FREQUENCY_SLOT, 1);
            println!("Production import: QueryPerformanceFrequency at {TIMER_FREQUENCY_SLOT:#x}");
        } else {
            crate::logging::warning(format!("Timer import identity not confirmed: {metadata:?}"));
        }
        timer_import = Some(json!({"slot":TIMER_FREQUENCY_SLOT,"pe_import":metadata,
            "contract_confirmed":confirmed,"execution_verified":false}));
        let metadata=pe_imports.get(&SHELL_FOLDER_SLOT);
        let confirmed=metadata.is_some_and(|row|row["name"]=="SHGetFolderPathW"&&
            row["dll"]=="shell32.dll")&&mapped.address_bytes(0x41859b)
            .starts_with(&[0xff,0x15,0x78,0x73,0x0a,0x01]);
        if confirmed{production_contracts.insert(SHELL_FOLDER_SLOT,5);}
        else{crate::logging::warning(format!("Shell folder import identity not confirmed: {metadata:?}"));}
        shell_folder_import=Some(json!({"slot":SHELL_FOLDER_SLOT,"pe_import":metadata,
            "contract_confirmed":confirmed,"execution_verified":false}));
        for (slot,name,argc,dispatch,bytes) in [
            (0x10a70ac,"GetFileAttributesW",1,0x4186ae,[0xff,0x15,0xac,0x70,0x0a,0x01]),
            (0x10a70c0,"CreateDirectoryW",2,0x4186c0,[0xff,0x15,0xc0,0x70,0x0a,0x01]),
            (0x10a7298,"DeleteFileA",1,0xf19e27,[0xff,0x15,0x98,0x72,0x0a,0x01])]{
            let metadata=pe_imports.get(&slot);
            if !metadata.is_some_and(|row|row["name"]==name&&row["dll"]=="kernel32.dll")||
                !mapped.address_bytes(dispatch).starts_with(&bytes){
                return Err(format!("production path import identity mismatch: {slot:#x} {name}; PE metadata: {metadata:?}").into());
            }
            production_contracts.insert(slot,argc);
        }
    }
    let production_stops=production_stops(policy,stops,&production_roots,&ends);
    let production_imports:Addresses=production_contracts.keys().copied()
        .filter(|pc|!production_roots.contains(pc)).collect();
    let admitted=if let Some(path)=admissions{
        let manifest:Value=serde_json::from_slice(&fs::read(path)?)?;
        let additional=crate::production_admission::validated_addresses(image,index_digest.as_deref().ok_or("admission requires an index")?,
            Path::new("target/translation-ir"),&manifest)?;
        if additional.iter().any(|pc|production_contracts.contains_key(pc)||policy.fixture_imports.contains_key(pc)||policy.special_boundaries.contains(pc)||
            production_stops.contains(pc)){
            return Err("admitted leaf overlaps a reserved fixture or import boundary".into());
        }
        let leaves=manifest["leaves"].as_array().ok_or("missing admitted leaves")?;
        let mut entries=Addresses::new();
        for row in leaves{
            entries.insert(crate::discovery_frontier::address(row["report"]["targeted_leaf_evidence"]["address"].as_str().ok_or("missing leaf address")?)?);
        }
        returning.extend(&entries);
        roots=unique(roots.into_iter().chain(entries.iter().copied()));
        Some((additional,entries.len()))
    }else{None};
    let mut production_config=config(policy,&production_stops,&production_imports,&roots,&targets,Some(&returning),&ends)?;
    production_config.set_observed_entries(policy.production_observed_entries.clone());
    production_config.set_indexed_fragments(fragments);
    let production=startup_discovery::discover_mapped(&mapped,&digest,&production_config)?;
    if let Some(directory)=compare_stages{
        compare_report(&directory.join("discovery/production-reference.json"),&production)?;
        println!("Integrated production discovery: MATCH");
    }
    let mut addresses=parse::<Addresses>(&production["addresses"])?;
    addresses.extend(parse::<Addresses>(&fixture["addresses"])?);
    let mut report=production["report"].clone();
    if !policy.production_observed_entries.is_empty(){
        let discovered=parse::<Addresses>(&production["addresses"])?;
        if !policy.production_observed_entries.is_subset(&discovered){
            return Err("observed production entries missing from emission inventory".into());
        }
        let entries:Vec<_>=policy.production_observed_entries.iter().map(|pc|format!("{pc:#010x}")).collect();
        println!("Production observed entries: {}",entries.join("; "));
        report["production_observed_entries"]=json!(entries);
    }
    if let Some((additional,count))=admitted{
        crate::production_admission::check_overlap(image,&addresses,&additional)?;
        report["experimental_admitted_instructions"]=json!(additional.len());
        report["experimental_leaf_count"]=json!(count);
        addresses.extend(additional);
    }
    if let Some(timer_import) = timer_import { report["timer_frequency_import"] = timer_import; }
    if let Some(shell_folder_import)=shell_folder_import{report["shell_folder_import"]=shell_folder_import;}
    if !multimedia_imports.is_empty(){report["multimedia_imports"]=json!(multimedia_imports);}
    if !synchronization_imports.is_empty(){report["synchronization_imports"]=json!(synchronization_imports);}
    if let Some(ole_import)=ole_import{report["ole_import"]=ole_import;}
    if let Some(version_import)=version_import{report["version_import"]=version_import;}
    report["path_imports"]=json!(path_imports);
    if let Some(activation_fallback)=activation_fallback{
        report["activation_fallback_import"]=activation_fallback;
        report["create_actctx_import"]=create_actctx_contract(&mapped)?;
        match mapped.manifest_resources(){
            Ok(rows)=>{
                let ids=rows.as_array().unwrap().iter().filter_map(|row|row["resource_id"].as_u64()).collect::<BTreeSet<_>>();
                println!("Original manifest resources: {}; IDs {:?}",rows.as_array().unwrap().len(),ids);
                report["original_manifest_resources"]=rows;
            }
            Err(error)=>{
                crate::logging::warning(format!("original manifest inventory unavailable: {error}"));
                report["original_manifest_error"]=json!(error.to_string());
            }
        }
    }
    report["executable_sha256"]=json!(digest);
    report["analysis_index_sha256"]=json!(index_digest);
    report["production_discovered_instructions"]=json!(production["addresses"].as_array().unwrap().len());
    report["production_instruction_addresses"]=production["addresses"].clone();
    report["fixture_discovered_instructions"]=json!(fixture["addresses"].as_array().unwrap().len());
    report["discovered_instructions"]=json!(addresses.len());
    report["translated_instructions"]=json!(addresses.len());
    if let Some(index)=index{
        let failures=report["automatic_scan_errors"].as_array().ok_or("missing automatic errors")?;
        analysis["unsupported_ranking"]=startup_index::rank_unsupported(&index,failures)?;
        report["analysis_index"]=analysis;
    }
    let emission:startup_emit::Config=parse(&json!({"executable_sha256":digest,"addresses":addresses,
        "entry":policy.entry,"budget":policy.budget,"imports":production_contracts,"fixture_imports":policy.fixture_imports,
        "cdecl":policy.cdecl,"production_roots":production_roots,"indirect_targets":targets,
        "preserve_eax":policy.preserve_eax,"compare_ecx_memory":policy.compare_ecx_memory,
        "indirect_imports":policy.indirect_imports,"indirect_expected":policy.indirect_expected,
        "indirect_variants":policy.indirect_variants,"u64_div":policy.u64_div,"x87_i64":policy.x87_i64}))?;
    let mut files=startup_emit::render_mapped(&mapped,&digest,&emission,crate::available_workers())?;
    if let Some(reference)=compare{
        startup_emit::compare_files(reference,&files)?;
        println!("Rust startup orchestration/reference emission: MATCH ({} files; generator comment excluded)",files.len());
    }
    startup_emit::instrument_dispatch(&mut files)?;
    startup_emit::instrument_production_mapped(&mut files,&mapped,&emission)?;
    if compare.is_some(){println!("Native dispatcher observation added after historical emission comparison");}
    startup_emit::write_files(output,&files)?;
    println!("Startup: {} reachable instructions, PE {:#x} -> file table 0xf21e42",addresses.len(),policy.entry);
    Ok(report)
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn multimedia_import_contract_requires_both_exact_names_and_stack_widths(){
        let mut imports=BTreeMap::from([
            (0x10a7558,json!({"name":"timeGetDevCaps","dll":"winmm.dll"})),
            (0x10a756c,json!({"name":"timeBeginPeriod","dll":"winmm.dll"}))
        ]);
        let mut contracts=BTreeMap::from([(0x10a7558,2),(0x10a756c,1)]);
        assert_eq!(multimedia_import_evidence(&imports,&contracts).unwrap().len(),2);
        contracts.insert(0x10a756c,2);
        assert!(multimedia_import_evidence(&imports,&contracts).is_err());
        contracts.insert(0x10a756c,1);
        imports.get_mut(&0x10a7558).unwrap()["name"]=json!("timeGetTime");
        assert!(multimedia_import_evidence(&imports,&contracts).is_err());
        imports.remove(&0x10a756c);
        assert!(multimedia_import_evidence(&imports,&contracts).is_err());
    }

    #[test]
    fn synchronization_contracts_require_exact_names_and_stdcall_widths(){
        let mut imports=BTreeMap::from([
            (0x10a711c,json!({"name":"CreateIoCompletionPort","dll":"kernel32.dll"})),
            (0x10a71a0,json!({"name":"CreateSemaphoreW","dll":"kernel32.dll"})),
            (0x10a7248,json!({"name":"CreateMutexW","dll":"kernel32.dll"})),
            (0x10a70d4,json!({"name":"CloseHandle","dll":"kernel32.dll"})),
            (0x10a7110,json!({"name":"InitializeCriticalSection","dll":"kernel32.dll"})),
            (0x10a710c,json!({"name":"DeleteCriticalSection","dll":"kernel32.dll"})),
            (0x10a7134,json!({"name":"WaitForSingleObject","dll":"kernel32.dll"})),
            (0x10a7120,json!({"name":"PostQueuedCompletionStatus","dll":"kernel32.dll"})),
            (0x10a70f4,json!({"name":"CreateThread","dll":"kernel32.dll"})),
            (0x10a71b0,json!({"name":"SetThreadPriority","dll":"kernel32.dll"})),
            (0x10a71ac,json!({"name":"ResumeThread","dll":"kernel32.dll"})),
            (0x10a71b4,json!({"name":"RaiseException","dll":"kernel32.dll"}))
        ]);
        let policy=Policy::builtin();
        assert_eq!(synchronization_import_evidence(&imports,&policy.imports,&policy.cdecl).unwrap().len(),12);
        for slot in [0x10a7110,0x10a710c,0x10a7134,0x10a7120,0x10a70f4,0x10a71b0,0x10a71ac,0x10a71b4]{
            let mut missing=imports.clone();
            missing.remove(&slot);
            assert!(synchronization_import_evidence(&missing,&policy.imports,&policy.cdecl).is_err());
            let mut wrong=policy.imports.clone();
            wrong.insert(slot,policy.imports[&slot]+1);
            assert!(synchronization_import_evidence(&imports,&wrong,&policy.cdecl).is_err());
        }
        let mut cdecl=policy.cdecl.clone();
        cdecl.insert(0x10a711c);
        assert!(synchronization_import_evidence(&imports,&policy.imports,&cdecl).is_err());
        let mut contracts=policy.imports.clone();
        contracts.insert(0x10a711c,3);
        assert!(synchronization_import_evidence(&imports,&contracts,&policy.cdecl).is_err());
        imports.get_mut(&0x10a711c).unwrap()["name"]=json!("GetQueuedCompletionStatus");
        assert!(synchronization_import_evidence(&imports,&policy.imports,&policy.cdecl).is_err());
    }

    #[test]
    fn version_contract_requires_original_pe_identity_and_stdcall_width(){
        let mut imports=BTreeMap::from([(0x10a7518,json!({"name":"GetFileVersionInfoSizeW","dll":"version.dll"}))]);
        let policy=Policy::builtin();
        assert_eq!(version_import_evidence(&imports,&policy.imports,&policy.cdecl).unwrap()["contract_confirmed"],true);
        let mut wrong=policy.imports.clone();
        wrong.insert(0x10a7518,1);
        assert!(version_import_evidence(&imports,&wrong,&policy.cdecl).is_err());
        let mut cdecl=policy.cdecl.clone();
        cdecl.insert(0x10a7518);
        assert!(version_import_evidence(&imports,&policy.imports,&cdecl).is_err());
        imports.get_mut(&0x10a7518).unwrap()["name"]=json!("GetFileVersionInfoW");
        assert!(version_import_evidence(&imports,&policy.imports,&policy.cdecl).is_err());
    }

    #[test]
    fn ole_contract_requires_original_pe_identity_and_stdcall_width(){
        let mut imports=BTreeMap::from([(0x10a75f8,json!({"name":"OleInitialize","dll":"ole32.dll"}))]);
        let policy=Policy::builtin();
        assert_eq!(ole_import_evidence(&imports,&policy.imports,&policy.cdecl).unwrap()["contract_confirmed"],true);
        let mut cdecl=policy.cdecl.clone();
        cdecl.insert(0x10a75f8);
        assert!(ole_import_evidence(&imports,&policy.imports,&cdecl).is_err());
        let mut contracts=policy.imports.clone();
        contracts.insert(0x10a75f8,2);
        assert!(ole_import_evidence(&imports,&contracts,&policy.cdecl).is_err());
        imports.get_mut(&0x10a75f8).unwrap()["dll"]=json!("kernel32.dll");
        assert!(ole_import_evidence(&imports,&policy.imports,&policy.cdecl).is_err());
    }

    #[test]
    fn production_string_constructor_keeps_the_original_reference_contract(){
        let policy=Policy::builtin();
        assert!(policy.production_roots.contains(&0x415ae0));
        assert_eq!(policy.imports.get(&0x415ae0),Some(&1));
        assert!(!policy.cdecl.contains(&0x415ae0));
        assert!(!policy.fixture_imports.contains_key(&0x415ae0));
        let fixture:Vec<(u64,String,usize,bool)>=serde_json::from_str(include_str!("../../fixture-imports.json")).unwrap();
        assert!(fixture.iter().any(|row|row.0==0x415ae0&&row.1=="copy_small_string"&&row.2==1&&!row.3));
    }

    #[test]
    fn production_allocator_release_retains_fixture_abi(){
        let policy=Policy::builtin();
        assert!(policy.production_roots.contains(&0x4137d0));
        assert_eq!(policy.imports.get(&0x4137d0),Some(&2));
        assert!(policy.cdecl.contains(&0x4137d0));
        let fixture:Vec<(u64,String,usize,bool)>=serde_json::from_str(include_str!("../../fixture-imports.json")).unwrap();
        assert!(fixture.iter().any(|row|row.0==0x4137d0&&row.1=="game_free"&&row.2==2&&row.3));
    }

    #[test]
    fn string_production_roots_preserve_concat_fixture_contract(){
        let policy=Policy::builtin();
        for address in [0x415e10,0x415e80,0x405590,0x4153c0]{
            assert!(policy.production_roots.contains(&address));
            assert!(policy.automatic_roots.contains(&address));
        }
        assert_eq!(policy.imports.get(&0x415e10),Some(&3));
        assert!(policy.cdecl.contains(&0x415e10));
        assert_eq!(policy.imports.get(&0x415e80),Some(&3));
        assert!(policy.cdecl.contains(&0x415e80));
    }

    #[test]
    fn duration_and_string_roots_preserve_fixture_abi(){
        let policy=Policy::builtin();
        for address in [0x41d560,0x4227f0,0x418070]{
            assert!(policy.production_roots.contains(&address));
            assert!(policy.automatic_roots.contains(&address));
        }
        assert_eq!(policy.imports.get(&0x41d560),Some(&1));
        assert!(!policy.cdecl.contains(&0x41d560));
        assert!(policy.x87_i64.contains(&0xf18186));
    }

    #[test]
    fn production_ranges_remove_only_contained_stops(){
        let mut policy=Policy::builtin();
        policy.production_resume_stops.clear();
        let stops=Addresses::from([9,10,11,15,20,21,30]);
        let roots=Addresses::from([10,15,30]);
        let ends=BTreeMap::from([(10,15),(15,21),(30,29)]);
        assert_eq!(production_stops(&policy,stops,&roots,&ends),Addresses::from([9,21,30]));
    }

    #[test]
    fn production_discovers_observed_unindexed_simd_continuation(){
        let policy=Policy::builtin();
        assert!(policy.ranges.contains(&[0xf23d32,0xf23d41]));
        assert!(policy.production_roots.contains(&0xf23d41));
        assert!(policy.automatic_roots.contains(&0xf23d41));
        let fixture_roots:Vec<_>=policy.automatic_roots.iter().filter(|pc|!policy.production_roots.contains(pc)).collect();
        assert!(!fixture_roots.contains(&&0xf23d41));
    }

    #[test]
    fn production_resumes_evidenced_command_line_and_string_search_paths(){
        let policy=Policy::builtin();
        let resumed=production_stops(&policy,policy.stops.clone(),&Addresses::new(),&BTreeMap::new());
        for pc in [0xf226bd,0xf226d4]{
            assert!(policy.stops.contains(&pc));
            assert!(!resumed.contains(&pc));
            assert!(policy.ranges.iter().any(|&[lo,hi]|lo<=pc&&pc<hi));
        }
        for pc in [0xf177a7,0xf177c7,0xf177f9,0xf17800]{
            assert!(policy.stops.contains(&pc));
            assert!(!resumed.contains(&pc));
            assert_eq!(policy.fixture_stop_context(&policy.executable_sha256,pc).unwrap()["production_resume_requested"],true);
        }
        assert!(policy.automatic_roots.contains(&0xf17780));
        assert!(policy.automatic_roots.contains(&0xf18ad6));
        for pc in [0xf22697,0xf226a6,0xf226f1,0xf22704,0xf22707]{
            assert!(resumed.contains(&pc));
        }
        assert!(policy.stops.contains(&0x418c12));
        assert!(!resumed.contains(&0x418c12));
        assert!(policy.stops.contains(&0x418d12));
        assert!(!resumed.contains(&0x418d12));
        assert!(policy.stops.contains(&0x415cb6));
        assert!(!resumed.contains(&0x415cb6));
        assert!(policy.production_observed_entries.contains(&0x415cb6));
        assert!(policy.production_observed_entries.contains(&0x41ae72));
        assert!(!policy.stops.contains(&0x41ae72));
        assert!(!policy.production_resume_stops.contains(&0x41ae72));
        assert!(policy.production_roots.contains(&0x415310));
        assert_eq!(policy.indirect_imports.get(&0x418c39),Some(&ACTCTX_MODULE_SLOT));
        assert_eq!(policy.indirect_imports.get(&0x418acc),Some(&CREATE_ACTCTX_SLOT));
        assert_eq!(policy.imports.get(&0x10a70bc),Some(&3));
        assert_eq!(policy.stops.difference(&resumed).copied().collect::<Addresses>(),policy.production_resume_stops);
        let context=policy.fixture_stop_context(&policy.executable_sha256,0xf226bd).unwrap();
        assert_eq!(context["range"],json!(["0x00f22689","0x00f227c4"]));
        assert_eq!(context["production_resume_requested"],true);
        assert!(policy.fixture_stop_context("wrong image",0xf226bd).is_none());
    }

    #[test]
    fn timer_production_scope_resumes_past_fixture_stop(){
        let policy=Policy::builtin();
        assert!(policy.production_roots.contains(&0x41d060));
        assert!(policy.stops.contains(&0x41d070));
        let roots=Addresses::from([0x41d060]);
        let resumed=production_stops(&policy,policy.stops.clone(),&roots,&BTreeMap::new());
        assert!(!resumed.contains(&0x41d070));
        assert!(resumed.contains(&0x4171df));
        assert!(policy.stops.contains(&0x41d070));
        assert!(policy.production_roots.contains(&0x4241c0));
    }

    #[test]
    fn timer_frequency_contract_requires_pe_import_identity() {
        let mut imports = BTreeMap::new();
        assert!(!timer_frequency_import(&imports));
        imports.insert(TIMER_FREQUENCY_SLOT,json!({"name":"QueryPerformanceCounter","dll":"kernel32.dll"}));
        assert!(!timer_frequency_import(&imports));
        imports.get_mut(&TIMER_FREQUENCY_SLOT).unwrap()["name"] = json!("QueryPerformanceFrequency");
        assert!(timer_frequency_import(&imports));
        imports.get_mut(&TIMER_FREQUENCY_SLOT).unwrap()["dll"] = json!("other.dll");
        assert!(!timer_frequency_import(&imports));
        assert!(!Policy::builtin().imports.contains_key(&TIMER_FREQUENCY_SLOT));
    }

    #[test]
    fn production_returning_targets_do_not_require_an_analysis_index(){
        let mut image=crate::pe::tests::fixture();
        // Independent entry; secondary root calls an unresolved but known returning helper.
        image[0x200..0x20a].copy_from_slice(&[0xc3,0x90,0x90,0x90,0xe8,0xf7,0x0f,0,0,0xc3]);
        let mut policy=Policy::builtin();
        policy.executable_sha256=format!("{:x}",Sha256::digest(&image));
        policy.entry=0x401000;
        policy.ranges=vec![[policy.entry,policy.entry+1]];
        policy.returning_targets=Addresses::from([0x402000]);
        let stops=Addresses::new();
        let targets=BTreeMap::new();
        let roots=[0x401004];
        let observed=Addresses::from([0x401009]);
        let mut fixture=config(&policy,&stops,&stops,&roots,&targets,None,&BTreeMap::new()).unwrap();
        fixture.set_observed_entries(observed.clone());
        assert!(startup_discovery::discover(&image,&fixture).is_err());
        let mut production=config(&policy,&stops,&stops,&roots,&targets,Some(&Addresses::new()),&BTreeMap::new()).unwrap();
        production.set_observed_entries(observed);
        let report=startup_discovery::discover(&image,&production).unwrap();
        assert_eq!(report["addresses"],json!([0x401000,0x401009]));
        assert_eq!(report["report"]["unresolved_direct_targets"],json!(["0x00402000"]));
    }

    #[test]
    fn root_union_preserves_explicit_then_indexed_order(){
        assert_eq!(unique([8,3,8,2,3,5]),[8,3,2,5]);
    }
}

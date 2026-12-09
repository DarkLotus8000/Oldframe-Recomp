//! Reproducible differential-probe inputs and source generation.
use crate::ir_probe::{REGISTERS,XMM_REGISTERS,FLAGS,MODELED_FLAGS,MEMORY_BASE,MEMORY_SIZE};
use serde_json::Value;

#[derive(Clone,Debug)]
pub(crate) struct Input {
    pub registers:[u32;8],
    pub flags:u32,
}

// Preserve the established integer-seeded MT19937 and random-word order.
struct Random { state:[u32;624], cursor:usize }

impl Random {
    fn new(seed:u64)->Self {
        let key=[seed as u32,(seed>>32) as u32];
        let key=&key[..if key[1]==0 {1}else{2}];
        let mut state=[0u32;624];
        state[0]=19650218;
        for i in 1..624 {state[i]=1812433253u32.wrapping_mul(state[i-1]^(state[i-1]>>30)).wrapping_add(i as u32);}
        let (mut i,mut j)=(1usize,0usize);
        for _ in 0..624 {
            state[i]=(state[i]^((state[i-1]^(state[i-1]>>30)).wrapping_mul(1664525)))
                .wrapping_add(key[j]).wrapping_add(j as u32);
            i+=1;j+=1;
            if i>=624 {state[0]=state[623];i=1;}
            if j>=key.len(){j=0;}
        }
        for _ in 0..623 {
            state[i]=(state[i]^((state[i-1]^(state[i-1]>>30)).wrapping_mul(1566083941))).wrapping_sub(i as u32);
            i+=1;
            if i>=624 {state[0]=state[623];i=1;}
        }
        state[0]=0x80000000;
        Self{state,cursor:624}
    }

    fn word(&mut self)->u32 {
        if self.cursor==624 {
            for i in 0..624 {
                let v=(self.state[i]&0x80000000)|(self.state[(i+1)%624]&0x7fffffff);
                self.state[i]=self.state[(i+397)%624]^(v>>1)^if v&1!=0 {0x9908b0df}else{0};
            }
            self.cursor=0;
        }
        let mut y=self.state[self.cursor];
        self.cursor+=1;
        y^=y>>11;
        y^=(y<<7)&0x9d2c5680;
        y^=(y<<15)&0xefc60000;
        y^(y>>18)
    }

    fn wide(&mut self)->u128 {
        (0..4).fold(0,|v,i|v|(u128::from(self.word())<<(i*32)))
    }
}

pub(crate) fn inputs(count:usize,seed:u64,shifts:bool)->Vec<Input> {
    let mut random=Random::new(seed);
    let edges=[0,1,0x7f,0x80,0xff,0x100,0x7fff,0x8000,0xffff,0x10000,0x7fffffff,0x80000000,0xffffffff];
    (0..count).map(|i|{
        let mut registers=if i<edges.len(){[edges[i];8]}
            else if i<2*edges.len(){std::array::from_fn(|j|edges[(i+j)%edges.len()])}
            else {std::array::from_fn(|_|random.word())};
        let flags=(random.word()>>20)&MODELED_FLAGS;
        if shifts {registers[1]=(registers[1]&!31)|(i as u32&31);}
        Input{registers,flags}
    }).collect()
}

fn generate_xmm_inputs(index: usize) -> [u128; 8] {
    let mut random = Random::new(0x51 + index as u64);
    std::array::from_fn(|_| random.wide())
}

pub(crate) fn xmm_inputs(index: usize) -> [u128; 8] {
    // All instruction cases share the same index-seeded base vectors. Cache
    // the common regression/default indices in a fixed 8 KiB table rather
    // than initializing MT19937 for every native and reference execution.
    static COMMON: std::sync::OnceLock<[[u128; 8]; 64]> = std::sync::OnceLock::new();
    if index < 64 {
        COMMON.get_or_init(|| std::array::from_fn(generate_xmm_inputs))[index]
    } else {
        generate_xmm_inputs(index)
    }
}

fn repeat_edge(word:u32)->u128{u128::from(word)*0x1000000010000000100000001u128}

pub(crate) fn xmm_for(case:&Value,index:usize)->[u128;8]{
    let mut values=xmm_inputs(index);
    if case["packed_integer_edges"]==true{
        let edges=[0u32,0xffffffff,0x80008000,0x7fff7fff,0x80000000,0x7fffffff,0x80808080,0x7f7f7f7f];
        if let Some(&word)=edges.get(index){
            // Identical minimum signed words exercise PMADDWD's exceptional
            // wrapping sum. Distinct register pairs exercise saturation too.
            values.fill(repeat_edge(word));
        }else if index<edges.len()*2{
            for (slot,value) in values.iter_mut().enumerate(){
                *value=repeat_edge(edges[(index+slot)%edges.len()]);
            }
        }
    }
    if let Some(register)=case["packed_shift_count_register"].as_str(){
        if let Some(slot)=XMM_REGISTERS.iter().position(|&name|name==register){
            let width=case["packed_shift_lane_bits"].as_u64().unwrap_or(64);
            let edges=[0,1,2,width-1,width,width+1,255,256,u32::MAX as u64,u64::MAX];
            let count=edges[index%edges.len()];
            // The high qword is irrelevant to the SSE2 count. Retain its
            // randomized contents so an accidental 128-bit count is caught.
            values[slot]=(values[slot]&(!0u128<<64))|u128::from(count);
        }
    }
    if case["finite_double_vectors"] == true {
        for value in &mut values {
            let original = *value;
            *value = 0;
            for lane in 0..2 {
                let bits = (original >> (lane * 64)) as u64;
                // Positive normal finite doubles, bounded away from underflow
                // and overflow. MXCSR rounding and exception state are not modeled.
                let bounded = (bits & 0x000f_ffff_ffff_ffff) | ((1008 + ((bits >> 52) & 31)) << 52);
                *value |= u128::from(bounded) << (lane * 64);
            }
        }
    } else if case["finite_float_vectors"]==true{
        for value in &mut values{
            let original=*value;
            *value=0;
            for lane in 0..4{
                let bits=(original>>(lane*32)) as u32;
                // Positive normal finite inputs with moderate exponents; no NaN payload or MXCSR exception claims.
                let bounded=(bits&0x007fffff)|((112+((bits>>23)&31))<<23);
                *value|=u128::from(bounded)<<(lane*32);
            }
        }
    }
    if case["float_to_integer_edges"] == true {
        let edges = [-2147483649.0f64, -2147483648.0, -2147483647.5,
            -3.5, -2.5, -1.5, -0.5, -0.0, 0.0, 0.5, 1.5, 2.5, 3.5,
            2147483520.0, 2147483647.0, 2147483647.5, 2147483648.0];
        let double = case["finite_double_vectors"] == true;
        let width = if double { 64 } else { 32 };
        if index < edges.len() {
            for (slot, value) in values.iter_mut().enumerate() {
                *value = 0;
                for lane in 0..128 / width {
                    let edge = edges[(index + slot + lane) % edges.len()];
                    let bits = if double { edge.to_bits() } else { u64::from((edge as f32).to_bits()) };
                    *value |= u128::from(bits) << (lane * width);
                }
            }
        }
    }
    if case["float_minmax_edges"] == true {
        // Test both orders of signed zero, equal operands and finite negatives.
        // Leave NaN/exception behavior outside this bounded comparison.
        if index < 8 {
            let double = case["finite_double_vectors"] == true;
            let edges: [u64; 4] = if double {
                [0, 0x8000000000000000, 0x3ff0000000000000, 0xbff0000000000000]
            } else {
                [0, 0x80000000, 0x3f800000, 0xbf800000]
            };
            let width = if double { 64 } else { 32 };
            for (slot, value) in values.iter_mut().enumerate() {
                *value = 0;
                for lane in 0..128 / width {
                    let edge = edges[(index + slot + lane) % edges.len()];
                    *value |= u128::from(edge) << (lane * width);
                }
            }
        }
    }
    if case["float_comparison_edges"] == true && (8..16).contains(&index) {
        let double = case["finite_double_vectors"] == true;
        let width = if double { 64 } else { 32 };
        let edges: [u64; 4] = if double {
            [0x7ff8_0000_0000_0001, 0x3ff0_0000_0000_0000, 0xfff8_0000_0000_0001, 0]
        } else {
            [0x7fc0_0001, 0x3f80_0000, 0xffc0_0001, 0]
        };
        for (slot,value) in values.iter_mut().enumerate() {
            *value = 0;
            for lane in 0..128 / width {
                *value |= u128::from(edges[(index + slot + lane) % edges.len()]) << (lane * width);
            }
        }
    }
    values
}

pub(crate) fn memory_bytes(seed:usize)->[u8;MEMORY_SIZE] {
    if seed<2 {[255*seed as u8;MEMORY_SIZE]}
    else {std::array::from_fn(|offset|(offset.wrapping_mul(37).wrapping_add(seed.wrapping_mul(53))) as u8)}
}

pub(crate) fn memory_input(case:&Value,input:&Input,i:usize)->Input {
    let mut result=input.clone();
    let values=&mut result.registers;
    if case["bounded_string"]==true{
        let count=(i%9) as u32;
        let backward=(i/9)%2!=0;
        result.flags=(result.flags&!0x400)|if backward{0x400}else{0};
        values[1]=count;
        values[4]=MEMORY_BASE+240;
        values[6]=MEMORY_BASE+if backward{80}else{32};
        values[7]=MEMORY_BASE+if backward{176}else{128};
        let width=match case["mnemonic"].as_str(){
            Some("rep movsb")=>1,Some("rep movsw")=>2,Some("rep movsd")=>4,_=>0,
        };
        if width!=0&&i%5==0{
            values[7]=if backward{values[6]-width}else{values[6]+width};
        }
        if case["mnemonic"]=="repne scasb"{
            let bytes=memory_bytes(i);
            let start=(values[7]-MEMORY_BASE) as usize;
            let position=|j:usize|if backward{start-j}else{start+j};
            let needle=if count==0||i%3==0{
                (0u16..=255).map(|n|n as u8).find(|b|(0..count as usize).all(|j|bytes[position(j)]!=*b)).unwrap()
            }else{
                bytes[position(if i%3==1{0}else{count as usize-1})]
            };
            values[0]=(values[0]&!255)|u32::from(needle);
        }
        let op=case["mnemonic"].as_str().unwrap_or_default();
        let scalar=op.rsplit(' ').next().unwrap_or_default();
        if matches!(scalar,"cmpsb"|"cmpsw"|"cmpsd")&&i%3==0{
            // A shared read-only range forces the equality path throughout REP.
            values[7]=values[6];
        }
        if matches!(scalar,"scasb"|"scasw"|"scasd")&&op!="repne scasb"{
            let width=match scalar{"scasb"=>1,"scasw"=>2,_=>4};
            let bytes=memory_bytes(i);
            let start=(values[7]-MEMORY_BASE) as usize;
            let steps=if i%3==2{count.saturating_sub(1) as usize}else{0};
            let pos=if backward{start-steps*width}else{start+steps*width};
            let mut word=[0;4];
            word[..width].copy_from_slice(&bytes[pos..pos+width]);
            let mask=u32::MAX>>(32-width*8);
            let value=u32::from_le_bytes(word);
            values[0]=(values[0]&!mask)|if i%3==0{value^1}else{value};
        }
        return result;
    }
    if let Some(register)=case["bit_index_register"].as_str(){
        let slot=REGISTERS.iter().position(|&name|name==register).unwrap();
        let width=case["bit_index_bits"].as_u64().unwrap() as i32;
        let offsets=[-3*width,-2*width-1,-width-1,-width,-1,0,1,width-1,width,width+1,2*width,3*width+1];
        let offset=offsets[i%offsets.len()] as u32;
        values[slot]=if width==16{(values[slot]&0xffff0000)|(offset&0xffff)}else{offset};
    }
    let spec=&case["memory"];
    let base=spec["base"].as_str().and_then(|v|REGISTERS.iter().position(|&reg|reg==v));
    let index=spec["index"].as_str().and_then(|v|REGISTERS.iter().position(|&reg|reg==v));
    values[4]=MEMORY_BASE+48+(i%16) as u32;
    if case["mnemonic"]=="leave" {values[5]=MEMORY_BASE+80+(i%16) as u32;}
    if base.is_some() || index.is_some() {
        let target=i64::from(MEMORY_BASE)+144+if spec["aligned"]==true {16*(i%3) as i64}else{(i%16) as i64};
        let disp=spec["disp"].as_i64().unwrap();
        let scale=spec["scale"].as_i64().unwrap();
        match (base,index) {
            (Some(4),_) if spec["stack"]==true=>{}
            (Some(base),Some(index)) if base==index=>values[base]=(target-disp).div_euclid(1+scale) as u32,
            (Some(base),index)=>values[base]=(target-disp-index.map_or(0,|i|i64::from(values[i]))*scale) as u32,
            (None,Some(index))=>values[index]=(target-disp).div_euclid(scale) as u32,
            _=>{}
        }
    }
    let compare8=case["mnemonic"]=="cmpxchg8b";
    let compare_width=if compare8{8}else{case["memory_operand_bytes"].as_u64().unwrap_or(0) as usize};
    if matches!(compare_width,1|2|4|8)&&i%2==0&&base!=Some(0)&&index!=Some(0)&&(!compare8||(base!=Some(2)&&index!=Some(2))){
        // Force successful exchanges on half the inputs when changing the
        // comparison pair does not change the effective address.
        let address=base.map_or(0,|slot|values[slot])
            .wrapping_add(index.map_or(0,|slot|values[slot]).wrapping_mul(spec["scale"].as_u64().unwrap() as u32))
            .wrapping_add(spec["disp"].as_i64().unwrap() as u32);
        let offset=address.wrapping_sub(MEMORY_BASE) as usize;
        let bytes=memory_bytes(i);
        if let Some(old)=offset.checked_add(compare_width).and_then(|end|bytes.get(offset..end)){
            match compare_width{
                1=>values[0]=(values[0]&!0xff)|u32::from(old[0]),
                2=>values[0]=(values[0]&!0xffff)|u32::from(u16::from_le_bytes(old.try_into().unwrap())),
                4|8=>{
                    values[0]=u32::from_le_bytes(old[..4].try_into().unwrap());
                    if compare8{values[2]=u32::from_le_bytes(old[4..].try_into().unwrap());}
                }
                _=>unreachable!(),
            }
        }
    }
    result
}

pub(crate) fn flag_mask(op:&str,count:Option<u32>)->u32 {
    if matches!(op,"imul"|"mul") {0xc01}
    else if matches!(op,"bsf"|"bsr"){0x440}
    else if matches!(op,"lzcnt"|"tzcnt"){0x441}
    else if op=="cmpxchg8b"{0x440}
    else if op=="bextr"{0xc41}
    else if matches!(op,"andn"|"bzhi"|"blsi"|"blsmsk"|"blsr"){0xcc1}
    else if matches!(op,"bt"|"bts"|"btr"|"btc"){0x441}
    else if crate::ir_probe::shift(op) && count.is_some_and(|count|count&31>1) {MODELED_FLAGS&!0x800}
    else {MODELED_FLAGS}
}

pub(crate) fn differences(case:&Value,expected:&[u128],actual:&[u128],initial:&Input)->Vec<&'static str> {
    // Successful probes overwhelmingly match every field exactly. Only decode
    // the flag/operand masks when a difference actually needs classification.
    if expected == actual { return Vec::new(); }
    let count=if case["shift_count"]=="cl" {Some(initial.registers[1]&31)}
        else {case["shift_count"].as_u64().map(|n|n as u32)};
    let op=case["mnemonic"].as_str().unwrap();
    let mut mask=flag_mask(op,count);
    let width=case["operand_bits"].as_u64().unwrap_or(32) as u32;
    // CF is undefined for logical shifts by at least the operand width.
    if matches!(op,"shl"|"shr")&&count.is_some_and(|count|count&31>=width){mask&=!1;}
    let mut result=Vec::new();
    for (i,reg) in REGISTERS.into_iter().enumerate(){
        let compare_mask=if matches!(op,"bsf"|"bsr")&&expected[8]&0x40!=0&&case["scan_destination"]==reg{
            if width==16{0xffff0000}else{0}
        }else{u32::MAX};
        if (expected[i]^actual[i])&u128::from(compare_mask)!=0{result.push(reg);}
    }
    for (flag,bit) in FLAGS {if mask&bit!=0 && (expected[8]^actual[8])&u128::from(bit)!=0 {result.push(flag);}}
    let mut offset=9;
    if case["sse"]==true {
        for (i,reg) in XMM_REGISTERS.into_iter().enumerate() {if expected[offset+i]!=actual[offset+i] {result.push(reg);}}
        offset+=8;
    }
    if expected[offset..]!=actual[offset..] {result.push("memory");}
    result
}

pub(crate) fn rust_source(cases:&[Value],memory:bool)->String {
    let simd=cases.iter().any(|case|case["sse"]==true);
    // x87 sequences are explicit test fixtures, not a generic IR probe group.
    let x87=cfg!(test)&&cases.iter().any(|case|case["x87_sequence"]==true);
    let mut fields=REGISTERS.iter().map(|reg|format!("{reg}: u32")).collect::<Vec<_>>();
    if simd {fields.extend(XMM_REGISTERS.iter().map(|reg|format!("{reg}: u128")));}
    if x87{fields.extend(["x87_st0: f64".to_owned(),"x87_st1: f64".to_owned()]);}
    fields.extend(FLAGS.iter().map(|(flag,_)|format!("{flag}: bool")));
    let mut source = String::new();
    macro_rules! add {($($s:expr),* $(,)?)=>{ $(source.push_str(($s).as_ref()); source.push('\n');)* }}
    add!("// Generated from local native IR; do not edit.", "use std::io::{self, BufRead, BufReader, Read, Write};",
        "use std::convert::TryInto;", format!("struct Registers {{ {} }}", fields.join(", ")));
    if memory {
        add!(format!("struct Memory {{ bytes: [u8; {MEMORY_SIZE}] }}"),"#[allow(dead_code)]","impl Memory {","fn new(seed: u32) -> Self {",
            "Self { bytes: std::array::from_fn(|i| if seed < 2 { (seed * 255) as u8 } else { (i as u32 * 37 + seed * 53) as u8 }) }","}",
            format!("fn offset(address: u32) -> usize {{ address.checked_sub({MEMORY_BASE:#x}).unwrap() as usize }}"));
        let widths:&[u32]=if simd {&[8,16,32,64,128]}else if x87||cases.iter().any(|case|case["mnemonic"]=="cmpxchg8b"){&[8,16,32,64]}else{&[8,16,32]};
        for &width in widths {
            let size=width/8;
            let ty=format!("u{}",width.max(32));
            add!(format!("fn read{width}(&self, address: u32) -> {ty} {{"),"let offset = Self::offset(address);",
                format!("u{width}::from_le_bytes(self.bytes[offset..offset+{size}].try_into().unwrap()) as {ty}"),"}",
                format!("fn write{width}(&mut self, address: u32, value: {ty}) {{"),"let offset = Self::offset(address);",
                format!("self.bytes[offset..offset+{size}].copy_from_slice(&(value as u{width}).to_le_bytes());"),"}");
        }
        add!("}");
    }
    let params=if memory {"r: &mut Registers, m: &mut Memory, id: usize"}else{"r: &mut Registers, id: usize"};
    add!("#[allow(unused_variables, unused_mut, unused_assignments, unused_parens)]",format!("fn execute({params}) {{"),"match id {");
    // Keep distinct test IDs and inputs, but compile identical emitted
    // statements only once. Immediate high bits often produce the same IR.
    let mut groups = Vec::<Vec<usize>>::new();
    let mut lookup = std::collections::HashMap::<Vec<&str>, usize>::new();
    for (i, case) in cases.iter().enumerate() {
        let body: Vec<_> = case["lines"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        if let Some(&group) = lookup.get(&body) {
            groups[group].push(i);
        } else {
            lookup.insert(body, groups.len());
            groups.push(vec![i]);
        }
    }
    drop(lookup);
    for ids in groups {
        use std::fmt::Write as _;
        for (i, id) in ids.iter().enumerate() {
            if i != 0 { source.push_str(" | "); }
            write!(source, "{id}").unwrap();
        }
        source.push_str(" => {\n");
        for line in cases[ids[0]]["lines"].as_array().unwrap() {
            add!(line.as_str().unwrap());
        }
        add!("},");
    }
    let base_words=10+usize::from(memory);
    let stride=base_words*4+if simd{128}else{0};
    add!("_ => panic!(\"unknown test case\"),","}","}","fn main() {","let mut out = io::BufWriter::new(io::stdout().lock());",
        "let mut input = BufReader::new(io::stdin().lock());",format!("let mut frame = [0u8; {stride}];"),
        "while !input.fill_buf().unwrap().is_empty() {","input.read_exact(&mut frame).unwrap();",
        format!("let values: [u32; {base_words}] = std::array::from_fn(|i| u32::from_le_bytes(frame[i*4..i*4+4].try_into().unwrap()));"),
        "let flags = values[9];","let mut r = Registers {");
    for (i,reg) in REGISTERS.iter().enumerate() {add!(format!("{reg}: values[{}] as u32,",i+1));}
    for (flag,mask) in FLAGS {add!(format!("{flag}: flags & {mask:#x} != 0,"));}
    if simd {for (i,reg) in XMM_REGISTERS.iter().enumerate() {
        let start=base_words*4+i*16;
        add!(format!("{reg}: u128::from_le_bytes(frame[{start}..{}].try_into().unwrap()),",start+16));
    }}
    if x87{add!("x87_st0: 0.0,","x87_st1: 0.0,");}
    add!("};");
    if memory {add!("let mut m = Memory::new(values[10] as u32);","execute(&mut r, &mut m, values[0] as usize);");}
    else {add!("execute(&mut r, values[0] as usize);");}
    let flags=FLAGS.iter().map(|(name,mask)|format!("((r.{name} as u32) * {mask:#x})")).collect::<Vec<_>>().join(" | ");
    add!(format!("let flags = {flags};"));
    for reg in REGISTERS {add!(format!("out.write_all(&r.{reg}.to_le_bytes()).unwrap();"));}
    add!("out.write_all(&flags.to_le_bytes()).unwrap();");
    if simd {for reg in XMM_REGISTERS {add!(format!("out.write_all(&r.{reg}.to_le_bytes()).unwrap();"));}}
    if memory {add!("out.write_all(&m.bytes).unwrap();");}
    add!("}","out.flush().unwrap();","}");
    source
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn packed_integer_edges_include_multiply_add_overflow(){
        let case=json!({"packed_integer_edges":true});
        assert_eq!(xmm_for(&case,0),[0;8]);
        assert_eq!(xmm_for(&case,1),[u128::MAX;8]);
        assert_eq!(xmm_for(&case,2),[0x80008000800080008000800080008000;8]);
        let mixed=xmm_for(&case,8);
        assert_ne!(mixed[0],mixed[1]);
        assert_eq!(xmm_for(&case,16),xmm_inputs(16));
    }

    #[test]
    fn packed_shift_counts_cover_width_and_ignore_upper_qword(){
        let case=json!({"packed_shift_count_register":"xmm1","packed_shift_lane_bits":16});
        let counts:Vec<_>=(0..10).map(|i|{
            let values=xmm_for(&case,i);
            assert_eq!(values[1]>>64,xmm_inputs(i)[1]>>64);
            assert_eq!(values[0],xmm_inputs(i)[0]);
            values[1] as u64
        }).collect();
        assert_eq!(counts,[0,1,2,15,16,17,255,256,u32::MAX as u64,u64::MAX]);
    }

    #[test]
    fn float_integer_edges_include_ties_and_overflow() {
        for double in [false, true] {
            let case = json!({"finite_float_vectors":true,"finite_double_vectors":double,"float_to_integer_edges":true});
            let value = |index| {
                let bits = xmm_for(&case, index)[0];
                if double { f64::from_bits(bits as u64) } else { f32::from_bits(bits as u32) as f64 }
            };
            assert_eq!(value(3), -3.5);
            assert_eq!(value(5), -1.5);
            assert_eq!(value(10), 1.5);
            assert_eq!(value(16), 2147483648.0);
        }
    }

    #[test]
    fn floating_minmax_vectors_include_both_signed_zeros() {
        for double in [false, true] {
            let case = json!({"finite_float_vectors":true,"finite_double_vectors":double,"float_minmax_edges":true});
            let bits = if double { 64 } else { 32 };
            let mask = (1u128 << bits) - 1;
            let values = xmm_for(&case, 0);
            assert_eq!(values[0] & mask, 0);
            assert_eq!(values[1] & mask, 1u128 << (bits - 1));
            assert_ne!(values[2] & mask, values[3] & mask);
        }
    }

    #[test]
    fn double_vectors_are_bounded_positive_normals() {
        let case = json!({"finite_float_vectors":true,"finite_double_vectors":true});
        for i in 0..64 {
            for value in xmm_for(&case, i) {
                for lane in 0..2 {
                    let number = f64::from_bits((value >> (lane * 64)) as u64);
                    assert!(number.is_normal() && number > 0.0 && number < 131072.0);
                }
            }
        }
    }

    #[test]
    fn seeded_vectors_match_reference_random_word_order() {
        for index in 0..80 {
            assert_eq!(xmm_inputs(index), generate_xmm_inputs(index));
        }
        let data=inputs(40,81,false);
        assert_eq!(data[..5].iter().map(|row|row.flags).collect::<Vec<_>>(),[0x800,0xc45,0x440,0x440,0x8c5]);
        assert_eq!(data[26].registers,[567958590,2591013689,323561766,909282916,2207307976,3222715813,1279504969,3759047201]);
        assert_eq!(data[26].flags,0x845);
        assert_eq!(xmm_inputs(0)[..3],[0x0568cec2b740a7798d6f1813481854f8a,0x07a9abd2a625c4cbc88126eb08ed72d0d,0x0261b0d4028cf032c047128afd5a32d77]);
        assert_eq!(inputs(64,81,true).iter().map(|v|v.registers[1]&31).collect::<std::collections::BTreeSet<_>>().len(),32);
    }

    #[test]
    fn bounded_memory_and_defined_flags() {
        let input=Input{registers:[u32::MAX;8],flags:0};
        let case=json!({"mnemonic":"mov","memory":{"base":"eax","index":"eax","scale":4,"disp":-16,"stack":false,"aligned":false}});
        let adjusted=memory_input(&case,&input,0);
        let addr=adjusted.registers[0].wrapping_mul(5).wrapping_sub(16);
        assert!((MEMORY_BASE..MEMORY_BASE+252).contains(&addr));
        assert_eq!(memory_bytes(1),[255;256]);
        assert_eq!(flag_mask("imul",None),0xc01);
        assert_eq!(flag_mask("btc",None),0x441);
        assert_eq!(flag_mask("shl",Some(2))&0x800,0);
        assert_ne!(flag_mask("shl",Some(1))&0x800,0);
        let case=json!({"mnemonic":"shl","shift_count":"cl"});
        let mut actual=[0u128;9];
        actual[8]=0x800;
        let mut input=input;
        input.registers[1]=2;
        assert!(differences(&case,&[0;9],&actual,&input).is_empty());
        input.registers[1]=1;
        assert_eq!(differences(&case,&[0;9],&actual,&input),vec!["overflow"]);
    }

    #[test]
    fn undefined_bit_scan_destination_and_narrow_shift_carry_are_local(){
        let input=Input{registers:[0;8],flags:0};
        let mut expected=[0u128;9];
        expected[8]=0x40;
        let mut actual=expected;
        actual[0]=0xffff;
        actual[8]|=0x801;
        let scan=json!({"mnemonic":"bsf","scan_destination":"eax","operand_bits":16});
        assert!(differences(&scan,&expected,&actual,&input).is_empty());
        actual[0]|=0x10000;
        assert_eq!(differences(&scan,&expected,&actual,&input),["eax"]);
        expected[8]=0;
        actual[8]=0;
        assert_eq!(differences(&scan,&expected,&actual,&input),["eax"]);
        let shift=json!({"mnemonic":"shl","shift_count":8,"operand_bits":8});
        actual=expected;
        actual[8]=1;
        assert!(differences(&shift,&expected,&actual,&input).is_empty());
        let defined=json!({"mnemonic":"shl","shift_count":7,"operand_bits":8});
        assert_eq!(differences(&defined,&expected,&actual,&input),["carry"]);
    }

    #[test]
    fn identical_probe_bodies_share_code_but_keep_every_case_id() {
        let a = json!({"lines":["r.eax = 1;"]});
        let b = json!({"lines":["r.eax = 2;"]});
        let source = rust_source(&[a.clone(), b, a], false);
        assert!(source.contains("0 | 2 => {\nr.eax = 1;"));
        assert!(source.contains("1 => {\nr.eax = 2;"));
        assert_eq!(source.matches("r.eax = 1;").count(), 1);
    }

    #[test]
    fn source_uses_generated_ir_without_retranslation() {
        let source=rust_source(&[json!({"lines":["r.eax = r.eax.wrapping_add(1);"]})],false);
        assert!(source.contains("0 => {\nr.eax = r.eax.wrapping_add(1);"));
        assert!(source.contains("execute(&mut r, values[0] as usize);"));
        assert!(source.contains("direction: flags & 0x400 != 0,"));
        assert!(source.contains("out.write_all(&r.eax.to_le_bytes()).unwrap();"));
        assert!(source.contains("out.write_all(&flags.to_le_bytes()).unwrap();"));
        assert!(source.contains("let mut frame = [0u8; 40];"));
        assert!(source.contains("input.read_exact(&mut frame).unwrap();"));
        let simd=rust_source(&[json!({"sse":true,"lines":[]})],true);
        assert!(simd.contains("let mut frame = [0u8; 172];"));
        assert!(simd.contains("frame[44..60]"));
        assert!(simd.contains("frame[156..172]"));
    }
}

// Constructor-specific evidence retained independently from the translated runtime.
fn specialized_constructor_evidence(uc:&Engine<'_>,number:u32,next:u32,calls:&[u32])->Result<Value>{
    let read=|address|read_word(uc,address);
    let hex=|address,size:u32|hex_bytes(uc,address,size as usize);
    let (begin,end)=(read(0x1359da8)?^0xa5a55a5a,read(0x1359da4)?^0xa5a55a5a);
    let fields=match number{
        1=>json!([read(0x128b0fc)?,read(0x10a9cc8)?,read(0x1316330)?]),
        2=>json!([hex(0x1316334,13)?,hex(begin,end-begin)?]),
        3=>json!([hex(0x1316344,13)?,hex(begin,end-begin)?]),
        4=>json!([read(0x131a9e0)?,hex(0x1316358,0x84)?,hex(begin,end-begin)?]),
        8=>json!([hex(0x13163e0,0x1f0)?,hex(begin,end-begin)?]),
        9=>json!([hex(0x13165d0,0x40)?]),
        12=>json!([hex(0x1316618,0x30c)?,hex(begin,end-begin)?]),
        22=>json!([read(0x1316920)?,hex(0x1316924,0x268)?,hex(begin,end-begin)?]),
        24|55=>json!([hex(begin,end-begin)?]),
        25=>json!([hex(0x1316bc0,0x1a5)?,hex(begin,end-begin)?]),
        32=>json!([hex(0x1316d7c,16)?,hex(begin,end-begin)?]),
        33=>json!([read(0x1317f3c)?,read(0x1317f38)?]),
        37=>json!([hex(0x131a024,0x58)?,read(0x131a950)?,read(0x131a9e0)?,read(0x131a954)?,hex(begin,end-begin)?]),
        41=>json!([hex(0x131a958,0x1d0)?,hex(0x128d594,8)?,hex(begin,end-begin)?]),
        43=>json!([read(0x128d96c)?,hex(begin,end-begin)?]),
        44=>json!([hex(0x131ac80,20)?,hex(begin,end-begin)?]),
        45=>json!([read(0x131c360)?,hex(0x131ac9c,20)?]),
        46=>json!([read(0x131acb0)?,hex(0x80000,0x1c)?,hex(begin,end-begin)?]),
        47=>json!([read(0x131ad88)?,next,hex(0x131ad98,0x88)?,hex(read(0x131ad88)?,next-read(0x131ad88)?)?,hex(begin,end-begin)?]),
        48=>{
            let shared=read(0x131ad88)?;
            json!([shared,next,hex(0x131ae20,0xa0)?,hex(shared,next-shared)?,hex(begin,end-begin)?])
        },
        49=>{
            let shared=read(0x131ad88)?;
            json!([shared,next,hex(0x131aec0,0x88)?,hex(shared,next-shared)?,hex(begin,end-begin)?])
        },
        50=>{
            let shared=read(0x131ad88)?;
            json!([shared,next,hex(0x131af48,0x98)?,hex(shared,next-shared)?,hex(begin,end-begin)?])
        },
        51=>json!([next,hex(0x128eb94,12)?,hex(begin,end-begin)?]),
        52=>json!([hex(0x131aff8,0x19c)?,hex(begin,end-begin)?]),
        53=>json!([read(0x131b1b8)?,read(0x131b1bc)?,hex(begin,end-begin)?]),
        56=>json!([read(0x131b1c8)?,read(0x128d970)?,hex(begin,end-begin)?]),
        57=>json!([next,read(0x80000)?,hex(0x131b1e0,0x50)?,hex(begin,end-begin)?]),
        58=>json!([read(0x131b238)?]),
        59=>json!([hex(0x131b23c,0x10)?]),
        60=>{
            let vector=read(0x131b1f0)?;
            json!([next,read(0x128fbb0)?,hex(0x131b1e0,0x50)?,hex(vector,read(0x131b1f4)?-vector)?])
        },
        61=>json!([hex(0x131b24c,0x10)?,hex(begin,end-begin)?]),
        62=>json!([hex(0x131b25c,0x10)?,hex(begin,end-begin)?]),
        65=>json!([hex(0x131b26c,0xe4)?,hex(begin,end-begin)?]),
        73=>json!([hex(0x131b358,0x4b0)?,hex(begin,end-begin)?]),
        74=>json!([read(0x128d96c)?,read(0x128d970)?,hex(0x131b808,0x70)?,hex(begin,end-begin)?]),
        87=>{
            let string_ptr=read(0x131ba9c)?;
            json!([next,read(0x128d970)?,hex(0x131b878,0x5c0)?,hex(string_ptr,24)?,hex(begin,end-begin)?])
        },
        91=>json!([hex(0x131be38,0x360)?,hex(begin,end-begin)?]),
        92=>{
            let first=read(0x131c2ac)?;
            let second=read(0x131c2c4)?;
            json!([next,read(0x128d970)?,hex(0x131c198,0x14c)?,hex(first,1)?+&hex(second,1)?,hex(begin,end-begin)?])
        },
        102=>{
            let string_ptr=read(0x131c4a8)?;
            let string_len=read(0x131c4ac)?;
            json!([next,hex(0x131c2e4,0x1f0)?,hex(string_ptr,string_len+1)?,hex(begin,end-begin)?])
        },
        110=>{
            let object_ptr=read(0x131c524)?;
            json!([next,hex(0x131c4d4,0x8c)?,hex(0x1293e24,0x10)?,hex(object_ptr,24)?,hex(begin,end-begin)?])
        },
        111=>{
            let string_ptr=read(0x131c564)?;
            let string_len=read(0x131c568)?;
            json!([next,hex(0x131c55c,0x18)?,hex(string_ptr,string_len+1)?,hex(begin,end-begin)?])
        },
        116=>json!([hex(0x131c7c8,0x2cc)?,hex(begin,end-begin)?]),
        117=>{
            let tail_start=next.saturating_sub(128).max(0x80000);
            json!([next,tail_start,hex(0x131ca94,0x3c)?,hex(tail_start,next-tail_start)?])
        },
        128=>json!([hex(0x131cad0,0x508)?,hex(begin,end-begin)?]),
        129=>{
            let string_ptr=read(0x131cfe0)?;
            let string_len=read(0x131cfe4)?;
            json!([next,hex(0x131cfd8,0x18)?,hex(string_ptr,string_len+1)?,hex(begin,end-begin)?])
        },
        130=>{
            let string_ptr=read(0x131d004)?;
            let string_len=read(0x131d008)?;
            json!([next,hex(0x131cffc,0x18)?,hex(string_ptr,string_len+1)?,hex(begin,end-begin)?])
        },
        131=>{
            let callback_ptr=read(0x131d044)?;
            json!([next,hex(0x131d020,0x28)?,hex(callback_ptr,8)?,hex(begin,end-begin)?])
        },
        137=>json!([next,hex(0x131d048,0x1e8)?,hex(begin,end-begin)?]),
        143=>json!([next,hex(0x131d17c,0x44c)?,hex(begin,end-begin)?]),
        144=>json!([next,hex(0x131d17c,0x474)?,hex(begin,end-begin)?]),
        145=>json!([hex(0x131d5f0,9)?]),
        146=>json!([next,hex(0x131d5f0,0x24)?,hex(0x80000,next-0x80000)?]),
        147=>json!([next,hex(0x131d5f0,0x28)?,hex(0x80000,next-0x80000)?]),
        148=>json!([read(0x131d6e0)?]),
        150=>json!([next,hex(0x131d5f0,0x144)?,hex(begin,end-begin)?]),
        154=>json!([hex(0x131d738,0x260)?,hex(begin,end-begin)?]),
        156=>json!([next,hex(0x131d99c,0x48)?,hex(0x80000,next-0x80000)?,hex(begin,end-begin)?]),
        164=>json!([hex(0x131d9e8,0x4f0)?,hex(begin,end-begin)?]),
        168=>json!([next,hex(0x131def8,0x1e0)?,hex(0x80000,next-0x80000)?,hex(begin,end-begin)?]),
        178=>json!([hex(0x131e400,0x578)?,hex(begin,end-begin)?]),
        185=>json!([next,hex(0x131e978,0x3b0)?,hex(0x80000,next-0x80000)?,hex(begin,end-begin)?]),
        187=>json!([hex(0x131ed28,0x128)?,hex(begin,end-begin)?]),
        229=>json!([hex(0x131ed24,0x1d0)?,hex(begin,end-begin)?]),
        233=>json!([hex(0x131ed24,0x378)?,hex(begin,end-begin)?]),
        267=>json!([hex(0x131f0a0,0x3018)?,hex(begin,end-begin)?]),
        268=>{
            let registry=(0..3).map(|n|read(0x131c580+n*4)).collect::<Result<Vec<_>>>()?;
            json!([next,registry,hex(0x13220c8,0x2c)?,hex(0x80000,next-0x80000)?,hex(begin,end-begin)?])
        },
        284=>{
            let registry_object=read(0x131c580)?;
            let registry=(0..3).map(|n|read(registry_object+n*4)).collect::<Result<Vec<_>>>()?;
            let registry_data=hex(registry[0],registry[1]-registry[0])?;
            json!([next,registry_object,registry,registry_data,hex(0x13220c8,0x30c)?,hex(0x80000,next-0x80000)?,hex(begin,end-begin)?])
        },
        305=>json!([next,hex(0x13223d8,0xa80)?,hex(0x80000,next-0x80000)?,hex(begin,end-begin)?]),
        321=>json!([next,hex(0x1322e5c,0x8c0)?,hex(0x80000,next-0x80000)?,hex(begin,end-begin)?]),
        326=>json!([hex(0x129ff7c,0xa4)?,hex(begin,end-begin)?]),
        336=>json!([next,hex(0x1323720,0x690)?,hex(0x80000,next-0x80000)?,hex(begin,end-begin)?]),
        340=>json!([next,hex(0x1324028,0x98)?,hex(0x80000,next-0x80000)?,hex(begin,end-begin)?]),
        345=>json!([next,hex(0x13240c0,0x1e0)?,hex(0x80000,next-0x80000)?,hex(begin,end-begin)?]),
        354=>json!([next,hex(0x13242b0,0x750)?,hex(0x80000,next-0x80000)?,hex(begin,end-begin)?]),
        388=>json!([next,hex(0x1324ac0,0x1540)?,hex(0x80000,next-0x80000)?,hex(begin,end-begin)?]),
        400=>json!([next,hex(0x1326000,0x1000)?,hex(0x80000,next-0x80000)?,hex(begin,end-begin)?]),
        401=>json!([next,hex(0x12a7794,0x10)?,hex(0x80000,next-0x80000)?,hex(begin,end-begin)?]),
        416=>json!([next,hex(0x128d970,0x90)?+&hex(0x1327000,0x1000)?,hex(0x80000,next-0x80000)?,hex(begin,end-begin)?]),
        454=>json!([next,hex(0x1326080,0x1f80)?,hex(0x80000,next-0x80000)?,hex(begin,end-begin)?]),
        455=>json!([next,hex(0x1328000,0x1000)?,hex(0x80000,next-0x80000)?,hex(begin,end-begin)?]),
        _=>return Err(format!("unknown specialized constructor {number}").into()),
    };
    let mut result=vec![json!(uc.get32(ESP)?),json!(uc.get32(EBP)?),json!(uc.get32(EAX)?)];
    result.extend(fields.as_array().ok_or("invalid constructor evidence")?.iter().cloned());
    result.push(json!(calls));
    Ok(json!(result))
}

#[cfg(test)]
mod constructor_evidence_tests{
    use super::*;

    #[test]
    fn all_specialized_contracts_capture_the_ordered_fields(){
        let Some(path)=std::env::var_os("UNICORN_DLL")else{return;};
        let api=Unicorn::load(Path::new(&path)).unwrap();
        let uc=api.engine().unwrap();
        uc.map(0,0x2000000).unwrap();
        uc.set(ESP,&0x20000u32).unwrap();
        uc.set(EBP,&0x1fffcu32).unwrap();
        uc.set(EAX,&42u32).unwrap();
        write_word(&uc,0x1359da8,0x80000^0xa5a55a5a).unwrap();
        write_word(&uc,0x1359da4,0x80000^0xa5a55a5a).unwrap();
        write_word(&uc,0x131ad88,0x80000).unwrap();
        let contracts:Value=serde_json::from_str(include_str!("../../startup_specialized.json")).unwrap();
        let mut count=0;
        for (label,contract) in contracts.as_object().unwrap(){
            let Some(number)=label.strip_prefix("STARTUP_CONSTRUCTOR_").and_then(|v|v.strip_suffix("_READY"))else{continue;};
            let result=specialized_constructor_evidence(&uc,number.parse().unwrap(),0x80000,&[0x1234]).unwrap();
            let fields=contract["fields"].as_array().unwrap();
            let values=result.as_array().unwrap();
            assert_eq!(values.len(),fields.len(),"{label}");
            assert_eq!(&values[..3],&[json!(0x20000),json!(0x1fffc),json!(42)]);
            assert_eq!(values.last(),Some(&json!([0x1234])));
            for (field,value) in fields.iter().zip(values){
                let field=field.as_str().unwrap();
                assert!(match field.split_once(':').unwrap().0{
                    "hex"|"decimal"|"hex-first8"|"hex-rest8"=>value.is_u64(),
                    "text"=>value.is_string(),
                    "list"|"strict-list"=>value.is_array(),
                    _=>false,
                },"{label}: {field}");
            }
            count+=1;
        }
        assert_eq!(count,81);
    }
}

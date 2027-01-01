//! Generic, explicit conversion of supplied raw BC5 UNORM blocks.
//! Dimensions and mip order are inputs, not inferred from a filename.
use std::{fs::{self,OpenOptions},io::Write,path::Path};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;

fn mip_sizes(width:u32,height:u32)->Result<Vec<usize>>{
    if width==0||height==0||width>8192||height>8192||
        u64::from(width)*u64::from(height)>16_777_216{return Err("unsupported image dimensions".into());}
    let mut sizes=Vec::new();
    let(mut w,mut h)=(width,height);
    loop{
        sizes.push(w.div_ceil(4) as usize*h.div_ceil(4) as usize*16);
        if w==1&&h==1{break;}
        w=(w/2).max(1);
        h=(h/2).max(1);
    }
    Ok(sizes)
}

fn levels<'a>(data:&'a [u8],sizes:&[usize],smallest_first:bool)->Result<Vec<&'a [u8]>>{
    if data.len()==sizes[0]{return Ok(vec![data]);}
    if data.len()!=sizes.iter().sum::<usize>(){return Err("payload size does not match the specified BC5 mip chain".into());}
    let mut result=Vec::with_capacity(sizes.len());
    let mut offset=0;
    for i in 0..sizes.len(){
        let size=sizes[if smallest_first{sizes.len()-1-i}else{i}];
        result.push(&data[offset..offset+size]);
        offset+=size;
    }
    if smallest_first{result.reverse();}
    Ok(result)
}

fn channel(block:&[u8])->[u8;16]{
    let(a,b)=(u16::from(block[0]),u16::from(block[1]));
    let mut palette=[0u8;8];
    palette[0]=a as u8;
    palette[1]=b as u8;
    if a>b{
        for i in 1..=6{palette[i+1]=(((7-i as u16)*a+i as u16*b)/7) as u8;}
    }else{
        for i in 1..=4{palette[i+1]=(((5-i as u16)*a+i as u16*b)/5) as u8;}
        palette[6]=0;
        palette[7]=255;
    }
    let mut codes=[0u8;8];
    codes[..6].copy_from_slice(&block[2..8]);
    let codes=u64::from_le_bytes(codes);
    std::array::from_fn(|i|palette[((codes>>(3*i))&7) as usize])
}

fn normal_rgb(data:&[u8],width:u32,height:u32)->Vec<u8>{
    let mut pixels=vec![0;width as usize*height as usize*3];
    let row=width.div_ceil(4) as usize;
    for (i,block) in data.chunks_exact(16).enumerate(){
        let red=channel(&block[..8]);
        let green=channel(&block[8..]);
        let(bx,by)=(i%row*4,i/row*4);
        for j in 0..16{
            let(x,y)=(bx+j%4,by+j/4);
            if x>=width as usize||y>=height as usize{continue;}
            let dx=red[j] as f32/127.5-1.0;
            let dy=green[j] as f32/127.5-1.0;
            let dz=(1.0-dx*dx-dy*dy).max(0.0).sqrt();
            let at=(y*width as usize+x)*3;
            pixels[at..at+3].copy_from_slice(&[red[j],green[j],((dz+1.0)*127.5).round() as u8]);
        }
    }
    pixels
}

// Write a standards-compliant 8-bit RGB PNG without adding a dependency to
// the offline build. Stored DEFLATE blocks trade output size for simplicity.
fn png_chunk(output:&mut Vec<u8>,name:&[u8;4],data:&[u8]){
    output.extend((data.len() as u32).to_be_bytes());
    output.extend(name);
    output.extend(data);
    let mut crc=0xffff_ffffu32;
    for &byte in name.iter().chain(data){
        crc^=u32::from(byte);
        for _ in 0..8{crc=(crc>>1)^(if crc&1!=0{0xedb8_8320}else{0});}
    }
    output.extend((!crc).to_be_bytes());
}

fn png(width:u32,height:u32,pixels:&[u8])->Vec<u8>{
    let stride=width as usize*3;
    let mut filtered=Vec::with_capacity((stride+1)*height as usize);
    for row in pixels.chunks_exact(stride){filtered.push(0);filtered.extend(row);}
    let mut compressed=vec![0x78,0x01];
    let mut a=1u32;
    let mut b=0u32;
    let count=filtered.len().div_ceil(65535);
    for (i,block) in filtered.chunks(65535).enumerate(){
        compressed.push(u8::from(i+1==count));
        let size=block.len() as u16;
        compressed.extend(size.to_le_bytes());
        compressed.extend((!size).to_le_bytes());
        compressed.extend(block);
        for &byte in block{a=(a+u32::from(byte))%65521;b=(b+a)%65521;}
    }
    compressed.extend(((b<<16)|a).to_be_bytes());
    let mut output=b"\x89PNG\r\n\x1a\n".to_vec();
    let mut header=Vec::with_capacity(13);
    header.extend(width.to_be_bytes());
    header.extend(height.to_be_bytes());
    header.extend([8,2,0,0,0]);
    png_chunk(&mut output,b"IHDR",&header);
    png_chunk(&mut output,b"IDAT",&compressed);
    png_chunk(&mut output,b"IEND",&[]);
    output
}

// ATI2 is the conventional DDS FourCC for BC5 UNORM. Keep every compressed
// level byte-for-byte; only the outer header and level order change.
fn dds(width:u32,height:u32,levels:&[&[u8]])->Vec<u8>{
    let mut header=[0u32;31];
    header[0]=124;
    header[1]=0x0008_1007|if levels.len()>1{0x0002_0000}else{0};
    header[2]=height;
    header[3]=width;
    header[4]=levels[0].len() as u32;
    header[6]=levels.len() as u32;
    header[18]=32;
    header[19]=4;
    header[20]=u32::from_le_bytes(*b"ATI2");
    header[26]=0x1000|if levels.len()>1{0x0040_0008}else{0};
    let mut output=Vec::with_capacity(128+levels.iter().map(|mip|mip.len()).sum::<usize>());
    output.extend(b"DDS ");
    for word in header{output.extend(word.to_le_bytes());}
    for level in levels{output.extend_from_slice(level);}
    output
}

pub fn convert(input:&Path,output:&Path,width:u32,height:u32,order:&str,normal_preview:bool)->Result<usize>{
    let smallest_first=match order{
        "smallest-first"=>true,"largest-first"=>false,_=>return Err("mip order must be smallest-first or largest-first".into()),
    };
    let sizes=mip_sizes(width,height)?;
    let length=fs::metadata(input)?.len();
    if length!=sizes[0] as u64&&length!=sizes.iter().sum::<usize>() as u64{
        return Err("payload size does not match the specified BC5 dimensions and mip chain".into());
    }
    let data=fs::read(input)?;
    let levels=levels(&data,&sizes,smallest_first)?;
    let bytes=if normal_preview{png(width,height,&normal_rgb(levels[0],width,height))}
        else{dds(width,height,&levels)};
    OpenOptions::new().write(true).create_new(true).open(output)?.write_all(&bytes)?;
    Ok(levels.len())
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn exact_mip_sizes_and_order(){
        let sizes=mip_sizes(512,512).unwrap();
        assert_eq!(sizes.len(),10);
        assert_eq!(sizes.iter().sum::<usize>(),349552);
        let sizes=mip_sizes(8,8).unwrap();
        let data=[vec![1;16],vec![2;16],vec![3;16],vec![4;64]].concat();
        let levels=levels(&data,&sizes,true).unwrap();
        assert_eq!(levels.iter().map(|mip|mip[0]).collect::<Vec<_>>(),[4,3,2,1]);
        assert!(super::levels(&data[..data.len()-1],&sizes,true).is_err());
    }

    #[test]
    fn constant_channels_and_container_headers(){
        let mut block=[0u8;16];
        block[0]=128;
        block[8]=128;
        assert_eq!(channel(&block[..8]),[128;16]);
        let pixels=normal_rgb(&block,4,4);
        assert!(pixels.chunks_exact(3).all(|p|p==[128,128,255]));
        let image=png(4,4,&pixels);
        assert!(image.starts_with(b"\x89PNG\r\n\x1a\n"));
        let image=dds(4,4,&[&block]);
        assert_eq!(&image[..4],b"DDS ");
        assert_eq!(&image[84..88],b"ATI2");
        assert_eq!(&image[128..],&block);
    }
}

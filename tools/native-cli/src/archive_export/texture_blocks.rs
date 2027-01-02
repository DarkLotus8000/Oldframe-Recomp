//! Explicit conversion of supplied BC formats and evidenced BGRA mip chains.
//! Dimensions and mip order are inputs, not inferred from a filename.
use std::{fs::{self,OpenOptions},io::Write,path::Path};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;

#[derive(Clone,Copy,PartialEq,Eq)]
pub enum BlockFormat{
    Bc1,
    ReorderedBc1,
    Bc5,
    Dxt5,
    ReorderedDxt5,
    ReorderedYCoCg,
    ReorderedDxt3,
    Bgra8,
}

#[derive(Clone,Copy,PartialEq,Eq)]
pub enum OutputFormat{NormalPng,ColorPng,Dds}

impl BlockFormat{
    pub fn name(self)->&'static str{
        match self{Self::Bc1=>"BC1",Self::ReorderedBc1=>"reordered BC1",Self::Bc5=>"BC5",Self::Dxt5=>"DXT5",Self::ReorderedDxt5=>"reordered DXT5",Self::ReorderedYCoCg=>"reordered YCoCg DXT5",Self::ReorderedDxt3=>"reordered DXT3",Self::Bgra8=>"BGRA8"}
    }

    fn block_bytes(self)->usize{
        match self{Self::Bc1|Self::ReorderedBc1=>8,Self::Bgra8=>4,_=>16}
    }

    fn reordered(self)->bool{matches!(self,Self::ReorderedBc1|Self::ReorderedDxt5|Self::ReorderedDxt3|Self::ReorderedYCoCg)}

    fn fourcc(self)->[u8;4]{
        match self{Self::Bc1|Self::ReorderedBc1=>*b"DXT1",Self::Bc5=>*b"ATI2",Self::Dxt5|Self::ReorderedDxt5|Self::ReorderedYCoCg=>*b"DXT5",Self::ReorderedDxt3=>*b"DXT3",Self::Bgra8=>unreachable!("not a block-compressed format")}
    }
}

fn mip_sizes(width:u32,height:u32,format:BlockFormat)->Result<Vec<usize>>{
    if width==0||height==0||width>8192||height>8192||
        u64::from(width)*u64::from(height)>16_777_216{return Err("unsupported image dimensions".into());}
    let mut sizes=Vec::new();
    let(mut w,mut h)=(width,height);
    loop{
        sizes.push(if format==BlockFormat::Bgra8{w as usize*h as usize*4}else{w.div_ceil(4) as usize*h.div_ceil(4) as usize*format.block_bytes()});
        if w==1&&h==1{break;}
        w=(w/2).max(1);
        h=(h/2).max(1);
    }
    Ok(sizes)
}

fn levels<'a>(data:&'a [u8],sizes:&[usize],smallest_first:bool)->Result<Vec<&'a [u8]>>{
    if data.len()==sizes[0]{return Ok(vec![data]);}
    if data.len()!=sizes.iter().sum::<usize>(){return Err("payload size does not match the specified block-compressed mip chain".into());}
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

// Each chunk contains two or four streams of 4-byte words, not separate mip
// chains. Reinterleave the entire payload before splitting its mip levels.
fn reinterleave(data:&mut [u8],format:BlockFormat)->Result<()>{
    let block_bytes=format.block_bytes();
    if data.is_empty()||data.len()%block_bytes!=0{return Err("invalid reordered block length".into());}
    let lanes=block_bytes/4;
    let mut scratch=[0u8;16_384];
    for chunk in data.chunks_mut(scratch.len()){
        scratch[..chunk.len()].copy_from_slice(chunk);
        let stream=chunk.len()/lanes;
        for (i,block) in chunk.chunks_exact_mut(block_bytes).enumerate(){
            for lane in 0..lanes{
                let offset=lane*stream+i*4;
                block[lane*4..lane*4+4].copy_from_slice(&scratch[offset..offset+4]);
            }
        }
    }
    Ok(())
}

// In DXT5, the color block always uses four interpolated colors, regardless
// of endpoint order. Only green is needed for this explicit normal preview.
fn dxt5_green(block:&[u8])->[u8;16]{
    let green=|lo:u8,hi:u8|{
        let v=(u16::from_le_bytes([lo,hi])>>5)&63;
        (v<<2)|(v>>4)
    };
    let a=green(block[0],block[1]);
    let b=green(block[2],block[3]);
    let palette=[a,b,(2*a+b)/3,(a+2*b)/3];
    let codes=u32::from_le_bytes(block[4..8].try_into().unwrap());
    std::array::from_fn(|i|palette[((codes>>(2*i))&3) as usize] as u8)
}

fn block_colors(block:&[u8],four_color:bool)->[[u8;4];4]{
    let rgb=|lo,hi|{
        let v=u16::from_le_bytes([lo,hi]);
        let r=(v>>11)&31;
        let g=(v>>5)&63;
        let b=v&31;
        [(r<<3)|(r>>2),(g<<2)|(g>>4),(b<<3)|(b>>2)]
    };
    let a=rgb(block[0],block[1]);
    let b=rgb(block[2],block[3]);
    let rgba=|c:[u16;3]|[c[0] as u8,c[1] as u8,c[2] as u8,255];
    if four_color||u16::from_le_bytes([block[0],block[1]])>u16::from_le_bytes([block[2],block[3]]){
        [rgba(a),rgba(b),rgba(std::array::from_fn(|i|(2*a[i]+b[i])/3)),
            rgba(std::array::from_fn(|i|(a[i]+2*b[i])/3))]
    }else{
        [rgba(a),rgba(b),rgba(std::array::from_fn(|i|(a[i]+b[i])/2)),[0,0,0,0]]
    }
}

fn bc1_block(block:&[u8])->[[u8;4];16]{
    let palette=block_colors(block,false);
    let codes=u32::from_le_bytes(block[4..8].try_into().unwrap());
    std::array::from_fn(|i|palette[((codes>>(2*i))&3) as usize])
}

fn dxt5_block(block:&[u8])->[[u8;4];16]{
    color_alpha_block(block,channel(&block[..8]))
}

fn dxt3_block(block:&[u8])->[[u8;4];16]{
    let alpha=u64::from_le_bytes(block[..8].try_into().unwrap());
    color_alpha_block(block,std::array::from_fn(|i|((alpha>>(i*4))&15) as u8*17))
}

fn color_alpha_block(block:&[u8],alpha:[u8;16])->[[u8;4];16]{
    let palette=block_colors(&block[8..],true);
    let codes=u32::from_le_bytes(block[12..16].try_into().unwrap());
    std::array::from_fn(|i|{
        let rgb=palette[((codes>>(2*i))&3) as usize];
        [rgb[0],rgb[1],rgb[2],alpha[i]]
    })
}

// Type 171 encodes linear luminance in alpha, centered chroma in
// red/green, and chroma scale in blue. The inverse was checked against
// stored source statistics and adjacent mipmaps in three supplied textures.
fn ycocg_pixel(p:[u8;4],display:bool)->[u8;4]{
    let y=f64::from(p[3])/255.0;
    let scale=255.0+3.0*f64::from(p[2]);
    let co=(f64::from(p[0])-128.0)/scale;
    let cg=(f64::from(p[1])-128.0)/scale;
    let encode=|v:f64|{
        let v=v.clamp(0.0,1.0);
        ((if display{v.powf(1.0/2.2)}else{v})*255.0).round() as u8
    };
    [encode(y+co-cg),encode(y+cg),encode(y-co-cg),255]
}

fn color_block(data:&[u8],format:BlockFormat)->[[u8;4];16]{
    match format{BlockFormat::Bc1|BlockFormat::ReorderedBc1=>bc1_block(data),
        BlockFormat::ReorderedDxt3=>dxt3_block(data),
        BlockFormat::ReorderedYCoCg=>dxt5_block(data).map(|p|ycocg_pixel(p,false)),
        _=>dxt5_block(data)}
}

fn color_rgba(data:&[u8],width:u32,height:u32,format:BlockFormat)->Vec<u8>{
    color_rgba_space(data,width,height,format,false)
}

fn color_rgba_space(data:&[u8],width:u32,height:u32,format:BlockFormat,display:bool)->Vec<u8>{
    if format==BlockFormat::Bgra8{
        return data.chunks_exact(4).flat_map(|p|[p[2],p[1],p[0],p[3]]).collect();
    }
    let mut pixels=vec![0;width as usize*height as usize*4];
    let row=width.div_ceil(4) as usize;
    for (i,block) in data.chunks_exact(format.block_bytes()).enumerate(){
        let colors=if format==BlockFormat::ReorderedYCoCg&&display{dxt5_block(block).map(|p|ycocg_pixel(p,true))}else{color_block(block,format)};
        let(bx,by)=(i%row*4,i/row*4);
        for (j,pixel) in colors.iter().enumerate(){
            let(x,y)=(bx+j%4,by+j/4);
            if x>=width as usize||y>=height as usize{continue;}
            let at=(y*width as usize+x)*4;
            pixels[at..at+4].copy_from_slice(pixel);
        }
    }
    pixels
}

fn normal_rgb(data:&[u8],width:u32,height:u32,format:BlockFormat)->Vec<u8>{
    let mut pixels=vec![0;width as usize*height as usize*3];
    let row=width.div_ceil(4) as usize;
    for (i,block) in data.chunks_exact(16).enumerate(){
        let red=channel(&block[..8]);
        let green=match format{
            BlockFormat::Bc5=>channel(&block[8..]),
            BlockFormat::Dxt5|BlockFormat::ReorderedDxt5=>dxt5_green(&block[8..]),
            _=>unreachable!("BC1 does not have a two-channel normal preview"),
        };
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

fn png(width:u32,height:u32,pixels:&[u8],channels:usize)->Vec<u8>{
    let stride=width as usize*channels;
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
    header.extend([8,match channels{1=>0,3=>2,4=>6,_=>unreachable!()},0,0,0]);
    png_chunk(&mut output,b"IHDR",&header);
    png_chunk(&mut output,b"IDAT",&compressed);
    png_chunk(&mut output,b"IEND",&[]);
    output
}

// Preserve all interleaved compressed blocks without transcoding.
fn dds(width:u32,height:u32,levels:&[&[u8]],format:BlockFormat)->Vec<u8>{
    let mut header=[0u32;31];
    header[0]=124;
    header[1]=0x0008_1007|if levels.len()>1{0x0002_0000}else{0};
    header[2]=height;
    header[3]=width;
    header[4]=levels[0].len() as u32;
    header[6]=levels.len() as u32;
    header[18]=32;
    header[19]=4;
    header[20]=u32::from_le_bytes(format.fourcc());
    header[26]=0x1000|if levels.len()>1{0x0040_0008}else{0};
    let mut output=Vec::with_capacity(128+levels.iter().map(|mip|mip.len()).sum::<usize>());
    output.extend(b"DDS ");
    for word in header{output.extend(word.to_le_bytes());}
    for level in levels{output.extend_from_slice(level);}
    output
}

pub fn convert(input:&Path,output:&Path,width:u32,height:u32,order:&str,format:BlockFormat,output_format:OutputFormat)->Result<usize>{
    let smallest_first=match order{
        "smallest-first"=>true,"largest-first"=>false,_=>return Err("mip order must be smallest-first or largest-first".into()),
    };
    if format==BlockFormat::Bgra8{return Err("BGRA requires matching batch metadata".into());}
    let sizes=mip_sizes(width,height,format)?;
    let length=fs::metadata(input)?.len();
    if length!=sizes[0] as u64&&length!=sizes.iter().sum::<usize>() as u64{
        return Err(format!("payload size does not match the specified {} dimensions and mip chain",format.name()).into());
    }
    let mut data=fs::read(input)?;
    if format.reordered(){reinterleave(&mut data,format)?;}
    let levels=levels(&data,&sizes,smallest_first)?;
    let bytes=match output_format{
        OutputFormat::NormalPng if matches!(format,BlockFormat::Bc5|BlockFormat::Dxt5|BlockFormat::ReorderedDxt5)=>png(width,height,&normal_rgb(levels[0],width,height,format),3),
        OutputFormat::NormalPng=>return Err("normal preview requires BC5 or DXT5".into()),
        OutputFormat::ColorPng if format!=BlockFormat::Bc5=>png(width,height,&color_rgba_space(levels[0],width,height,format,true),4),
        OutputFormat::ColorPng=>return Err("raw RGBA preview requires BC1 or DXT5".into()),
        OutputFormat::Dds if format!=BlockFormat::Bgra8=>dds(width,height,&levels,format),
        OutputFormat::Dds=>return Err("DDS requires a block-compressed format".into()),
    };
    OpenOptions::new().write(true).create_new(true).open(output)?.write_all(&bytes)?;
    Ok(levels.len())
}

// Full, power-of-two mip chains only. A matching length by itself provides
// no evidence about the format, aspect ratio or mip ordering.
pub(super) fn candidate_dimensions(size:usize)->Vec<(BlockFormat,u32,u32)>{
    let mut dimensions=Vec::new();
    for x in 3..=13{
        for y in 3..=13{
            let(w,h)=(1u32<<x,1u32<<y);
            for format in [BlockFormat::Bc1,BlockFormat::ReorderedBc1,BlockFormat::ReorderedDxt5]{
                if let Ok(sizes)=mip_sizes(w,h,format){
                    if sizes.iter().sum::<usize>()==size{dimensions.push((format,w,h));}
                }
            }
        }
    }
    dimensions
}

// DXT3 and DXT5 share sizes and color blocks; require explicit metadata
// before interpreting their different alpha encodings. Format 10 is BGRA8,
// confirmed against the stored channel statistics in supplied samples.
pub(super) fn metadata_dimensions(format:BlockFormat,width:u32,height:u32,count:usize,size:usize)->Vec<(BlockFormat,u32,u32)>{
    if mip_sizes(width,height,format).is_ok_and(|sizes|(count==1&&sizes[0]==size)||(sizes.len()==count&&sizes.iter().sum::<usize>()==size)){
        vec![(format,width,height)]
    }else{Vec::new()}
}

fn sample(data:&[u8],width:u32,x:u32,y:u32,format:BlockFormat)->[u8;4]{
    if format==BlockFormat::Bgra8{
        let at=(y as usize*width as usize+x as usize)*4;
        return data[at..at+4].try_into().unwrap();
    }
    let row=width.div_ceil(4);
    let size=format.block_bytes();
    let offset=((y/4*row+x/4) as usize)*size;
    color_block(&data[offset..offset+size],format)[(y%4*4+x%4) as usize]
}

// Compare actual spatial texels across adjacent levels, not just byte
// patterns. Normalize by per-channel variance to reject uniform payloads.
fn mip_error(large:&[u8],small:&[u8],width:u32,height:u32,format:BlockFormat)->Option<f64>{
    let(error,variance)=mip_measure(large,small,width,height,format,64)?;
    (variance>=4.0).then(||error/variance)
}

fn mip_measure(large:&[u8],small:&[u8],width:u32,height:u32,format:BlockFormat,min_count:usize)->Option<(f64,f64)>{
    let(w,h)=(width/2,height/2);
    let count=(w*h) as usize;
    if count<min_count{return None;}
    let stride=count.div_ceil(2048);
    let(mut sums,mut squares)=([0.0;4],[0.0;4]);
    let(mut error,mut samples)=(0.0,0.0);
    for (j,start) in (0..count).step_by(stride).enumerate(){
        let mut hash=(j as u32).wrapping_add(1).wrapping_mul(0x9e3779b9);
        hash^=hash>>16;
        hash=hash.wrapping_mul(0x85ebca6b);
        hash^=hash>>13;
        let i=(start+(hash as usize%stride)).min(count-1);
        let(x,y)=(i as u32%w,i as u32/w);
        let a=sample(small,w,x,y,format);
        let p=[sample(large,width,x*2,y*2,format),sample(large,width,x*2+1,y*2,format),
            sample(large,width,x*2,y*2+1,format),sample(large,width,x*2+1,y*2+1,format)];
        for c in 0..4{
            let v=f64::from(a[c]);
            let average=p.iter().map(|pixel|f64::from(pixel[c])).sum::<f64>()/4.0;
            sums[c]+=v;
            squares[c]+=v*v;
            error+=(v-average)*(v-average);
        }
        samples+=1.0;
    }
    let variance=(0..4).map(|c|squares[c]-sums[c]*sums[c]/samples).sum::<f64>();
    Some((error/samples,variance/samples))
}

pub(super) struct ChannelStats{
    pub min:[u8;4],pub max:[u8;4],pub transparent_pixels:usize,pub black_rgb_pixels:usize,
}

fn channel_stats(pixels:&[u8])->ChannelStats{
    let mut stats=ChannelStats{min:[255;4],max:[0;4],transparent_pixels:0,black_rgb_pixels:0};
    for pixel in pixels.chunks_exact(4){
        for i in 0..4{
            stats.min[i]=stats.min[i].min(pixel[i]);
            stats.max[i]=stats.max[i].max(pixel[i]);
        }
        stats.transparent_pixels+=usize::from(pixel[3]==0);
        stats.black_rgb_pixels+=usize::from(pixel[..3]==[0,0,0]);
    }
    stats
}

pub(super) struct Candidate{
    pub format:BlockFormat,pub width:u32,pub height:u32,pub smallest_first:bool,
    pub normal_like:bool,pub mip_error:f64,pub mip_count:usize,pub png:Vec<u8>,pub channels:Option<ChannelStats>,
    pub diagnostics:Option<(Vec<u8>,Vec<u8>)>,
}

pub(super) fn preview_candidate(data:&[u8],dimensions:&[(BlockFormat,u32,u32)])->Result<Option<Candidate>>{
    if dimensions.is_empty(){return Ok(None);}
    let mut reordered=[None,None];
    for (i,format) in [BlockFormat::ReorderedBc1,BlockFormat::ReorderedDxt5].into_iter().enumerate(){
        if dimensions.iter().any(|(f,_,_)|*f==format||format==BlockFormat::ReorderedDxt5&&*f==BlockFormat::ReorderedDxt3){
            let mut input=data.to_vec();
            reinterleave(&mut input,format)?;
            reordered[i]=Some(input);
        }
    }
    let input_for=|format|->Result<&[u8]>{
        match format{
            BlockFormat::ReorderedBc1=>reordered[0].as_deref().ok_or_else(||"missing reordered BC1 input".into()),
            BlockFormat::ReorderedDxt5|BlockFormat::ReorderedDxt3=>reordered[1].as_deref().ok_or_else(||"missing reordered DXT5 input".into()),
            _=>Ok(data),
        }
    };
    let mut evidence=Vec::new();
    for &(format,w,h) in dimensions{
        let input=input_for(format)?;
        let sizes=mip_sizes(w,h,format)?;
        for smallest_first in [true,false]{
            let mips=levels(input,&sizes,smallest_first)?;
            if mips.len()<2{continue;}
            let Some(first)=mip_error(mips[0],mips[1],w,h,format) else{continue};
            let second=if w.min(h)>=32{mip_error(mips[1],mips[2],w/2,h/2,format)}else{None};
            let score=second.map_or(first,|value|first.max(value));
            evidence.push((score,format,w,h,smallest_first));
        }
    }
    evidence.sort_by(|a,b|a.0.total_cmp(&b.0));
    let Some(&(score,format,w,h,smallest_first))=evidence.first() else{return Ok(None)};
    // Reject both poor agreement and competing plausible dimensions/orders.
    let separated_bc1=format==BlockFormat::ReorderedBc1&&score<=0.50&&
        evidence.get(1).is_some_and(|other|other.0>=0.9&&other.0>=2.0*score&&other.0-score>=0.25);
    if (score>0.22&&!separated_bc1)||evidence.get(1).is_some_and(|other|other.0-score<0.08){return Ok(None);}
    let input=input_for(format)?;
    let sizes=mip_sizes(w,h,format)?;
    let mips=levels(input,&sizes,smallest_first)?;
    let normal_like=normal_like_blocks(mips[0],format);
    let mut candidate=Candidate{format,width:w,height:h,smallest_first,normal_like,mip_error:score,
        mip_count:mips.len(),png:Vec::new(),channels:None,diagnostics:None};
    render(&mut candidate,mips[0]);
    Ok(Some(candidate))
}

fn normal_like_blocks(data:&[u8],format:BlockFormat)->bool{
    matches!(format,BlockFormat::Dxt5|BlockFormat::ReorderedDxt5)&&data.chunks_exact(16).all(|block|{
        [8,10].into_iter().all(|i|u16::from_le_bytes([block[i],block[i+1]])&0xf81f==0xf81f)
    })
}

fn render(candidate:&mut Candidate,top:&[u8]){
    let(w,h,format)=(candidate.width,candidate.height,candidate.format);
    candidate.diagnostics=None;
    if candidate.normal_like{
        candidate.png=png(w,h,&normal_rgb(top,w,h,format),3);
        candidate.channels=None;
    }else{
        let pixels=color_rgba_space(top,w,h,format,true);
        let stats=channel_stats(&pixels);
        if stats.transparent_pixels*100>=w as usize*h as usize*95{
            let rgb:Vec<u8>=pixels.chunks_exact(4).flat_map(|p|p[..3].iter().copied()).collect();
            let alpha:Vec<u8>=pixels.chunks_exact(4).map(|p|p[3]).collect();
            candidate.diagnostics=Some((png(w,h,&rgb,3),png(w,h,&alpha,1)));
        }
        candidate.png=png(w,h,&pixels,4);
        candidate.channels=Some(stats);
    }
}

// Compare decoded pixel statistics against the stored linear-light RGB and
// linear alpha reference. For reordered blocks distinguish the alternate
// interleaved layout when it would produce different pixels.
fn statistics_match_space(pixels:&[u8],expected:&[[f64;4];4],linear_rgb:bool,compressed_single:bool)->bool{
    let Some(actual)=pixel_statistics(pixels,linear_rgb)else{return false;};
    actual.iter().flatten().zip(expected.iter().flatten()).enumerate().all(|(i,(a,b))|{
        let tolerance=if compressed_single&&i>=8&&i%4!=3{0.07}else{0.015};
        (a-b).abs()<=tolerance
    })
}

fn pixel_statistics(pixels:&[u8],linear_rgb:bool)->Option<[[f64;4];4]>{
    if pixels.is_empty()||pixels.len()%4!=0{return None;}
    let gamma:[f64;256]=std::array::from_fn(|i|(i as f64/255.0).powf(2.2));
    let(mut sums,mut squares,mut min,mut max)=([0.0;4],[0.0;4],[1.0f64;4],[0.0f64;4]);
    for p in pixels.chunks_exact(4){
        for c in 0..4{
            let v=if c==3||linear_rgb{f64::from(p[c])/255.0}else{gamma[p[c] as usize]};
            sums[c]+=v;
            squares[c]+=v*v;
            min[c]=min[c].min(v);
            max[c]=max[c].max(v);
        }
    }
    let count=(pixels.len()/4) as f64;
    let mean=sums.map(|v|v/count);
    let std=std::array::from_fn(|c|(squares[c]/count-mean[c]*mean[c]).max(0.0).sqrt());
    Some([mean,std,min,max])
}

pub(super) fn preview_single_level(data:&[u8],format:BlockFormat,w:u32,h:u32,stats:&[[f64;4];4])->Result<Option<Candidate>>{
    if !matches!(format,BlockFormat::Bgra8|BlockFormat::ReorderedDxt3){return Ok(None);}
    if mip_sizes(w,h,format)?[0]!=data.len(){return Ok(None);}
    let mut decoded=data.to_vec();
    if format.reordered(){reinterleave(&mut decoded,format)?;}
    let pixels=color_rgba(&decoded,w,h,format);
    let matches=|pixels:&[u8]|statistics_match_space(pixels,stats,false,format!=BlockFormat::Bgra8)||
        format==BlockFormat::Bgra8&&statistics_match_space(pixels,stats,true,false);
    if !matches(&pixels){return Ok(None);}
    if format.reordered(){
        let alternate=color_rgba(data,w,h,format);
        if alternate!=pixels&&matches(&alternate){return Ok(None);}
    }
    let mut candidate=Candidate{format,width:w,height:h,smallest_first:true,normal_like:false,mip_error:0.0,
        mip_count:1,png:Vec::new(),channels:None,diagnostics:None};
    render(&mut candidate,&decoded);
    Ok(Some(candidate))
}

// Exact metadata can resolve flat or tiny textures for which spatial
// mip comparisons have too little variance. Do not select different
// plausible top-level pixels or invent a mip order when both agree.
pub(super) fn preview_metadata_statistics(data:&[u8],dimensions:&[(BlockFormat,u32,u32)],stats:&[[f64;4];4],linear_rgb:bool)->Result<Option<(Candidate,bool)>>{
    let mut selected:Option<(Candidate,Vec<u8>,bool)>=None;
    for &(format,w,h) in dimensions{
        let sizes=mip_sizes(w,h,format)?;
        let mut reordered=Vec::new();
        let input=if format.reordered(){
            reordered.extend_from_slice(data);
            reinterleave(&mut reordered,format)?;
            &reordered[..]
        }else{data};
        for smallest_first in [true,false]{
            let mips=levels(input,&sizes,smallest_first)?;
            if mips.len()==1&&!smallest_first{continue;}
            let pixels=color_rgba(mips[0],w,h,format);
            // Lossy single-level compression can shift extrema by one RGB565
            // quantization step, but mean, deviation and alpha remain strict.
            let matches=|pixels:&[u8]|statistics_match_space(pixels,stats,linear_rgb,mips.len()==1&&format!=BlockFormat::Bgra8)||
                format==BlockFormat::Bgra8&&statistics_match_space(pixels,stats,true,false);
            if !matches(&pixels){continue;}
            if matches!(format,BlockFormat::ReorderedDxt3|BlockFormat::ReorderedDxt5){
                let raw=levels(data,&sizes,smallest_first)?;
                let alternate=color_rgba(raw[0],w,h,format);
                if alternate!=pixels&&matches(&alternate){return Ok(None);}
            }
            if let Some((candidate,previous,ambiguous))=&mut selected{
                if *previous!=pixels{return Ok(None);}
                *ambiguous|=candidate.smallest_first!=smallest_first;
            }else{
                let mut candidate=Candidate{format,width:w,height:h,smallest_first,normal_like:false,mip_error:0.0,
                    mip_count:mips.len(),png:Vec::new(),channels:None,diagnostics:None};
                render(&mut candidate,mips[0]);
                selected=Some((candidate,pixels,false));
            }
        }
    }
    Ok(selected.map(|(candidate,_,ambiguous)|(candidate,ambiguous)))
}

// Tiny textures have too few texels for the general inference threshold.
// Exact metadata, strong adjacent-mip agreement, and independent source
// statistics together distinguish raw/reordered data and mip order.
pub(super) fn preview_small_texture(data:&[u8],dimensions:&[(BlockFormat,u32,u32)],stats:&[[f64;4];4])->Result<Option<Candidate>>{
    let mut selected:Option<(Candidate,Vec<u8>)>=None;
    for &(format,w,h) in dimensions{
        if w.min(h)<8||w.max(h)>32||!matches!(format,BlockFormat::Bc1|BlockFormat::ReorderedBc1|BlockFormat::Dxt5|BlockFormat::ReorderedDxt5){continue;}
        let sizes=mip_sizes(w,h,format)?;
        let mut input=data.to_vec();
        if format.reordered(){reinterleave(&mut input,format)?;}
        for smallest_first in [true,false]{
            let mips=levels(&input,&sizes,smallest_first)?;
            if mips.len()<2{continue;}
            let Some((error,variance))=mip_measure(mips[0],mips[1],w,h,format,16)else{continue;};
            if variance<4.0||error/variance>0.22{continue;}
            let pixels=color_rgba(mips[0],w,h,format);
            let Some(actual)=pixel_statistics(&pixels,false)else{continue;};
            // Unlike exact flat-texture evidence, extrema can move with loss
            // of a single texel. Require both the moments and the spatial test.
            let limits=[0.02,0.055,0.10,0.10];
            if !actual.iter().zip(stats).zip(limits).all(|((a,b),limit)|a.iter().zip(b).all(|(x,y)|(x-y).abs()<=limit)){continue;}
            if let Some((existing,previous))=&selected{
                if *previous!=pixels||existing.smallest_first!=smallest_first{return Ok(None);}
            }else{
                let mut candidate=Candidate{format,width:w,height:h,smallest_first,normal_like:false,mip_error:error/variance,
                    mip_count:mips.len(),png:Vec::new(),channels:None,diagnostics:None};
                render(&mut candidate,mips[0]);
                selected=Some((candidate,pixels));
            }
        }
    }
    Ok(selected.map(|(candidate,_)|candidate))
}

// The encoded DXT5 channels are not RGBA. Validate the inverse in linear
// RGB space and compare alternative block/mip layouts before rendering.
pub(super) fn preview_ycocg(data:&[u8],w:u32,h:u32,count:usize,stats:&[[f64;4];4])->Result<Option<Candidate>>{
    let format=BlockFormat::ReorderedYCoCg;
    let sizes=mip_sizes(w,h,format)?;
    if sizes.len()!=count||count<3||sizes.iter().sum::<usize>()!=data.len(){return Ok(None);}
    let mut input=data.to_vec();
    reinterleave(&mut input,format)?;
    let mips=levels(&input,&sizes,true)?;
    let score=|mips:&[&[u8]]|->Option<f64>{
        let first=mip_error(mips[0],mips[1],w,h,format)?;
        let second=mip_error(mips[1],mips[2],w/2,h/2,format)?;
        Some(first.max(second))
    };
    let Some(error)=score(&mips)else{return Ok(None);};
    if error>0.22||!statistics_match_space(&color_rgba(mips[0],w,h,format),stats,true,false){return Ok(None);}
    for (alternative,order) in [(data,true),(data,false),(&input[..],false)]{
        let levels=levels(alternative,&sizes,order)?;
        if score(&levels).is_some_and(|s|s<=0.22)&&levels[0]!=mips[0]{return Ok(None);}
    }
    let mut candidate=Candidate{format,width:w,height:h,smallest_first:true,normal_like:false,mip_error:error,
        mip_count:count,png:Vec::new(),channels:None,diagnostics:None};
    render(&mut candidate,mips[0]);
    Ok(Some(candidate))
}

// Create an atlas without assigning world axes to the stored face/slice
// indices. Pixels remain in their original order within each image.
fn atlas(images:&[Vec<u8>],w:u32,h:u32,columns:u32)->Result<Vec<u8>>{
    if images.is_empty()||columns==0{return Err("empty texture atlas".into());}
    let rows=(images.len() as u32).div_ceil(columns);
    let width=w.checked_mul(columns).ok_or("atlas width overflow")?;
    let height=h.checked_mul(rows).ok_or("atlas height overflow")?;
    let size=u64::from(width)*u64::from(height)*4;
    if size>64*1024*1024{return Err("unsupported atlas dimensions".into());}
    let mut pixels=vec![0;size as usize];
    let stride=w as usize*4;
    for (i,image) in images.iter().enumerate(){
        if image.len()!=stride*h as usize{return Err("invalid atlas image size".into());}
        let x=i%columns as usize*w as usize;
        let y=i/columns as usize*h as usize;
        for (row,line) in image.chunks_exact(stride).enumerate(){
            let at=((y+row)*width as usize+x)*4;
            pixels[at..at+stride].copy_from_slice(line);
        }
    }
    Ok(png(width,height,&pixels,4))
}

// Type 175 cubes store six faces at each mip level, smallest first.
// Base BC1 blocks are reordered across the whole payload; BGRA is raw.
fn cube_score(large:&[u8],small:&[u8],w:u32,h:u32,format:BlockFormat)->Option<f64>{
    let(big,low)=(large.len()/6,small.len()/6);
    let mut score=0.0f64;
    let mut informative=0;
    for face in 0..6{
        let(error,variance)=mip_measure(&large[face*big..(face+1)*big],&small[face*low..(face+1)*low],w,h,format,64)?;
        if variance<4.0{
            // A near-flat face contributes no layout evidence. Check absolute
            // error (one byte RMS per channel) and rely on the other faces.
            if error>4.0{return None;}
        }else{
            let ratio=error/variance;
            if ratio>0.22{return None;}
            score=score.max(ratio);
            informative+=1;
        }
    }
    (informative>0).then_some(score)
}

// A raw final partial chunk can be proven when five identical faces and
// the sixth face's prefix agree byte-for-byte, and the raw tail completes
// that exact sequence. Do not guess for distinct faces.
fn cube_base(data:&[u8],face_size:usize,format:BlockFormat)->Result<(Vec<u8>,bool)>{
    let mut input=data.to_vec();
    if !format.reordered(){return Ok((input,false));}
    reinterleave(&mut input,format)?;
    let tail=data.len()%16_384;
    if tail==0||tail>=face_size||input.len()<6*face_size{return Ok((input,false));}
    let start=input.len()-6*face_size;
    let first=&input[start..start+face_size];
    let last=&input[input.len()-face_size..];
    let prefix=face_size-tail;
    let raw_tail=&data[data.len()-tail..];
    let exact=first[..prefix]==last[..prefix]&&
        &first[prefix..]==raw_tail&&(&last[prefix..]!=raw_tail)&&
        input[start..start+5*face_size].chunks_exact(face_size).all(|face|face==first);
    if exact{
        let at=input.len()-tail;
        input[at..].copy_from_slice(raw_tail);
    }
    Ok((input,exact))
}

fn cube_atlas(top:&[u8],w:u32,h:u32,format:BlockFormat)->Result<Vec<u8>>{
    let images:Vec<_>=top.chunks_exact(top.len()/6).map(|p|color_rgba(p,w,h,format)).collect();
    atlas(&images,w,h,3)
}

pub(super) fn preview_cube(data:&[u8],w:u32,h:u32,count:usize,format:BlockFormat)->Result<Option<(Vec<u8>,f64,bool)>>{
    if !matches!(format,BlockFormat::ReorderedBc1|BlockFormat::Bgra8){return Ok(None);}
    let sizes=mip_sizes(w,h,format)?;
    if w!=h||u64::from(w)*u64::from(h)*24>64*1024*1024||sizes.len()!=count||count<2||
        sizes.iter().sum::<usize>().checked_mul(6)!=Some(data.len()){return Ok(None);}
    let(input,raw_tail)=cube_base(data,sizes[0],format)?;
    let top=input.len()-sizes[0]*6;
    let lower=top-sizes[1]*6;
    let Some(score)=cube_score(&input[top..],&input[lower..top],w,h,format)else{return Ok(None)};
    Ok(Some((cube_atlas(&input[top..],w,h,format)?,score,raw_tail)))
}

pub(super) fn cube_additional_size(w:u32,h:u32,extra:usize,format:BlockFormat)->Option<(u32,u32,usize)>{
    if w!=h||extra==0||extra>13||format!=BlockFormat::ReorderedBc1{return None;}
    let(w,h)=(w.checked_mul(1<<extra)?,h.checked_mul(1<<extra)?);
    if u64::from(w)*u64::from(h)*24>64*1024*1024{return None;}
    let sizes=mip_sizes(w,h,format).ok()?;
    Some((w,h,sizes.get(..extra)?.iter().sum::<usize>().checked_mul(6)?))
}

// The streamed cube levels reset the 16 KiB block grouping at each
// face boundary, unlike the base chain. Validate every face at every level.
pub(super) fn extend_cube_mips(data:&[u8],higher:&mut [u8],w:u32,h:u32,extra:usize,format:BlockFormat)->Result<Option<(Vec<u8>,f64)>>{
    let Some((width,height,expected))=cube_additional_size(w,h,extra,format)else{return Ok(None)};
    let base_sizes=mip_sizes(w,h,format)?;
    if higher.len()!=expected||base_sizes.iter().sum::<usize>().checked_mul(6)!=Some(data.len()){return Ok(None);}
    let(base,_)=cube_base(data,base_sizes[0],format)?;
    let mut previous=&base[base.len()-base_sizes[0]*6..];
    let sizes=mip_sizes(width,height,format)?;
    let mut offset=0;
    for i in (0..extra).rev(){
        let end=offset+sizes[i]*6;
        for face in higher[offset..end].chunks_exact_mut(sizes[i]){reinterleave(face,format)?;}
        offset=end;
    }
    let(mut offset,mut max_score)=(0,0.0f64);
    for i in (0..extra).rev(){
        let level=&higher[offset..offset+sizes[i]*6];
        let Some(score)=cube_score(level,previous,width>>i,height>>i,format)else{return Ok(None)};
        max_score=max_score.max(score);
        previous=level;
        offset+=level.len();
    }
    Ok(Some((cube_atlas(previous,width,height,format)?,max_score)))
}

// Only opaque BGRA volume payloads whose RGB bytes exactly match the
// embedded metadata reference are admitted. Each tile is one Z slice.
pub(super) fn preview_volume(data:&[u8],reference:&[u8],w:u32,h:u32,depth:u32)->Result<Option<(Vec<u8>,u32)>>{
    let slice=u64::from(w)*u64::from(h)*4;
    if slice==0||slice.checked_mul(u64::from(depth))!=Some(data.len() as u64)||reference.len()!=data.len()||
        !data.chunks_exact(4).zip(reference.chunks_exact(4)).all(|(p,r)|p[..3]==r[..3]&&p[3]==255){return Ok(None);}
    let images:Vec<_>=data.chunks_exact(slice as usize).map(|p|color_rgba(p,w,h,BlockFormat::Bgra8)).collect();
    let columns=(1..=depth).find(|&n|n.saturating_mul(n)>=depth).ok_or("invalid volume depth")?;
    Ok(Some((atlas(&images,w,h,columns)?,columns)))
}

pub(super) fn additional_size(candidate:&Candidate,extra:usize)->Option<(u32,u32,usize)>{
    if extra==0||extra>13||!candidate.smallest_first{return None;}
    let(w,h)=(candidate.width.checked_mul(1<<extra)?,candidate.height.checked_mul(1<<extra)?);
    let sizes=mip_sizes(w,h,candidate.format).ok()?;
    Some((w,h,sizes.get(..extra)?.iter().sum()))
}

// Additional levels occupy a separate smallest-first payload. BGRA is raw;
// BC1 can also be stored already interleaved. Check every adjacent level.
pub(super) fn extend_mips(data:&[u8],higher:&mut [u8],candidate:&mut Candidate,extra:usize)->Result<Option<(f64,&'static str)>>{
    extend_mips_with_statistics(data,higher,candidate,extra,None)
}

pub(super) fn extend_mips_with_statistics(data:&[u8],higher:&mut [u8],candidate:&mut Candidate,extra:usize,stats:Option<&[[f64;4];4]>)->Result<Option<(f64,&'static str)>>{
    let Some((w,h,size))=additional_size(candidate,extra) else{return Ok(None)};
    if higher.len()!=size{return Ok(None);}
    let format=candidate.format;
    let mut base=data.to_vec();
    if format.reordered(){reinterleave(&mut base,format)?;}
    let sizes=mip_sizes(candidate.width,candidate.height,format)?;
    let mips=levels(&base,&sizes,candidate.smallest_first)?;
    let high_sizes=mip_sizes(w,h,format)?;
    let verify=|input:&[u8]|->Option<f64>{
        let(mut previous,mut offset,mut max_score)=(mips[0],0,0.0f64);
        for i in (0..extra).rev(){
            let level=&input[offset..offset+high_sizes[i]];
            let score=mip_error(level,previous,w>>i,h>>i,format)?;
            if score>0.22{return None;}
            max_score=max_score.max(score);
            previous=level;
            offset+=level.len();
        }
        Some(max_score)
    };
    let top=size-high_sizes[0];
    let mut alternate=Vec::new();
    let (score,pixels,layout)=if matches!(format,BlockFormat::Bc1|BlockFormat::Dxt5){
        alternate.extend_from_slice(higher);
        let reordered=if format==BlockFormat::Bc1{BlockFormat::ReorderedBc1}else{BlockFormat::ReorderedDxt5};
        reinterleave(&mut alternate,reordered)?;
        match (verify(higher),verify(&alternate)){
            (Some(score),None)=>(score,&higher[top..],if format==BlockFormat::Bc1{"interleaved BC1"}else{"interleaved DXT5"}),
            (None,Some(score))=>(score,&alternate[top..],reordered.name()),
            (Some(a),Some(b)) if higher[top..]==alternate[top..] =>(a.max(b),&higher[top..],"identical block preview"),
            _=>return Ok(None),
        }
    }else{
        if format.reordered(){reinterleave(higher,format)?;}
        let Some(score)=verify(higher)else{return Ok(None)};
        (score,&higher[top..],format.name())
    };
    if format==BlockFormat::ReorderedYCoCg&&!stats.is_some_and(|s|statistics_match_space(&color_rgba(pixels,w,h,format),s,true,false)){return Ok(None);}
    candidate.width=w;
    candidate.height=h;
    candidate.mip_count+=extra;
    render(candidate,pixels);
    Ok(Some((score,layout)))
}

// Cache data is already LZ-decoded by the export. For block-compressed
// textures, only chunks originally compressed in the cache need their
// four-byte lanes reinterleaved. Direct entries and stored chunks are raw.
// BGRA8 has no lane transform, even when the cache compressed the bytes.
pub(super) fn apply_chunk_layout(data:&mut [u8],format:BlockFormat,blocks:&[[u16;2]])->Result<()>{
    let block_bytes=format.block_bytes();
    if data.is_empty()||data.len()%block_bytes!=0{return Err("invalid texture payload alignment".into());}
    if blocks.is_empty(){return Ok(());}
    let mut offset=0usize;
    for &[packed,decoded] in blocks{
        let length=usize::from(decoded);
        if packed==0||length==0||length>16_384||length%block_bytes!=0{return Err("invalid cache texture block length".into());}
        let end=offset.checked_add(length).ok_or("texture block offset overflow")?;
        let chunk=data.get_mut(offset..end).ok_or("texture block extends outside payload")?;
        if packed!=decoded&&format!=BlockFormat::Bgra8{reinterleave(chunk,format)?;}
        offset=end;
    }
    if offset!=data.len(){return Err("cache blocks do not describe the complete texture payload".into());}
    Ok(())
}

pub(super) struct ExactLayout{
    pub format:BlockFormat,pub base_width:u32,pub base_height:u32,pub width:u32,pub height:u32,pub faces:usize,
    pub base_sizes:Vec<usize>,pub high_sizes:Vec<usize>,
}

// The source headers describe the codec, face count and exact dimensions.
// In the original cache, both complete and streamed mip chains are
// smallest-first; cube levels contain all six faces in stored order.
pub(super) fn exact_layout(format:BlockFormat,w:u32,h:u32,base_count:usize,extra:usize,faces:usize)->Option<ExactLayout>{
    if !matches!(faces,1|6)||faces==6&&w!=h||extra>13||base_count==0{return None;}
    if !matches!(format,BlockFormat::Bc1|BlockFormat::ReorderedBc1|BlockFormat::Dxt5|BlockFormat::ReorderedDxt5|
        BlockFormat::ReorderedDxt3|BlockFormat::ReorderedYCoCg|BlockFormat::Bgra8){return None;}
    let base=mip_sizes(w,h,format).ok()?;
    if base_count!=base.len()&&!(base_count==1&&extra==0){return None;}
    let(width,height)=(w.checked_mul(1<<extra)?,h.checked_mul(1<<extra)?);
    let full=mip_sizes(width,height,format).ok()?;
    if u64::from(width)*u64::from(height)*faces as u64*4>64*1024*1024{return None;}
    let high_sizes=full.get(..extra)?.iter().map(|size|size*faces).collect();
    let base_sizes=base[..base_count].iter().map(|size|size*faces).collect();
    Some(ExactLayout{format,base_width:w,base_height:h,width,height,faces,base_sizes,high_sizes})
}

#[derive(Default)]
pub(super) struct SpatialEvidence{
    pub compared:usize,pub above_threshold:usize,pub low_variance:usize,pub insufficient_samples:usize,
    pub max_error_ratio:Option<f64>,
}

// Artist-authored mipmaps, loss of chroma precision and low-variance levels
// can disagree with a simple box filter. Keep those observations visible;
// they are no longer the sole evidence of a layout when the cache and exact
// metadata independently specify it.
fn observe_pair(evidence:&mut SpatialEvidence,large:&[u8],small:&[u8],w:u32,h:u32,format:BlockFormat,faces:usize){
    let(big,low)=(large.len()/faces,small.len()/faces);
    for face in 0..faces{
        let Some((error,variance))=mip_measure(&large[face*big..(face+1)*big],&small[face*low..(face+1)*low],w,h,format,64)else{
            evidence.insufficient_samples+=1;continue;
        };
        evidence.compared+=1;
        if variance<4.0{
            evidence.low_variance+=1;
            evidence.above_threshold+=usize::from(error>4.0);
        }else{
            let ratio=error/variance;
            evidence.max_error_ratio=Some(evidence.max_error_ratio.map_or(ratio,|other|other.max(ratio)));
            evidence.above_threshold+=usize::from(ratio>0.22);
        }
    }
}

pub(super) struct ExactPreview{
    pub candidate:Candidate,pub base_evidence:SpatialEvidence,pub high_evidence:SpatialEvidence,
}

// Inputs are already normalized using the original block headers. Exact
// sizes are checked again before selecting the top level and rendering it.
pub(super) fn preview_exact(data:&[u8],higher:Option<&[u8]>,layout:&ExactLayout)->Result<Option<ExactPreview>>{
    if layout.base_sizes.iter().sum::<usize>()!=data.len(){return Ok(None);}
    let base=levels(data,&layout.base_sizes,true)?;
    let mut base_evidence=SpatialEvidence::default();
    let(mut w,mut h)=(layout.base_width,layout.base_height);
    for pair in base.windows(2){
        observe_pair(&mut base_evidence,pair[0],pair[1],w,h,layout.format,layout.faces);
        w=(w/2).max(1);h=(h/2).max(1);
    }
    let(mut width,mut height,mut mip_count,mut top)=(layout.base_width,layout.base_height,base.len(),base[0]);
    let mut high_evidence=SpatialEvidence::default();
    if let Some(higher)=higher{
        if layout.high_sizes.is_empty()||layout.high_sizes.iter().sum::<usize>()!=higher.len(){return Ok(None);}
        let high=levels(higher,&layout.high_sizes,true)?;
        let(mut w,mut h)=(layout.width,layout.height);
        for pair in high.windows(2){
            observe_pair(&mut high_evidence,pair[0],pair[1],w,h,layout.format,layout.faces);
            w=(w/2).max(1);h=(h/2).max(1);
        }
        observe_pair(&mut high_evidence,high[high.len()-1],base[0],w,h,layout.format,layout.faces);
        (width,height,mip_count,top)=(layout.width,layout.height,base.len()+high.len(),high[0]);
    }
    let mut candidate=Candidate{format:layout.format,width,height,smallest_first:true,mip_count,
        normal_like:layout.faces==1&&normal_like_blocks(top,layout.format),
        mip_error:base_evidence.max_error_ratio.unwrap_or(0.0),png:Vec::new(),channels:None,diagnostics:None};
    if layout.faces==6{candidate.png=cube_atlas(top,width,height,layout.format)?;}
    else{render(&mut candidate,top);}
    Ok(Some(ExactPreview{candidate,base_evidence,high_evidence}))
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn exact_statistics_resolve_flat_bc1_and_linear_normals(){
        let block=[0u8;8];
        let black=[[0.0,0.0,0.0,1.0],[0.0;4],[0.0,0.0,0.0,1.0],[0.0,0.0,0.0,1.0]];
        let dims=[(BlockFormat::Bc1,4,4),(BlockFormat::ReorderedBc1,4,4)];
        let (candidate,ambiguous)=preview_metadata_statistics(&block,&dims,&black,false).unwrap().unwrap();
        assert_eq!(candidate.mip_count,1);
        assert!(!ambiguous);
        assert!(preview_metadata_statistics(&block,&dims,&[[0.0;4];4],false).unwrap().is_none());
        let mut block=[0u8;8];
        block[..2].copy_from_slice(&0x8410u16.to_le_bytes());
        let color=[132.0/255.0,130.0/255.0,132.0/255.0,1.0];
        let expected=[color,[0.0;4],color,color];
        let data=block.repeat(7);
        let dims=[(BlockFormat::Bc1,8,8)];
        let (_,ambiguous)=preview_metadata_statistics(&data,&dims,&expected,true).unwrap().unwrap();
        assert!(ambiguous);
        assert!(preview_metadata_statistics(&data,&dims,&expected,false).unwrap().is_none());
    }

    #[test]
    fn cubemap_mip_major_faces_and_volume_slices(){
        let mut raw=Vec::new();
        for n in [1u32,2,4,8,16]{
            let blocks=n.div_ceil(4);
            for _face in 0..6{
                for _y in 0..blocks{
                    for x in 0..blocks{
                        let color=if x<blocks.div_ceil(2){0xf800u16}else{0x07e0u16};
                        let mut block=[0u8;8];
                        block[..2].copy_from_slice(&color.to_le_bytes());
                        raw.extend(block);
                    }
                }
            }
        }
        let mut packed=Vec::new();
        for lane in 0..2{
            for block in raw.chunks_exact(8){packed.extend(&block[lane*4..lane*4+4]);}
        }
        let(image,score,_)=preview_cube(&packed,16,16,5,BlockFormat::ReorderedBc1).unwrap().unwrap();
        assert_eq!(score,0.0);
        assert_eq!(u32::from_be_bytes(image[16..20].try_into().unwrap()),48);
        assert_eq!(u32::from_be_bytes(image[20..24].try_into().unwrap()),32);
        assert!(preview_cube(&packed[..packed.len()-8],16,16,5,BlockFormat::ReorderedBc1).unwrap().is_none());
        let data=[20,40,60,255].repeat(8);
        let mut reference=data.clone();reference[3]=0;
        let(image,columns)=preview_volume(&data,&reference,2,2,2).unwrap().unwrap();
        assert_eq!(columns,2);
        assert_eq!(u32::from_be_bytes(image[16..20].try_into().unwrap()),4);
        reference[0]=21;
        assert!(preview_volume(&data,&reference,2,2,2).unwrap().is_none());
    }

    #[test]
    fn original_chunk_layout_preserves_stored_blocks_and_resets_compressed_lanes(){
        let format=BlockFormat::ReorderedBc1;
        let raw:Vec<u8>=(0..64).map(|i|(i*7) as u8).collect();
        let pack=|data:&[u8]|{
            let mut out=Vec::new();
            for lane in 0..2{
                for block in data.chunks_exact(8){out.extend(&block[lane*4..lane*4+4]);}
            }
            out
        };
        let mut data=[pack(&raw[..32]),raw[32..48].to_vec(),pack(&raw[48..])].concat();
        apply_chunk_layout(&mut data,format,&[[20,32],[16,16],[9,16]]).unwrap();
        assert_eq!(data,raw);
        let mut direct=raw.clone();
        apply_chunk_layout(&mut direct,format,&[]).unwrap();
        assert_eq!(direct,raw);
        let mut bgra=raw.clone();
        apply_chunk_layout(&mut bgra,BlockFormat::Bgra8,&[[20,32],[16,16],[9,16]]).unwrap();
        assert_eq!(bgra,raw);
        assert!(apply_chunk_layout(&mut direct,format,&[[20,32],[16,16]]).is_err());
    }

    #[test]
    fn exact_layout_keeps_streamed_mips_even_when_box_filter_differs(){
        let format=BlockFormat::Bgra8;
        let layout=exact_layout(format,8,8,4,2,1).unwrap();
        let base:Vec<u8>=[1usize,2,4,8].into_iter().flat_map(|n|[0,0,255,255].repeat(n*n)).collect();
        let high:Vec<u8>=[16usize,32].into_iter().flat_map(|n|[255,0,0,255].repeat(n*n)).collect();
        assert_eq!(layout.base_sizes.iter().sum::<usize>(),base.len());
        assert_eq!(layout.high_sizes.iter().sum::<usize>(),high.len());
        let preview=preview_exact(&base,Some(&high),&layout).unwrap().unwrap();
        assert_eq!((preview.candidate.width,preview.candidate.height,preview.candidate.mip_count),(32,32,6));
        assert_eq!(preview.high_evidence.above_threshold,1);
        assert_eq!(preview.candidate.channels.unwrap().min,[0,0,255,255]);
        let base_only=preview_exact(&base,None,&layout).unwrap().unwrap();
        assert_eq!((base_only.candidate.width,base_only.candidate.height,base_only.candidate.mip_count),(8,8,4));
        assert!(preview_exact(&base,Some(&high[..high.len()-4]),&layout).unwrap().is_none());
        assert!(exact_layout(format,8,8,3,2,1).is_none());
        assert!(exact_layout(format,8,16,5,0,6).is_none());
    }

    #[test]
    fn exact_cube_uses_all_faces_at_each_streamed_mip(){
        let format=BlockFormat::ReorderedBc1;
        let layout=exact_layout(format,16,16,5,1,6).unwrap();
        let level=|n:u32|{
            let mut data=Vec::new();
            for face in 0..6u16{
                let color=0xf800|face;
                let mut block=[0;8];block[..2].copy_from_slice(&color.to_le_bytes());
                data.extend(block.repeat((n.div_ceil(4)*n.div_ceil(4)) as usize));
            }
            data
        };
        let base:Vec<u8>=[1,2,4,8,16].into_iter().flat_map(level).collect();
        let high=level(32);
        let preview=preview_exact(&base,Some(&high),&layout).unwrap().unwrap();
        assert_eq!(preview.candidate.mip_count,6);
        assert_eq!(u32::from_be_bytes(preview.candidate.png[16..20].try_into().unwrap()),96);
        assert_eq!(u32::from_be_bytes(preview.candidate.png[20..24].try_into().unwrap()),64);
    }

    #[test]
    fn ycocg_inverse_and_linear_statistics(){
        assert_eq!(ycocg_pixel([128,128,255,64],false),[64,64,64,255]);
        assert_eq!(ycocg_pixel([192,128,255,64],false),[80,64,48,255]);
        assert_eq!(ycocg_pixel([192,128,0,64],false),[128,64,0,255]);
        let displayed=ycocg_pixel([128,128,255,64],true);
        assert!(displayed[0]>128&&displayed[0]==displayed[1]&&displayed[1]==displayed[2]);
    }

    #[test]
    fn cube_raw_tail_requires_exact_repeated_faces(){
        let format=BlockFormat::ReorderedBc1;
        let size=2048usize;
        let mut raw=vec![0;16464-size*6];
        let face:Vec<_>=(0..size).map(|i|(i.wrapping_mul(13)^(i/8)) as u8).collect();
        for _ in 0..6{raw.extend(&face);}
        let mut packed=Vec::new();
        for group in raw[..16384].chunks_exact(16384){
            for lane in 0..2{
                for block in group.chunks_exact(8){packed.extend(&block[lane*4..lane*4+4]);}
            }
        }
        packed.extend(&raw[16384..]);
        let(decoded,raw_tail)=cube_base(&packed,size,format).unwrap();
        assert!(raw_tail);
        assert_eq!(decoded,raw);
        packed[16384]^=1;
        assert!(!cube_base(&packed,size,format).unwrap().1);
    }

    #[test]
    fn low_variance_cube_face_requires_absolute_agreement(){
        let format=BlockFormat::Bgra8;
        let level=|n:u32|{
            let mut mip=Vec::new();
            mip.extend([0,0,0,255].repeat((n*n) as usize));
            for _face in 1..6{
                for _y in 0..n{
                    for x in 0..n{
                        mip.extend(if x<n/2{[0,0,255,255]}else{[0,255,0,255]});
                    }
                }
            }
            mip
        };
        let large=level(32);
        let small=level(16);
        assert_eq!(cube_score(&large,&small,32,32,format),Some(0.0));
        let mut invalid=large;
        invalid[..32*32*4].fill(255);
        assert!(cube_score(&invalid,&small,32,32,format).is_none());
    }

    #[test]
    fn tiny_raw_dxt5_requires_adjacent_mip_and_statistics(){
        let mut block=[0u8;16];block[0]=255;
        block[8..10].copy_from_slice(&0xf800u16.to_le_bytes());
        block[10..12].copy_from_slice(&0x07e0u16.to_le_bytes());
        let(mut red,mut green,mut mixed)=(block,block,block);
        red[12..].fill(0);green[12..].fill(0x55);mixed[12..].fill(0x50);
        let data=[red,red,mixed,red,green,red,green].concat();
        let stats=[[0.5,0.5,0.0,1.0],[0.5,0.5,0.0,0.0],[0.0,0.0,0.0,1.0],[1.0,1.0,0.0,1.0]];
        let dims=[(BlockFormat::Dxt5,8,8)];
        let candidate=preview_small_texture(&data,&dims,&stats).unwrap().unwrap();
        assert!(candidate.smallest_first&&candidate.mip_error==0.0);
        assert!(preview_small_texture(&data,&dims,&[[0.0;4];4]).unwrap().is_none());
    }

    #[test]
    fn streamed_cube_resets_block_grouping_per_face(){
        let format=BlockFormat::ReorderedBc1;
        let level=|n:u32,face:u16|{
            let blocks=n.div_ceil(4);
            let mut mip=Vec::new();
            for _y in 0..blocks{
                for x in 0..blocks{
                    let color=if x<blocks.div_ceil(2){0xf800|face}else{0x07e0|face};
                    mip.extend(color.to_le_bytes());
                    mip.extend(color.to_le_bytes());
                    mip.extend([0;4]);
                }
            }
            mip
        };
        let pack=|data:&[u8]|{
            let mut packed=Vec::new();
            for group in data.chunks(16_384){
                for lane in 0..2{
                    for block in group.chunks_exact(8){packed.extend(&block[lane*4..lane*4+4]);}
                }
            }
            packed
        };
        let mut raw=Vec::new();
        for n in [1,2,4,8,16,32,64]{
            for face in 0..6{raw.extend(level(n,face));}
        }
        let base=pack(&raw);
        assert!(preview_cube(&base,64,64,7,format).unwrap().is_some());
        let mut high=Vec::new();
        for n in [128,256]{
            for face in 0..6{high.extend(pack(&level(n,face)));}
        }
        let mut invalid=high.clone();
        invalid[..8192].fill(0);
        assert!(extend_cube_mips(&base,&mut invalid,64,64,2,format).unwrap().is_none());
        let(image,score)=extend_cube_mips(&base,&mut high,64,64,2,format).unwrap().unwrap();
        assert_eq!(score,0.0);
        assert_eq!(u32::from_be_bytes(image[16..20].try_into().unwrap()),768);
        assert_eq!(u32::from_be_bytes(image[20..24].try_into().unwrap()),512);
    }

    #[test]
    fn raw_bgra_cube_and_streamed_2d_levels(){
        let format=BlockFormat::Bgra8;
        let level=|n:u32,face:u8|{
            let mut mip=Vec::new();
            for _y in 0..n{
                for x in 0..n{
                    mip.extend(if x<n.div_ceil(2){[face,0,255,255]}else{[face,255,0,255]});
                }
            }
            mip
        };
        let(mut cube,mut base)=(Vec::new(),Vec::new());
        for n in [1,2,4,8,16]{
            base.extend(level(n,0));
            for face in 0..6{cube.extend(level(n,face));}
        }
        let(image,score,_)=preview_cube(&cube,16,16,5,format).unwrap().unwrap();
        assert_eq!(score,0.0);
        assert_eq!(u32::from_be_bytes(image[16..20].try_into().unwrap()),48);
        let mut candidate=preview_candidate(&base,&[(format,16,16)]).unwrap().unwrap();
        let mut high=[level(32,0),level(64,0)].concat();
        assert_eq!(extend_mips(&base,&mut high,&mut candidate,2).unwrap(),Some((0.0,"BGRA8")));
        assert_eq!((candidate.width,candidate.height,candidate.mip_count),(64,64,7));
        let raw=[128,128,128,128].repeat(16);
        let mean=[128.0/255.0;4];
        let stats=[mean,[0.0;4],mean,mean];
        assert!(preview_single_level(&raw,format,4,4,&stats).unwrap().is_some());
    }

    #[test]
    fn compressed_single_level_allows_quantized_rgb_extrema_but_not_bad_moments(){
        let mut block=[0u8;16];
        block[..8].fill(255);
        block[8..10].copy_from_slice(&0xf800u16.to_le_bytes());
        block[10..12].copy_from_slice(&0xf800u16.to_le_bytes());
        let mut stats=[[1.0,0.0,0.0,1.0],[0.0;4],[0.95,0.0,0.0,1.0],[1.0,0.0,0.0,1.0]];
        assert!(preview_single_level(&block,BlockFormat::ReorderedDxt3,4,4,&stats).unwrap().is_some());
        stats[0][0]=0.95;
        assert!(preview_single_level(&block,BlockFormat::ReorderedDxt3,4,4,&stats).unwrap().is_none());
    }

    #[test]
    fn dxt3_explicit_alpha_and_dds(){
        let mut block=[0u8;16];
        block[..8].copy_from_slice(&0xfedcba9876543210u64.to_le_bytes());
        block[8..10].copy_from_slice(&0xf800u16.to_le_bytes());
        block[10..12].copy_from_slice(&0xf800u16.to_le_bytes());
        let decoded=dxt3_block(&block);
        for (i,pixel) in decoded.iter().enumerate(){assert_eq!(*pixel,[255,0,0,(i*17) as u8]);}
        assert_eq!(&dds(4,4,&[&block],BlockFormat::ReorderedDxt3)[84..88],b"DXT3");
    }

    #[test]
    fn raw_bgra_chain_requires_exact_metadata_and_channels(){
        let format=BlockFormat::Bgra8;
        assert_eq!(mip_sizes(64,64,format).unwrap().iter().sum::<usize>(),21844);
        assert!(metadata_dimensions(format,64,64,7,21843).is_empty());
        assert!(metadata_dimensions(format,64,64,6,21844).is_empty());
        assert_eq!(metadata_dimensions(format,64,64,7,21844).len(),1);
        assert_eq!(color_rgba(&[40,50,60,255],1,1,format),[60,50,40,255]);
        let raw=[0,0,255,255].repeat(16);
        let stats=[[1.0,0.0,0.0,1.0],[0.0;4],[1.0,0.0,0.0,1.0],[1.0,0.0,0.0,1.0]];
        assert!(preview_single_level(&raw,format,4,4,&stats).unwrap().is_some());
        assert!(preview_single_level(&raw,format,4,4,&[[0.0;4];4]).unwrap().is_none());
        assert_eq!(metadata_dimensions(format,4,4,1,64).len(),1);
    }

    #[test]
    fn exact_mip_sizes_and_order(){
        let sizes=mip_sizes(512,512,BlockFormat::ReorderedDxt5).unwrap();
        assert_eq!(sizes.len(),10);
        assert_eq!(sizes.iter().sum::<usize>(),349552);
        let sizes=mip_sizes(8,8,BlockFormat::ReorderedDxt5).unwrap();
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
        let pixels=normal_rgb(&block,4,4,BlockFormat::Bc5);
        assert!(pixels.chunks_exact(3).all(|p|p==[128,128,255]));
        let image=png(4,4,&pixels,3);
        assert!(image.starts_with(b"\x89PNG\r\n\x1a\n"));
        let image=dds(4,4,&[&block],BlockFormat::Bc5);
        assert_eq!(&image[..4],b"DDS ");
        assert_eq!(&image[84..88],b"ATI2");
        assert_eq!(&image[128..],&block);
    }

    #[test]
    fn reordered_chunks_and_mip_boundaries(){
        // More than one chunk; the first contains multiple mip boundaries
        // and the last is shorter than 16 KiB.
        let sizes=mip_sizes(128,128,BlockFormat::ReorderedDxt5).unwrap();
        let count=sizes.iter().sum::<usize>()/16;
        let blocks:Vec<u8>=(0..count).flat_map(|i|{
            std::array::from_fn::<_,16,_>(|j|((i.wrapping_mul(67)+j*13)^(i>>8)) as u8)
        }).collect();
        let mut packed=Vec::new();
        for group in blocks.chunks(16_384){
            for lane in 0..4{
                for block in group.chunks_exact(16){packed.extend_from_slice(&block[lane*4..lane*4+4]);}
            }
        }
        assert_ne!(packed,blocks);
        reinterleave(&mut packed,BlockFormat::ReorderedDxt5).unwrap();
        assert_eq!(packed,blocks);
        let levels=levels(&packed,&sizes,true).unwrap();
        assert_eq!(levels[0],&blocks[blocks.len()-sizes[0]..]);
        let image=dds(128,128,&levels,BlockFormat::ReorderedDxt5);
        assert_eq!(&image[84..88],b"DXT5");
        assert_eq!(&image[128..128+sizes[0]],levels[0]);
        assert_eq!(image.len(),128+blocks.len());
        assert!(reinterleave(&mut [0u8;15],BlockFormat::ReorderedDxt5).is_err());
    }

    #[test]
    fn dxt5_normal_channel_mapping_and_palette(){
        let mut block=[0u8;16];
        block[0]=128;
        // Green endpoints 0 and 63, codes 0,1,2,3 in each row.
        block[10..12].copy_from_slice(&0x07e0u16.to_le_bytes());
        block[12..].fill(0xe4);
        assert_eq!(dxt5_green(&block[8..]),[0,255,85,170,0,255,85,170,0,255,85,170,0,255,85,170]);
        let pixels=normal_rgb(&block,4,4,BlockFormat::ReorderedDxt5);
        assert_eq!(&pixels[..12],&[128,0,128,128,255,128,128,85,248,128,170,248]);
    }
    #[test]
    fn rgba_preview_preserves_color_and_alpha(){
        let mut block=[0u8;16];
        block[0]=91;
        block[8..10].copy_from_slice(&0xf800u16.to_le_bytes());
        block[10..12].copy_from_slice(&0x001fu16.to_le_bytes());
        block[12..].fill(0xe4);
        let pixels=color_rgba(&block,4,4,BlockFormat::ReorderedDxt5);
        assert_eq!(&pixels[..16],&[255,0,0,91,0,0,255,91,170,0,85,91,85,0,170,91]);
        assert_eq!(png(4,4,&pixels,4)[25],6);
        let stats=channel_stats(&pixels);
        assert_eq!(stats.min,[0,0,0,91]);
        assert_eq!(stats.max,[255,0,255,91]);
        assert_eq!(stats.transparent_pixels,0);
    }

    fn synthetic_mip_chain(width:u32,height:u32)->Vec<u8>{
        let mut levels=Vec::new();
        let(mut w,mut h)=(width,height);
        loop{
            let mut mip=Vec::new();
            for y in 0..h.div_ceil(4){
                for x in 0..w.div_ceil(4){
                    let xf=(x*4+2).min(w-1) as f64/w as f64;
                    let yf=(y*4+2).min(h-1) as f64/h as f64;
                    let alpha=(128.0+70.0*(xf*6.28).sin()+25.0*(yf*6.28).cos()).round() as u8;
                    let green=(31.0+18.0*(yf*6.28).sin()+8.0*(xf*6.28).cos()).round() as u16;
                    let mut block=[0u8;16];
                    block[0]=alpha;
                    block[8..10].copy_from_slice(&(0xf81f|(green<<5)).to_le_bytes());
                    block[10..12].copy_from_slice(&(0xf81f|(green<<5)).to_le_bytes());
                    mip.extend(block);
                }
            }
            levels.push(mip);
            if w==1&&h==1{break;}
            w=(w/2).max(1);h=(h/2).max(1);
        }
        let blocks:Vec<u8>=levels.into_iter().rev().flatten().collect();
        let mut packed=Vec::new();
        for group in blocks.chunks(16_384){
            for lane in 0..4{
                for block in group.chunks_exact(16){packed.extend_from_slice(&block[lane*4..lane*4+4]);}
            }
        }
        packed
    }

    #[test]
    fn candidate_requires_spatial_mip_agreement(){
        let mut valid=synthetic_mip_chain(128,64);
        let dimensions=candidate_dimensions(valid.len());
        let candidate=preview_candidate(&mut valid,&dimensions).unwrap().unwrap();
        assert_eq!((candidate.width,candidate.height),(128,64));
        assert!(candidate.smallest_first&&candidate.normal_like);
        assert!(candidate.mip_error<0.22);
        let mut uniform=vec![0u8;valid.len()];
        assert!(preview_candidate(&mut uniform,&dimensions).unwrap().is_none());
        let mut random=vec![0u8;valid.len()];
        let mut state=1u32;
        for byte in &mut random{state=state.wrapping_mul(1664525).wrapping_add(1013904223);*byte=(state>>24) as u8;}
        assert!(preview_candidate(&mut random,&dimensions).unwrap().is_none());
    }

    #[test]
    fn reordered_bc1_and_multiple_additional_mips(){
        let format=BlockFormat::ReorderedBc1;
        let level=|w:u32|{
            let mut mip=Vec::new();
            for y in 0..w.div_ceil(4){
                for x in 0..w.div_ceil(4){
                    let r=(15.0+12.0*((x*4+2).min(w-1) as f64*6.0/w as f64).sin()).round() as u16;
                    let g=(31.0+24.0*((y*4+2).min(w-1) as f64*6.0/w as f64).cos()).round() as u16;
                    let color=(r<<11)|(g<<5)|12;
                    mip.extend(color.to_le_bytes());
                    mip.extend(color.saturating_sub(1).to_le_bytes());
                    mip.extend([0;4]);
                }
            }
            mip
        };
        let pack=|data:&[u8]|{
            let mut packed=Vec::new();
            for group in data.chunks(16_384){
                for lane in 0..2{
                    for block in group.chunks_exact(8){packed.extend_from_slice(&block[lane*4..lane*4+4]);}
                }
            }
            packed
        };
        let raw:Vec<u8>=(0..=6).flat_map(|i|level(1<<i)).collect();
        let base=pack(&raw);
        let mut candidate=preview_candidate(&base,&candidate_dimensions(base.len())).unwrap().unwrap();
        assert!(candidate.format==format&&candidate.smallest_first);
        assert_eq!((candidate.width,candidate.height),(64,64));
        let high=[level(128),level(256)].concat();
        let mut packed=pack(&high);
        let mut invalid=packed[..packed.len()-8].to_vec();
        assert!(extend_mips(&base,&mut invalid,&mut candidate,2).unwrap().is_none());
        assert_eq!(candidate.width,64);
        assert!(extend_mips(&base,&mut packed,&mut candidate,2).unwrap().is_some());
        assert_eq!((candidate.width,candidate.height,candidate.mip_count),(256,256,9));
        let mut candidate=preview_candidate(&raw,&[(BlockFormat::Bc1,64,64)]).unwrap().unwrap();
        let mut high=high;
        assert_eq!(extend_mips(&raw,&mut high,&mut candidate,2).unwrap().unwrap().1,"interleaved BC1");
        assert_eq!((candidate.width,candidate.height,candidate.mip_count),(256,256,9));
    }

    #[test]
    fn transparent_rgba_has_separate_diagnostic_channels(){
        let mut block=[0u8;16];
        block[8..10].copy_from_slice(&0xf800u16.to_le_bytes());
        let mut candidate=Candidate{format:BlockFormat::ReorderedDxt5,width:4,height:4,smallest_first:true,
            mip_count:1,mip_error:0.0,normal_like:false,png:Vec::new(),channels:None,diagnostics:None};
        render(&mut candidate,&block);
        assert_eq!(candidate.channels.as_ref().unwrap().transparent_pixels,16);
        assert_eq!(candidate.png[25],6);
        let(rgb,alpha)=candidate.diagnostics.unwrap();
        assert_eq!(rgb[25],2);
        assert_eq!(alpha[25],0);
    }

    #[test]
    fn bc1_three_color_and_four_color_modes(){
        let mut block=[0u8;8];
        block[..2].copy_from_slice(&0x001fu16.to_le_bytes());
        block[2..4].copy_from_slice(&0xf800u16.to_le_bytes());
        block[4..].fill(0xe4);
        let rgba=bc1_block(&block);
        assert_eq!(&rgba[..4],&[[0,0,255,255],[255,0,0,255],[127,0,127,255],[0,0,0,0]]);
        block[..2].copy_from_slice(&0xf800u16.to_le_bytes());
        block[2..4].copy_from_slice(&0x001fu16.to_le_bytes());
        assert_eq!(&bc1_block(&block)[..4],&[[255,0,0,255],[0,0,255,255],[170,0,85,255],[85,0,170,255]]);
        assert_eq!(mip_sizes(256,256,BlockFormat::Bc1).unwrap().iter().sum::<usize>(),43704);
        let mut packed=vec![1,2,3,4,9,10,11,12,5,6,7,8,13,14,15,16];
        reinterleave(&mut packed,BlockFormat::ReorderedBc1).unwrap();
        assert_eq!(packed,(1..=16).collect::<Vec<_>>());
    }

}

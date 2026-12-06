//! Shared fast lowering for exact, unprefixed 32-bit x86 encodings.
//! All other encodings are delegated to the reference translator.
const REGS: [&str; 8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];

#[repr(C)]
pub struct Section {
    rva: u64,
    size: u64,
    raw: u64,
}

#[repr(C)]
pub struct Lowered {
    size: u8,
    kind: u8,
    length: u16,
    text: [u8; 256],
}

impl Lowered {
    fn new(size: usize, kind: u8, text: &str) -> Self {
        let mut result = Self { size: size as u8, kind, length: text.len() as u16, text: [0; 256] };
        result.text[..text.len()].copy_from_slice(text.as_bytes());
        result
    }
}

fn reg(index: u8) -> String {
    format!("r.{}", REGS[index as usize])
}

// Decode only ModRM/SIB operands with a real GPR base. Absolute memory
// operands remain with Python so import-slot accounting cannot be bypassed.
fn operand(code: &[u8]) -> Option<(usize, String, bool)> {
    let modrm = *code.first()?;
    let mode = modrm >> 6;
    let rm = modrm & 7;
    if mode == 3 {
        return Some((1, reg(rm), false));
    }
    let mut size = 1;
    let (base, index, scale) = if rm == 4 {
        let sib = *code.get(size)?;
        size += 1;
        (sib & 7, (sib >> 3) & 7, 1 << (sib >> 6))
    } else {
        (rm, 4, 1)
    };
    if mode == 0 && base == 5 {
        return None;
    }
    let mut addr = reg(base);
    if index != 4 {
        let idx = reg(index);
        let idx = if scale == 1 { idx } else { format!("{idx}.wrapping_mul({scale})") };
        addr.push_str(&format!(".wrapping_add({idx})"));
    }
    let disp = match mode {
        0 => 0,
        1 => {
            let disp = *code.get(size)? as i8 as i32;
            size += 1;
            disp
        }
        2 => {
            let disp = i32::from_le_bytes(code.get(size..size + 4)?.try_into().ok()?);
            size += 4;
            disp
        }
        _ => return None,
    };
    if disp != 0 {
        addr.push_str(&format!(".wrapping_add({:#x}u32)", disp as u32));
    }
    Some((size, addr, true))
}

fn lower(code: &[u8]) -> Option<Lowered> {
    let op = *code.first()?;
    let (size, text) = match op {
        0x89 | 0x8b | 0x8d => {
            let modrm = *code.get(1)?;
            let register = reg((modrm >> 3) & 7);
            let (size, arg, memory) = operand(&code[1..])?;
            let text = match op {
                0x8d if memory && register == arg => String::new(),
                0x8d if memory => format!("{register} = {arg};"),
                0x8d => return None,
                0x89 if memory => format!("m.write32({arg}, {register});"),
                0x8b if memory => format!("{register} = m.read32({arg});"),
                _ if register == arg => String::new(),
                0x89 => format!("{arg} = {register};"),
                _ => format!("{register} = {arg};"),
            };
            (1 + size, text)
        }
        0xb8..=0xbf => {
            let value = u32::from_le_bytes(code.get(1..5)?.try_into().ok()?);
            (5, format!("{} = {value:#x};", reg(op - 0xb8)))
        }
        0x50..=0x57 => (1, format!("let pushed = {};\nr.esp = r.esp.wrapping_sub(4);\nm.write32(r.esp, pushed);", reg(op - 0x50))),
        0x58..=0x5f => (1, format!("let popped = m.read32(r.esp);\nr.esp = r.esp.wrapping_add(4);\n{} = popped;", reg(op - 0x58))),
        0x90 => (1, String::new()),
        0x99 => (1, "r.edx = if r.eax & 0x80000000 != 0 { u32::MAX } else { 0 };".into()),
        0xc9 => (1, "r.esp = r.ebp;\nr.ebp = m.read32(r.esp);\nr.esp += 4;".into()),
        0xfc => (1, "r.direction = false;".into()),
        0xfd => (1, "r.direction = true;".into()),
        0xc3 => return Some(Lowered::new(1, 2, "0")),
        0xc2 => return Some(Lowered::new(3, 2, &u16::from_le_bytes(code.get(1..3)?.try_into().ok()?).to_string())),
        0xcc => return Some(Lowered::new(1, 3, "")),
        _ => return None,
    };
    Some(Lowered::new(size, 1, &text))
}

#[no_mangle]
pub unsafe extern "C" fn lower_batch(
    image: *const u8, image_len: usize, base: u64,
    sections: *const Section, section_count: usize,
    addresses: *const u64, count: usize, output: *mut Lowered,
) {
    let image = std::slice::from_raw_parts(image, image_len);
    let sections = std::slice::from_raw_parts(sections, section_count);
    let addresses = std::slice::from_raw_parts(addresses, count);
    for (i, &address) in addresses.iter().enumerate() {
        let result = address.checked_sub(base).and_then(|rva| {
            let section = sections.iter().find(|s| rva >= s.rva && rva - s.rva < s.size)?;
            let delta = rva - section.rva;
            let offset = usize::try_from(section.raw.checked_add(delta)?).ok()?;
            let available = (section.size - delta).min(15) as usize;
            let bytes = image.get(offset..)?;
            lower(&bytes[..bytes.len().min(available)])
        }).unwrap_or_else(|| Lowered::new(0, 0, ""));
        output.add(i).write(result);
    }
}

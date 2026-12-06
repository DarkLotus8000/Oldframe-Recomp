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
    text: [u8; 768],
}

impl Lowered {
    fn new(size: usize, kind: u8, text: &str) -> Self {
        let mut result = Self { size: size as u8, kind, length: text.len() as u16, text: [0; 768] };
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

fn read32(arg: &str, memory: bool) -> String {
    if memory { format!("m.read32({arg})") } else { arg.into() }
}

fn write32(arg: &str, memory: bool, value: &str) -> String {
    if memory { format!("m.write32({arg}, {value});") } else { format!("{arg} = {value};") }
}

const ARITHMETIC: [&str; 8] = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];

fn binary(op: &str, dst: &str, memory: bool, rhs: &str) -> String {
    let lhs = read32(dst, memory);
    let mut text = match op {
        "and" | "or" | "xor" | "test" => {
            if op == "xor" && lhs == rhs {
                return format!("r.carry = false;\nr.zero = true;\nr.parity = true;\nr.sign = false;\nr.overflow = false;\n{}", write32(dst, memory, "0"));
            }
            let symbol = match op { "or" => "|", "xor" => "^", _ => "&" };
            let expr = if lhs == rhs { lhs } else { format!("{lhs} {symbol} {rhs}") };
            format!("let result = ({expr}) & 0xffffffffu32;\nr.carry = false;\nr.zero = result == 0;\nr.parity = (result as u8).count_ones() & 1 == 0;\nr.sign = (result & 0x80000000) != 0;\nr.overflow = false;")
        }
        _ => {
            let (lhs, rhs) = if op == "neg" { ("0".to_string(), lhs.as_str()) } else { (lhs.clone(), rhs) };
            let adding = matches!(op, "add" | "adc");
            let method = if adding { "overflowing_add" } else { "overflowing_sub" };
            let overflow = if adding { "!(lhs ^ rhs)" } else { "(lhs ^ rhs)" };
            let mut lines = format!("let lhs: u32 = {lhs};\nlet rhs: u32 = {rhs};\nlet (result, carry) = (lhs as u32).{method}(rhs as u32);\n");
            if matches!(op, "adc" | "sbb") {
                lines.push_str(&format!("let (result, carry_in) = result.{method}(u32::from(r.carry));\nr.carry = carry || carry_in;\n"));
            } else {
                lines.push_str("r.carry = carry;\n");
            }
            lines.push_str(&format!("let result = u32::from(result);\nr.zero = result == 0;\nr.parity = (result as u8).count_ones() & 1 == 0;\nr.sign = (result & 0x80000000) != 0;\nr.overflow = ({overflow} & (lhs ^ result) & 0x80000000) != 0;"));
            lines
        }
    };
    if !matches!(op, "cmp" | "test") {
        text.push('\n');
        text.push_str(&write32(dst, memory, "result"));
    }
    text
}

fn inc_dec(dst: &str, memory: bool, increment: bool) -> String {
    let lhs = read32(dst, memory);
    let method = if increment { "wrapping_add" } else { "wrapping_sub" };
    let overflow = if increment { "0x7fffffff" } else { "0x80000000" };
    format!("let result = {lhs}.{method}(1) & 0xffffffff;\nr.zero = result == 0;\nr.parity = (result as u8).count_ones() & 1 == 0;\nr.sign = (result & 0x80000000) != 0;\nr.overflow = ({lhs} & 0xffffffff) == {overflow};\n{}", write32(dst, memory, "result"))
}

fn push(value: &str) -> String {
    format!("let pushed = {value};\nr.esp = r.esp.wrapping_sub(4);\nm.write32(r.esp, pushed);")
}

fn pop(dst: &str, memory: bool) -> String {
    format!("let popped = m.read32(r.esp);\nr.esp = r.esp.wrapping_add(4);\n{}", write32(dst, memory, "popped"))
}

fn immediate(code: &[u8], short: bool) -> Option<(usize, String)> {
    let value = if short {
        *code.first()? as i8 as i32 as u32
    } else {
        u32::from_le_bytes(code.get(..4)?.try_into().ok()?)
    };
    Some((if short { 1 } else { 4 }, format!("{value:#x}")))
}

const CONDITIONS: [&str; 16] = [
    "", "", "jb", "jae", "je", "jne", "jbe", "ja",
    "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg",
];

fn relative(code: &[u8], pc: u64, prefix: usize, short: bool, op: &str) -> Option<Lowered> {
    if op.is_empty() {
        return None;
    }
    let size = prefix + if short { 1 } else { 4 };
    let displacement = if short {
        *code.get(prefix)? as i8 as i64
    } else {
        i32::from_le_bytes(code.get(prefix..size)?.try_into().ok()?) as i64
    };
    let target = u32::try_from(i64::try_from(pc).ok()?.checked_add(size as i64)?.checked_add(displacement)?).ok()?;
    Some(Lowered::new(size, 4, &format!("{op} {target}")))
}

fn lower(code: &[u8], pc: u64) -> Option<Lowered> {
    let op = *code.first()?;
    let (size, text) = match op {
        0xe8 => return relative(code, pc, 1, false, "call"),
        0xe9 => return relative(code, pc, 1, false, "jmp"),
        0xeb => return relative(code, pc, 1, true, "jmp"),
        0x70..=0x7f => return relative(code, pc, 1, true, CONDITIONS[(op & 15) as usize]),
        0x0f => {
            let second = *code.get(1)?;
            if !(0x80..=0x8f).contains(&second) {
                return None;
            }
            return relative(code, pc, 2, false, CONDITIONS[(second & 15) as usize]);
        }
        0x01 | 0x03 | 0x09 | 0x0b | 0x11 | 0x13 | 0x19 | 0x1b |
        0x21 | 0x23 | 0x29 | 0x2b | 0x31 | 0x33 | 0x39 | 0x3b | 0x85 => {
            let register = reg((*code.get(1)? >> 3) & 7);
            let (size, arg, memory) = operand(&code[1..])?;
            let name = if op == 0x85 { "test" } else { ARITHMETIC[(op >> 3) as usize] };
            let text = if op & 2 != 0 {
                binary(name, &register, false, &read32(&arg, memory))
            } else {
                binary(name, &arg, memory, &register)
            };
            (1 + size, text)
        }
        0x05 | 0x0d | 0x15 | 0x1d | 0x25 | 0x2d | 0x35 | 0x3d | 0xa9 => {
            let (_, rhs) = immediate(&code[1..], false)?;
            let name = if op == 0xa9 { "test" } else { ARITHMETIC[(op >> 3) as usize] };
            (5, binary(name, "r.eax", false, &rhs))
        }
        0x81 | 0x83 | 0xc7 | 0xf7 | 0xff | 0x8f => {
            let group = (*code.get(1)? >> 3) & 7;
            let (size, arg, memory) = operand(&code[1..])?;
            let offset = 1 + size;
            match (op, group) {
                (0x81 | 0x83, _) | (0xf7 | 0xc7, 0) => {
                    let (width, rhs) = immediate(&code[offset..], op == 0x83)?;
                    let text = if op == 0xc7 {
                        write32(&arg, memory, &rhs)
                    } else {
                        binary(if op == 0xf7 { "test" } else { ARITHMETIC[group as usize] }, &arg, memory, &rhs)
                    };
                    (offset + width, text)
                }
                (0xf7, 2) => (offset, write32(&arg, memory, &format!("!{}", read32(&arg, memory)))),
                (0xf7, 3) => (offset, binary("neg", &arg, memory, "")),
                (0xff, 0 | 1) => (offset, inc_dec(&arg, memory, group == 0)),
                (0xff, 6) => (offset, push(&read32(&arg, memory))),
                (0x8f, 0) => (offset, pop(&arg, memory)),
                _ => return None,
            }
        }
        0x40..=0x4f => (1, inc_dec(&reg(op & 7), false, op < 0x48)),
        0x68 | 0x6a => {
            let (width, rhs) = immediate(&code[1..], op == 0x6a)?;
            (1 + width, push(&rhs))
        }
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
        0x50..=0x57 => (1, push(&reg(op - 0x50))),
        0x58..=0x5f => (1, pop(&reg(op - 0x58), false)),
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
    if text.len() > 768 {
        return None;
    }
    Some(Lowered::new(size, 1, &text))
}

fn for_each_lowered(image: &[u8], base: u64, sections: &[Section], addresses: &[u64],
                    mut emit: impl FnMut(usize, Option<Lowered>)) {
    for (i, &address) in addresses.iter().enumerate() {
        let result = address.checked_sub(base).and_then(|rva| {
            let section = sections.iter().find(|s| rva >= s.rva && rva - s.rva < s.size)?;
            let delta = rva - section.rva;
            let offset = usize::try_from(section.raw.checked_add(delta)?).ok()?;
            let available = (section.size - delta).min(15) as usize;
            let bytes = image.get(offset..)?;
            lower(&bytes[..bytes.len().min(available)], address)
        });
        emit(i, result);
    }
}

#[no_mangle]
pub unsafe extern "C" fn lower_batch(
    image: *const u8, image_len: usize, base: u64,
    sections: *const Section, section_count: usize,
    addresses: *const u64, count: usize, output: *mut Lowered,
) {
    for_each_lowered(std::slice::from_raw_parts(image, image_len), base,
                     std::slice::from_raw_parts(sections, section_count),
                     std::slice::from_raw_parts(addresses, count), |i, result| {
        output.add(i).write(result.unwrap_or_else(|| Lowered::new(0, 0, "")));
    });
}

#[no_mangle]
pub unsafe extern "C" fn classify_batch(
    image: *const u8, image_len: usize, base: u64,
    sections: *const Section, section_count: usize,
    addresses: *const u64, count: usize, output: *mut u8,
) {
    for_each_lowered(std::slice::from_raw_parts(image, image_len), base,
                     std::slice::from_raw_parts(sections, section_count),
                     std::slice::from_raw_parts(addresses, count), |i, result| {
        output.add(i).write(result.map_or(0, |row| row.kind));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(code: &[u8]) -> String {
        let row = lower(code, 0x401000).unwrap();
        String::from_utf8(row.text[..row.length as usize].to_vec()).unwrap()
    }

    #[test]
    fn arithmetic_preserves_reference_flag_output() {
        assert!(text(&[0x83, 0xc0, 0xff]).contains("let rhs: u32 = 0xffffffff;"));
        assert!(text(&[0x83, 0xf8, 0xff]).ends_with("r.overflow = ((lhs ^ rhs) & (lhs ^ result) & 0x80000000) != 0;"));
        assert!(text(&[0x31, 0xc0]).ends_with("r.eax = 0;"));
        assert!(text(&[0x11, 0xd8]).contains("carry || carry_in"));
    }

    #[test]
    fn stack_aliasing_and_memory_addressing() {
        assert_eq!(text(&[0x5c]), "let popped = m.read32(r.esp);\nr.esp = r.esp.wrapping_add(4);\nr.esp = popped;");
        assert!(text(&[0x8f, 0x44, 0x24, 0xfc]).ends_with("m.write32(r.esp.wrapping_add(0xfffffffcu32), popped);"));
        assert_eq!(text(&[0x8d, 0x00]), "");
    }

    #[test]
    fn relative_control_flow() {
        assert_eq!(text(&[0xeb, 0xfe]), "jmp 4198400");
        assert_eq!(text(&[0x75, 0x02]), "jne 4198404");
        assert_eq!(text(&[0xe8, 0x00, 0x00, 0x00, 0x00]), "call 4198405");
        assert_eq!(text(&[0x0f, 0x84, 0x00, 0x00, 0x00, 0x00]), "je 4198406");
    }

    #[test]
    fn fallback_preserves_unsupported_encodings() {
        for code in [&[0x81, 0xc0, 0x00][..], &[0x70, 0][..], &[0x66, 0x89, 0xd8][..],
                     &[0xff, 0xd0][..], &[0x8b, 0x05, 0, 0, 0, 0][..]] {
            assert!(lower(code, 0x401000).is_none());
        }
    }
}

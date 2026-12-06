//! Shared fast lowering for exact x86 integer encodings.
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

const BYTE_REGS: [&str; 8] = ["r.al", "r.cl", "r.dl", "r.bl", "r.ah", "r.ch", "r.dh", "r.bh"];

fn narrow_register(index: u8, bits: u32) -> String {
    if bits == 8 { BYTE_REGS[index as usize].into() } else { reg(index) }
}

fn narrow_operand(code: &[u8], bits: u32) -> Option<(usize, String, bool)> {
    let (size, arg, memory) = operand(code)?;
    let arg = if memory { arg } else { narrow_register(code[0] & 7, bits) };
    Some((size, arg, memory))
}

fn read(arg: &str, memory: bool, bits: u32) -> String {
    if memory {
        return format!("m.read{bits}({arg})");
    }
    match bits {
        8 => {
            let index = BYTE_REGS.iter().position(|&name| name == arg).unwrap();
            let full = reg((index & 3) as u8);
            if index < 4 { format!("u32::from({full} as u8)") }
            else { format!("u32::from(({full} >> 8) as u8)") }
        }
        16 => format!("u32::from({arg} as u16)"),
        _ => arg.into(),
    }
}

fn write(arg: &str, memory: bool, bits: u32, value: &str) -> String {
    if memory {
        return format!("m.write{bits}({arg}, {value});");
    }
    match bits {
        8 => {
            let index = BYTE_REGS.iter().position(|&name| name == arg).unwrap();
            let full = reg((index & 3) as u8);
            if index >= 4 {
                format!("{full} = ({full} & !0xff00) | ((({value}) & 0xff) << 8);")
            } else if value == "0" {
                format!("{full} &= !0xff;")
            } else {
                format!("{full} = ({full} & !0xff) | (({value}) & 0xff);")
            }
        }
        16 => format!("{arg} = ({arg} & !0xffff) | (({value}) & 0xffff);"),
        _ => format!("{arg} = {value};"),
    }
}

fn read32(arg: &str, memory: bool) -> String {
    read(arg, memory, 32)
}

fn write32(arg: &str, memory: bool, value: &str) -> String {
    write(arg, memory, 32, value)
}

const ARITHMETIC: [&str; 8] = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];

fn binary(op: &str, dst: &str, memory: bool, rhs: &str) -> String {
    binary_width(op, dst, memory, rhs, 32)
}

fn binary_width(op: &str, dst: &str, memory: bool, rhs: &str, bits: u32) -> String {
    let lhs = read(dst, memory, bits);
    let mask = (1u64 << bits) - 1;
    let sign = 1u32 << (bits - 1);
    let mut text = match op {
        "and" | "or" | "xor" | "test" => {
            if op == "xor" && lhs == rhs {
                return format!("r.carry = false;\nr.zero = true;\nr.parity = true;\nr.sign = false;\nr.overflow = false;\n{}", write(dst, memory, bits, "0"));
            }
            let symbol = match op { "or" => "|", "xor" => "^", _ => "&" };
            let expr = if lhs == rhs { lhs } else { format!("{lhs} {symbol} {rhs}") };
            format!("let result = ({expr}) & {mask:#x}u32;\nr.carry = false;\nr.zero = result == 0;\nr.parity = (result as u8).count_ones() & 1 == 0;\nr.sign = (result & {sign:#x}) != 0;\nr.overflow = false;")
        }
        _ => {
            let (lhs, rhs) = if op == "neg" { ("0".to_string(), lhs.as_str()) } else { (lhs.clone(), rhs) };
            let adding = matches!(op, "add" | "adc");
            let method = if adding { "overflowing_add" } else { "overflowing_sub" };
            let overflow = if adding { "!(lhs ^ rhs)" } else { "(lhs ^ rhs)" };
            let mut lines = format!("let lhs: u32 = {lhs};\nlet rhs: u32 = {rhs};\nlet (result, carry) = (lhs as u{bits}).{method}(rhs as u{bits});\n");
            if matches!(op, "adc" | "sbb") {
                lines.push_str(&format!("let (result, carry_in) = result.{method}(u{bits}::from(r.carry));\nr.carry = carry || carry_in;\n"));
            } else {
                lines.push_str("r.carry = carry;\n");
            }
            lines.push_str(&format!("let result = u32::from(result);\nr.zero = result == 0;\nr.parity = (result as u8).count_ones() & 1 == 0;\nr.sign = (result & {sign:#x}) != 0;\nr.overflow = ({overflow} & (lhs ^ result) & {sign:#x}) != 0;"));
            lines
        }
    };
    if !matches!(op, "cmp" | "test") {
        text.push('\n');
        text.push_str(&write(dst, memory, bits, "result"));
    }
    text
}

fn inc_dec(dst: &str, memory: bool, increment: bool) -> String {
    inc_dec_width(dst, memory, increment, 32)
}

fn inc_dec_width(dst: &str, memory: bool, increment: bool, bits: u32) -> String {
    let lhs = read(dst, memory, bits);
    let method = if increment { "wrapping_add" } else { "wrapping_sub" };
    let mask = (1u64 << bits) - 1;
    let sign = 1u32 << (bits - 1);
    let overflow = if increment { sign - 1 } else { sign };
    format!("let result = {lhs}.{method}(1) & {mask:#x};\nr.zero = result == 0;\nr.parity = (result as u8).count_ones() & 1 == 0;\nr.sign = (result & {sign:#x}) != 0;\nr.overflow = ({lhs} & {mask:#x}) == {overflow:#x};\n{}", write(dst, memory, bits, "result"))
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

fn narrow_immediate(code: &[u8], bits: u32, short: bool) -> Option<(usize, String)> {
    // Word immediates with the high bit set stay on the reference path
    // until their Capstone formatting convention has been verified.
    let (size, value) = match (bits, short) {
        (8, _) => (1, u32::from(*code.first()?)),
        (16, true) => (1, u32::from(*code.first()?)),
        (16, false) => (2, u32::from(u16::from_le_bytes(code.get(..2)?.try_into().ok()?))),
        _ => return None,
    };
    if bits == 16 && value >= (if short { 0x80 } else { 0x8000 }) {
        return None;
    }
    Some((size, format!("{value:#x}")))
}

fn lower_narrow(code: &[u8], word: bool) -> Option<(usize, String)> {
    let op = *code.first()?;
    let bits = if word { 16 } else { 8 };
    // Only the specific operand-size override encodings admitted below.
    let (size, text) = match op {
        0x00..=0x3b if op & 7 <= 3 && (op & 1 != 0) == word => {
            let register = narrow_register((*code.get(1)? >> 3) & 7, bits);
            let (size, arg, memory) = narrow_operand(&code[1..], bits)?;
            let name = ARITHMETIC[(op >> 3) as usize];
            let text = if op & 2 != 0 {
                binary_width(name, &register, false, &read(&arg, memory, bits), bits)
            } else {
                binary_width(name, &arg, memory, &read(&register, false, bits), bits)
            };
            (1 + size, text)
        }
        0x04..=0x3d if op & 7 == (if word { 5 } else { 4 }) => {
            let (size, rhs) = narrow_immediate(&code[1..], bits, false)?;
            (1 + size, binary_width(ARITHMETIC[(op >> 3) as usize],
                                     &narrow_register(0, bits), false, &rhs, bits))
        }
        0x84 | 0x85 if (op & 1 != 0) == word => {
            let register = narrow_register((*code.get(1)? >> 3) & 7, bits);
            let (size, arg, memory) = narrow_operand(&code[1..], bits)?;
            (1 + size, binary_width("test", &arg, memory, &read(&register, false, bits), bits))
        }
        0xa8 | 0xa9 if (op & 1 != 0) == word => {
            let (size, rhs) = narrow_immediate(&code[1..], bits, false)?;
            (1 + size, binary_width("test", &narrow_register(0, bits), false, &rhs, bits))
        }
        0x88..=0x8b if (op & 1 != 0) == word => {
            let register = narrow_register((*code.get(1)? >> 3) & 7, bits);
            let (size, arg, memory) = narrow_operand(&code[1..], bits)?;
            let text = if !memory && arg == register {
                String::new()
            } else if op & 2 != 0 {
                write(&register, false, bits, &read(&arg, memory, bits))
            } else {
                write(&arg, memory, bits, &read(&register, false, bits))
            };
            (1 + size, text)
        }
        0xb0..=0xbf if (op >= 0xb8) == word => {
            let (size, rhs) = narrow_immediate(&code[1..], bits, false)?;
            (1 + size, write(&narrow_register(op & 7, bits), false, bits, &rhs))
        }
        0x80 | 0x81 | 0x83 | 0xc6 | 0xc7 | 0xf6 | 0xf7 | 0xfe | 0xff
            if (op & 1 != 0) == word => {
            let group = (*code.get(1)? >> 3) & 7;
            let (size, arg, memory) = narrow_operand(&code[1..], bits)?;
            let offset = 1 + size;
            match (op, group) {
                (0x80 | 0x81 | 0x83, _) | (0xc6 | 0xc7 | 0xf6 | 0xf7, 0) => {
                    let (size, rhs) = narrow_immediate(&code[offset..], bits, op == 0x83)?;
                    let text = if matches!(op, 0xc6 | 0xc7) {
                        write(&arg, memory, bits, &rhs)
                    } else {
                        let name = if matches!(op, 0xf6 | 0xf7) { "test" } else { ARITHMETIC[group as usize] };
                        binary_width(name, &arg, memory, &rhs, bits)
                    };
                    (offset + size, text)
                }
                (0xf6 | 0xf7, 2) => (offset, write(&arg, memory, bits, &format!("!{}", read(&arg, memory, bits)))),
                (0xf6 | 0xf7, 3) => (offset, binary_width("neg", &arg, memory, "", bits)),
                (0xfe | 0xff, 0 | 1) => (offset, inc_dec_width(&arg, memory, group == 0, bits)),
                _ => return None,
            }
        }
        0x40..=0x4f if word => (1, inc_dec_width(&reg(op & 7), false, op < 0x48, bits)),
        _ => return None,
    };
    Some((size, text))
}

fn shift_flags(op: &str, lhs: &str, count: Option<u32>) -> String {
    let overflow = match op {
        "sar" => "false".into(),
        "shr" => format!("({lhs} & 0x80000000) != 0"),
        _ => format!("(({lhs} ^ result) & 0x80000000) != 0"),
    };
    let mut flags = "r.zero = result == 0;\nr.parity = (result as u8).count_ones() & 1 == 0;\nr.sign = (result & 0x80000000) != 0;".to_string();
    match count {
        Some(1) => flags.push_str(&format!("\nr.overflow = {overflow};")),
        None => flags.push_str(&format!("\nif count == 1 {{ r.overflow = {overflow}; }}")),
        _ => {}
    }
    flags
}

fn shift(op: &str, dst: &str, memory: bool, count: Option<u32>) -> String {
    let lhs = read32(dst, memory);
    let text = match count {
        Some(0) => return String::new(),
        Some(count) => {
            let operator = if op == "shl" { "<<" } else { ">>" };
            let carry_bit = if op == "shl" { 32 - count } else { count - 1 };
            let carry = if carry_bit == 0 { lhs.clone() } else { format!("({lhs} >> {carry_bit})") };
            let result = if op == "sar" { format!("(({lhs} as i32) >> {count}) as u32") }
                         else { format!("{lhs} {operator} {count}") };
            format!("r.carry = ({carry} & 1) != 0;\nlet result = {result};\n{}\n{}",
                    shift_flags(op, &lhs, Some(count)), write32(dst, memory, "result"))
        }
        None => {
            let result = if op == "sar" { format!("(({lhs} as i32) >> count) as u32") }
                         else { format!("{lhs}.wrapping_{op}(count)") };
            let carry = if op == "shl" { format!("({lhs} >> (32 - count))") }
                        else { format!("({lhs} >> (count - 1))") };
            format!("let count = u32::from(r.ecx as u8) & 31;\nif count != 0 {{\nr.carry = ({carry} & 1) != 0;\nlet result = {result};\n{}\n{}\n}}",
                    shift_flags(op, &lhs, None), write32(dst, memory, "result"))
        }
    };
    text
}

fn lower(code: &[u8], pc: u64) -> Option<Lowered> {
    let op = *code.first()?;
    if op == 0x66 {
        let (size, text) = lower_narrow(&code[1..], true)?;
        return (text.len() <= 768).then(|| Lowered::new(size + 1, 1, &text));
    }
    if matches!(op, 0x00..=0x3c | 0x80 | 0x84 | 0x88 | 0x8a | 0xa8 | 0xb0..=0xb7 | 0xc6 | 0xf6 | 0xfe) {
        if let Some((size, text)) = lower_narrow(code, false) {
            return (text.len() <= 768).then(|| Lowered::new(size, 1, &text));
        }
    }
    let (size, text) = match op {
        0xe8 => return relative(code, pc, 1, false, "call"),
        0xe9 => return relative(code, pc, 1, false, "jmp"),
        0xeb => return relative(code, pc, 1, true, "jmp"),
        0x70..=0x7f => return relative(code, pc, 1, true, CONDITIONS[(op & 15) as usize]),
        0x0f => {
            let second = *code.get(1)?;
            match second {
                0x80..=0x8f => return relative(code, pc, 2, false, CONDITIONS[(second & 15) as usize]),
                0xb6 | 0xb7 | 0xbe | 0xbf => {
                    let bits = if second & 1 == 0 { 8 } else { 16 };
                    let dst = reg((*code.get(2)? >> 3) & 7);
                    let (size, arg, memory) = narrow_operand(&code[2..], bits)?;
                    let rhs = read(&arg, memory, bits);
                    let rhs = if second >= 0xbe { format!("({rhs} as i{bits}) as i32 as u32") } else { rhs };
                    (2 + size, write32(&dst, false, &rhs))
                }
                0x92 | 0x94 | 0x95 if (*code.get(2)? >> 3) & 7 == 0 => {
                    let (size, arg, memory) = narrow_operand(&code[2..], 8)?;
                    let flag = match second { 0x92 => "r.carry", 0x94 => "r.zero", _ => "!r.zero" };
                    (2 + size, write(&arg, memory, 8, &format!("u32::from({flag})")))
                }
                0x43 => {
                    let dst = reg((*code.get(2)? >> 3) & 7);
                    let (size, arg, memory) = operand(&code[2..])?;
                    (2 + size, format!("if !r.carry {{ {} }}", write32(&dst, false, &read32(&arg, memory))))
                }
                _ => return None,
            }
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
        0xc1 | 0xd1 | 0xd3 => {
            let group = (*code.get(1)? >> 3) & 7;
            let name = match group { 4 => "shl", 5 => "shr", 7 => "sar", _ => return None };
            let (size, arg, memory) = operand(&code[1..])?;
            let offset = size + 1;
            let count = match op { 0xc1 => Some(u32::from(*code.get(offset)? & 31)), 0xd1 => Some(1), _ => None };
            (offset + (op == 0xc1) as usize, shift(name, &arg, memory, count))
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
    fn narrow_registers_and_shifts() {
        assert_eq!(text(&[0x88, 0xc4]), "r.eax = (r.eax & !0xff00) | (((u32::from(r.eax as u8)) & 0xff) << 8);");
        assert_eq!(text(&[0x66, 0x89, 0xd8]), "r.eax = (r.eax & !0xffff) | ((u32::from(r.ebx as u16)) & 0xffff);");
        assert!(text(&[0x80, 0xfc, 0xff]).contains("let lhs: u32 = u32::from((r.eax >> 8) as u8);"));
        assert_eq!(text(&[0x0f, 0xbe, 0xc4]), "r.eax = (u32::from((r.eax >> 8) as u8) as i8) as i32 as u32;");
        assert!(text(&[0xd3, 0xf8]).contains("let count = u32::from(r.ecx as u8) & 31;"));
        assert_eq!(text(&[0xc1, 0xe0, 0x20]), "");
    }

    #[test]
    fn fallback_preserves_unsupported_encodings() {
        for code in [&[0x81, 0xc0, 0x00][..], &[0x70, 0][..], &[0x66, 0x50][..],
                     &[0xff, 0xd0][..], &[0x8b, 0x05, 0, 0, 0, 0][..]] {
            assert!(lower(code, 0x401000).is_none());
        }
    }
}

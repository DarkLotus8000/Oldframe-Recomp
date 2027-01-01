//! Shared fast lowering for exact x86 encodings.
//! All other encodings are delegated to the reference translator.
use std::fmt::Write;

const REGS: [&str; 8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];

#[repr(C)]
pub struct Section {
    pub rva: u64,
    pub size: u64,
    pub raw: u64,
}

#[repr(C)]
pub struct Lowered {
    pub size: u8,
    pub kind: u8,
    pub length: u16,
    pub text: [u8; 768],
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

// Absolute references to known IAT slots remain on the reference path
// unless explicitly handled as import control flow below.
fn operand(code: &[u8], imports: &[u32]) -> Option<(usize, String, bool)> {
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
        if index != 4 {
            return None;
        }
        let address = u32::from_le_bytes(code.get(size..size + 4)?.try_into().ok()?);
        if imports.binary_search(&address).is_ok() {
            return None;
        }
        return Some((size + 4, format!("{address:#x}u32"), true));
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

fn narrow_operand(code: &[u8], bits: u32, imports: &[u32]) -> Option<(usize, String, bool)> {
    let (size, arg, memory) = operand(code, imports)?;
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

fn lower_narrow(code: &[u8], word: bool, imports: &[u32]) -> Option<(usize, String)> {
    let op = *code.first()?;
    let bits = if word { 16 } else { 8 };
    // Only the specific operand-size override encodings admitted below.
    let (size, text) = match op {
        0x00..=0x3b if op & 7 <= 3 && (op & 1 != 0) == word => {
            let register = narrow_register((*code.get(1)? >> 3) & 7, bits);
            let (size, arg, memory) = narrow_operand(&code[1..], bits, imports)?;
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
            let (size, arg, memory) = narrow_operand(&code[1..], bits, imports)?;
            (1 + size, binary_width("test", &arg, memory, &read(&register, false, bits), bits))
        }
        0xa8 | 0xa9 if (op & 1 != 0) == word => {
            let (size, rhs) = narrow_immediate(&code[1..], bits, false)?;
            (1 + size, binary_width("test", &narrow_register(0, bits), false, &rhs, bits))
        }
        0x88..=0x8b if (op & 1 != 0) == word => {
            let register = narrow_register((*code.get(1)? >> 3) & 7, bits);
            let (size, arg, memory) = narrow_operand(&code[1..], bits, imports)?;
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
            let (size, arg, memory) = narrow_operand(&code[1..], bits, imports)?;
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

fn xmm(index: u8) -> String {
    format!("r.xmm{index}")
}

// Preserve the reference translator's exact admitted forms. In particular,
// do not broaden scalar register moves or x87 stack semantics here.
fn lower_sse(code: &[u8], imports: &[u32]) -> Option<(usize, String)> {
    let (prefix, offset) = match *code.first()? {
        p @ (0x66 | 0xf2 | 0xf3) => (p, 1),
        _ => (0, 0),
    };
    if *code.get(offset)? != 0x0f {
        return None;
    }
    let op = *code.get(offset + 1)?;
    if !matches!((prefix, op),
        (0, 0x10 | 0x11 | 0x14 | 0x28 | 0x29 | 0x2f | 0x54 | 0x57 | 0x58 | 0x59 | 0x5c | 0x5e | 0xc6) |
        (0x66, 0x12 | 0x13 | 0x57 | 0x5a | 0x6f | 0x7f | 0xd6 | 0xef) |
        (0xf2, 0x10 | 0x11 | 0x2a | 0x59 | 0x5a) |
        (0xf3, 0x10 | 0x11 | 0x51 | 0x58 | 0x59 | 0x5c | 0x5e | 0x7e)) {
        return None;
    }
    let modrm = *code.get(offset + 2)?;
    let index = (modrm >> 3) & 7;
    let dst = xmm(index);
    let (size, arg, memory) = operand(&code[offset + 2..], imports)?;
    let size = offset + 2 + size;
    let src = xmm(modrm & 7);
    let value = |bits| if memory { format!("m.read{bits}({arg})") }
        else if bits == 128 { src.clone() } else { format!("{src} as u{bits}") };
    let text = match (prefix, op) {
        (0, 0x28) => format!("{dst} = {};", value(128)),
        (0, 0x29) if memory => format!("m.write128({arg}, {dst});"),
        (0, 0x29) => format!("{src} = {dst};"),
        (0, 0x10) | (0x66, 0x6f) if memory && index == 0 => format!("{dst} = m.read128({arg});"),
        (0, 0x11) | (0x66, 0x7f) if memory && index == 0 => format!("m.write128({arg}, {dst});"),
        (0xf3, 0x10) if memory => format!("{dst} = u128::from(m.read32({arg}));"),
        (0xf3, 0x11) if memory => format!("m.write32({arg}, {dst} as u32);"),
        (0xf3, 0x7e) => format!("{dst} = u128::from({});", value(64)),
        (0x66, 0xd6) if memory => format!("m.write64({arg}, {dst} as u64);"),
        (0x66, 0xd6) => format!("{src} = u128::from({dst} as u64);"),
        (0xf2, 0x10) if memory && index == 0 => format!("{dst} = u128::from(m.read64({arg}));"),
        (0xf2, 0x11) if memory && index == 0 => format!("m.write64({arg}, {dst} as u64);"),
        (0x66, 0x12) if memory && index == 0 => format!("{dst} = ({dst} & (!0u128 << 64)) | u128::from(m.read64({arg}));"),
        (0x66, 0x13) if memory => format!("m.write64({arg}, {dst} as u64);"),
        (0, 0x57) if memory => format!("{dst} ^= m.read128({arg});"),
        (0 | 0x66, 0x57) if !memory && dst == src => format!("{dst} = 0;"),
        (0x66, 0xef) if !memory && index == 0 && dst == src => format!("{dst} = 0;"),
        (0, 0x54) => format!("{dst} &= {};", value(128)),
        (0xf2, 0x2a) if !memory => format!("let value = f64::from({arg} as i32).to_bits();\n{dst} = ({dst} & (!0u128 << 64)) | u128::from(value);"),
        (0xf2, 0x59) if memory => format!("let lhs = f64::from_bits({dst} as u64);\nlet rhs = f64::from_bits(m.read64({arg}));\nlet result = (lhs * rhs).to_bits();\n{dst} = ({dst} & (!0u128 << 64)) | u128::from(result);"),
        (0x66, 0x5a) if !memory => format!("let source = {src};\nlet low = (f64::from_bits(source as u64) as f32).to_bits();\nlet high = (f64::from_bits((source >> 64) as u64) as f32).to_bits();\n{dst} = u128::from(low) | (u128::from(high) << 32);"),
        (0xf2, 0x5a) if !memory && index == 0 && dst == src => "let value = f64::from_bits(r.xmm0 as u64) as f32;\nr.xmm0 = (r.xmm0 & (!0u128 << 32)) | u128::from(value.to_bits());".into(),
        (0xf3, 0x58 | 0x59 | 0x5c | 0x5e) => {
            let operator = match op { 0x58 => "+", 0x59 => "*", 0x5c => "-", _ => "/" };
            format!("let lhs = f32::from_bits({dst} as u32);\nlet rhs = f32::from_bits({});\nlet result = (lhs {operator} rhs).to_bits();\n{dst} = ({dst} & (!0u128 << 32)) | u128::from(result);", value(32))
        }
        (0, 0x58 | 0x59 | 0x5c | 0x5e) => {
            let operator = match op { 0x58 => "+", 0x59 => "*", 0x5c => "-", _ => "/" };
            format!("let destination = {dst};\nlet source = {};\nlet mut result = 0u128;\nfor lane in 0..4 {{\n    let shift = lane * 32;\n    let lhs = f32::from_bits((destination >> shift) as u32);\n    let rhs = f32::from_bits((source >> shift) as u32);\n    result |= u128::from((lhs {operator} rhs).to_bits()) << shift;\n}}\n{dst} = result;", value(128))
        }
        (0xf3, 0x51) if !memory => format!("let result = f32::from_bits({src} as u32).sqrt().to_bits();\n{dst} = ({dst} & (!0u128 << 32)) | u128::from(result);"),
        (0, 0x14) if !memory => format!("let destination = {dst};\nlet source = {src};\n{dst} = (destination & 0xffffffff) | ((source & 0xffffffff) << 32) | (((destination >> 32) & 0xffffffff) << 64) | (((source >> 32) & 0xffffffff) << 96);"),
        (0, 0xc6) if !memory => {
            let control = *code.get(size)?;
            let lanes = [control & 3, (control >> 2) & 3, (control >> 4) & 3, control >> 6];
            return Some((size + 1, format!("let destination = {dst};\nlet source = {src};\n{dst} = ((destination >> {}) & 0xffffffff) | (((destination >> {}) & 0xffffffff) << 32) | (((source >> {}) & 0xffffffff) << 64) | (((source >> {}) & 0xffffffff) << 96);",
                lanes[0] * 32, lanes[1] * 32, lanes[2] * 32, lanes[3] * 32)));
        }
        (0, 0x2f) => format!("let lhs = f32::from_bits({dst} as u32);\nlet rhs = f32::from_bits({} as u32);\nlet unordered = lhs.is_nan() || rhs.is_nan();\nr.carry = unordered || lhs < rhs;\nr.zero = unordered || lhs == rhs;\nr.parity = unordered;\nr.overflow = false;\nr.sign = false;", value(32)),
        _ => return None,
    };
    Some((size, text))
}

fn lower_x87(code: &[u8], imports: &[u32]) -> Option<(usize, String)> {
    let op = *code.first()?;
    let modrm = *code.get(1)?;
    match (op, modrm) {
        (0xd9, 0xfb) => return Some((2, "let (sin, cos) = r.x87_st0.sin_cos();\nr.x87_st0 = cos;\nr.x87_st1 = sin;".into())),
        (0xd9, 0xe0) => return Some((2, "r.x87_st0 = -r.x87_st0;".into())),
        (0xde, 0xc1) => return Some((2, "r.x87_st0 = r.x87_st1 + r.x87_st0;\nr.x87_st1 = 0.0;".into())),
        _ => {}
    }
    let (size, arg, memory) = operand(&code[1..], imports)?;
    if !memory {
        return None;
    }
    let text = match (op, (modrm >> 3) & 7) {
        (0xd9, 0) => format!("r.x87_st1 = r.x87_st0;\nr.x87_st0 = f64::from(f32::from_bits(m.read32({arg})));"),
        (0xd9, 3) => format!("m.write32({arg}, (r.x87_st0 as f32).to_bits());\nr.x87_st0 = r.x87_st1;\nr.x87_st1 = 0.0;"),
        (0xdf, 5) => format!("r.x87_st1 = r.x87_st0;\nr.x87_st0 = m.read64({arg}) as i64 as f64;"),
        (0xd8, 1) => format!("r.x87_st0 *= f64::from(f32::from_bits(m.read32({arg})));"),
        _ => return None,
    };
    Some((1 + size, text))
}

fn imul(dst: &str, lhs: &str, rhs: &str) -> String {
    format!("let product = i64::from({lhs} as i32) * i64::from({rhs} as i32);\nlet result = product as u32;\nr.overflow = product != i64::from(result as i32);\nr.carry = r.overflow;\n{dst} = result;")
}

pub(crate) fn lower(code: &[u8], pc: u64, imports: &[u32]) -> Option<Lowered> {
    let op = *code.first()?;
    if matches!(op, 0x0f | 0x66 | 0xf2 | 0xf3) {
        if let Some((size, text)) = lower_sse(code, imports) {
            return (text.len() <= 768).then(|| Lowered::new(size, 1, &text));
        }
    }
    if matches!(op, 0xd8..=0xdf) {
        let (size, text) = lower_x87(code, imports)?;
        return (text.len() <= 768).then(|| Lowered::new(size, 1, &text));
    }
    if op == 0x66 {
        let (size, text) = lower_narrow(&code[1..], true, imports)?;
        return (text.len() <= 768).then(|| Lowered::new(size + 1, 1, &text));
    }
    if matches!(op, 0x00..=0x3c | 0x80 | 0x84 | 0x88 | 0x8a | 0xa8 | 0xb0..=0xb7 | 0xc6 | 0xf6 | 0xfe) {
        if let Some((size, text)) = lower_narrow(code, false, imports) {
            return (text.len() <= 768).then(|| Lowered::new(size, 1, &text));
        }
    }
    // Admit the canonical absolute IAT call/jump only with PE-validated
    // slot evidence. Other IAT references still go through Capstone.
    if op == 0xff {
        let modrm = *code.get(1)?;
        match modrm {
            0x15 | 0x25 => {
                let slot = u32::from_le_bytes(code.get(2..6)?.try_into().ok()?);
                if imports.binary_search(&slot).is_ok() {
                    let kind = if modrm == 0x15 { 5 } else { 6 };
                    return Some(Lowered::new(6, kind, &slot.to_string()));
                }
                return None;
            }
            0xd0..=0xd7 | 0xe0..=0xe7 => {
                let kind = if modrm < 0xe0 { 7 } else { 8 };
                return Some(Lowered::new(2, kind, REGS[(modrm & 7) as usize]));
            }
            _ => {}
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
                    let (size, arg, memory) = narrow_operand(&code[2..], bits, imports)?;
                    let rhs = read(&arg, memory, bits);
                    let rhs = if second >= 0xbe { format!("({rhs} as i{bits}) as i32 as u32") } else { rhs };
                    (2 + size, write32(&dst, false, &rhs))
                }
                0x92 | 0x94 | 0x95 if (*code.get(2)? >> 3) & 7 == 0 => {
                    let (size, arg, memory) = narrow_operand(&code[2..], 8, imports)?;
                    let flag = match second { 0x92 => "r.carry", 0x94 => "r.zero", _ => "!r.zero" };
                    (2 + size, write(&arg, memory, 8, &format!("u32::from({flag})")))
                }
                0xaf | 0xbd => {
                    let dst = reg((*code.get(2)? >> 3) & 7);
                    let (size, arg, memory) = operand(&code[2..], imports)?;
                    let rhs = read32(&arg, memory);
                    let text = if second == 0xaf { imul(&dst, &dst, &rhs) }
                        else { format!("let value = {rhs};\nr.zero = value == 0;\nif value != 0 {{\n{dst} = 31 - value.leading_zeros();\n}}") };
                    (2 + size, text)
                }
                0xa4 | 0xac => {
                    let rhs = reg((*code.get(2)? >> 3) & 7);
                    let (size, arg, memory) = operand(&code[2..], imports)?;
                    let size = size + 2;
                    let count = u32::from(*code.get(size)? & 31);
                    let lhs = read32(&arg, memory);
                    let text = if count == 0 { String::new() } else {
                        let (name, primary, secondary, bit) = if second == 0xac {
                            ("shrd", ">>", "<<", count - 1)
                        } else { ("shld", "<<", ">>", 32 - count) };
                        format!("let result = ({lhs} {primary} {count}) | ({rhs} {secondary} {});\nr.carry = ({lhs} & {:#x}) != 0;\n{}\n{}",
                                32 - count, 1u32 << bit, shift_flags(name, &lhs, Some(count)), write32(&arg, memory, "result"))
                    };
                    (size + 1, text)
                }
                0x43 => {
                    let dst = reg((*code.get(2)? >> 3) & 7);
                    let (size, arg, memory) = operand(&code[2..], imports)?;
                    (2 + size, format!("if !r.carry {{ {} }}", write32(&dst, false, &read32(&arg, memory))))
                }
                _ => return None,
            }
        }
        0x01 | 0x03 | 0x09 | 0x0b | 0x11 | 0x13 | 0x19 | 0x1b |
        0x21 | 0x23 | 0x29 | 0x2b | 0x31 | 0x33 | 0x39 | 0x3b | 0x85 => {
            let register = reg((*code.get(1)? >> 3) & 7);
            let (size, arg, memory) = operand(&code[1..], imports)?;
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
            let (size, arg, memory) = operand(&code[1..], imports)?;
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
                (0xf7, 5) => {
                    let rhs = read32(&arg, memory);
                    (offset, format!("let product = i64::from(r.eax as i32) * i64::from({rhs} as i32);\nlet bits = product as u64;\nr.eax = bits as u32;\nr.edx = (bits >> 32) as u32;\nr.overflow = product != i64::from(r.eax as i32);\nr.carry = r.overflow;"))
                }
                (0xf7, 6) => {
                    let rhs = read32(&arg, memory);
                    (offset, format!("let divisor = u64::from({rhs});\nlet dividend = (u64::from(r.edx) << 32) | u64::from(r.eax);\nlet quotient = dividend.checked_div(divisor).ok_or(\"x86 divide by zero at {pc:#x}\")?;\nif quotient > u32::MAX as u64 {{ return Err(\"x86 divide overflow at {pc:#x}\".into()); }}\nr.eax = quotient as u32;\nr.edx = (dividend % divisor) as u32;"))
                }
                (0xff, 0 | 1) => (offset, inc_dec(&arg, memory, group == 0)),
                (0xff, 6) => (offset, push(&read32(&arg, memory))),
                (0x8f, 0) => (offset, pop(&arg, memory)),
                _ => return None,
            }
        }
        0xc1 | 0xd1 | 0xd3 => {
            let group = (*code.get(1)? >> 3) & 7;
            let name = match group { 4 => "shl", 5 => "shr", 7 => "sar", _ => return None };
            let (size, arg, memory) = operand(&code[1..], imports)?;
            let offset = size + 1;
            let count = match op { 0xc1 => Some(u32::from(*code.get(offset)? & 31)), 0xd1 => Some(1), _ => None };
            (offset + (op == 0xc1) as usize, shift(name, &arg, memory, count))
        }
        0x40..=0x4f => (1, inc_dec(&reg(op & 7), false, op < 0x48)),
        0x69 | 0x6b => {
            let dst = reg((*code.get(1)? >> 3) & 7);
            let (size, arg, memory) = operand(&code[1..], imports)?;
            let offset = 1 + size;
            let (width, rhs) = immediate(&code[offset..], op == 0x6b)?;
            (offset + width, imul(&dst, &read32(&arg, memory), &rhs))
        }
        0xab => (1, "m.write32(r.edi, r.eax);\nif r.direction {\n    r.edi = r.edi.wrapping_sub(4);\n} else {\n    r.edi = r.edi.wrapping_add(4);\n}".into()),
        0xf3 if *code.get(1)? == 0xa5 => (2, "let count = r.ecx;\nfor _ in 0..count {\n    let value = m.read32(r.esi);\n    m.write32(r.edi, value);\n    if r.direction {\n        r.esi = r.esi.wrapping_sub(4);\n        r.edi = r.edi.wrapping_sub(4);\n    } else {\n        r.esi = r.esi.wrapping_add(4);\n        r.edi = r.edi.wrapping_add(4);\n    }\n}\nr.ecx = 0;".into()),
        0x68 | 0x6a => {
            let (width, rhs) = immediate(&code[1..], op == 0x6a)?;
            (1 + width, push(&rhs))
        }
        0x89 | 0x8b | 0x8d => {
            let modrm = *code.get(1)?;
            let register = reg((modrm >> 3) & 7);
            let (size, arg, memory) = operand(&code[1..], imports)?;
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
        0xa0..=0xa3 => {
            let address = u32::from_le_bytes(code.get(1..5)?.try_into().ok()?);
            if imports.binary_search(&address).is_ok() {
                return None;
            }
            let arg = format!("{address:#x}u32");
            let bits = if op & 1 == 0 { 8 } else { 32 };
            let accumulator = narrow_register(0, bits);
            let text = if op & 2 == 0 {
                write(&accumulator, false, bits, &read(&arg, true, bits))
            } else {
                write(&arg, true, bits, &read(&accumulator, false, bits))
            };
            (5, text)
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

fn lower_at(image: &[u8], base: u64, sections: &[Section], address: u64,
            imports: &[u32]) -> Option<Lowered> {
    let rva = address.checked_sub(base)?;
    let section = sections.iter().find(|s| rva >= s.rva && rva - s.rva < s.size)?;
    let delta = rva - section.rva;
    let offset = usize::try_from(section.raw.checked_add(delta)?).ok()?;
    let available = (section.size - delta).min(15) as usize;
    let bytes = image.get(offset..)?;
    lower(&bytes[..bytes.len().min(available)], address, imports)
}

fn for_each_lowered(image: &[u8], base: u64, sections: &[Section], addresses: &[u64],
                    imports: &[u32], mut emit: impl FnMut(usize, Option<Lowered>)) {
    for (i, &address) in addresses.iter().enumerate() {
        emit(i, lower_at(image, base, sections, address, imports));
    }
}

#[no_mangle]
pub unsafe extern "C" fn lower_batch(
    image: *const u8, image_len: usize, base: u64,
    sections: *const Section, section_count: usize,
    addresses: *const u64, count: usize, imports: *const u32, import_count: usize,
    output: *mut Lowered,
) {
    for_each_lowered(std::slice::from_raw_parts(image, image_len), base,
                     std::slice::from_raw_parts(sections, section_count),
                     std::slice::from_raw_parts(addresses, count),
                     std::slice::from_raw_parts(imports, import_count), |i, result| {
        output.add(i).write(result.unwrap_or_else(|| Lowered::new(0, 0, "")));
    });
}

#[no_mangle]
pub unsafe extern "C" fn classify_batch(
    image: *const u8, image_len: usize, base: u64,
    sections: *const Section, section_count: usize,
    addresses: *const u64, count: usize, imports: *const u32, import_count: usize,
    output: *mut u8,
) {
    for_each_lowered(std::slice::from_raw_parts(image, image_len), base,
                     std::slice::from_raw_parts(sections, section_count),
                     std::slice::from_raw_parts(addresses, count),
                     std::slice::from_raw_parts(imports, import_count), |i, result| {
        output.add(i).write(result.map_or(0, |row| row.kind));
    });
}

#[no_mangle]
pub unsafe extern "C" fn decode_deltas(data: *const u8, len: usize, base: u64,
                                        output: *mut u64) -> usize {
    let mut address = base;
    let mut value = 0u64;
    let mut shift = 0;
    let mut count = 0;
    for &byte in std::slice::from_raw_parts(data, len) {
        let digit = u64::from(byte & 0x7f);
        if shift >= 64 || (shift == 63 && digit > 1) {
            return usize::MAX;
        }
        value |= digit << shift;
        if byte & 0x80 != 0 {
            shift += 7;
            continue;
        }
        let next = if value & 1 == 0 {
            address.checked_add(value >> 1)
        } else {
            address.checked_sub((value >> 1) + 1)
        };
        let Some(next) = next else { return usize::MAX; };
        address = next;
        output.add(count).write(address);
        count += 1;
        value = 0;
        shift = 0;
    }
    if shift != 0 { usize::MAX } else { count }
}

// Status codes are shared by the census and IR writer.
pub(crate) const BLOCK_NAMES: [&str; 4] = [
    "blocked", "fully_supported", "supported_with_unresolved_exit", "translated_trap",
];

fn block_indices(addresses: &[u64], start: u64, end: u64) -> std::ops::Range<usize> {
    let first = addresses.partition_point(|&address| address < start);
    let last = first + addresses[first..].partition_point(|&address| address < end);
    first..last
}

pub(crate) fn block_status(kinds: &[u8], blockers: &[u32]) -> (u32, u32) {
    let mut blocked = kinds.is_empty();
    let mut unresolved = false;
    let mut trap = false;
    let mut blocker = 0;
    let mut multiple = false;
    for (&kind, &form) in kinds.iter().zip(blockers) {
        match kind {
            0 => {
                blocked = true;
                if form != 0 {
                    multiple |= blocker != 0 && blocker != form;
                    blocker = form;
                }
            }
            7 | 8 => unresolved = true,
            3 => trap = true,
            _ => {}
        }
    }
    if blocked {
        (0, if unresolved || multiple { 0 } else { blocker })
    } else if unresolved {
        (2, 0)
    } else if trap {
        (3, 0)
    } else {
        (1, 0)
    }
}

#[no_mangle]
pub unsafe extern "C" fn summarize_blocks(
    addresses: *const u64, count: usize, kinds: *const u8, blockers: *const u32,
    bounds: *const u64, block_count: usize, output: *mut u32,
) {
    let addresses = std::slice::from_raw_parts(addresses, count);
    let kinds = std::slice::from_raw_parts(kinds, count);
    let blockers = std::slice::from_raw_parts(blockers, count);
    let bounds = std::slice::from_raw_parts(bounds, block_count * 2);
    for (i, bound) in bounds.chunks_exact(2).enumerate() {
        let span = block_indices(addresses, bound[0], bound[1]);
        let (status, blocker) = block_status(&kinds[span.clone()], &blockers[span]);
        output.add(i * 2).write(status);
        output.add(i * 2 + 1).write(blocker);
    }
}

fn json_string(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            ch if ch < '\x20' || ch > '\x7e' => {
                let mut units = [0u16; 2];
                for unit in ch.encode_utf16(&mut units) {
                    write!(out, "\\u{unit:04x}").unwrap();
                }
            }
            _ => out.push(ch),
        }
    }
    out.push('"');
}

fn json_addresses(out: &mut String, addresses: &[u64]) {
    out.push('[');
    for (i, address) in addresses.iter().enumerate() {
        if i != 0 { out.push(','); }
        write!(out, "{address}").unwrap();
    }
    out.push(']');
}

pub(crate) fn json_instruction(out: &mut String, address: u64, row: &Lowered) -> Option<()> {
    let text = std::str::from_utf8(&row.text[..row.length as usize]).ok()?;
    write!(out, "[{address},{},[", row.size).unwrap();
    match row.kind {
        1 => {
            out.push_str("\"rust\"");
            for line in text.lines() {
                out.push(',');
                json_string(out, line);
            }
        }
        2 => write!(out, "\"ret\",{}", text.parse::<u32>().ok()?).unwrap(),
        3 => out.push_str("\"trap\",\"int3\""),
        4 => {
            let (mnemonic, target) = text.split_once(' ')?;
            json_string(out, mnemonic);
            write!(out, ",{}", target.parse::<u32>().ok()?).unwrap();
        }
        5 | 6 => write!(out, "\"import\",\"{}\",{}",
                       if row.kind == 5 { "call" } else { "jmp" }, text.parse::<u32>().ok()?).unwrap(),
        7 | 8 => {
            write!(out, "\"unresolved\",\"{}\",", if row.kind == 7 { "call" } else { "jmp" }).unwrap();
            json_string(out, text);
        }
        _ => return None,
    }
    out.push_str("]]");
    Some(())
}

#[repr(C)]
pub struct Rendered {
    pub data: *mut u8,
    pub len: usize,
    pub blocks: usize,
    pub instructions: usize,
    pub unresolved: usize,
    pub traps: usize,
}

// Blocks are packed as absolute start, end, status, successor count, successors.
// Return None if any emitted instruction still needs reference lowering.
fn render_function(image: &[u8], base: u64, sections: &[Section], addresses: &[u64],
                   imports: &[u32], root: u64, callees: &[u64], mut blocks: &[u64])
                   -> Option<(String, [usize; 4])> {
    let mut out = String::new();
    let mut counts = [0; 4];
    write!(&mut out, "[{root},").unwrap();
    json_addresses(&mut out, callees);
    out.push_str(",[");
    while !blocks.is_empty() {
        let header = blocks.get(..4)?;
        let (start, end, status) = (header[0], header[1], usize::try_from(header[2]).ok()?);
        let successor_count = usize::try_from(header[3]).ok()?;
        let limit = 4usize.checked_add(successor_count)?;
        let successors = blocks.get(4..limit)?;
        blocks = blocks.get(limit..)?;
        if status == 0 { continue; }
        let name = BLOCK_NAMES.get(status)?;
        if counts[0] != 0 { out.push(','); }
        counts[0] += 1;
        counts[2] += (status == 2) as usize;
        counts[3] += (status == 3) as usize;
        write!(&mut out, "[{start},{end},\"{name}\",").unwrap();
        json_addresses(&mut out, successors);
        out.push_str(",[");
        for (i, index) in block_indices(addresses, start, end).enumerate() {
            if i != 0 { out.push(','); }
            let address = addresses[index];
            let row = lower_at(image, base, sections, address, imports)?;
            json_instruction(&mut out, address, &row)?;
            counts[1] += 1;
        }
        out.push_str("]]");
    }
    out.push_str("]]");
    Some((out, counts))
}

#[no_mangle]
pub unsafe extern "C" fn render_ir_function(
    image: *const u8, image_len: usize, base: u64,
    sections: *const Section, section_count: usize,
    addresses: *const u64, count: usize, imports: *const u32, import_count: usize,
    root: u64, callees: *const u64, callee_count: usize,
    blocks: *const u64, block_words: usize, output: *mut Rendered,
) -> bool {
    let Some((text, counts)) = render_function(
        std::slice::from_raw_parts(image, image_len), base,
        std::slice::from_raw_parts(sections, section_count),
        std::slice::from_raw_parts(addresses, count),
        std::slice::from_raw_parts(imports, import_count), root,
        std::slice::from_raw_parts(callees, callee_count),
        std::slice::from_raw_parts(blocks, block_words),
    ) else { return false; };
    let bytes = text.into_bytes().into_boxed_slice();
    let len = bytes.len();
    let data = Box::into_raw(bytes) as *mut u8;
    output.write(Rendered {
        data, len, blocks: counts[0], instructions: counts[1],
        unresolved: counts[2], traps: counts[3],
    });
    true
}

#[no_mangle]
pub unsafe extern "C" fn free_ir(data: *mut u8, len: usize) {
    drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(data, len)));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(code: &[u8]) -> String {
        let row = lower(code, 0x401000, &[]).unwrap();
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
    fn vector_and_multiplication_output() {
        assert_eq!(text(&[0x0f, 0x28, 0xc1]), "r.xmm0 = r.xmm1;");
        assert_eq!(text(&[0xf3, 0x0f, 0x10, 0x00]), "r.xmm0 = u128::from(m.read32(r.eax));");
        assert_eq!(text(&[0x66, 0x0f, 0x12, 0x00]), "r.xmm0 = (r.xmm0 & (!0u128 << 64)) | u128::from(m.read64(r.eax));");
        assert!(text(&[0x0f, 0xaf, 0xc1]).starts_with("let product = i64::from(r.eax as i32) * i64::from(r.ecx as i32);"));
        assert!(text(&[0xf7, 0xf1]).contains("x86 divide by zero at 0x401000"));
        assert!(lower(&[0xd9, 0xee], 0x401000, &[]).is_none());
        assert!(lower(&[0x0f, 0x57, 0xc1], 0x401000, &[]).is_none());
    }

    #[test]
    fn signed_address_delta_decoding() {
        let data = [0x1f, 0x22, 0xfe, 0x01, 0x00];
        let mut output = [0u64; 5];
        let count = unsafe { decode_deltas(data.as_ptr(), data.len(), 0x401000, output.as_mut_ptr()) };
        assert_eq!(&output[..count], &[0x400ff0, 0x401001, 0x401080, 0x401080]);
        let truncated = [0x80];
        assert_eq!(unsafe { decode_deltas(truncated.as_ptr(), 1, 0, output.as_mut_ptr()) }, usize::MAX);
    }

    #[test]
    fn absolute_memory_and_import_control() {
        let slot = 0x12345678;
        let mov = [0x8b, 0x05, 0x78, 0x56, 0x34, 0x12];
        assert_eq!(text(&mov), "r.eax = m.read32(0x12345678u32);");
        assert!(lower(&mov, 0x401000, &[slot]).is_none());
        assert_eq!(text(&[0xa3, 0x78, 0x56, 0x34, 0x12]), "m.write32(0x12345678u32, r.eax);");
        let call = [0xff, 0x15, 0x78, 0x56, 0x34, 0x12];
        assert!(lower(&call, 0x401000, &[]).is_none());
        assert_eq!(lower(&call, 0x401000, &[slot]).unwrap().kind, 5);
        assert_eq!(lower(&[0xff, 0x25, 0x78, 0x56, 0x34, 0x12], 0x401000, &[slot]).unwrap().kind, 6);
        assert_eq!(lower(&[0xff, 0xd0], 0x401000, &[]).unwrap().kind, 7);
        assert_eq!(lower(&[0xff, 0xe7], 0x401000, &[]).unwrap().kind, 8);
    }

    #[test]
    fn block_status_priorities_and_unlockable_forms() {
        assert_eq!(block_status(&[], &[]), (0, 0));
        assert_eq!(block_status(&[1, 2, 5], &[0, 0, 0]), (1, 0));
        assert_eq!(block_status(&[3, 1], &[0, 0]), (3, 0));
        assert_eq!(block_status(&[3, 7], &[0, 0]), (2, 0));
        assert_eq!(block_status(&[0, 3, 0], &[4, 0, 4]), (0, 4));
        assert_eq!(block_status(&[0, 0], &[4, 5]), (0, 0));
        assert_eq!(block_status(&[0, 8], &[4, 0]), (0, 0));
    }

    #[test]
    fn native_ir_rendering() {
        let image = [0x90, 0xcc, 0xf7, 0xf1, 0xc3, 0x0f, 0xa2];
        let section = Section { rva: 0, size: image.len() as u64, raw: 0 };
        let addresses = [0x401000, 0x401001, 0x401002, 0x401004, 0x401005];
        let blocks = [0x401000, 0x401002, 3, 0,
                      0x401002, 0x401005, 1, 0, 0x401005, 0x401007, 0, 0];
        let (json, counts) = render_function(&image, 0x401000, &[section], &addresses, &[],
                                             0x401000, &[], &blocks).unwrap();
        assert_eq!(counts, [2, 4, 0, 1]);
        assert!(json.starts_with("[4198400,[],[[4198400,4198402,\"translated_trap\",[],[[4198400,1,[\"rust\"]],[4198401,1,[\"trap\",\"int3\"]]]]"));
        assert!(json.contains("\\\"x86 divide by zero at 0x401002\\\""));
        assert!(json.ends_with("[4198404,1,[\"ret\",0]]]]]]"));
    }

    #[test]
    fn fallback_preserves_unsupported_encodings() {
        for code in [&[0x81, 0xc0, 0x00][..], &[0x70, 0][..], &[0x66, 0x50][..],
                     &[0xff, 0x15, 0, 0, 0, 0][..], &[0x8b, 0x04, 0x4d, 0, 0, 0, 0][..]] {
            assert!(lower(code, 0x401000, &[]).is_none());
        }
    }
}

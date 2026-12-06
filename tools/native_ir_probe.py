"""Execute generated integer IR in Rust and compare against original x86 with Unicorn."""

import argparse
import hashlib
import json
import random
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path
from time import perf_counter

from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from analysis_index import content_digest, load_index  # noqa: E402
from lift import pe_sections  # noqa: E402

REGISTERS = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")
GPR_NAMES = set(REGISTERS) | {"ax", "cx", "dx", "bx", "sp", "bp", "si", "di",
                              "al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"}
FLAGS = {"carry": 0x1, "parity": 0x4, "zero": 0x40, "sign": 0x80,
         "direction": 0x400, "overflow": 0x800}
MODELED_FLAGS = sum(FLAGS.values())
# AF is not represented by the existing startup register model. IMUL leaves
# PF/ZF/SF undefined, so only CF/OF and preserved DF are compared for it.
SAFE_OPS = {"mov", "movzx", "movsx", "not", "cdq", "cld", "std", "nop",
            "add", "sub", "cmp", "inc", "dec", "neg", "adc", "sbb", "and", "or",
            "xor", "test", "imul", "setb", "setne", "sete", "cmovae"}

SHIFT_OPS = {"shl", "shr", "sar", "shld", "shrd"}
STACK_OPS = {"push", "pop", "leave"}
XMM_REGISTERS = tuple(f"xmm{i}" for i in range(8))
SSE_OPS = {"movaps", "movups", "movdqa", "movq", "movss", "movsd", "movlpd",
           "pxor", "xorps", "xorpd", "andps", "shufps", "unpcklps"}
MEMORY_OPS = SAFE_OPS | SHIFT_OPS | STACK_OPS | {"lea"}
MEMORY_BASE = 0x20800
MEMORY_SIZE = 256

def flag_mask(mnemonic, count=None):
    if mnemonic == "imul":
        return 0x1 | 0x400 | 0x800
    if mnemonic in SHIFT_OPS and count is not None and (count & 31) > 1:
        return MODELED_FLAGS & ~FLAGS["overflow"]
    return MODELED_FLAGS

def shift_count(insn):
    operand = insn.operands[-1]
    if operand.type == X86_OP_IMM:
        return operand.imm & 31
    if operand.type == X86_OP_REG and insn.reg_name(operand.reg) == "cl":
        return "cl"
    raise ValueError(f"unsupported shift count at {insn.address:#x}")

def memory_operand(insn, simd=False):
    """Select bounded 32-bit addressing; leave segment and absolute cases for later."""
    operands = [arg for arg in insn.operands if arg.type == X86_OP_MEM]
    if insn.mnemonic in STACK_OPS:
        if 0x66 in insn.prefix or any(arg.size != 4 for arg in insn.operands):
            return None
    elif len(operands) != 1 and not (simd and not operands):
        return None
    if not operands:
        return {"stack": insn.mnemonic in STACK_OPS}
    widths = (4, 8, 16) if simd else (1, 2, 4)
    if len(operands) != 1 or operands[0].size not in widths:
        return None
    mem = operands[0].mem
    base = insn.reg_name(mem.base) if mem.base else None
    index = insn.reg_name(mem.index) if mem.index else None
    if mem.segment or not (base or index) or insn.addr_size != 4:
        return None
    if any(reg is not None and reg not in REGISTERS for reg in (base, index)):
        return None
    # Align SIMD memory operands. Only admit addressing that can be solved
    # directly for a distinct base register.
    if simd and (not base or base == index):
        return None
    if insn.mnemonic in STACK_OPS and (index == "esp" or base == "esp" and (index or abs(mem.disp) > 32)):
        return None
    return {"base": base, "index": index, "scale": mem.scale, "disp": mem.disp,
            "stack": insn.mnemonic in STACK_OPS, "aligned": simd}

def memory_inputs(case, inputs):
    spec = case["memory"]
    for i, (original, flags) in enumerate(inputs):
        values = original.copy()
        values[4] = MEMORY_BASE + 48 + i % 16
        if case["mnemonic"] == "leave":
            values[5] = MEMORY_BASE + 80 + i % 16
        base, index = spec.get("base"), spec.get("index")
        if base or index:
            target = MEMORY_BASE + 144 + (16 * (i % 3) if spec.get("aligned") else i % 16)
            displacement, scale = spec["disp"], spec["scale"]
            if spec["stack"] and base == "esp":
                pass  # Both stack and explicit operand stay in the same window.
            elif base and base == index:
                values[REGISTERS.index(base)] = ((target - displacement) // (1 + scale)) & 0xffffffff
            elif base:
                index_value = values[REGISTERS.index(index)] if index else 0
                values[REGISTERS.index(base)] = (target - displacement - index_value * scale) & 0xffffffff
            else:
                values[REGISTERS.index(index)] = ((target - displacement) // scale) & 0xffffffff
        yield values, flags

def memory_bytes(seed):
    if seed in (0, 1):
        return bytes([255 * seed]) * MEMORY_SIZE
    return bytes((offset * 37 + seed * 53) & 255 for offset in range(MEMORY_SIZE))

def xmm_inputs(index):
    rng = random.Random(0x51 + index)
    return [rng.getrandbits(128) for _ in XMM_REGISTERS]

def select_cases(image, ir, limit, per_form, group="integer"):
    base, sections = pe_sections(image)
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True
    manifest = json.loads((ir / "manifest.json").read_text(encoding="utf-8"))
    mnemonics = {"integer": SAFE_OPS, "shifts": SHIFT_OPS, "memory": MEMORY_OPS,
                 "stack": STACK_OPS, "sse": SSE_OPS}[group]
    simd = group == "sse"
    memory = group in ("memory", "stack", "sse")
    examined = set()
    forms = Counter()
    cases = []
    for name, metadata in sorted(manifest["shard_inputs"].items()):
        data = (ir / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != metadata["sha256"]:
            raise ValueError(f"IR shard content mismatch: {name}")
        for _, _, blocks in json.loads(data):
            for _, _, _, _, instructions in blocks:
                for address, size, operation in instructions:
                    if operation[0] != "rust":
                        continue
                    lines = operation[1:]
                    if any(("xmm" in line and not simd) or "x87_" in line or
                           (not memory and "m." in line) for line in lines):
                        continue
                    rva = address - base
                    body = next((image[offset + rva - start:offset + rva - start + size]
                                 for start, width, offset in sections
                                 if start <= rva < rva + size <= start + width), b"")
                    if len(body) != size or body in examined:
                        continue
                    examined.add(body)
                    insn = next(decoder.disasm(body, address, count=1), None)
                    if insn is None or insn.size != size or insn.mnemonic not in mnemonics:
                        continue
                    allowed = (X86_OP_REG, X86_OP_IMM, X86_OP_MEM) if memory else (X86_OP_REG, X86_OP_IMM)
                    registers = GPR_NAMES | set(XMM_REGISTERS) if simd else GPR_NAMES
                    if any(arg.type not in allowed
                           or arg.type == X86_OP_REG and insn.reg_name(arg.reg) not in registers
                           for arg in insn.operands):
                        continue
                    if simd and not any(arg.type == X86_OP_REG and insn.reg_name(arg.reg) in XMM_REGISTERS
                                        for arg in insn.operands):
                        continue
                    form = insn.mnemonic + " " + ",".join(
                        {X86_OP_REG: "reg", X86_OP_IMM: "imm", X86_OP_MEM: "mem"}[arg.type] + str(arg.size * 8)
                        for arg in insn.operands)
                    extra = {}
                    if memory:
                        spec = memory_operand(insn, simd)
                        if spec is None:
                            continue
                        extra["memory"] = spec
                        if simd:
                            extra["sse"] = True
                        mode = ("base+index" if spec.get("base") and spec.get("index") else
                                "base" if spec.get("base") else "index" if spec.get("index") else "implicit")
                        form += " " + mode
                        if insn.mnemonic == "pop" and insn.op_str == "esp":
                            form += " esp"
                        if spec["stack"] and spec.get("base") == "esp":
                            form += " esp-base"
                    if insn.mnemonic in SHIFT_OPS:
                        if insn.operands[0].size != 4:
                            continue
                        count = shift_count(insn)
                        form += " count=" + (str(count) if count in (0, 1, "cl") else "2-31")
                        extra["shift_count"] = count
                    if forms[form] >= per_form:
                        continue
                    forms[form] += 1
                    cases.append({"address": address, "bytes": body.hex(),
                                  "mnemonic": insn.mnemonic, "form": form,
                                  "operands": insn.op_str, "lines": lines, **extra})
                    if len(cases) == limit:
                        return cases
    return cases

def rust_source(cases, memory=False):
    simd = any(case.get("sse") for case in cases)
    fields = ", ".join(f"{reg}: u32" for reg in REGISTERS)
    if simd:
        fields += ", " + ", ".join(f"{reg}: u128" for reg in XMM_REGISTERS)
    flags = ", ".join(f"{flag}: bool" for flag in FLAGS)
    lines = ["// Generated from local native IR; do not edit.",
             "use std::io::{self, BufRead};",
             f"struct Registers {{ {fields}, {flags} }}"]
    if memory:
        lines += ["use std::convert::TryInto;",
                  f"struct Memory {{ bytes: [u8; {MEMORY_SIZE}] }}",
                  "#[allow(dead_code)]",
                  "impl Memory {",
                  "fn new(seed: u32) -> Self {",
                  f"Self {{ bytes: std::array::from_fn(|i| if seed < 2 {{ (seed * 255) as u8 }} else {{ (i as u32 * 37 + seed * 53) as u8 }}) }}",
                  "}",
                  f"fn offset(address: u32) -> usize {{ address.checked_sub({MEMORY_BASE:#x}).unwrap() as usize }}"]
        for width in ((8, 16, 32, 64, 128) if simd else (8, 16, 32)):
            size = width // 8
            result_type = f"u{max(width, 32)}"
            lines += [f"fn read{width}(&self, address: u32) -> {result_type} {{",
                      "let offset = Self::offset(address);",
                      f"u{width}::from_le_bytes(self.bytes[offset..offset+{size}].try_into().unwrap()) as {result_type}", "}",
                      f"fn write{width}(&mut self, address: u32, value: {result_type}) {{",
                      "let offset = Self::offset(address);",
                      f"self.bytes[offset..offset+{size}].copy_from_slice(&(value as u{width}).to_le_bytes());", "}"]
        lines.append("}")
    params = "r: &mut Registers, m: &mut Memory, id: usize" if memory else "r: &mut Registers, id: usize"
    lines += ["#[allow(unused_variables, unused_mut, unused_assignments, unused_parens)]",
              f"fn execute({params}) {{", "match id {"]
    for number, case in enumerate(cases):
        lines += [f"{number} => {{", *case["lines"], "},"]
    lines += ['_ => panic!("unknown test case"),', "}", "}", "fn main() {",
              "for line in io::stdin().lock().lines() {",
              "let line = line.unwrap();",
              ("let values: Vec<u128> = line.split_whitespace().map(|n| n.parse().unwrap()).collect();" if simd
               else "let values: Vec<u32> = line.split_whitespace().map(|n| n.parse().unwrap()).collect();"),
              "let flags = values[9];", "let mut r = Registers {"]
    lines += [f"{reg}: values[{i + 1}] as u32," for i, reg in enumerate(REGISTERS)]
    lines += [f"{flag}: flags & {mask:#x} != 0," for flag, mask in FLAGS.items()]
    if simd:
        lines += [f"{reg}: values[{i + 11}]," for i, reg in enumerate(XMM_REGISTERS)]
    lines.append("};")
    if memory:
        lines += ["let mut m = Memory::new(values[10] as u32);", "execute(&mut r, &mut m, values[0] as usize);"]
    else:
        lines.append("execute(&mut r, values[0] as usize);")
    lines.append("let flags = " + " | ".join(f"((r.{name} as u32) * {mask:#x})" for name, mask in FLAGS.items()) + ";")
    printer = "print" if memory else "println"
    lines.append(f'{printer}!("{{}} {{}} {{}} {{}} {{}} {{}} {{}} {{}} {{}}", ' +
                 ", ".join(f"r.{reg}" for reg in REGISTERS) + ", flags);")
    if simd:
        lines += [f'print!(" {{}}", r.{reg});' for reg in XMM_REGISTERS]
    if memory:
        lines += ['for byte in m.bytes { print!(" {}", byte); }', 'println!();']
    lines += ["}", "}"]
    return "\n".join(lines) + "\n"

def test_inputs(count, seed):
    rng = random.Random(seed)
    edges = [0, 1, 0x7f, 0x80, 0xff, 0x100, 0x7fff, 0x8000, 0xffff,
             0x10000, 0x7fffffff, 0x80000000, 0xffffffff]
    for i in range(count):
        if i < len(edges):
            values = [edges[i]] * len(REGISTERS)
        elif i < 2 * len(edges):
            values = [edges[(i + j) % len(edges)] for j in range(len(REGISTERS))]
        else:
            values = [rng.getrandbits(32) for _ in REGISTERS]
        flags = rng.getrandbits(12) & MODELED_FLAGS
        yield values, flags

def shift_inputs(count, seed):
    for i, (values, flags) in enumerate(test_inputs(count, seed)):
        # Exercise every masked CL count, including zero and one.
        values[1] = (values[1] & ~31) | (i & 31)
        yield values, flags

def original_results(case, inputs, memory=False):
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
    from unicorn.x86_const import (UC_X86_REG_EAX, UC_X86_REG_ECX, UC_X86_REG_EDX, UC_X86_REG_EBX,
                                   UC_X86_REG_ESP, UC_X86_REG_EBP, UC_X86_REG_ESI, UC_X86_REG_EDI,
                                   UC_X86_REG_EFLAGS, UC_X86_REG_EIP)
    from unicorn import x86_const
    xmm_registers = [getattr(x86_const, f"UC_X86_REG_XMM{i}") for i in range(8)] if case.get("sse") else []
    registers = (UC_X86_REG_EAX, UC_X86_REG_ECX, UC_X86_REG_EDX, UC_X86_REG_EBX,
                 UC_X86_REG_ESP, UC_X86_REG_EBP, UC_X86_REG_ESI, UC_X86_REG_EDI)
    address = case["address"]
    body = bytes.fromhex(case["bytes"])
    uc = Uc(UC_ARCH_X86, UC_MODE_32)
    page = address & ~0xfff
    uc.mem_map(page, 0x2000)
    uc.mem_write(address, body)
    if memory:
        uc.mem_map(MEMORY_BASE & ~0xfff, 0x1000)
        def check_access(_uc, _access, addr, size, _value, _data):
            if not MEMORY_BASE <= addr < addr + size <= MEMORY_BASE + MEMORY_SIZE:
                raise ValueError(f"reference memory access outside probe window: {addr:#x}+{size}")
        uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, check_access)
    results = []
    for i, (values, flags) in enumerate(inputs):
        if memory:
            uc.mem_write(MEMORY_BASE, memory_bytes(i))
        for reg, value in zip(registers, values, strict=True):
            uc.reg_write(reg, value)
        uc.reg_write(UC_X86_REG_EFLAGS, flags | 2)
        for reg, value in zip(xmm_registers, xmm_inputs(i) if xmm_registers else (), strict=True):
            uc.reg_write(reg, value)
        uc.emu_start(address, address + len(body), count=1)
        if uc.reg_read(UC_X86_REG_EIP) != address + len(body):
            raise ValueError(f"unexpected original next PC at {address:#x}")
        result = [uc.reg_read(reg) for reg in registers] + [uc.reg_read(UC_X86_REG_EFLAGS) & MODELED_FLAGS]
        result.extend(uc.reg_read(reg) for reg in xmm_registers)
        if memory:
            result.extend(uc.mem_read(MEMORY_BASE, MEMORY_SIZE))
        results.append(result)
    return results

def compare(case, expected, actual, initial_registers=None):
    count = case.get("shift_count")
    if count == "cl":
        count = initial_registers[1] & 31
    mask = flag_mask(case["mnemonic"], count)
    differences = [reg for reg, left, right in zip(REGISTERS, expected[:8], actual[:8], strict=True)
                   if left != right]
    differences += [name for name, bit in FLAGS.items()
                    if mask & bit and (expected[8] ^ actual[8]) & bit]
    offset = 9
    if case.get("sse"):
        differences += [reg for i, reg in enumerate(XMM_REGISTERS)
                        if expected[offset + i] != actual[offset + i]]
        offset += len(XMM_REGISTERS)
    if expected[offset:] != actual[offset:]:
        differences.append("memory")
    return differences

def run_probe(cases, inputs, directory, memory=False):
    directory.mkdir(parents=True, exist_ok=True)
    source = directory / "probe.rs"
    binary = directory / ("probe.exe" if sys.platform == "win32" else "probe")
    simd = any(case.get("sse") for case in cases)
    rendered = rust_source(cases, memory)
    compiler = subprocess.check_output(["rustc", "--version", "--verbose"], text=True)
    key = content_digest([rendered, compiler, "-O"])
    stamp = directory / "probe.sha256"
    if not binary.is_file() or not stamp.is_file() or stamp.read_text().strip() != key:
        source.write_text(rendered, encoding="utf-8")
        subprocess.run(["rustc", "-O", str(source), "-o", str(binary)], check=True)
        stamp.write_text(key + "\n")
    batches = [list(memory_inputs(case, inputs)) if memory else inputs for case in cases]
    data = "".join(" ".join(map(str, [i, *values, flags, *([j] if memory else []),
                                      *(xmm_inputs(j) if simd else [])])) + "\n"
                   for i, batch in enumerate(batches) for j, (values, flags) in enumerate(batch))
    completed = subprocess.run([str(binary.resolve())], input=data, capture_output=True, text=True, check=True)
    actual = [[int(value) for value in line.split()] for line in completed.stdout.splitlines()]
    if len(actual) != len(cases) * len(inputs) or any(len(row) != 9 + (8 if simd else 0) + (MEMORY_SIZE if memory else 0) for row in actual):
        raise ValueError("unexpected Rust probe output")
    failures = []
    by_form = defaultdict(lambda: {"instructions": 0, "cases": 0, "failed_cases": 0})
    for i, case in enumerate(cases):
        stats = by_form[case["form"]]
        stats["instructions"] += 1
        stats["cases"] += len(inputs)
        batch = batches[i]
        expected = original_results(case, batch, memory)
        first = None
        failed = 0
        for j, (want, got) in enumerate(zip(expected, actual[i * len(inputs):(i + 1) * len(inputs)], strict=True)):
            differences = compare(case, want, got, batch[j][0])
            if differences:
                failed += 1
                if first is None:
                    first = {"initial_registers": batch[j][0], "initial_flags": batch[j][1],
                             "expected": want[:9], "actual": got[:9], "differences": differences}
                    offset = 9
                    if simd:
                        offset += 8
                        first["initial_xmm"] = [f"{value:032x}" for value in xmm_inputs(j)]
                        first["expected_xmm"] = [f"{value:032x}" for value in want[9:offset]]
                        first["actual_xmm"] = [f"{value:032x}" for value in got[9:offset]]
                    if memory:
                        first["initial_memory"] = memory_bytes(j).hex()
                        first["memory_differences"] = [[MEMORY_BASE + offset, a, b]
                                                       for offset, (a, b) in enumerate(zip(want[offset:], got[offset:]))
                                                       if a != b]
        if first:
            failures.append({**case, "failed_cases": failed, "first_divergence": first})
            stats["failed_cases"] += failed
    return failures, dict(sorted(by_form.items()))

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installation", type=Path)
    parser.add_argument("--ir", type=Path, default=Path("target/translation-ir"))
    parser.add_argument("--analysis-index", type=Path, default=Path("target/ida-analysis.json"))
    parser.add_argument("--output", type=Path)
    parser.add_argument("--group", choices=("integer", "shifts", "memory", "stack", "sse"), default="integer")
    parser.add_argument("--limit", type=int, default=256)
    parser.add_argument("--per-form", type=int, default=4)
    parser.add_argument("--cases", type=int, default=40)
    parser.add_argument("--seed", type=int, default=0x51)
    args = parser.parse_args(argv)
    if min(args.limit, args.per_form, args.cases) < 1:
        parser.error("limits and case count must be positive")
    started = perf_counter()
    if args.output is None:
        args.output = Path("target/native-ir-probe" + ("-" + args.group if args.group != "integer" else ""))
    image = (args.installation / "Warframe.exe").read_bytes()
    sha = hashlib.sha256(image).hexdigest()
    load_index(args.analysis_index, sha)
    cases = select_cases(image, args.ir, args.limit, args.per_form, args.group)
    if not cases:
        parser.error("no eligible integer IR instructions")
    inputs = list((shift_inputs if args.group == "shifts" else test_inputs)(args.cases, args.seed))
    memory = args.group in ("memory", "stack", "sse")
    failures, forms = run_probe(cases, inputs, args.output, memory)
    total = len(cases) * len(inputs)
    failed = sum(row["failed_cases"] for row in failures)
    summary = {"selected_instruction_addresses": len(cases), "instruction_forms": len(forms),
               "executed_cases": total, "passed_cases": total - failed, "failed_cases": failed,
               "addresses_with_divergences": len(failures),
               "failing_forms": {form: stats for form, stats in forms.items() if stats["failed_cases"]}}
    payload = {"status": "bounded_native_ir_differential_probe", "executable_sha256": sha,
               "group": args.group, "seed": args.seed, "modeled_flags": FLAGS, "register_order": REGISTERS,
               "memory_base": MEMORY_BASE if memory else None,
               "memory_size": MEMORY_SIZE if memory else 0,
               "summary": summary, "forms": forms, "selected_addresses": [row["address"] for row in cases],
               "divergences": failures}
    (args.output / "report.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({**summary, "elapsed_seconds": round(perf_counter() - started, 3)}, indent=2))

if __name__ == "__main__":
    main()

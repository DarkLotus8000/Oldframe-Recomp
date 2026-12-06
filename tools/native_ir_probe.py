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
from capstone.x86 import X86_OP_IMM, X86_OP_REG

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

def select_cases(image, ir, limit, per_form, group="integer"):
    base, sections = pe_sections(image)
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True
    manifest = json.loads((ir / "manifest.json").read_text(encoding="utf-8"))
    mnemonics = SHIFT_OPS if group == "shifts" else SAFE_OPS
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
                    if any("m." in line or "xmm" in line or "x87_" in line for line in lines):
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
                    if any(arg.type not in (X86_OP_REG, X86_OP_IMM)
                           or arg.type == X86_OP_REG and insn.reg_name(arg.reg) not in GPR_NAMES
                           for arg in insn.operands):
                        continue
                    form = insn.mnemonic + " " + ",".join(
                        ("reg" if arg.type == X86_OP_REG else "imm") + str(arg.size * 8)
                        for arg in insn.operands)
                    extra = {}
                    if group == "shifts":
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

def rust_source(cases):
    fields = ", ".join(f"{reg}: u32" for reg in REGISTERS)
    flags = ", ".join(f"{flag}: bool" for flag in FLAGS)
    lines = ["// Generated from local native IR; do not edit.",
             "use std::io::{self, BufRead};",
             f"struct Registers {{ {fields}, {flags} }}",
             "#[allow(unused_variables, unused_mut, unused_assignments, unused_parens)]",
             "fn execute(r: &mut Registers, id: usize) {", "match id {"]
    for number, case in enumerate(cases):
        lines += [f"{number} => {{", *case["lines"], "},"]
    lines += ['_ => panic!("unknown test case"),', "}", "}", "fn main() {",
              "for line in io::stdin().lock().lines() {",
              "let line = line.unwrap();",
              "let values: Vec<u32> = line.split_whitespace().map(|n| n.parse().unwrap()).collect();",
              "let flags = values[9];", "let mut r = Registers {"]
    lines += [f"{reg}: values[{i + 1}]," for i, reg in enumerate(REGISTERS)]
    lines += [f"{flag}: flags & {mask:#x} != 0," for flag, mask in FLAGS.items()]
    lines += ["};", "execute(&mut r, values[0] as usize);",
              "let flags = " + " | ".join(f"((r.{name} as u32) * {mask:#x})" for name, mask in FLAGS.items()) + ";",
              'println!("{} {} {} {} {} {} {} {} {}", ' + ", ".join(f"r.{reg}" for reg in REGISTERS) + ", flags);",
              "}", "}"]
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

def original_results(case, inputs):
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32
    from unicorn.x86_const import (UC_X86_REG_EAX, UC_X86_REG_ECX, UC_X86_REG_EDX, UC_X86_REG_EBX,
                                   UC_X86_REG_ESP, UC_X86_REG_EBP, UC_X86_REG_ESI, UC_X86_REG_EDI,
                                   UC_X86_REG_EFLAGS, UC_X86_REG_EIP)
    registers = (UC_X86_REG_EAX, UC_X86_REG_ECX, UC_X86_REG_EDX, UC_X86_REG_EBX,
                 UC_X86_REG_ESP, UC_X86_REG_EBP, UC_X86_REG_ESI, UC_X86_REG_EDI)
    address = case["address"]
    body = bytes.fromhex(case["bytes"])
    uc = Uc(UC_ARCH_X86, UC_MODE_32)
    page = address & ~0xfff
    uc.mem_map(page, 0x2000)
    uc.mem_write(address, body)
    results = []
    for values, flags in inputs:
        for reg, value in zip(registers, values, strict=True):
            uc.reg_write(reg, value)
        uc.reg_write(UC_X86_REG_EFLAGS, flags | 2)
        uc.emu_start(address, address + len(body), count=1)
        if uc.reg_read(UC_X86_REG_EIP) != address + len(body):
            raise ValueError(f"unexpected original next PC at {address:#x}")
        results.append([uc.reg_read(reg) for reg in registers] +
                       [uc.reg_read(UC_X86_REG_EFLAGS) & MODELED_FLAGS])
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
    return differences

def run_probe(cases, inputs, directory):
    directory.mkdir(parents=True, exist_ok=True)
    source = directory / "probe.rs"
    binary = directory / ("probe.exe" if sys.platform == "win32" else "probe")
    rendered = rust_source(cases)
    compiler = subprocess.check_output(["rustc", "--version", "--verbose"], text=True)
    key = content_digest([rendered, compiler, "-O"])
    stamp = directory / "probe.sha256"
    if not binary.is_file() or not stamp.is_file() or stamp.read_text().strip() != key:
        source.write_text(rendered, encoding="utf-8")
        subprocess.run(["rustc", "-O", str(source), "-o", str(binary)], check=True)
        stamp.write_text(key + "\n")
    data = "".join(" ".join(map(str, [i, *values, flags])) + "\n"
                   for i in range(len(cases)) for values, flags in inputs)
    completed = subprocess.run([str(binary.resolve())], input=data, capture_output=True, text=True, check=True)
    actual = [[int(value) for value in line.split()] for line in completed.stdout.splitlines()]
    if len(actual) != len(cases) * len(inputs) or any(len(row) != 9 for row in actual):
        raise ValueError("unexpected Rust probe output")
    failures = []
    by_form = defaultdict(lambda: {"instructions": 0, "cases": 0, "failed_cases": 0})
    for i, case in enumerate(cases):
        stats = by_form[case["form"]]
        stats["instructions"] += 1
        stats["cases"] += len(inputs)
        expected = original_results(case, inputs)
        first = None
        failed = 0
        for j, (want, got) in enumerate(zip(expected, actual[i * len(inputs):(i + 1) * len(inputs)], strict=True)):
            differences = compare(case, want, got, inputs[j][0])
            if differences:
                failed += 1
                if first is None:
                    first = {"initial_registers": inputs[j][0], "initial_flags": inputs[j][1],
                             "expected": want, "actual": got, "differences": differences}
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
    parser.add_argument("--group", choices=("integer", "shifts"), default="integer")
    parser.add_argument("--limit", type=int, default=256)
    parser.add_argument("--per-form", type=int, default=4)
    parser.add_argument("--cases", type=int, default=40)
    parser.add_argument("--seed", type=int, default=0x51)
    args = parser.parse_args(argv)
    if min(args.limit, args.per_form, args.cases) < 1:
        parser.error("limits and case count must be positive")
    started = perf_counter()
    if args.output is None:
        args.output = Path("target/native-ir-probe" + ("-shifts" if args.group == "shifts" else ""))
    image = (args.installation / "Warframe.exe").read_bytes()
    sha = hashlib.sha256(image).hexdigest()
    load_index(args.analysis_index, sha)
    cases = select_cases(image, args.ir, args.limit, args.per_form, args.group)
    if not cases:
        parser.error("no eligible integer IR instructions")
    inputs = list((shift_inputs if args.group == "shifts" else test_inputs)(args.cases, args.seed))
    failures, forms = run_probe(cases, inputs, args.output)
    total = len(cases) * len(inputs)
    failed = sum(row["failed_cases"] for row in failures)
    summary = {"selected_instruction_addresses": len(cases), "instruction_forms": len(forms),
               "executed_cases": total, "passed_cases": total - failed, "failed_cases": failed,
               "addresses_with_divergences": len(failures),
               "failing_forms": {form: stats for form, stats in forms.items() if stats["failed_cases"]}}
    payload = {"status": "bounded_register_integer_differential_probe", "executable_sha256": sha,
               "group": args.group, "seed": args.seed, "modeled_flags": FLAGS, "register_order": REGISTERS,
               "summary": summary, "forms": forms, "selected_addresses": [row["address"] for row in cases],
               "divergences": failures}
    (args.output / "report.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({**summary, "elapsed_seconds": round(perf_counter() - started, 3)}, indent=2))

if __name__ == "__main__":
    main()

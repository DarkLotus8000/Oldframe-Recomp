"""Link and execute a bounded Remill block inside an x86 Rust process."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from time import perf_counter

from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_REG

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.bridge_vectors import REGISTERS, XMM_REGISTERS, xmm_inputs, test_inputs  # noqa: E402
from tools.remill_tools import external_symbols, find_tool, object_format  # noqa: E402

TARGET = "i686-pc-windows-msvc"
BASE = 0x20800
SIZE = 256
FLAGS = 0xcd5  # CF/PF/AF/ZF/SF/DF/OF; unchanged by the admitted instructions.
SYNTHETIC_PC = 0x401000
# MOV EAX,[ECX]; BSWAP EAX; MOV [EDX],EAX; XORPS XMM0,XMM1; MOVSS XMM2,XMM0.
SYNTHETIC_BODY = bytes.fromhex("8b010fc889020f57c1f30f10d0")
NATIVE_BEFORE = bytes.fromhex("f7d3")  # NOT EBX
NATIVE_AFTER = bytes.fromhex("89c6")  # MOV ESI,EAX
NATIVE_PC = 0x30000
CALL_PC = 0x402000
CALLEE_PC = 0x403000
CALLEE_BODY = bytes.fromhex("89c8f7d0c3")  # MOV EAX,ECX; NOT EAX; RET.
CALL_BODY = b"\xe8" + (CALLEE_PC - CALL_PC - 5).to_bytes(4, "little") + bytes.fromhex("89c7")
CALLEE_NAME = f"sub_{CALLEE_PC:x}"
MEMORY_HELPERS = {f"___remill_{op}_memory_{width}" for op in ("read", "write")
                  for width in (8, 16, 32, 64)}
FLAG_HELPERS = {f"___remill_flag_computation_{name}"
                for name in ("carry", "overflow", "sign", "zero")}
HELPERS = {"___remill_missing_block", "___remill_undefined_8", "__fltused"} | MEMORY_HELPERS | FLAG_HELPERS
def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))

def digest(data):
    return hashlib.sha256(data).hexdigest()

def run(command, **kwargs):
    result = subprocess.run([str(x) for x in command], capture_output=True,
                            text=True, errors="replace", timeout=180, **kwargs)
    if result.returncode:
        hint = ""
        if "STL1000" in result.stderr:
            hint = "\nInstall a compatible standalone Clang (the current MSVC headers require a newer compiler), or pass --clang with its full path. Keep the existing Remill LLVM tools."
        raise RuntimeError(f"{command[0]} failed ({result.returncode}):\n{result.stderr[-5000:]}\n{result.stdout[-1000:]}{hint}")
    return result.stdout

def clang_version(output):
    match = re.search(r"\bclang version (\d+)(?:\.(\d+))?(?:\.(\d+))?", output)
    return tuple(int(part or 0) for part in match.groups()) if match else (0, 0, 0)

def bridge_compiler(llc):
    # The C++ shim need not use the LLVM version that produced the bitcode.
    # New MSVC headers can reject the older Clang bundled with Remill.
    candidates = []
    for directory in os.get_exec_path():
        path = Path(directory) / "clang++.exe"
        if path.is_file():
            candidates.append(path)
    for root in (Path(os.environ.get("ProgramFiles", r"C:\Program Files")),
                 Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))):
        candidates.append(root / "LLVM/bin/clang++.exe")
        candidates.extend(root.glob("Microsoft Visual Studio/*/*/VC/Tools/Llvm/*/bin/clang++.exe"))
    if os.environ.get("VSINSTALLDIR"):
        candidates.extend(Path(os.environ["VSINSTALLDIR"]).glob("VC/Tools/Llvm/*/bin/clang++.exe"))
    candidates.extend(Path(r"D:\VS_Sucks").glob("VC/Tools/Llvm/*/bin/clang++.exe"))
    bundled = find_tool("clang++", str(llc))
    if bundled:
        candidates.append(bundled)
    versions = []
    for path in dict.fromkeys(path.resolve() for path in candidates if path.is_file()):
        try:
            version = clang_version(run([path, "--version"]))
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            continue
        if version[0]:
            versions.append((version, path))
    return max(versions, key=lambda item: item[0])[1] if versions else None

def entry_signature(ir, name, kind="define", result_type="ptr", parameter_types=("ptr", "i32", "ptr")):
    # Require the ordinary C ABI and actual LLVM prototype. Attributes like
    # dereferenceable(N) can occur inside opaque-pointer parameter lists.
    line = re.search(r"^" + kind + r"\s+([^\n@]+)@" + re.escape(name) + r"\(((?:[^()\n]|\([^()\n]*\))*)\)", ir, re.M)
    if not line:
        raise ValueError(f"missing LLVM {kind} for {name}")
    prefix, parameters = line.groups()
    if not re.fullmatch(r"(?:(?:dso_local|dso_preemptable|external|ccc|noundef|nonnull|noalias|zeroext|signext)\s+)*" +
                        re.escape(result_type) + r"\s*", prefix):
        raise ValueError(f"unsupported return type or calling convention: {prefix}")
    args = parameters.split(",")
    if len(args) != len(parameter_types) or any(not re.match(r"^\s*" + ty + r"(?:\s|$)", arg)
                                               for ty, arg in zip(parameter_types, args)):
        raise ValueError(f"unsupported parameters for {name}: {parameters}")
    if re.search(r"\b(?:sret|byval|byref|inalloca|preallocated|nest|swiftself|swifterror|inreg)\b", parameters):
        raise ValueError(f"unsupported ABI attributes for {name}")
    return line[0]

def check_bitcode(path):
    body = path.read_bytes()
    if len(body) < 16 or not body.startswith((b"BC\xc0\xde", b"\xde\xc0\x17\x0b")):
        raise ValueError(f"invalid bitcode: {path.resolve()} ({len(body)} bytes)")
    return body

def check_module(dis, bitcode, name):
    check_bitcode(bitcode)
    ir = run([dis, bitcode, "-o", "-"])
    triple = re.search(r'^target triple = "([^"]+)"', ir, re.M)
    layout = re.search(r'^target datalayout = "([^"]+)"', ir, re.M)
    if not triple or not re.match(r"i[3-6]86-.*(?:windows|win32)", triple[1]) or not layout:
        raise ValueError("expected an x86 Windows bitcode target and data layout")
    signature = entry_signature(ir, name)
    boundary = entry_signature(ir, "__remill_missing_block", "declare")
    memory_signatures = {}
    for width in (8, 16, 32, 64):
        for op, result, params in (
                ("read", f"i{width}", ("ptr", "i32")),
                ("write", "ptr", ("ptr", "i32", f"i{width}"))):
            helper = f"__remill_{op}_memory_{width}"
            if re.search(r"^declare\s+[^\n@]+@" + helper + r"\(", ir, re.M):
                memory_signatures[helper] = entry_signature(ir, helper, "declare", result, params)
    guest_signatures = {}
    for guest in re.findall(r"^declare\s+[^\n@]+@(sub_[0-9a-fA-F]+)\(", ir, re.M):
        guest_signatures[guest] = entry_signature(ir, guest, "declare")
    return {"target_triple": triple[1], "data_layout": layout[1],
            "entry_signature": signature, "boundary_signature": boundary,
            "memory_signatures": memory_signatures, "guest_signatures": guest_signatures}

def xmm_words(value):
    return [(value >> shift) & 0xffffffff for shift in range(0, 128, 32)]

def prepare_original_memory(block, values, initial):
    """Place every straight-line base and loaded pointer inside the bounded arena."""
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True
    actual = {name: BASE + 16 + index * 12 for index, name in enumerate(REGISTERS)}
    actual["esp"] = BASE + 96
    for name, value in actual.items():
        values[REGISTERS.index(name)] = value ^ (0xffffffff if name == "ebx" else 0)
    cursor = BASE + 160
    for insn in decoder.disasm(block["body"], block["start"]):
        memory = next((operand.mem for operand in insn.operands
                       if operand.type == X86_OP_MEM and insn.mnemonic != "lea"), None)
        if memory is None:
            continue
        base = insn.reg_name(memory.base)
        address = actual[base] + memory.disp
        if not BASE <= address <= BASE + SIZE - 4:
            raise ValueError(f"cannot sandbox original memory operand at {insn.address:#x}")
        if insn.mnemonic == "mov" and insn.operands[0].type == X86_OP_REG:
            destination = insn.reg_name(insn.operands[0].reg)
            if destination in REGISTERS:
                initial[address - BASE:address - BASE + 4] = cursor.to_bytes(4, "little")
                actual[destination] = cursor
                cursor += 8
    memory = block["leaf"].get("memory")
    if memory and memory["base"] != "esp":
        address = actual[memory["base"]] + memory["disp"]
        if not BASE <= address <= BASE + SIZE - 4:
            raise ValueError("native leaf memory base escaped the bounded arena")

def probe_inputs(block, count):
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32
    from unicorn import x86_const
    regs = [getattr(x86_const, "UC_X86_REG_" + reg.upper()) for reg in REGISTERS]
    xmm = [getattr(x86_const, "UC_X86_REG_" + reg.upper()) for reg in XMM_REGISTERS]
    uc = Uc(UC_ARCH_X86, UC_MODE_32)
    uc.mem_map(block["start"] & ~0xfff, 0x2000)
    uc.mem_write(block["start"], block["body"])
    if block["kind"] == "synthetic_call":
        uc.mem_write(CALLEE_PC, CALLEE_BODY)
    elif block["kind"] in {"native_leaf_call", "original_leaf_call"}:
        leaf = block["leaf"]
        mapped = {block["start"] & ~0xfff, (block["start"] & ~0xfff) + 0x1000}
        for page in {leaf["start"] & ~0xfff, (leaf["start"] + len(leaf["body"]) - 1) & ~0xfff} - mapped:
            uc.mem_map(page, 0x1000)
        uc.mem_write(leaf["start"], leaf["body"])
    uc.mem_map(BASE & ~0xfff, 0x1000)
    uc.mem_map(NATIVE_PC, 0x1000)
    uc.mem_write(NATIVE_PC, NATIVE_BEFORE)
    uc.mem_write(NATIVE_PC + 16, NATIVE_AFTER)
    inputs, expected = [], []
    for i, (values, flags) in enumerate(test_inputs(count, 0x51)):
        values = values.copy()
        flags = (flags | ((i & 1) << 4)) & FLAGS
        if block["kind"] == "synthetic":
            values[1], values[2] = BASE + 16 + i % 16, BASE + 128 + i % 16
        elif block["kind"] in {"synthetic_call", "native_leaf_call", "original_leaf_call"}:
            values[4] = BASE + 64 + i % 16
            memory = block.get("leaf", {}).get("memory")
            if memory and memory["base"] != "esp":
                reg = memory["base"]
                value = (BASE + 144 + i % 16 - memory["disp"]) & 0xffffffff
                values[REGISTERS.index(reg)] = value ^ (0xffffffff if reg == "ebx" else 0)
        elif block.get("memory_operand"):
            memory = block["memory_operand"]
            base = memory["base"]
            offset = 16 * (i % 3) if memory["aligned"] else i % 16
            value = (BASE + 128 + offset - memory["disp"]) & 0xffffffff
            # The native prefix executes NOT EBX before Remill.
            values[REGISTERS.index(base)] = value ^ (0xffffffff if base == "ebx" else 0)
        initial = bytearray((offset * 37 + i * 53) & 255 for offset in range(SIZE))
        if block["kind"] == "original_leaf_call":
            prepare_original_memory(block, values, initial)
        uc.mem_write(BASE, bytes(initial))
        for reg, value in zip(regs, values):
            uc.reg_write(reg, value)
        uc.reg_write(x86_const.UC_X86_REG_EFLAGS, flags | 2)
        vectors = xmm_inputs(i)
        for reg, value in zip(xmm, vectors, strict=True):
            uc.reg_write(reg, value)
        uc.emu_start(NATIVE_PC, NATIVE_PC + len(NATIVE_BEFORE), count=1)
        uc.emu_start(block["start"], block["end"], count=100)
        pc = uc.reg_read(x86_const.UC_X86_REG_EIP)
        if pc != block["end"]:
            raise ValueError(f"reference did not reach fallthrough: {pc:#x}")
        uc.emu_start(NATIVE_PC + 16, NATIVE_PC + 16 + len(NATIVE_AFTER), count=1)
        expected.append([uc.reg_read(reg) for reg in regs] +
                        [uc.reg_read(x86_const.UC_X86_REG_EFLAGS) & FLAGS, pc,
                         *[word for reg in xmm for word in xmm_words(uc.reg_read(reg))],
                         *uc.mem_read(BASE, SIZE)])
        inputs.append([*values, flags, block["start"], i,
                       *[word for vector in vectors for word in xmm_words(vector)], *initial])
    return inputs, expected

def compare_batch(binary, blocks, count):
    batches = [probe_inputs(block, count) for block in blocks]
    output = run([binary], input="".join(" ".join(map(str, row)) + "\n"
                                         for inputs, _ in batches for row in inputs))
    actual = [[int(value) for value in row.split()] for row in output.splitlines()]
    if len(actual) != count * len(blocks) or any(len(row) != 10 + 32 + SIZE for row in actual):
        raise ValueError("unexpected native results")
    results = []
    for index, (inputs, expected) in enumerate(batches):
        observed = actual[index * count:(index + 1) * count]
        mask = blocks[index].get("flags_mask", FLAGS)
        for want, got in zip(expected, observed, strict=True):
            want[8] &= mask
            got[8] &= mask
        mismatches = [{"input": inputs[i], "expected": want, "actual": got}
                      for i, (want, got) in enumerate(zip(expected, observed, strict=True)) if want != got]
        results.append({"cases": count, "passed": count - len(mismatches), "failed": len(mismatches),
                        "first_divergence": mismatches[0] if mismatches else None})
    return results

def inspect_block(block, dis, nm):
    name = block["name"]
    signature = check_module(dis, block["bitcode"], name)
    obj = block["object"]
    if object_format(obj.read_bytes()) != "COFF-x86":
        raise ValueError("object is not x86 COFF")
    undefined = external_symbols(nm, obj, "undefined")
    required = {"___remill_missing_block"}
    if block["kind"] == "synthetic_call":
        required.add("_" + CALLEE_NAME)
    elif "leaf" in block:
        required.add(f"_sub_{block['leaf']['start']:x}")
    if not required <= set(undefined) <= HELPERS | required:
        raise ValueError(f"unimplemented or missing probe dependency: {undefined}")
    for symbol in required - {"___remill_missing_block"}:
        if symbol[1:] not in signature["guest_signatures"]:
            raise ValueError(f"missing guest call ABI for {symbol}")
    if "_" + name not in external_symbols(nm, obj, "defined"):
        raise ValueError(f"missing entry symbol {name}")
    for helper in MEMORY_HELPERS:
        if helper in undefined and helper[1:] not in signature["memory_signatures"]:
            raise ValueError(f"missing LLVM declaration for {helper}")
    return {"kind": block["kind"], "start": hex(block["start"]), "end": hex(block["end"]),
            "native_leaf": hex(block["leaf"]["start"]) if "leaf" in block else None,
            "native_leaf_bytes": block["leaf"]["body"].hex() if "leaf" in block else None,
            "object": str(obj), "entry": name, "undefined_symbols": undefined,
            "native_before": NATIVE_BEFORE.hex(), "native_after": NATIVE_AFTER.hex(),
            "body": block["body"].hex(), **signature}

def build_and_run(blocks, args, dis, nm, clang, sources):
    evidence = [inspect_block(block, dis, nm) for block in blocks]
    layouts = {(row["target_triple"], row["data_layout"]) for row in evidence}
    if len(layouts) != 1:
        raise ValueError("incompatible bitcode targets in batch")
    # Use the maximum alignment/size contract declared by any selected entry.
    sizes, alignments = [1], [1]
    for row in evidence:
        state_param = row["entry_signature"].split("@", 1)[1].split(",", 1)[0]
        sizes.extend(map(int, re.findall(r"\bdereferenceable\((\d+)\)", state_param)))
        alignments.extend(map(int, re.findall(r"\balign (\d+)", state_param)))
    directory = args.output / "batch"
    directory.mkdir(parents=True, exist_ok=True)
    shim = directory / "bridge.obj"
    binary = directory / "bridge.exe"
    (directory / "dispatch.inc").write_text(sources["dispatch"], encoding="utf-8")
    run([clang, "--target=" + TARGET, "-std=c++17", "-O2",
         "-DADDRESS_SIZE_BITS=32", "-DREMILL_DISABLE_INT128",
         "-DPROBE_STATE_BYTES=" + str(max(sizes)),
         "-DPROBE_STATE_ALIGN=" + str(max(alignments)), "-I", directory.resolve(),
         "-I", args.remill_root / "install/include", "-I", args.remill_root / "include",
         "-c", ROOT / "tools/remill_bridge_probe.cpp", "-o", shim])
    if object_format(shim.read_bytes()) != "COFF-x86":
        raise ValueError("bridge object is not x86 COFF")
    native = directory / "native_steps.rs"
    native.write_text(sources["native_steps"], encoding="utf-8")
    run(["rustc", "--edition=2021", "--target", TARGET, "-O",
         ROOT / "tools/remill_bridge_probe.rs", "-C", f"link-arg={shim.resolve()}",
         *[f"-Clink-arg={block['object'].resolve()}" for block in blocks], "-o", binary],
        env={**os.environ, "OLDFRAME_NATIVE_PROBE": str(native.resolve())})
    # Inspect the linked executable itself, not just its build target.
    from struct import unpack_from
    pe = binary.read_bytes()
    if pe[:2] != b"MZ" or unpack_from("<H", pe, unpack_from("<I", pe, 60)[0] + 4)[0] != 0x14c:
        raise ValueError("linked executable is not x86 PE")
    return [{**row, **comparison} for row, comparison in
            zip(evidence, compare_batch(binary.resolve(), blocks, args.cases), strict=True)]

def lift_synthetic(lifter, llc, dis, directory, pc=SYNTHETIC_PC, source=SYNTHETIC_BODY,
                   kind="synthetic"):
    directory.mkdir(parents=True, exist_ok=True)
    bitcode, obj = directory / "lifted.bc", directory / "lifted.obj"
    # Remill frontier generation uses a fresh temporary output path.
    temporary = directory / "lifted.tmp"
    temporary.unlink(missing_ok=True)
    bitcode.unlink(missing_ok=True)
    obj.unlink(missing_ok=True)
    run([lifter, "--arch=x86", "--os=windows", f"--address={pc}",
         f"--entry_address={pc}", f"--bytes={source.hex()}",
         f"--bc_out={temporary.resolve()}", "--logtostderr"])
    body = check_bitcode(temporary)
    name = f"sub_{pc:x}"
    check_module(dis, temporary, name)
    temporary.replace(bitcode)
    print(f"Synthetic bitcode: {bitcode.resolve()} ({len(body)} bytes)", flush=True)
    run([llc, "-O2", "-filetype=obj", bitcode, "-o", obj])
    return {"kind": kind, "start": pc, "end": pc + len(source), "name": name,
            "body": source, "bitcode": bitcode, "object": obj}

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installation", type=Path)
    parser.add_argument("--remill-root", type=Path, default=Path(r"C:\Tools\remill"))
    parser.add_argument("--objects", type=Path, default=Path("target/remill-objects/manifest.json"))
    parser.add_argument("--audit", type=Path, default=Path("target/remill-audit.json"))
    parser.add_argument("--bitcode-dir", type=Path, default=Path("target/remill-frontier"))
    parser.add_argument("--output", type=Path, default=Path("target/remill-bridge-probe"))
    parser.add_argument("--clang", type=Path)
    parser.add_argument("--cases", type=int, default=64)
    parser.add_argument("--ir", type=Path, default=Path("target/translation-ir"))
    parser.add_argument("--native-leaves", type=int, default=8, help="maximum synthetic callers of actual native IR")
    parser.add_argument("--original-callers", type=int, default=16, help="maximum eligible existing caller artifacts")
    parser.add_argument("--limit", type=int, default=32, help="maximum existing artifacts; 0 selects all eligible")
    args = parser.parse_args(argv)
    if args.cases < 1 or min(args.limit, args.native_leaves, args.original_callers) < 0:
        parser.error("--cases must be positive and --limit nonnegative")
    started = perf_counter()
    image = (args.installation / "Warframe.exe").read_bytes()
    objects, audit = read_json(args.objects), read_json(args.audit)
    if digest(image) != objects["executable_sha256"] or digest(image) != audit["executable_sha256"]:
        parser.error("reports belong to a different executable")
    if TARGET not in run(["rustup", "target", "list", "--installed"]).splitlines():
        parser.error(f"install the x86 Rust standard library: rustup target add {TARGET}")
    llc, nm = Path(objects["llc"]), Path(objects["llvm_nm"])
    dis = find_tool("llvm-dis", audit["summary"].get("llvm_opt"))
    clang = args.clang or bridge_compiler(llc)
    if not clang or not dis:
        parser.error("clang++ and llvm-dis are required; supply --clang if necessary")
    compiler_version = run([clang, "--version"]).splitlines()[0]
    print(f"Bridge compiler: {clang} ({compiler_version})", flush=True)
    lifter = args.remill_root / "install/bin/remill-lift-17.exe"
    # These three components passed full JSON/source parity at fae1549.
    # Keep only the independent Python build and execution reference.
    args.output.mkdir(parents=True, exist_ok=True)
    selection_path = args.output / "selection.json"
    sources_path = args.output / "sources.json"
    native = ["cargo", "run", "--release", "--offline", "--locked", "--manifest-path",
              "tools/native-cli/Cargo.toml", "--target-dir", "target/native-cli", "--bin"]
    run([*native, "oldframe-remill-bridge-select", "--", args.installation,
         "--objects", args.objects, "--audit", args.audit, "--bitcode-dir", args.bitcode_dir,
         "--ir", args.ir, "--limit", str(args.limit), "--native-leaves", str(args.native_leaves),
         "--original-callers", str(args.original_callers), "--output", selection_path])
    run([*native, "oldframe-remill-bridge-sources", "--", "--selection", selection_path,
         "--output", sources_path])
    selection, sources = read_json(selection_path), read_json(sources_path)
    def decode_block(row):
        row = dict(row)
        row["body"] = bytes.fromhex(row["body"])
        if "leaf" in row:
            row["leaf"] = decode_block(row["leaf"])
        for name in ("object", "bitcode"):
            if name in row:
                row[name] = Path(row[name])
        return row
    existing = [decode_block(row) for row in selection["existing"]]
    eligible = selection["eligible_native_leaves"]
    originals = [decode_block(row) for row in selection["original_callers"]]
    caller_counts = selection["original_caller_selection"]
    blocks = []
    for row in sources["synthetic_artifacts"]:
        row = decode_block(row)
        directory = ({"synthetic": "synthetic", "synthetic_call": "synthetic-call"}.get(row["kind"])
                     or f"native-leaf-{row['leaf']['start']:x}")
        block = lift_synthetic(lifter, llc, dis, args.output / directory,
                               row["start"], row["body"], row["kind"])
        if "leaf" in row:
            block["leaf"] = row["leaf"]
        blocks.append(block)
    blocks.extend(existing + originals)
    print(f"Linking {len(blocks)} entries ({len(existing) + len(originals)} existing artifacts) in one x86 executable", flush=True)
    results = build_and_run(blocks, args, dis, nm, clang, sources)
    report = {"status": "bounded_x86_ffi_execution_probe", "target": TARGET,
              "bridge_compiler": str(clang), "bridge_compiler_version": compiler_version,
              "existing_candidate_found": bool(existing), "existing_artifacts": len(existing), "original_callers": len(originals),
              "eligible_native_leaves": len(eligible), "original_caller_selection": caller_counts,
              "results": results,
              "elapsed_seconds": round(perf_counter() - started, 3)}
    (args.output / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"existing_candidate_found": bool(existing), "existing_artifacts": len(existing),
                      "existing_instruction_bytes": sum(len(block["body"]) for block in existing),
                      "native_callee_cases": results[1]["cases"],
                      "native_callee_passed": results[1]["passed"],
                      "eligible_native_leaves": len(eligible),
                      "actual_native_callees": len({row["native_leaf"] for row in results if row["native_leaf"]}),
                      "actual_native_callee_cases": sum(row["cases"] for row in results if row["native_leaf"]),
                      "actual_native_callee_passed": sum(row["passed"] for row in results if row["native_leaf"]),
                      "original_callers": len(originals),
                      "original_caller_selection": caller_counts,
                      "original_caller_cases": sum(row["cases"] for row in results if row["kind"] == "original_leaf_call"),
                      "original_caller_passed": sum(row["passed"] for row in results if row["kind"] == "original_leaf_call"),
                      "first_divergences": [{"start": row["start"], "failed": row["failed"],
                                             "first_divergence": row["first_divergence"]}
                                            for row in results if row["failed"]][:3],
                      "passed": sum(row["passed"] for row in results),
                      "failed": sum(row["failed"] for row in results),
                      "elapsed_seconds": report["elapsed_seconds"]}, indent=2))
    if any(row["failed"] for row in results):
        sys.exit(1)

if __name__ == "__main__":
    main()

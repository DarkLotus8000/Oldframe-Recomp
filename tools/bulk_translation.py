"""Measure executable-wide decoding and reusable instruction-semantic coverage.

This is deliberately separate from startup admission. It classifies every IDA
recognized function independently, so an unsupported instruction or unresolved
edge does not prevent already-supported code from being generated later.
"""

from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import os
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from time import perf_counter

from capstone import Cs, CS_ARCH_X86, CS_MODE_32, __version__ as capstone_version
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from analysis_index import content_digest, decode_address_deltas, load_index, read_cache  # noqa: E402
import lift  # noqa: E402
from lift import pe_sections  # noqa: E402
from startup_lift import translate  # noqa: E402

def _form(instruction):
    kinds = {X86_OP_REG: "reg", X86_OP_IMM: "imm", X86_OP_MEM: "mem"}
    operands = ",".join(f"{kinds.get(item.type, 'other')}:{item.size}"
                        for item in instruction.operands)
    return f"{instruction.mnemonic} {operands}".rstrip()

_IMAGE = None
_IMAGE_BASE = None
_MAPPINGS = None

def _initialize_worker(executable):
    global _IMAGE, _IMAGE_BASE, _MAPPINGS
    _IMAGE = Path(executable).read_bytes()
    _IMAGE_BASE, _MAPPINGS = pe_sections(_IMAGE)

def _address_bytes(address, size=15):
    rva = address - _IMAGE_BASE
    for section_rva, section_size, offset in _MAPPINGS:
        if section_rva <= rva < section_rva + section_size:
            begin = offset + rva - section_rva
            available = section_rva + section_size - rva
            return _IMAGE[begin:begin + min(size, available)]
    return b""

def _classify(function):
    fixture_body = None
    if isinstance(function, tuple):
        start, fixture_body, expected = function
        function = {"start": start, "end": start + len(fixture_body),
                    "instruction_count": expected,
                    "basic_blocks": [[0, len(fixture_body), []]]}
    else:
        start = function["start"]
        expected = function.get("instruction_count", 0)
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True
    decoded = supported = 0
    unsupported = Counter()
    unresolved_control = Counter()
    instruction_status = {}
    unsupported_at = {}
    samples = {}
    if fixture_body is not None:
        addresses = [item.address for item in decoder.disasm(fixture_body, start)]
    else:
        addresses = decode_address_deltas(function["instruction_deltas"], start)
    for address in addresses:
        body = (fixture_body[address - start:] if fixture_body is not None
                else _address_bytes(address))
        instructions = list(decoder.disasm(body, address, count=1))
        if not instructions or instructions[0].address != address:
            unsupported["decode-failure"] += 1
            unsupported_at[address] = "decode-failure"
            samples.setdefault("decode-failure", address)
            instruction_status[address] = "unsupported"
            continue
        instruction = instructions[0]
        decoded += 1
        operands = instruction.operands
        direct_control = (instruction.mnemonic in {"int3", "ret"} or (
            instruction.mnemonic in {"call", "jmp", *lift.CONDITIONS}
            and len(operands) == 1 and operands[0].type == X86_OP_IMM))
        indirect_control = (instruction.mnemonic in {"call", "jmp"}
                            and len(operands) == 1 and operands[0].type != X86_OP_IMM)
        if direct_control:
            supported += 1
            instruction_status[address] = ("trap" if instruction.mnemonic == "int3"
                                           else "supported")
        elif indirect_control:
            unresolved_control[_form(instruction)] += 1
            instruction_status[address] = "unresolved"
        else:
            try:
                translate(instruction)
                supported += 1
                instruction_status[address] = "supported"
            except (KeyError, TypeError, ValueError, IndexError, AttributeError):
                form = _form(instruction)
                unsupported[form] += 1
                unsupported_at[address] = form
                samples.setdefault(form, address)
                instruction_status[address] = "unsupported"
    block_counts = Counter()
    block_statuses = []
    unlockable_blocks = Counter()
    for start_delta, end_delta, _ in function.get("basic_blocks", ()):
        first = bisect.bisect_left(addresses, start + start_delta)
        last = bisect.bisect_left(addresses, start + end_delta, lo=first)
        block_addresses = addresses[first:last]
        statuses = {instruction_status.get(address, "unsupported")
                    for address in block_addresses}
        if not block_addresses or "unsupported" in statuses:
            status = "blocked"
            blockers = {unsupported_at[address] for address in block_addresses
                        if address in unsupported_at}
            if len(blockers) == 1 and "unresolved" not in statuses:
                unlockable_blocks[next(iter(blockers))] += 1
        elif "unresolved" in statuses:
            status = "supported_with_unresolved_exit"
        elif "trap" in statuses:
            status = "translated_trap"
        else:
            status = "fully_supported"
        block_counts[status] += 1
        block_statuses.append(status)
    return {
        "start": start,
        "expected": expected,
        "decoded": decoded,
        "supported": supported,
        "decode_failures": expected - decoded,
        "basic_blocks": dict(block_counts),
        # Aligned with the index's basic_blocks array so later generation can
        # schedule independent blocks without repeating semantic analysis.
        "block_statuses": block_statuses,
        "unsupported": dict(unsupported),
        "unsupported_samples": samples,
        "unlockable_blocks": dict(unlockable_blocks),
        "unresolved_control": dict(unresolved_control),
    }

def _translator_digest():
    return content_digest([capstone_version, *(
        hashlib.sha256((ROOT / path).read_bytes()).hexdigest()
        for path in ("lift.py", "startup_lift.py", "analysis_index.py",
                     "tools/bulk_translation.py")
    )])

def semantic_cache_entries(path, executable_sha, translator):
    cache = read_cache(path)
    if (cache.get("executable_sha256") == executable_sha
            and cache.get("translator_sha256") == translator):
        return cache.get("functions", {})
    return {}

def census(executable, index, cache_path, workers):
    image = executable.read_bytes()
    executable_sha = hashlib.sha256(image).hexdigest()
    if index["executable_sha256"] != executable_sha:
        raise ValueError("analysis index belongs to a different executable")
    translator = _translator_digest()
    cached = semantic_cache_entries(cache_path, executable_sha, translator)

    results, tasks = [], []
    cache_hits = 0
    for function in index["functions"]:
        start = function["start"]
        content = content_digest(function)
        key = str(start)
        old = cached.get(key)
        if old and old.get("content_sha256") == content:
            results.append(old["result"])
            cache_hits += 1
        else:
            tasks.append((function, content))

    work = [function for function, _ in tasks]
    if work:
        if workers == 1:
            _initialize_worker(executable)
            results.extend(map(_classify, work))
        else:
            with ProcessPoolExecutor(max_workers=workers, initializer=_initialize_worker,
                                     initargs=(executable,)) as pool:
                results.extend(pool.map(_classify, work, chunksize=64))

    new_cache = {}
    old_by_start = {int(key): value for key, value in cached.items()}
    content_by_start = {function["start"]: content for function, content in tasks}
    for result in results:
        start = result["start"]
        content = content_by_start.get(start)
        if content is None and start in old_by_start:
            content = old_by_start[start].get("content_sha256")
        if content:
            new_cache[str(start)] = {"content_sha256": content, "result": result}
    cache_payload = {"executable_sha256": executable_sha, "translator_sha256": translator,
                     "functions": new_cache}
    rendered = json.dumps(cache_payload, separators=(",", ":")) + "\n"
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    if not cache_path.exists() or cache_path.read_text(encoding="utf-8") != rendered:
        cache_path.write_text(rendered, encoding="utf-8", newline="\n")

    forms = Counter()
    form_functions = Counter()
    form_potential = Counter()
    unlockable_functions = Counter()
    unlockable_blocks = Counter()
    samples = {}
    unresolved = Counter()
    for result in results:
        forms.update(result["unsupported"])
        unresolved.update(result["unresolved_control"])
        unlockable_blocks.update(result["unlockable_blocks"])
        for form, address in result["unsupported_samples"].items():
            examples = samples.setdefault(form, [])
            if len(examples) < 3 and address not in examples:
                examples.append(address)
        if (len(result["unsupported"]) == 1 and not result["unresolved_control"]
                and not result["decode_failures"]):
            unlockable_functions[next(iter(result["unsupported"]))] += 1
        for form in result["unsupported"]:
            form_functions[form] += 1
            form_potential[form] += result["expected"]
    decoded = sum(item["decoded"] for item in results)
    supported = sum(item["supported"] for item in results)
    complete = sum(item["decoded"] == item["supported"] == item["expected"] for item in results)
    block_counts = Counter()
    for item in results:
        block_counts.update(item.get("basic_blocks", {}))
    return {
        "executable_sha256": executable_sha,
        "recognized_functions": len(index["functions"]),
        "recognized_instruction_instances": index.get("recognized_function_instructions"),
        "decoded_instruction_instances": decoded,
        "translator_supported_instruction_instances": supported,
        # Differential coverage is maintained by the startup verifier and is
        # not yet mapped onto the executable-wide index.
        "execution_verified_instructions": None,
        "fully_supported_functions": complete,
        "recognized_basic_blocks": sum(block_counts.values()),
        "fully_supported_basic_blocks": block_counts["fully_supported"],
        "supported_blocks_with_unresolved_exit":
            block_counts["supported_with_unresolved_exit"],
        "translated_trap_blocks": block_counts["translated_trap"],
        "blocked_basic_blocks": block_counts["blocked"],
        "decode_failures": sum(item.get("decode_failures", 0) for item in results),
        "cache_hits": cache_hits,
        "cache_misses": len(tasks),
        "unresolved_indirect_control_transfers": sum(unresolved.values()),
        "unresolved_indirect_forms": [
            {"form": form, "instances": count}
            for form, count in unresolved.most_common()
        ],
        "unsupported_forms": [
            {"form": form, "instances": count,
             "blocked_functions": form_functions[form],
             "potential_function_instructions": form_potential[form],
             "unlockable_functions": unlockable_functions[form],
             "unlockable_blocks": unlockable_blocks[form],
             "sample_addresses": [f"{address:#010x}" for address in samples[form]]}
            for form in sorted(forms, key=lambda form: (-unlockable_blocks[form],
                                                        -unlockable_functions[form],
                                                        -forms[form], form))
            for count in (forms[form],)
        ],
    }

def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("installation", type=Path)
    parser.add_argument("--analysis-index", type=Path, default=Path("target/ida-analysis.json"))
    parser.add_argument("--cache", type=Path, default=Path("target/bulk-translation-cache.json"))
    parser.add_argument("--report", type=Path, default=Path("target/bulk-translation-report.json"))
    parser.add_argument("--workers", type=int, default=max(1, min(12, os.cpu_count() or 1)))
    args = parser.parse_args(argv)
    executable = args.installation / "Warframe.exe"
    started = perf_counter()
    index = load_index(args.analysis_index)
    report = census(executable, index, args.cache, max(1, args.workers))
    report["elapsed_seconds"] = round(perf_counter() - started, 3)
    report["instructions_per_second"] = round(
        report["decoded_instruction_instances"] / max(report["elapsed_seconds"], 0.001), 1)
    rendered = json.dumps(report, indent=2) + "\n"
    args.report.parent.mkdir(parents=True, exist_ok=True)
    if not args.report.exists() or args.report.read_text(encoding="utf-8") != rendered:
        args.report.write_text(rendered, encoding="utf-8", newline="\n")
    print(json.dumps({key: value for key, value in report.items()
                      if key not in ("unsupported_forms", "unresolved_indirect_forms")}, indent=2))
    print(f"unresolved indirect forms: {report['unresolved_indirect_forms'][:10]}")
    print(f"top unsupported forms: {report['unsupported_forms'][:10]}")

if __name__ == "__main__":
    main()

"""Materialize dependency-selected executable blocks as generated unverified IR."""

from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import os
import sys
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from time import perf_counter

from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from analysis_index import content_digest, decode_address_deltas, dependency_worklist, load_index  # noqa: E402
import lift  # noqa: E402
from startup_lift import translate  # noqa: E402
from tools.bulk_translation import (  # noqa: E402
    _address_bytes, _initialize_worker, _translator_digest, semantic_cache_entries,
)

def lower_instruction(instruction):
    """Return compact generated IR while keeping unresolved exits explicit."""
    operands = instruction.operands
    if instruction.mnemonic == "ret":
        return ["ret", operands[0].imm if operands else 0]
    if instruction.mnemonic == "int3":
        return ["trap", "int3"]
    if instruction.mnemonic in {"call", "jmp", *lift.CONDITIONS}:
        if len(operands) == 1 and operands[0].type == X86_OP_IMM:
            return [instruction.mnemonic, operands[0].imm]
        return ["unresolved", instruction.mnemonic, instruction.op_str]
    return ["rust", *translate(instruction)]

def _lower_function(task):
    function, statuses = task
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True
    function_start = function["start"]
    addresses = decode_address_deltas(function["instruction_deltas"], function_start)
    blocks = []
    for block, status in zip(function.get("basic_blocks", ()), statuses, strict=True):
        start_delta, end_delta, successor_deltas = block
        if status == "blocked":
            continue
        start, end = function_start + start_delta, function_start + end_delta
        first = bisect.bisect_left(addresses, start)
        last = bisect.bisect_left(addresses, end, lo=first)
        instructions = []
        for address in addresses[first:last]:
            instruction = next(decoder.disasm(_address_bytes(address), address, count=1), None)
            if instruction is None:
                raise ValueError(f"indexed instruction no longer decodes at {address:#x}")
            instructions.append([address, instruction.size, lower_instruction(instruction)])
        successors = [function_start + delta for delta in successor_deltas]
        blocks.append([start, end, status, successors, instructions])
    return function_start, function.get("direct_callees", ()), blocks

def write_if_changed(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.read_text(encoding="utf-8") == content:
        return False
    path.write_text(content, encoding="utf-8", newline="\n")
    return True

def generate(executable, index, semantic_cache, output, seeds, function_limit, workers):
    executable_sha = hashlib.sha256(executable.read_bytes()).hexdigest()
    if index["executable_sha256"] != executable_sha:
        raise ValueError("analysis index belongs to a different executable")
    cache = semantic_cache_entries(semantic_cache, executable_sha, _translator_digest())
    functions = {item["start"]: item for item in index["functions"]}
    work, cycles, missing = dependency_worklist(index, seeds, limit=function_limit)
    tasks = []
    for address in work:
        cached = cache.get(str(address), {})
        statuses = cached.get("result", {}).get("block_statuses")
        function = functions[address]
        if (cached.get("content_sha256") != content_digest(function)
                or statuses is None or len(statuses) != len(function["basic_blocks"])):
            raise ValueError(f"regenerate semantic cache with bulk_translation.py for {address:#x}")
        tasks.append((function, statuses))
    _initialize_worker(executable)
    if workers == 1:
        results = map(_lower_function, tasks)
    else:
        pool = ProcessPoolExecutor(max_workers=workers, initializer=_initialize_worker,
                                   initargs=(executable,))
        results = pool.map(_lower_function, tasks, chunksize=32)
    shards = defaultdict(list)
    function_count = block_count = instruction_count = unresolved = traps = 0
    for function_start, direct_callees, blocks in results:
        function_count += 1
        block_count += len(blocks)
        instruction_count += sum(len(block[4]) for block in blocks)
        unresolved += sum(block[2] == "supported_with_unresolved_exit" for block in blocks)
        traps += sum(block[2] == "translated_trap" for block in blocks)
        shards[function_start >> 16].append([function_start, direct_callees, blocks])
    if workers != 1:
        pool.shutdown()
    output.mkdir(parents=True, exist_ok=True)
    expected = set()
    changed = 0
    for shard, functions_in_shard in sorted(shards.items()):
        name = f"shard_{shard:04x}.json"
        expected.add(name)
        content = json.dumps(functions_in_shard, separators=(",", ":")) + "\n"
        changed += write_if_changed(output / name, content)
    for stale in output.glob("shard_*.json"):
        if stale.name not in expected:
            stale.unlink()
    manifest = {
        "seeds": seeds,
        "function_limit": function_limit,
        "planned_functions": len(work),
        "generated_functions": function_count,
        "generated_blocks": block_count,
        "generated_instruction_instances": instruction_count,
        "generated_unresolved_exit_blocks": unresolved,
        "generated_trap_blocks": traps,
        "dependency_cycles": cycles,
        "missing_dependencies": missing,
        "shards": len(shards),
        "changed_shards": changed,
    }
    write_if_changed(output / "manifest.json", json.dumps(manifest, indent=2) + "\n")
    return manifest

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installation", type=Path)
    parser.add_argument("--analysis-index", type=Path, default=Path("target/ida-analysis.json"))
    parser.add_argument("--semantic-cache", type=Path,
                        default=Path("target/bulk-translation-cache.json"))
    parser.add_argument("--output", type=Path, default=Path("target/translation-ir"))
    parser.add_argument("--seed", action="append", type=lambda value: int(value, 0),
                        default=[])
    parser.add_argument("--function-limit", type=int, default=4096)
    parser.add_argument("--workers", type=int, default=max(1, min(12, os.cpu_count() or 1)))
    args = parser.parse_args(argv)
    started = perf_counter()
    index = load_index(args.analysis_index)
    seeds = args.seed or [0xCAD0A0]
    manifest = generate(args.installation / "Warframe.exe", index, args.semantic_cache,
                        args.output, seeds, args.function_limit, max(1, args.workers))
    manifest["elapsed_seconds"] = round(perf_counter() - started, 3)
    print(json.dumps(manifest, indent=2))

if __name__ == "__main__":
    main()

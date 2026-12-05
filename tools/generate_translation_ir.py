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

from analysis_index import (  # noqa: E402
    content_digest, decode_address_deltas, dependency_worklist, load_index, read_cache,
)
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
    translator = _translator_digest()
    cache = semantic_cache_entries(semantic_cache, executable_sha, translator)
    functions = {item["start"]: item for item in index["functions"]}
    work, cycles, missing = dependency_worklist(index, seeds or functions, limit=function_limit)
    tasks = defaultdict(list)
    for address in work:
        cached = cache.get(str(address), {})
        statuses = cached.get("result", {}).get("block_statuses")
        function = functions[address]
        if (cached.get("content_sha256") != content_digest(function)
                or statuses is None or len(statuses) != len(function["basic_blocks"])):
            raise ValueError(f"regenerate semantic cache with bulk_translation.py for {address:#x}")
        tasks[address >> 16].append((function, statuses))

    identity = content_digest([executable_sha, translator,
                               hashlib.sha256(Path(__file__).read_bytes()).hexdigest()])
    previous = read_cache(output / "manifest.json").get("shard_inputs", {})
    output.mkdir(parents=True, exist_ok=True)
    expected, pending, shard_inputs = set(), [], {}
    for shard, batch in sorted(tasks.items()):
        name = f"shard_{shard:04x}.json"
        expected.add(name)
        key = content_digest([identity, batch])
        old = previous.get(name, {})
        path = output / name
        if (old.get("key") == key and path.exists()
                and old.get("sha256") == hashlib.sha256(path.read_bytes()).hexdigest()):
            shard_inputs[name] = old
        else:
            pending.append((name, key, batch))

    def emit(mapper):
        changed = 0
        for name, key, batch in pending:
            rows = []
            counts = dict.fromkeys(("functions", "blocks", "instructions", "unresolved", "traps"), 0)
            for function_start, direct_callees, blocks in mapper(_lower_function, batch):
                counts["functions"] += 1
                counts["blocks"] += len(blocks)
                counts["instructions"] += sum(len(block[4]) for block in blocks)
                counts["unresolved"] += sum(block[2] == "supported_with_unresolved_exit"
                                            for block in blocks)
                counts["traps"] += sum(block[2] == "translated_trap" for block in blocks)
                rows.append([function_start, direct_callees, blocks])
            content = json.dumps(rows, separators=(",", ":")) + "\n"
            changed += write_if_changed(output / name, content)
            shard_inputs[name] = {"key": key, "sha256": hashlib.sha256(content.encode()).hexdigest(),
                                  **counts}
        return changed

    changed = 0
    if pending:
        if workers == 1:
            _initialize_worker(executable)
            changed = emit(map)
        else:
            with ProcessPoolExecutor(max_workers=workers, initializer=_initialize_worker,
                                     initargs=(executable,)) as pool:
                changed = emit(lambda fn, batch: pool.map(fn, batch, chunksize=16))
    for stale in output.glob("shard_*.json"):
        if stale.name not in expected:
            stale.unlink()

    manifest = {
        "seeds": seeds,
        "function_limit": function_limit,
        "planned_functions": len(work),
        "generated_functions": sum(item["functions"] for item in shard_inputs.values()),
        "generated_blocks": sum(item["blocks"] for item in shard_inputs.values()),
        "generated_instruction_instances": sum(item["instructions"] for item in shard_inputs.values()),
        "generated_unresolved_exit_blocks": sum(item["unresolved"] for item in shard_inputs.values()),
        "generated_trap_blocks": sum(item["traps"] for item in shard_inputs.values()),
        "dependency_cycles": cycles,
        "missing_dependencies": missing,
        "shards": len(shard_inputs),
        "shard_inputs": dict(sorted(shard_inputs.items())),
    }
    write_if_changed(output / "manifest.json", json.dumps(manifest, indent=2) + "\n")
    return {**manifest, "changed_shards": changed, "reused_shards": len(shard_inputs) - len(pending)}

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installation", type=Path)
    parser.add_argument("--analysis-index", type=Path, default=Path("target/ida-analysis.json"))
    parser.add_argument("--semantic-cache", type=Path,
                        default=Path("target/bulk-translation-cache.json"))
    parser.add_argument("--output", type=Path, default=Path("target/translation-ir"))
    parser.add_argument("--seed", action="append", type=lambda value: int(value, 0),
                        default=[])
    parser.add_argument("--function-limit", type=int,
                        help="optional bound on selected functions; default: all")
    parser.add_argument("--workers", type=int, default=max(1, min(12, os.cpu_count() or 1)))
    args = parser.parse_args(argv)
    started = perf_counter()
    index = load_index(args.analysis_index)
    seeds = args.seed
    if args.function_limit is not None and args.function_limit < 1:
        parser.error("--function-limit must be positive")
    manifest = generate(args.installation / "Warframe.exe", index, args.semantic_cache,
                        args.output, seeds, args.function_limit, max(1, args.workers))
    manifest["elapsed_seconds"] = round(perf_counter() - started, 3)
    print(json.dumps({key: value for key, value in manifest.items()
                      if key != "shard_inputs"}, indent=2))

if __name__ == "__main__":
    main()

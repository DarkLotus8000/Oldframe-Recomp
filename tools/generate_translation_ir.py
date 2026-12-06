"""Materialize dependency-selected executable blocks as generated unverified IR."""

from __future__ import annotations

import argparse
import bisect
import hashlib
import inspect
import json
import os
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from time import perf_counter

from capstone.x86 import X86_OP_IMM, X86_OP_MEM

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from analysis_index import (  # noqa: E402
    content_digest, dependency_worklist, load_index, read_cache,
)
import lift  # noqa: E402
from startup_lift import translate  # noqa: E402
from tools.bulk_translation import (  # noqa: E402
    _address_bytes, _initialize_worker, _translator_digest, semantic_cache_entries, worker_decoder, census,
)
from tools.pe_imports import pe_imports  # noqa: E402
from tools.flowchart_gaps import flowchart_gaps  # noqa: E402
from tools import bulk_translation  # noqa: E402
from tools.native_lower import as_ir, library as lower_library, lower_batch, decode_address_deltas, render_ir_function  # noqa: E402

_IMPORT_SLOTS = set()

def _initialize_ir_worker(executable, import_slots):
    global _IMPORT_SLOTS
    _initialize_worker(executable, import_slots)
    _IMPORT_SLOTS = set(import_slots)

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
        if (instruction.mnemonic in {"call", "jmp"} and len(operands) == 1
                and operands[0].type == X86_OP_MEM and not operands[0].mem.base
                and not operands[0].mem.index and not operands[0].mem.segment
                and operands[0].mem.disp & 0xffffffff in _IMPORT_SLOTS):
            return ["import", instruction.mnemonic, operands[0].mem.disp & 0xffffffff]
        return ["unresolved", instruction.mnemonic, instruction.op_str]
    return ["rust", *translate(instruction)]

def _lower_function(task):
    function, statuses = task
    decoder = worker_decoder()
    function_start = function["start"]
    addresses = decode_address_deltas(function["instruction_deltas"], function_start)
    native = lower_batch(bulk_translation._IMAGE, bulk_translation._IMAGE_BASE,
                         bulk_translation._MAPPINGS, addresses, _IMPORT_SLOTS)
    blocks = []
    for block, status in zip(function.get("basic_blocks", ()), statuses, strict=True):
        start_delta, end_delta, successor_deltas = block
        if status == "blocked":
            continue
        start, end = function_start + start_delta, function_start + end_delta
        first = bisect.bisect_left(addresses, start)
        last = bisect.bisect_left(addresses, end, lo=first)
        instructions = []
        for i in range(first, last):
            address = addresses[i]
            row = native[i]
            if row.kind:
                instructions.append([address, row.size, as_ir(row)])
                continue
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

def render_function(task):
    function, statuses = task
    addresses = decode_address_deltas(function["instruction_deltas"], function["start"])
    rendered = render_ir_function(bulk_translation._IMAGE, bulk_translation._IMAGE_BASE,
                                  bulk_translation._MAPPINGS, addresses, _IMPORT_SLOTS,
                                  function, statuses)
    if rendered is not None:
        return (*rendered, True)
    row = _lower_function(task)
    blocks = row[2]
    return (json.dumps(row, separators=(",", ":")).encode(),
            len(blocks), sum(len(block[4]) for block in blocks),
            sum(block[2] == "supported_with_unresolved_exit" for block in blocks),
            sum(block[2] == "translated_trap" for block in blocks), False)

def emit_shard(task):
    output, name, key, batch = task
    rows = []
    counts = dict.fromkeys(("functions", "blocks", "instructions", "unresolved", "traps", "native_functions"), 0)
    for row, blocks, instructions, unresolved, traps, native in map(render_function, batch):
        counts["functions"] += 1
        counts["blocks"] += blocks
        counts["instructions"] += instructions
        counts["unresolved"] += unresolved
        counts["traps"] += traps
        counts["native_functions"] += native
        rows.append(row)
    content = b"[" + b",".join(rows) + b"]\n"
    path = output / name
    changed = not path.exists() or path.read_bytes() != content
    if changed:
        path.write_bytes(content)
    return name, changed, {"key": key, "sha256": hashlib.sha256(content).hexdigest(), **counts}

LOWERING_DIGEST = hashlib.sha256((inspect.getsource(lower_instruction)
                                  + inspect.getsource(_lower_function)
                                  + inspect.getsource(render_function)
                                  + inspect.getsource(emit_shard)).encode()).hexdigest()

def load_remill_blocks(manifest_path, executable_sha, field="blocks"):
    if manifest_path is None or not manifest_path.is_file():
        return []
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("executable_sha256") != executable_sha:
        raise ValueError("Remill manifest belongs to a different executable")
    blocks = []
    for block in manifest.get(field, ()):
        if block["status"] == "failed":
            continue
        bitcode = manifest_path.parent / block["bitcode"]
        if not bitcode.is_file() or not bitcode.stat().st_size:
            raise ValueError(f"missing Remill bitcode for {block['start']:#x}")
        blocks.append({"start": block["start"], "end": block["end"],
                       "blockers": block["blockers"], "status": "remill_generated_unverified",
                       "bitcode": str(bitcode), "cache_key": block["sha256"]})
    return blocks

def load_cross_version_contracts(path, executable_sha):
    if path is None or not path.is_file():
        return []
    payload = json.loads(path.read_text(encoding="utf-8"))
    if payload.get("warframe_sha256") != executable_sha:
        raise ValueError("cross-version matches belong to a different executable")
    return [{"warframe_start": item["warframe_start"], "ee_name": item["ee_name"],
             "ee_signature": item["ee_signature"],
             "status": "exact_byte_validated_evidence"}
            for item in payload.get("matches", ())]

def load_winapi_bindings(path, executable_sha):
    if path is None or not path.is_file():
        return []
    payload = json.loads(path.read_text(encoding="utf-8"))
    if payload.get("executable_sha256") != executable_sha:
        raise ValueError("WinAPI bindings belong to a different executable")
    return payload["bindings"]

def blocked_worklist(tasks, remill_blocks):
    """Match exact block bounds and retain every indexed owner and successor."""
    available = {(block["start"], block["end"]): block for block in remill_blocks}
    rows = {}
    for batch in tasks.values():
        for function, statuses in batch:
            root = function["start"]
            blocked = [(block, status) for block, status in zip(function["basic_blocks"], statuses, strict=True)
                       if status == "blocked"]
            if not blocked:
                continue
            addresses = decode_address_deltas(function["instruction_deltas"], root)
            for (start_delta, end_delta, successors), _ in blocked:
                start, end = root + start_delta, root + end_delta
                key = (start, end)
                first = bisect.bisect_left(addresses, start)
                last = bisect.bisect_left(addresses, end, lo=first)
                row = rows.setdefault(key, {"start": start, "end": end, "owners": []})
                row["owners"].append({"function": root, "successors": [root + delta for delta in successors],
                                      "instruction_count": last - first})
    result = []
    for key, row in sorted(rows.items()):
        remill = available.get(key)
        row["status"] = "remill_generated_unverified" if remill else "blocked"
        if remill:
            row["remill_cache_key"] = remill["cache_key"]
        row["owners"].sort(key=lambda owner: owner["function"])
        result.append(row)
    covered = [row for row in result if row["status"] == "remill_generated_unverified"]
    uncovered = len(result) - len(covered)
    summary = {"unique_blocked_ranges": len(result),
               "remill_matched_block_ranges": len(covered),
               "remaining_blocked_ranges": uncovered,
               "remill_unmatched_ranges": len(available.keys() - rows.keys()),
               "blocked_block_instances": sum(len(row["owners"]) for row in result),
               "remill_matched_block_instances": sum(len(row["owners"]) for row in covered),
               "remill_matched_instruction_instances": sum(owner["instruction_count"]
                                                          for row in covered for owner in row["owners"])}
    return result, summary

def lower_outside_flowcharts(executable, tasks, import_slots, remill_instructions=()):
    """Preserve isolated indexed instructions without inventing block boundaries or edges."""
    _initialize_ir_worker(executable, import_slots)
    decoder = worker_decoder()
    rows = []
    counts = Counter()
    available = {(item["start"], item["end"]): item for item in remill_instructions}
    for batch in tasks.values():
        for function, _ in batch:
            root = function["start"]
            addresses = decode_address_deltas(function["instruction_deltas"], root)
            _, outside = flowchart_gaps(function, addresses)
            for address in outside:
                instruction = next(decoder.disasm(_address_bytes(address), address, count=1), None)
                row = {"function": root, "address": address}
                if instruction is None:
                    row["status"] = "decode_failure"
                else:
                    row.update(size=instruction.size, mnemonic=instruction.mnemonic,
                               operands=instruction.op_str)
                    try:
                        lowered = lower_instruction(instruction)
                    except (KeyError, TypeError, ValueError, IndexError, AttributeError):
                        remill = available.get((address, address + instruction.size))
                        row["status"] = "remill_generated_unverified" if remill else "unsupported"
                        if remill:
                            row["remill"] = remill
                    else:
                        row["ir"] = lowered
                        row["status"] = {"unresolved": "unresolved_control", "trap": "translated_trap"}.get(
                            lowered[0], "generated_unverified")
                rows.append(row)
                counts[row["status"]] += 1
    return sorted(rows, key=lambda row: (row["address"], row["function"])), dict(sorted(counts.items()))

class StaleSemanticCache(ValueError):
    pass

def generate(executable, index, semantic_cache, output, seeds, function_limit, workers,
             remill_manifest=None, cross_version_matches=None, winapi_manifest=None):
    executable_sha = hashlib.sha256(executable.read_bytes()).hexdigest()
    if index["executable_sha256"] != executable_sha:
        raise ValueError("analysis index belongs to a different executable")
    translator = _translator_digest()
    import_slots = pe_imports(executable.read_bytes())
    cache = semantic_cache_entries(semantic_cache, executable_sha, translator)
    remill_blocks = load_remill_blocks(remill_manifest, executable_sha)
    remill_instructions = load_remill_blocks(remill_manifest, executable_sha, "outside_instructions")
    contracts = load_cross_version_contracts(cross_version_matches, executable_sha)
    bindings = load_winapi_bindings(winapi_manifest, executable_sha)
    functions = {item["start"]: item for item in index["functions"]}
    work, cycles, missing = dependency_worklist(index, seeds or functions, limit=function_limit)
    import_dependencies = [address for address in missing if address in import_slots]
    missing = [address for address in missing if address not in import_slots]
    tasks = defaultdict(list)
    for address in work:
        cached = cache.get(str(address), {})
        statuses = cached.get("result", {}).get("block_statuses")
        function = functions[address]
        if (cached.get("content_sha256") != content_digest(function)
                or statuses is None or len(statuses) != len(function["basic_blocks"])):
            raise StaleSemanticCache(f"regenerate semantic cache with bulk_translation.py for {address:#x}")
        tasks[address >> 16].append((function, statuses))

    blocked, blocked_summary = blocked_worklist(tasks, remill_blocks)
    identity = content_digest([executable_sha, translator, LOWERING_DIGEST])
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

    # Schedule complete independent shards, largest first, and return only
    # their metadata rather than millions of generated instructions over IPC.
    jobs = [(output, name, key, batch) for name, key, batch in pending]
    jobs.sort(key=lambda job: -sum(function.get("instruction_count", 0) for function, _ in job[3]))
    changed = 0

    def collect(results):
        nonlocal changed
        for name, modified, metadata in results:
            changed += modified
            shard_inputs[name] = metadata

    if jobs:
        lower_library()
        if workers == 1 or len(jobs) == 1:
            _initialize_ir_worker(executable, import_slots)
            collect(map(emit_shard, jobs))
        else:
            with ProcessPoolExecutor(max_workers=min(workers, len(jobs)), initializer=_initialize_ir_worker,
                                     initargs=(executable, import_slots)) as pool:
                collect(pool.map(emit_shard, jobs))
    for stale in output.glob("shard_*.json"):
        if stale.name not in expected:
            stale.unlink()
    remill_path = output / "remill_blocks.json"
    if remill_blocks:
        write_if_changed(remill_path, json.dumps(remill_blocks, separators=(",", ":")) + "\n")
    else:
        remill_path.unlink(missing_ok=True)
    contract_path = output / "cross_version_contracts.json"
    if contracts:
        write_if_changed(contract_path, json.dumps(contracts, separators=(",", ":")) + "\n")
    else:
        contract_path.unlink(missing_ok=True)

    bindings_path = output / "winapi_bindings.json"
    if bindings:
        write_if_changed(bindings_path, json.dumps(bindings, separators=(",", ":")) + "\n")
    else:
        bindings_path.unlink(missing_ok=True)

    write_if_changed(output / "blocked_blocks.json", json.dumps(blocked, separators=(",", ":")) + "\n")
    outside, outside_counts = lower_outside_flowcharts(executable, tasks, import_slots, remill_instructions)
    write_if_changed(output / "outside_flowchart.json", json.dumps(outside, separators=(",", ":")) + "\n")
    manifest = {
        "seeds": seeds,
        "function_limit": function_limit,
        "planned_functions": len(work),
        "generated_functions": sum(item["functions"] for item in shard_inputs.values()),
        "native_rendered_functions": sum(item["native_functions"] for item in shard_inputs.values()),
        "generated_blocks": sum(item["blocks"] for item in shard_inputs.values()),
        "generated_instruction_instances": sum(item["instructions"] for item in shard_inputs.values()),
        "generated_unresolved_exit_blocks": sum(item["unresolved"] for item in shard_inputs.values()),
        "generated_trap_blocks": sum(item["traps"] for item in shard_inputs.values()),
        "remill_generated_unverified_blocks": len(remill_blocks),
        **blocked_summary,
        "remaining_nonempty_blocked_ranges": sum(row["start"] < row["end"] and row["status"] == "blocked"
                                                  for row in blocked),
        "outside_flowchart_instruction_instances": len(outside),
        "outside_flowchart_statuses": outside_counts,
        "remill_manifest": str(remill_manifest) if remill_blocks else None,
        "exact_cross_version_contracts": len(contracts),
        "winapi_binding_records": len(bindings),
        "dependency_cycles": cycles,
        "missing_dependencies": missing,
        "import_dependencies": import_dependencies,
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
    parser.add_argument("--remill-manifest", type=Path,
                        default=Path("target/remill-frontier/manifest.json"))
    parser.add_argument("--cross-version-matches", type=Path,
                        default=Path("target/cross-version-matches.json"))
    parser.add_argument("--winapi-manifest", type=Path,
                        default=Path("target/winapi-bindings.json"))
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
    executable = args.installation / "Warframe.exe"
    workers = max(1, args.workers)
    def generate_current():
        return generate(executable, index, args.semantic_cache, args.output, seeds,
                        args.function_limit, workers, args.remill_manifest,
                        args.cross_version_matches, args.winapi_manifest)
    try:
        manifest = generate_current()
    except StaleSemanticCache:
        print("Refreshing stale semantic cache before IR generation", flush=True)
        refresh_start = perf_counter()
        report = census(executable, index, args.semantic_cache, workers)
        print(f"Semantic cache: {report['cache_hits']} reused, {report['cache_misses']} refreshed "
              f"in {perf_counter() - refresh_start:.3f}s; "
              f"{report['rust_fast_path_instruction_instances']} Rust fast-path instruction instances", flush=True)
        manifest = generate_current()
    manifest["elapsed_seconds"] = round(perf_counter() - started, 3)
    summary = {key: value for key, value in manifest.items()
               if key not in ("dependency_cycles", "missing_dependencies", "import_dependencies", "shard_inputs")}
    summary["missing_dependency_count"] = len(manifest["missing_dependencies"])
    summary["import_dependency_count"] = len(manifest["import_dependencies"])
    print(json.dumps(summary, indent=2))

if __name__ == "__main__":
    main()

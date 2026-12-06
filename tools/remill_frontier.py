"""Lift high-impact native-semantic frontier blocks with Remill in parallel."""

from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import os
import subprocess
import sys
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from time import perf_counter

from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from analysis_index import decode_address_deltas, load_index  # noqa: E402
import lift  # noqa: E402
from startup_lift import translate  # noqa: E402
from tools.bulk_translation import _form  # noqa: E402
from tools.flowchart_gaps import flowchart_gaps  # noqa: E402

DEFAULT_REMILL = Path(r"C:\Tools\remill\install\bin\remill-lift-17.exe")

def image_slice(image, mappings, image_base, start, end):
    if end <= start:
        return None
    start_rva, end_rva = start - image_base, end - image_base
    for rva, size, offset in mappings:
        if rva <= start_rva and end_rva <= rva + size:
            begin = offset + start_rva - rva
            if begin + end - start <= len(image):
                return image[begin:begin + end - start]
    return None

def frontier_rank_digest(report):
    forms = [item["form"] for item in report["unsupported_forms"]]
    return hashlib.sha256(json.dumps(forms, separators=(",", ":")).encode()).digest()

def select_candidates(candidates, limit):
    unique = {}
    for priority, start, end, blockers, body in candidates:
        key = (start, end)
        if key in unique:
            previous = unique[key]
            if previous[4] != body:
                raise ValueError(f"inconsistent bytes for frontier block {start:#x}")
            priority = min(priority, previous[0])
            blockers = tuple(sorted(set(blockers) | set(previous[3])))
        unique[key] = (priority, start, end, blockers, body)
    ordered = sorted(unique.values(), key=lambda item: (item[0], item[1], item[2]))
    return ordered[:limit] if limit else ordered

def block_frontier(image, index, semantic_cache, report, limit):
    image_base, mappings = lift.pe_sections(image)
    cache = json.loads(semantic_cache.read_text(encoding="utf-8"))["functions"]
    rank = {item["form"]: position for position, item in enumerate(report["unsupported_forms"])}
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True
    candidates = []
    outside_candidates = []
    excluded = defaultdict(list)
    for function in index["functions"]:
        cached = cache.get(str(function["start"]), {}).get("result", {})
        statuses = cached.get("block_statuses", ())
        blocks = function.get("basic_blocks", ())
        if len(blocks) != len(statuses):
            raise ValueError(f"stale semantic cache at {function['start']:#x}")
        if "blocked" not in statuses and not cached.get("unsupported"):
            continue
        addresses = decode_address_deltas(function["instruction_deltas"], function["start"])
        if cached.get("unsupported"):
            _, outside = flowchart_gaps(function, addresses)
            for address in outside:
                for rva, size, offset in mappings:
                    delta = address - image_base - rva
                    if 0 <= delta < size:
                        begin = offset + delta
                        body = image[begin:begin + min(15, size - delta)]
                        instruction = next(decoder.disasm(body, address, count=1), None)
                        if instruction is not None and instruction.mnemonic not in {
                                "int3", "ret", "call", "jmp", *lift.CONDITIONS}:
                            try:
                                translate(instruction)
                            except (KeyError, TypeError, ValueError, IndexError, AttributeError):
                                form = _form(instruction)
                                outside_candidates.append((rank.get(form, len(rank)), address,
                                                           address + instruction.size, (form,),
                                                           bytes(instruction.bytes)))
                        break
        for block, status in zip(blocks, statuses, strict=True):
            if status != "blocked":
                continue
            start_delta, end_delta, _ = block
            start, end = function["start"] + start_delta, function["start"] + end_delta
            blockers = set()
            first = bisect.bisect_left(addresses, start)
            last = bisect.bisect_left(addresses, end, lo=first)
            if first == last:
                excluded[start, end].append({"function": function["start"],
                                              "reason": "no_indexed_instructions"})
                continue
            for address in addresses[first:last]:
                offset = image_slice(image, mappings, image_base, address, min(address + 15, end))
                instruction = next(decoder.disasm(offset or b"", address, count=1), None)
                if instruction is None:
                    blockers.add("decode-failure")
                    continue
                if instruction.mnemonic in {"int3", "ret", "call", "jmp", *lift.CONDITIONS}:
                    continue
                try:
                    translate(instruction)
                except (KeyError, TypeError, ValueError, IndexError, AttributeError):
                    blockers.add(_form(instruction))
            if not blockers:
                excluded[start, end].append({"function": function["start"],
                                              "reason": "no_reproduced_semantic_blocker"})
                continue
            body = image_slice(image, mappings, image_base, start, end)
            if body is None:
                excluded[start, end].append({"function": function["start"],
                                              "reason": "range_not_file_backed"})
                continue
            priority = min(rank.get(form, len(rank)) for form in blockers)
            candidates.append((priority, start, end, tuple(sorted(blockers)), body))
    eligible = select_candidates(candidates, 0)
    eligible_ranges = {(start, end) for _, start, end, _, _ in eligible}
    exclusions = [{"start": start, "end": end, "owners": owners}
                  for (start, end), owners in sorted(excluded.items())
                  if (start, end) not in eligible_ranges]
    return (eligible[:limit] if limit else eligible), exclusions, len(eligible), select_candidates(outside_candidates, 0)

def lift_one(remill, output, tool_digest, candidate):
    _, start, end, blockers, body = candidate
    key = hashlib.sha256(tool_digest + start.to_bytes(8, "little") + body).hexdigest()
    relative = Path(key[:2]) / f"{key}.bc"
    destination = output / relative
    if destination.exists() and destination.stat().st_size:
        return {"start": start, "end": end, "blockers": blockers,
                "status": "reused", "bitcode": str(relative), "sha256": key}
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(f".{os.getpid()}.tmp")
    command = [str(remill), "--arch=x86", "--os=windows", f"--address={start}",
               f"--entry_address={start}", f"--bytes={body.hex()}",
               f"--bc_out={temporary}", "--logtostderr"]
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        temporary.unlink(missing_ok=True)
        return {"start": start, "end": end, "blockers": blockers,
                "status": "failed", "error": "Remill timed out"}
    if completed.returncode or not temporary.exists() or not temporary.stat().st_size:
        temporary.unlink(missing_ok=True)
        message = (completed.stderr or completed.stdout).strip().splitlines()
        return {"start": start, "end": end, "blockers": blockers,
                "status": "failed", "error": message[-1] if message else "no bitcode output"}
    temporary.replace(destination)
    return {"start": start, "end": end, "blockers": blockers,
            "status": "generated", "bitcode": str(relative), "sha256": key}

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installation", type=Path)
    parser.add_argument("--analysis-index", type=Path, default=Path("target/ida-analysis.json"))
    parser.add_argument("--semantic-cache", type=Path,
                        default=Path("target/bulk-translation-cache.json"))
    parser.add_argument("--coverage-report", type=Path,
                        default=Path("target/bulk-translation-report.json"))
    parser.add_argument("--output", type=Path, default=Path("target/remill-frontier"))
    parser.add_argument("--remill", type=Path, default=DEFAULT_REMILL)
    parser.add_argument("--limit", type=int, default=256, help="maximum unique blocks; 0 lifts the full blocked frontier")
    parser.add_argument("--workers", type=int, default=max(1, min(12, os.cpu_count() or 1)))
    args = parser.parse_args(argv)
    if args.limit < 0:
        parser.error("--limit cannot be negative")
    if not args.remill.is_file():
        parser.error(f"Remill lifter not found: {args.remill}")
    started = perf_counter()
    executable = args.installation / "Warframe.exe"
    image = executable.read_bytes()
    executable_sha = hashlib.sha256(image).hexdigest()
    tool_digest = hashlib.sha256(args.remill.read_bytes()).digest()
    report = json.loads(args.coverage_report.read_text(encoding="utf-8"))
    if report["executable_sha256"] != executable_sha:
        parser.error("coverage report belongs to a different executable")
    selection_key = hashlib.sha256(b"".join((
        hashlib.sha256(args.analysis_index.read_bytes()).digest(),
        hashlib.sha256(args.semantic_cache.read_bytes()).digest(),
        frontier_rank_digest(report),
        hashlib.sha256(Path(__file__).read_bytes()).digest(),
        hashlib.sha256((ROOT / "tools/flowchart_gaps.py").read_bytes()).digest(),
        bytes.fromhex(executable_sha), tool_digest, args.limit.to_bytes(8, "little"),
    ))).hexdigest()
    manifest = args.output / "manifest.json"
    if manifest.exists():
        previous = json.loads(manifest.read_text(encoding="utf-8"))
        bitcode_present = all(
            item["status"] != "failed" and (args.output / item["bitcode"]).is_file()
            and (args.output / item["bitcode"]).stat().st_size
            for item in previous.get("blocks", []) + previous.get("outside_instructions", []))
        if previous.get("selection_key") == selection_key and bitcode_present:
            summary = {key: previous[key] for key in (
                "executable_sha256", "remill_sha256", "selected_blocks", "eligible_block_ranges",
                "deferred_block_ranges", "excluded_block_ranges", "excluded_block_reasons",
                "selected_outside_instructions")}
            summary.update({"generated_blocks": 0,
                            "reused_blocks": previous["selected_blocks"],
                            "failed_blocks": 0,
                            "generated_outside_instructions": 0,
                            "reused_outside_instructions": previous["selected_outside_instructions"],
                            "failed_outside_instructions": 0,
                            "elapsed_seconds": round(perf_counter() - started, 3)})
            print(json.dumps(summary, indent=2))
            return
    index = load_index(args.analysis_index, executable_sha)
    candidates, exclusions, eligible_count, outside_candidates = block_frontier(
        image, index, args.semantic_cache, report, args.limit)
    reasons = Counter(reason for row in exclusions
                      for reason in {owner["reason"] for owner in row["owners"]})
    args.output.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        entries = list(pool.map(lambda item: lift_one(args.remill, args.output, tool_digest, item),
                                candidates))
        outside_entries = list(pool.map(lambda item: lift_one(args.remill, args.output, tool_digest, item),
                                        outside_candidates))
    summary = {
        "executable_sha256": executable_sha,
        "remill_sha256": tool_digest.hex(),
        "selection_key": selection_key,
        "selected_blocks": len(candidates),
        "eligible_block_ranges": eligible_count,
        "deferred_block_ranges": eligible_count - len(candidates),
        "excluded_block_ranges": len(exclusions),
        "excluded_block_reasons": dict(sorted(reasons.items())),
        "generated_blocks": sum(item["status"] == "generated" for item in entries),
        "reused_blocks": sum(item["status"] == "reused" for item in entries),
        "failed_blocks": sum(item["status"] == "failed" for item in entries),
        "selected_outside_instructions": len(outside_entries),
        "generated_outside_instructions": sum(item["status"] == "generated" for item in outside_entries),
        "reused_outside_instructions": sum(item["status"] == "reused" for item in outside_entries),
        "failed_outside_instructions": sum(item["status"] == "failed" for item in outside_entries),
        "elapsed_seconds": round(perf_counter() - started, 3),
    }
    payload = {**summary, "blocks": entries, "outside_instructions": outside_entries,
               "excluded_ranges": exclusions}
    rendered = json.dumps(payload, indent=2) + "\n"
    if not manifest.exists() or manifest.read_text(encoding="utf-8") != rendered:
        manifest.write_text(rendered, encoding="utf-8", newline="\n")
    print(json.dumps(summary, indent=2))

if __name__ == "__main__":
    main()

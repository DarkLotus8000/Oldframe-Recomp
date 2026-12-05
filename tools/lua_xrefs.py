"""Locate indexed x86 operands referencing Lua API strings; not binding proof."""

import argparse
import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path
from struct import iter_unpack, unpack_from

from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_GRP_CALL, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analysis_index import decode_address_deltas, load_index  # noqa: E402
from lift import pe_sections  # noqa: E402

def string_addresses(image, calls, base, sections):
    targets = defaultdict(set)
    for call in calls:
        text = call["name"].encode("ascii") + b"\0"
        for offset in call["file_offsets"]:
            if image[offset:offset + len(text)] != text:
                raise ValueError(f"stale Lua string evidence at file offset {offset:#x}")
            for rva, size, raw in sections:
                if raw <= offset and offset + len(text) <= raw + size:
                    targets[base + rva + offset - raw].add(call["name"])
    return targets

def pointer_locations(image, base, sections, targets):
    """Scan every byte alignment once, rather than searching separately per name."""
    hits = {}
    view = memoryview(image)
    for rva, size, raw in sections:
        end = min(raw + size, len(image))
        for shift in range(4):
            start = raw + shift
            length = max(0, (end - start) // 4 * 4)
            for i, (value,) in enumerate(iter_unpack("<I", view[start:start + length])):
                if value in targets:
                    hits[base + rva + shift + i * 4] = value
    return hits

def operand_references(instruction):
    operands = instruction.operands
    if (instruction.imm_size == 4 and not instruction.group(CS_GRP_CALL)
            and not instruction.group(CS_GRP_JUMP)):
        for operand in operands:
            if operand.type == X86_OP_IMM:
                yield instruction.address + instruction.imm_offset, operand.imm & 0xffffffff, "immediate"
    if instruction.disp_size == 4:
        for operand in operands:
            if (operand.type == X86_OP_MEM and not operand.mem.base
                    and not operand.mem.index and not operand.mem.segment):
                yield instruction.address + instruction.disp_offset, operand.mem.disp & 0xffffffff, "absolute_memory"

def registration_candidates(image, base, sections, raw_hits, targets, entries):
    """Group adjacent name/known function pointers in non-executable sections."""
    pe = unpack_from("<I", image, 0x3c)[0]
    section_table = pe + 24 + unpack_from("<H", image, pe + 20)[0]
    groups = []
    for i, (rva, size, raw) in enumerate(sections):
        flags = unpack_from("<I", image, section_table + i * 40 + 36)[0]
        if flags & 0x20000000:
            continue
        start = base + rva
        end = start + min(size, len(image) - raw)
        locations = sorted(address for address in raw_hits
                           if start <= address <= end - 4 and address % 4 == 0)
        for displacement in (4, -4):
            run = []
            for address in locations:
                pointer = address + displacement
                if not start <= pointer <= end - 4:
                    continue
                target = unpack_from("<I", image, raw + pointer - start)[0]
                if target not in entries or pointer in raw_hits:
                    continue
                if run and address != run[-1]["name_pointer"] + 8:
                    groups.append({"function_pointer_displacement": displacement, "entries": run})
                    run = []
                run.append({"names": sorted(targets[raw_hits[address]]),
                            "name_pointer": address, "string_address": raw_hits[address],
                            "function_candidate": target})
            if run:
                groups.append({"function_pointer_displacement": displacement, "entries": run})
    return sorted(groups, key=lambda group: (-len(group["entries"]),
                                               group["entries"][0]["name_pointer"],
                                               group["function_pointer_displacement"]))

def locate(image, index, calls):
    base, sections = pe_sections(image)
    targets = string_addresses(image, calls, base, sections)
    hits = pointer_locations(image, base, sections, targets)
    possible = {location - delta for location in hits for delta in range(1, 12)}
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True
    decoded = {}
    references = defaultdict(set)
    for function in index["functions"]:
        start = function["start"]
        for address in decode_address_deltas(function["instruction_deltas"], start):
            if address not in possible:
                continue
            if address not in decoded:
                refs = []
                for rva, size, raw in sections:
                    delta = address - base - rva
                    if 0 <= delta < size:
                        offset = raw + delta
                        instruction = next(decoder.disasm(image[offset:offset + min(15, size - delta)],
                                                          address, count=1), None)
                        if instruction is not None:
                            refs = [(location, target, kind) for location, target, kind
                                    in operand_references(instruction) if hits.get(location) == target]
                        break
                decoded[address] = refs
            for location, target, kind in decoded[address]:
                references[target, address, location, kind].add(start)
    by_target = defaultdict(list)
    confirmed = set()
    for (target, address, location, kind), owners in sorted(references.items()):
        confirmed.add(location)
        by_target[target].append({"instruction": address, "operand_location": location,
                                  "kind": kind, "indexed_functions": sorted(owners)})
    raw_by_target = defaultdict(list)
    for location, target in sorted(hits.items()):
        if location not in confirmed:
            raw_by_target[target].append(location)
    by_name = defaultdict(list)
    for target, names in sorted(targets.items()):
        for name in sorted(names):
            by_name[name].append({"string_address": target, "indexed_operands": by_target[target],
                                  "unclassified_pointer_locations": raw_by_target[target]})
    candidates = []
    for call in calls:
        if call["name"] not in by_name:
            continue
        locations = by_name[call["name"]]
        candidates.append({"name": call["name"], "script_count": call["script_count"],
                           "donor_call_name_match": call["donor_call_name_match"], "locations": locations})
    registrations = registration_candidates(
        image, base, sections, {address: target for address, target in hits.items() if address not in confirmed},
        targets, {function["start"] for function in index["functions"]})
    pairs = [entry for group in registrations for entry in group["entries"]]
    return {"mapped_string_addresses": len(targets), "raw_pointer_locations": len(hits),
            "adjacent_function_pointer_candidates": len(pairs),
            "names_with_adjacent_function_candidates": len({name for entry in pairs for name in entry["names"]}),
            "multi_entry_registration_candidate_groups": sum(len(group["entries"]) > 1 for group in registrations),
            "registration_candidates": registrations,
            "indexed_operand_locations": len(confirmed),
            "names_with_indexed_operands": sum(any(location["indexed_operands"]
                                                   for location in item["locations"]) for item in candidates),
            "candidates": candidates}

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installation", type=Path)
    parser.add_argument("--analysis-index", type=Path, default=Path("target/ida-analysis.json"))
    parser.add_argument("--lua-evidence", type=Path, default=Path("target/lua-api-evidence.json"))
    parser.add_argument("--output", type=Path, default=Path("target/lua-xrefs.json"))
    args = parser.parse_args(argv)
    image = (args.installation / "Warframe.exe").read_bytes()
    digest = hashlib.sha256(image).hexdigest()
    evidence = json.loads(args.lua_evidence.read_text(encoding="utf-8"))
    if evidence["executable_sha256"] != digest:
        parser.error("Lua evidence belongs to a different executable")
    index = load_index(args.analysis_index, digest)
    report = {"executable_sha256": digest, "status": "address_evidence_not_verified_bindings",
              **locate(image, index, evidence["script_calls"])}
    rendered = json.dumps(report, indent=2) + "\n"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if not args.output.exists() or args.output.read_text(encoding="utf-8") != rendered:
        args.output.write_text(rendered, encoding="utf-8", newline="\n")
    print(json.dumps({key: value for key, value in report.items() if key not in ("candidates", "registration_candidates")}, indent=2))

if __name__ == "__main__":
    main()

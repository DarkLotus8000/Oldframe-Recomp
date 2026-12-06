"""Summarize indexed code coverage and call-target discovery evidence."""

import argparse
import bisect
import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analysis_index import load_index  # noqa: E402
from tools.native_lower import decode_address_deltas  # noqa: E402
from tools.pe_imports import pe_imports  # noqa: E402

def flowchart_gaps(function, decoded):
    root = function["start"]
    spans = []
    empty = []
    for start_delta, end_delta, successors in function.get("basic_blocks", ()):
        start, end = root + start_delta, root + end_delta
        first = bisect.bisect_left(decoded, start)
        last = bisect.bisect_left(decoded, end)
        if first < last:
            spans.append((first, last))
        else:
            empty.append({"start": start, "end": end, "function": root,
                          "successors": [root + delta for delta in successors]})
    outside = []
    cursor = 0
    for first, last in sorted(spans):
        if first > cursor:
            outside.extend(decoded[cursor:first])
        cursor = max(cursor, last)
    outside.extend(decoded[cursor:])
    return empty, outside

def coverage(index, imports):
    functions = index["functions"]
    entries = {function["start"] for function in functions}
    addresses = set()
    instances = 0
    references = Counter()
    callers = defaultdict(set)
    indirect = {}
    empty_blocks = defaultdict(list)
    outside_blocks = []
    for function in functions:
        decoded = sorted(decode_address_deltas(function["instruction_deltas"], function["start"]))
        instances += len(decoded)
        addresses.update(decoded)
        if "basic_blocks" in function:
            empty, outside = flowchart_gaps(function, decoded)
            for block in empty:
                empty_blocks[block["start"], block["end"]].append(block)
            if outside:
                outside_blocks.append({"function": function["start"], "addresses": outside})
        references.update(set(function.get("direct_callees", ())))
        for target in function.get("direct_callees", ()):
            if target not in entries and target not in imports:
                callers[target].add(function["start"])
        for site in function.get("indirect_sites", ()):
            indirect.setdefault(site["address"], set()).update(site["resolved_targets"])
    ordered = sorted(addresses)
    empty_ranges = []
    for (start, end), owners in sorted(empty_blocks.items()):
        first = bisect.bisect_left(ordered, start)
        last = bisect.bisect_left(ordered, end)
        category = ("invalid_range" if end < start else "zero_length" if end == start else
                    "indexed_elsewhere" if first < last else "nonempty_unindexed")
        empty_ranges.append({"start": start, "end": end, "category": category,
                             "global_instruction_count": max(0, last - first),
                             "owners": [{"function": owner["function"], "successors": owner["successors"]}
                                        for owner in owners]})
    missing = []
    for address, count in sorted(references.items(), key=lambda item: (-item[1], item[0])):
        if address in entries:
            continue
        category = ("import_slot" if address in imports else
                    "indexed_instruction" if address in addresses else "not_indexed")
        missing.append({"address": address, "referencing_functions": count, "category": category,
                        "caller_samples": sorted(callers.get(address, ()))[:8]})
    target_sites = defaultdict(list)
    for site, targets in sorted(indirect.items()):
        for target in targets:
            target_sites[target].append(site)
    def target_category(address):
        if address in imports:
            return "import_slot"
        if address in entries:
            return "function_entry"
        if address in addresses:
            return "indexed_instruction"
        return "not_indexed"
    target_groups = [
        {"target": target, "category": target_category(target),
         "site_count": len(sites), "sample_sites": sites[:8]}
        for target, sites in sorted(target_sites.items(), key=lambda item: (-len(item[1]), item[0]))
    ]
    return {
        "indexed_instruction_instances": instances,
        "unique_indexed_instruction_addresses": len(addresses),
        "duplicate_instruction_instances": instances - len(addresses),
        "empty_flowchart_ranges": len(empty_ranges),
        "empty_flowchart_range_categories": dict(Counter(row["category"] for row in empty_ranges)),
        "instructions_outside_own_flowchart": sum(len(row["addresses"]) for row in outside_blocks),
        "unique_addresses_outside_own_flowchart": len({address for row in outside_blocks
                                                       for address in row["addresses"]}),
        "functions_with_instructions_outside_flowchart": len(outside_blocks),
        "empty_flowchart_details": empty_ranges,
        "instructions_outside_flowchart_details": outside_blocks,
        "call_targets_without_function_entry": len(missing),
        "target_categories": dict(Counter(item["category"] for item in missing)),
        "unique_indirect_sites": len(indirect),
        "indirect_sites_with_indexed_target_evidence": sum(bool(targets) for targets in indirect.values()),
        "call_targets": missing,
        "distinct_indirect_target_candidates": len(target_groups),
        "indirect_target_candidate_categories": dict(Counter(item["category"] for item in target_groups)),
        "indirect_target_groups": target_groups,
        "indirect_target_evidence": [
            {"address": address, "targets": sorted(targets)}
            for address, targets in sorted(indirect.items()) if targets
        ],
    }

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installation", type=Path)
    parser.add_argument("--analysis-index", type=Path, default=Path("target/ida-analysis.json"))
    parser.add_argument("--output", type=Path, default=Path("target/index-coverage.json"))
    args = parser.parse_args(argv)
    image = (args.installation / "Warframe.exe").read_bytes()
    digest = hashlib.sha256(image).hexdigest()
    index = load_index(args.analysis_index, digest)
    report = {"executable_sha256": digest, **coverage(index, pe_imports(image))}
    rendered = json.dumps(report, indent=2) + "\n"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if not args.output.exists() or args.output.read_text(encoding="utf-8") != rendered:
        args.output.write_text(rendered, encoding="utf-8", newline="\n")
    print(json.dumps({key: value for key, value in report.items()
                      if key not in ("call_targets", "indirect_target_evidence", "indirect_target_groups",
                                     "empty_flowchart_details", "instructions_outside_flowchart_details")}, indent=2))

if __name__ == "__main__":
    main()

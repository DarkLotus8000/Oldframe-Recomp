"""Summarize indexed code coverage and call-target discovery evidence."""

import argparse
import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analysis_index import decode_address_deltas, load_index  # noqa: E402
from tools.pe_imports import pe_imports  # noqa: E402

def coverage(index, imports):
    functions = index["functions"]
    entries = {function["start"] for function in functions}
    addresses = set()
    instances = 0
    references = Counter()
    callers = defaultdict(set)
    indirect = {}
    for function in functions:
        decoded = decode_address_deltas(function["instruction_deltas"], function["start"])
        instances += len(decoded)
        addresses.update(decoded)
        references.update(set(function.get("direct_callees", ())))
        for target in function.get("direct_callees", ()):
            if target not in entries and target not in imports:
                callers[target].add(function["start"])
        for site in function.get("indirect_sites", ()):
            indirect.setdefault(site["address"], set()).update(site["resolved_targets"])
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
                      if key not in ("call_targets", "indirect_target_evidence", "indirect_target_groups")}, indent=2))

if __name__ == "__main__":
    main()

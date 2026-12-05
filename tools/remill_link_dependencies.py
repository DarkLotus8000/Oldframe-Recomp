"""Group compiled Remill linker dependencies into address-aware implementation worklists."""

import argparse
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from analysis_index import decode_address_deltas, load_index  # noqa: E402

GUEST_SYMBOL = re.compile(r"_?sub_([0-9a-fA-F]{1,8})")
COMPILER_SYMBOLS = {
    "__fltused", "_fltused", "__chkstk", "___chkstk_ms", "_chkstk",
    "__alloca_probe", "__alloca_probe_16", "__security_check_cookie",
    "@__security_check_cookie@4", "___security_cookie",
    "_memcpy", "_memmove", "_memset", "_memcmp",
    "__allmul", "__alldiv", "__aulldiv", "__allrem", "__aullrem",
    "__allshl", "__allshr", "__aullshr", "__ftol", "__ftol2", "__ftol2_sse",
}

def guest_address(symbol):
    match = GUEST_SYMBOL.fullmatch(symbol)
    return int(match[1], 16) if match else None

def symbol_category(symbol):
    name = symbol[1:] if symbol.startswith("___remill_") else symbol
    if name.startswith("__remill_"):
        helper = name.removeprefix("__remill_")
        if helper.startswith(("read_memory_", "write_memory_", "atomic_", "barrier_")):
            return "remill_memory"
        if helper.startswith(("fpu_", "floating_point_", "fenv_")):
            return "remill_floating_point"
        if helper.startswith(("flag_computation_", "compare_", "undefined_")):
            return "remill_flags_and_undefined"
        if helper in {"missing_block", "function_call", "function_return", "jump", "error",
                      "async_hyper_call", "sync_hyper_call"}:
            return "remill_control_flow"
        return "remill_other"
    if guest_address(symbol) is not None:
        return "guest_address"
    if symbol in COMPILER_SYMBOLS:
        return "compiler_runtime_candidate"
    if symbol.startswith(("__imp_", "_imp__")):
        return "host_import_candidate"
    return "unknown"

def indexed_targets(index, addresses):
    """Locate only requested addresses; avoid materializing another executable-wide index."""
    entries, blocks = set(), set()
    owners = defaultdict(set)
    for function in index["functions"]:
        root = function["start"]
        if root in addresses:
            entries.add(root)
        for start, end, _ in function.get("basic_blocks", ()):
            if start < end and root + start in addresses:
                blocks.add(root + start)
        for address in addresses.intersection(decode_address_deltas(function["instruction_deltas"], root)):
            owners[address].add(root)
    return entries, blocks, owners

def sample_location(row):
    return {"start": row["start"], "end": row["end"], "kind": row["kind"]}

def worklist(report, index, bindings):
    objects = [row for row in report["entries"] if row["status"] in {"compiled", "reused"}]
    references, definitions = defaultdict(list), defaultdict(list)
    for number, row in enumerate(objects):
        for symbol in set(row["undefined_symbols"]):
            references[symbol].append(number)
        for symbol in set(row["defined_symbols"]):
            definitions[symbol].append(number)
    addresses = {address for symbol in references if (address := guest_address(symbol)) is not None}
    entries, blocks, owners = indexed_targets(index, addresses)
    imports = {int(row["slot"], 0) if isinstance(row["slot"], str) else row["slot"]: row
               for row in bindings}
    categories = defaultdict(list)
    affected = defaultdict(set)
    missing_affected = defaultdict(set)
    target_kinds = Counter()
    missing_target_kinds = Counter()
    for symbol, callers in sorted(references.items(), key=lambda item: (-len(item[1]), item[0])):
        category = symbol_category(symbol)
        providers = definitions.get(symbol, [])
        row = {"symbol": symbol, "referencing_objects": len(callers),
               "defining_objects": len(providers),
               "availability": "defined_in_batch" if providers else "not_defined_in_batch",
               "reference_samples": [sample_location(objects[i]) for i in callers[:8]],
               "definition_samples": [sample_location(objects[i]) for i in providers[:8]]}
        address = guest_address(symbol)
        if address is not None:
            imported = imports.get(address)
            target_kind = ("import_slot" if imported else "function_entry" if address in entries else
                           "block_entry" if address in blocks else "indexed_instruction" if address in owners else
                           "not_indexed")
            row.update(guest_address=address, target_kind=target_kind,
                       indexed_owners=sorted(owners.get(address, ())))
            if imported:
                row["import"] = {key: imported.get(key) for key in ("dll", "name", "ordinal")}
            target_kinds[target_kind] += 1
            if not providers:
                missing_target_kinds[target_kind] += 1
        categories[category].append(row)
        affected[category].update(callers)
        if not providers:
            missing_affected[category].update(callers)
    counts = {}
    for category, rows in sorted(categories.items()):
        missing = [row for row in rows if row["defining_objects"] == 0]
        counts[category] = {"symbols": len(rows), "not_defined_in_batch": len(missing),
                            "referencing_objects": len(affected[category]),
                            "objects_with_missing_symbols": len(missing_affected[category]),
                            "top_missing_symbols": [[row["symbol"], row["referencing_objects"]] for row in missing[:5]]}
    duplicates = [{"symbol": symbol, "defining_objects": len(providers),
                   "definition_samples": [sample_location(objects[i]) for i in providers[:8]]}
                  for symbol, providers in sorted(definitions.items(), key=lambda item: (-len(item[1]), item[0]))
                  if len(providers) > 1]
    summary = {"compiled_objects": len(objects),
               "distinct_undefined_symbols": len(references),
               "defined_in_batch": len(references.keys() & definitions.keys()),
               "not_defined_in_batch": len(references.keys() - definitions.keys()),
               "repeated_external_definitions": len(duplicates),
               "categories": counts, "guest_target_kinds": dict(sorted(target_kinds.items())),
               "missing_guest_target_kinds": dict(sorted(missing_target_kinds.items()))}
    return {"summary": summary, "categories": dict(sorted(categories.items())),
            "repeated_definitions": duplicates}

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path, default=Path("target/remill-objects/manifest.json"))
    parser.add_argument("--analysis-index", type=Path, default=Path("target/ida-analysis.json"))
    parser.add_argument("--bindings", type=Path, default=Path("target/winapi-bindings.json"))
    parser.add_argument("--output", type=Path, default=Path("target/remill-link-dependencies.json"))
    args = parser.parse_args(argv)
    report = json.loads(args.objects.read_text(encoding="utf-8"))
    digest = report["executable_sha256"]
    index = load_index(args.analysis_index, digest)
    binding_report = json.loads(args.bindings.read_text(encoding="utf-8"))
    if binding_report["executable_sha256"] != digest:
        parser.error("WinAPI binding report belongs to a different executable")
    result = worklist(report, index, binding_report["bindings"])
    payload = {"executable_sha256": digest, "status": "symbol_evidence_not_link_or_abi_verification",
               "source_sha256": {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in
                                 (("objects", args.objects), ("analysis_index", args.analysis_index),
                                  ("bindings", args.bindings))}, **result}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(payload, separators=(",", ":")) + "\n"
    if not args.output.exists() or args.output.read_text(encoding="utf-8") != rendered:
        args.output.write_text(rendered, encoding="utf-8")
    print(json.dumps(result["summary"], indent=2))

if __name__ == "__main__":
    main()

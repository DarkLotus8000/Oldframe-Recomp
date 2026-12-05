"""Export a compact, cacheable IDA function/dependency index.

Run this inside an existing IDAPython/IDA MCP database session. The export
contains function bounds and control-flow dependencies, not proprietary bytes
or decompiler text, and can be regenerated only when the IDB changes.
"""

import hashlib
import base64
import json
from pathlib import Path
from time import perf_counter

def encode_address_deltas(addresses, base):
    """Encode monotonically increasing addresses as unsigned varints."""
    output = bytearray()
    previous = base
    for address in addresses:
        delta = address - previous
        previous = address
        value = (delta << 1) ^ (delta >> 63)
        while value >= 0x80:
            output.append((value & 0x7f) | 0x80)
            value >>= 7
        output.append(value)
    return base64.b64encode(output).decode("ascii")

def ida_basic_blocks(db, function):
    """Return compact IDA flow blocks through the supported Domain API."""
    start = function.start_ea
    return [
        [block.start_ea - start, block.end_ea - start,
         sorted(successor.start_ea - start for successor in block.get_successors())]
        for block in db.functions.get_flowchart(function)
    ]

def export_database(db, output_path, executable_path=None, database_identity=None):
    started = perf_counter()
    functions = []
    total_instructions = 0
    indirect_transfers = 0
    direct_targets = set()
    for function in db.functions.get_all():
        instruction_count = 0
        callees = set()
        function_indirect = 0
        indirect_sites = []
        call_sites = []
        addresses = []
        for instruction in db.functions.get_instructions(function):
            instruction_count += 1
            site = getattr(instruction, "ea", None)
            if site is None:
                site = getattr(instruction, "address")
            addresses.append(site)
            targets = tuple(db.instructions.call_targets(instruction))
            direct_targets.update(targets)
            callees.update(targets)
            if targets:
                call_sites.append([site - function.start_ea,
                                   [target - function.start_ea for target in sorted(targets)]])
            if db.instructions.is_indirect_jump_or_call(instruction):
                function_indirect += 1
                indirect_sites.append({"address": site,
                                       "resolved_targets": sorted(targets)})
        total_instructions += instruction_count
        indirect_transfers += function_indirect
        functions.append({
            "start": function.start_ea,
            "end": function.end_ea,
            "name": db.functions.get_name(function),
            "instruction_count": instruction_count,
            "direct_callees": sorted(callees),
            "indirect_transfers": function_indirect,
            "indirect_sites": indirect_sites,
            "instruction_deltas": encode_address_deltas(sorted(addresses), function.start_ea),
            "call_sites": call_sites,
            "basic_blocks": ida_basic_blocks(db, function),
        })
    payload = {
        "format_version": 3,
        "database_identity": database_identity,
        "executable_sha256": (hashlib.sha256(Path(executable_path).read_bytes()).hexdigest()
                              if executable_path else None),
        "recognized_functions": len(functions),
        "recognized_function_instructions": total_instructions,
        "unique_direct_call_targets": len(direct_targets),
        "indirect_control_transfers": indirect_transfers,
        "functions": functions,
        "export_seconds": round(perf_counter() - started, 3),
    }
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(payload, separators=(",", ":")) + "\n"
    if not output.exists() or output.read_text(encoding="utf-8") != rendered:
        output.write_text(rendered, encoding="utf-8", newline="\n")
    return {key: value for key, value in payload.items() if key != "functions"}

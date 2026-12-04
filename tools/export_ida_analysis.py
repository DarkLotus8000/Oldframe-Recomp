"""Export a compact, cacheable IDA function/dependency index.

Run this inside an existing IDAPython/IDA MCP database session.  The export
contains function bounds and control-flow dependencies, not proprietary bytes
or decompiler text, and can be regenerated only when the IDB changes.
"""

import hashlib
import json
from pathlib import Path
from time import perf_counter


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
        for instruction in db.functions.get_instructions(function):
            instruction_count += 1
            targets = tuple(db.instructions.call_targets(instruction))
            direct_targets.update(targets)
            callees.update(targets)
            if db.instructions.is_indirect_jump_or_call(instruction):
                function_indirect += 1
                site = getattr(instruction, "ea", None)
                if site is None:
                    site = getattr(instruction, "address")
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
        })
    payload = {
        "format_version": 2,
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
    rendered = json.dumps(payload, indent=2) + "\n"
    if not output.exists() or output.read_text(encoding="utf-8") != rendered:
        output.write_text(rendered, encoding="utf-8", newline="\n")
    return {key: value for key, value in payload.items() if key != "functions"}

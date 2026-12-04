"""Join startup discovery boundaries with the cached IDA function index."""

import argparse
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("startup_report", type=Path)
    parser.add_argument("ida_index", type=Path)
    args = parser.parse_args()
    startup = json.loads(args.startup_report.read_text(encoding="utf-8"))
    ida = json.loads(args.ida_index.read_text(encoding="utf-8"))
    functions = {item["start"]: item for item in ida["functions"]}
    targets = []
    for text in startup["unresolved_direct_targets"]:
        address = int(text, 0)
        function = functions.get(address)
        targets.append({
            "address": text,
            "recognized_function": function is not None,
            "name": function["name"] if function else None,
            "instruction_count": function["instruction_count"] if function else None,
            "direct_callees": ([f"{target:#010x}" for target in function["direct_callees"]]
                               if function else []),
            "indirect_transfers": function["indirect_transfers"] if function else None,
        })
    print(json.dumps({
        "discovered_instructions": startup["discovered_instructions"],
        "translated_instructions": startup["translated_instructions"],
        "execution_verified_instructions": startup["execution_verified_instructions"],
        "unresolved_direct_target_count": len(targets),
        "targets": targets,
    }, indent=2))


if __name__ == "__main__":
    main()


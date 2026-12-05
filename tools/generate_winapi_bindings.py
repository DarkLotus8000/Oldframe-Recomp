"""Join PE imports, SDK x86 ABI evidence and Win32 metadata for host bindings."""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path

POINTER_MARKERS = ("*", "&", "PWSTR", "PSTR", "HANDLE", "PROC", "LP")

def marshal_kind(type_name):
    if type_name.startswith("fnptr"):
        return "guest_callback"
    if any(marker in type_name for marker in POINTER_MARKERS):
        return "guest_pointer_or_handle"
    if type_name in {"Single", "Double"}:
        return "floating"
    if type_name.startswith(("Int", "UInt", "Boolean", "Char")):
        return "scalar"
    return "value_or_struct"

def metadata_index(methods):
    index = defaultdict(list)
    for method in methods:
        index[(method["module"].lower(), method["native_name"])].append(method)
    return index

def generate(abi, metadata):
    index = metadata_index(metadata["methods"])
    bindings = []
    for imported in abi["imports_detail"]:
        candidates = index.get((imported["dll"].lower(), imported["name"]), ())
        contracts = {
            (item["return_type"], tuple(parameter["type"] for parameter in item["parameters"]))
            for item in candidates
        }
        metadata_contract = None
        if len(contracts) == 1:
            return_type, parameter_types = next(iter(contracts))
            exemplar = candidates[0]
            metadata_contract = {
                "owner": exemplar["owner"],
                "return_type": return_type,
                "return_marshal": marshal_kind(return_type),
                "import_attributes": exemplar.get("import_attributes"),
                "signature_calling_convention": exemplar.get("signature_calling_convention"),
                "custom_attributes": exemplar.get("custom_attributes", []),
                "parameters": [
                    {"name": parameter["name"], "type": parameter_type,
                     "marshal": marshal_kind(parameter_type),
                     "attributes": parameter.get("attributes"),
                     "custom_attributes": parameter.get("custom_attributes", [])}
                    for parameter, parameter_type in zip(exemplar["parameters"], parameter_types,
                                                         strict=True)
                ],
            }
        bindings.append({
            "slot": imported["slot"],
            "dll": imported["dll"],
            "name": imported["name"],
            "ordinal": imported["ordinal"],
            "delay": imported["delay"],
            "references": imported["references"],
            "sdk_abi": imported["sdk_contract"],
            "winmd_contract": metadata_contract,
            "winmd_candidates": len(candidates),
            "winmd_candidate_metadata": list(candidates) if len(candidates) > 1 else [],
            "fixture_binding": imported["fixture_binding"],
        })
    return bindings

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--abi", type=Path, default=Path("target/winapi-abi.json"))
    parser.add_argument("--metadata", type=Path,
                        default=Path("target/win32metadata/win32-api.json"))
    parser.add_argument("--output", type=Path, default=Path("target/winapi-bindings.json"))
    args = parser.parse_args(argv)
    abi = json.loads(args.abi.read_text(encoding="utf-8"))
    metadata = json.loads(args.metadata.read_text(encoding="utf-8"))
    bindings = generate(abi, metadata)
    payload = {
        "executable_sha256": abi["executable_sha256"],
        "imports": len(bindings),
        "sdk_abi_contracts": sum(item["sdk_abi"] is not None for item in bindings),
        "winmd_contracts": sum(item["winmd_contract"] is not None for item in bindings),
        "combined_contracts": sum(item["sdk_abi"] is not None
                                  and item["winmd_contract"] is not None for item in bindings),
        "unresolved_contracts": sum(item["sdk_abi"] is None
                                    and item["winmd_contract"] is None for item in bindings),
        "bindings": bindings,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(payload, indent=2) + "\n"
    if not args.output.exists() or args.output.read_text(encoding="utf-8") != rendered:
        args.output.write_text(rendered, encoding="utf-8", newline="\n")
    print(json.dumps({key: value for key, value in payload.items() if key != "bindings"},
                     indent=2))

if __name__ == "__main__":
    main()

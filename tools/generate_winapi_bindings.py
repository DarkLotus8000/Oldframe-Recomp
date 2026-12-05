"""Join PE imports, SDK x86 ABI evidence and Win32 metadata for host bindings."""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from struct import error as StructError, unpack_from

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.pe_imports import pe_exports, pe_tables  # noqa: E402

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

def find_dlls(imports, installation):
    wanted = {item["dll"].lower() for item in imports}
    found = defaultdict(list)
    if installation is not None:
        for path in installation.rglob("*"):
            if path.name.lower() in wanted and path.is_file():
                found[path.name.lower()].append(path)
    return found

def export_symbol(imported, exported):
    if not exported or not exported["x86_code"] or exported["forwarder"]:
        return None
    if imported["name"] in exported["names"]:
        return imported["name"]
    if imported["ordinal"] is not None and len(exported["names"]) == 1:
        return exported["names"][0]
    return None

def decorated_export_abi(symbol):
    if symbol is None:
        return None
    match = re.fullmatch(r"_[A-Za-z_][A-Za-z0-9_]*@(\d+)", symbol)
    if match and int(match[1]) % 4 == 0:
        return {"source": "x86_export_decoration", "symbol": symbol,
                "convention": "stdcall", "stack_bytes": int(match[1])}
    return None

def undecorator():
    """Use the Windows system demangler; the result is signature evidence, not ABI proof."""
    if sys.platform != "win32":
        return lambda symbol: None
    try:
        function = ctypes.WinDLL("dbghelp.dll", winmode=0x800).UnDecorateSymbolName
    except (OSError, AttributeError):
        return lambda symbol: None
    function.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint32]
    function.restype = ctypes.c_uint32
    def demangle(symbol):
        if not symbol or not symbol.startswith("?"):
            return None
        output = ctypes.create_string_buffer(8192)
        if not function(symbol.encode("ascii"), output, len(output), 0):
            return None
        value = output.value.decode("ascii", errors="replace")
        return value if value != symbol else None
    return demangle

def x86_code_ranges(image):
    """Return file-backed executable-section RVAs, only for x86 PE32."""
    pe_tables(image)
    pe = unpack_from("<I", image, 0x3c)[0]
    machine, count = unpack_from("<HH", image, pe + 4)
    if machine != 0x14c:
        return []
    table = pe + 24 + unpack_from("<H", image, pe + 20)[0]
    ranges = []
    for index in range(count):
        section = table + index * 40
        rva, size, offset = unpack_from("<III", image, section + 12)
        flags = unpack_from("<I", image, section + 36)[0]
        if flags & 0x20000000 and offset < len(image):
            ranges.append((rva, rva + min(size, len(image) - offset)))
    return ranges

def local_exports(imports, installation):
    evidence = {}
    for dll, paths in sorted(find_dlls(imports, installation).items()):
        # Do not silently choose between different archived DLL builds.
        images = {hashlib.sha256(path.read_bytes()).hexdigest(): path
                  for path in sorted(paths)}
        if len(images) != 1:
            print(f"Ambiguous local DLL: {dll} ({len(images)} distinct files)", file=sys.stderr)
            continue
        digest, path = next(iter(images.items()))
        image = path.read_bytes()
        try:
            exports = pe_exports(image)
            code_ranges = x86_code_ranges(image)
        except (ValueError, StructError) as error:
            print(f"Cannot read exports from {path}: {error}", file=sys.stderr)
            continue
        named = {name: ordinal for ordinal, entry in exports.items() for name in entry["names"]}
        for item in imports:
            if item["dll"].lower() != dll:
                continue
            ordinal = item["ordinal"] if item["ordinal"] is not None else named.get(item["name"])
            if ordinal in exports:
                evidence[item["slot"]] = {"dll_sha256": digest, "ordinal": ordinal,
                                           "relative_path": str(path.relative_to(installation)),
                                           **exports[ordinal],
                                           "x86_code": any(start <= exports[ordinal]["rva"] < end
                                                           for start, end in code_ranges)}
    return evidence

def generate(abi, metadata, installation=None):
    index = metadata_index(metadata["methods"])
    exports = local_exports(abi["imports_detail"], installation)
    bindings = []
    demangle = undecorator()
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
        exported = exports.get(imported["slot"])
        symbol = export_symbol(imported, exported)
        bindings.append({
            "slot": imported["slot"],
            "dll": imported["dll"],
            "name": imported["name"],
            "ordinal": imported["ordinal"],
            "delay": imported["delay"],
            "references": imported["references"],
            "sdk_abi": imported["sdk_contract"],
            "local_export": exported,
            "local_export_abi": decorated_export_abi(symbol),
            "demangled_export": demangle(symbol),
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
    parser.add_argument("--installation", type=Path)
    args = parser.parse_args(argv)
    abi = json.loads(args.abi.read_text(encoding="utf-8"))
    metadata = json.loads(args.metadata.read_text(encoding="utf-8"))
    bindings = generate(abi, metadata, args.installation)
    unresolved = [item for item in bindings if item["sdk_abi"] is None
                  and item["winmd_contract"] is None]
    by_dll = defaultdict(int)
    for item in unresolved:
        by_dll[item["dll"]] += 1
    payload = {
        "executable_sha256": abi["executable_sha256"],
        "imports": len(bindings),
        "local_export_matches": sum(item["local_export"] is not None for item in bindings),
        "sdk_abi_contracts": sum(item["sdk_abi"] is not None for item in bindings),
        "winmd_contracts": sum(item["winmd_contract"] is not None for item in bindings),
        "combined_contracts": sum(item["sdk_abi"] is not None
                                  and item["winmd_contract"] is not None for item in bindings),
        "unresolved_contracts": len(unresolved),
        "unresolved_by_dll": dict(sorted(by_dll.items())),
        "unresolved_with_local_export": sum(item["local_export"] is not None for item in unresolved),
        "export_decoration_abi_candidates": sum(item["local_export_abi"] is not None for item in bindings),
        "unresolved_with_export_abi_candidate": sum(item["local_export_abi"] is not None for item in unresolved),
        "demangled_exports": sum(item["demangled_export"] is not None for item in bindings),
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

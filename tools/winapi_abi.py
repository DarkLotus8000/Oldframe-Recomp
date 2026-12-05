"""Match PE imports against x86 SDK short import objects for ABI evidence."""

import argparse
import json
import os
import re
from pathlib import Path
from struct import unpack_from

def short_import(body):
    if len(body) < 20 or body[:4] != b"\0\0\xff\xff":
        return None
    _, _, version, machine, _, size, ordinal, flags = unpack_from("<4H2I2H", body)
    if version != 0 or machine != 0x14c or size > len(body) - 20:
        return None
    fields = body[20:20 + size].split(b"\0")
    if len(fields) < 3 or fields[-1] != b"":
        return None
    symbol, dll = (field.decode("ascii") for field in fields[:2])
    name_type = (flags >> 2) & 7
    import_type = flags & 3
    if name_type == 0:
        name = None
    elif name_type == 1:
        name = symbol
    elif name_type in (2, 3):
        name = symbol[1:] if symbol.startswith(("_", "@", "?")) else symbol
        if name_type == 3:
            name = name.split("@", 1)[0]
    elif name_type == 4 and len(fields) >= 4:
        name = fields[2].decode("ascii")
    else:
        return None
    convention = stack_bytes = None
    if import_type == 0:
        stdcall = re.fullmatch(r"_[A-Za-z_][A-Za-z0-9_]*@(\d+)", symbol)
        if stdcall:
            convention, stack_bytes = "stdcall", int(stdcall[1])
        elif re.fullmatch(r"_[A-Za-z_][A-Za-z0-9_]*", symbol):
            convention = "cdecl"
        elif re.fullmatch(r"@[A-Za-z_][A-Za-z0-9_]*@\d+", symbol):
            convention = "fastcall"
    return {"dll": dll.lower(), "name": name,
            "ordinal": ordinal if name_type == 0 else None,
            "symbol": symbol, "kind": {0: "code", 1: "data", 2: "const"}.get(import_type, "unknown"),
            "convention": convention, "stack_bytes": stack_bytes}

def library_imports(image):
    if image[:8] != b"!<arch>\n":
        raise ValueError("not a COFF archive")
    offset = 8
    while offset < len(image):
        header = image[offset:offset + 60]
        if len(header) != 60 or header[58:60] != b"`\n":
            raise ValueError("invalid archive member")
        size = int(header[48:58].strip())
        start = offset + 60
        end = start + size
        if size < 0 or end > len(image):
            raise ValueError("truncated archive member")
        entry = short_import(image[start:end])
        if entry:
            yield entry
        offset = end + (size & 1)

def sdk_lib_dirs():
    kits = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Windows Kits" / "10" / "Lib"
    versions = sorted((path for path in kits.glob("*") if (path / "um/x86").is_dir()),
                      key=lambda path: tuple(int(part) for part in path.name.split("."))
                      if re.fullmatch(r"\d+(?:\.\d+)*", path.name) else ())
    if not versions:
        return []
    return [path for path in (versions[-1] / "um/x86", versions[-1] / "ucrt/x86")
            if path.is_dir()]

def identity(entry):
    return entry["dll"].lower(), entry["name"], entry["ordinal"]

def match_imports(imports, libraries):
    candidates = {}
    wanted = {identity(entry) for entry in imports}
    for path in libraries:
        for entry in library_imports(path.read_bytes()):
            key = identity(entry)
            if key in wanted:
                candidates.setdefault(key, []).append({**entry, "library": str(path)})
    results = []
    for entry in imports:
        matches = candidates.get(identity(entry), [])
        contracts = {(item["kind"], item["convention"], item["stack_bytes"]) for item in matches}
        contract = None
        if len(contracts) == 1:
            kind, convention, stack_bytes = next(iter(contracts))
            contract = {"kind": kind, "convention": convention, "stack_bytes": stack_bytes}
        fixture_agrees = None
        if contract and contract["kind"] == "code" and entry.get("fixture_binding") == "present":
            if contract["convention"] == "stdcall":
                fixture_agrees = (entry["fixture_convention"] == "callee_cleanup"
                                  and entry["fixture_stack_slots"] * 4 == contract["stack_bytes"])
            elif contract["convention"] == "cdecl":
                fixture_agrees = entry["fixture_convention"] == "cdecl"
        results.append({**entry, "sdk_candidates": matches, "sdk_contract": contract,
                        "fixture_abi_agrees": fixture_agrees})
    return results

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, default=Path("target/bulk-translation-report.json"))
    parser.add_argument("--output", type=Path, default=Path("target/winapi-abi.json"))
    parser.add_argument("--lib-dir", type=Path, action="append", default=[])
    parser.add_argument("--library", type=Path, action="append", default=[])
    args = parser.parse_args(argv)
    report = json.loads(args.report.read_text(encoding="utf-8"))
    if report.get("pe_import_error"):
        parser.error(report["pe_import_error"])
    imports = report["pe_imports"]
    dirs = args.lib_dir or sdk_lib_dirs()
    libraries = set(args.library)
    for dll in {entry["dll"] for entry in imports}:
        for directory in dirs:
            path = directory / (Path(dll).stem + ".lib")
            if path.is_file():
                libraries.add(path)
    if not libraries:
        parser.error("no x86 SDK import libraries found; supply --lib-dir or --library")
    results = match_imports(imports, sorted(libraries))
    mismatches = [entry for entry in results if entry["fixture_abi_agrees"] is False]
    summary = {"imports": len(results),
               "sdk_matches": sum(bool(entry["sdk_candidates"]) for entry in results),
               "stdcall_stack_sizes": sum(entry["sdk_contract"] is not None
                                          and entry["sdk_contract"]["convention"] == "stdcall"
                                          for entry in results),
               "fixture_abi_mismatches": len(mismatches)}
    payload = {"executable_sha256": report["executable_sha256"], **summary, "imports_detail": results}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(payload, indent=2) + "\n"
    if not args.output.exists() or args.output.read_text(encoding="utf-8") != rendered:
        args.output.write_text(rendered, encoding="utf-8", newline="\n")
    print(json.dumps(summary, indent=2))
    print("fixture ABI mismatches:", [(item["dll"], item["name"], item["slot"]) for item in mismatches])

if __name__ == "__main__":
    main()

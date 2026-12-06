"""Prepare guest dispatch, LLVM signatures and local x86 library symbol evidence."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from struct import unpack_from
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.remill_compile import find_tool  # noqa: E402
from tools.winapi_abi import sdk_lib_dirs  # noqa: E402

def digest(data):
    return hashlib.sha256(data).hexdigest()

def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))

def llvm_name(symbol):
    # All compiled artifacts currently use x86 COFF C symbol decoration.
    return symbol[1:] if symbol.startswith("_") else symbol

def signature_lines(text, wanted):
    result = defaultdict(set)
    attrs = dict(re.findall(r"^attributes #(\d+) = (.+)$", text, re.M))
    pattern = r'^\s*(?:declare|define)\s+[^@\n]*@("(?:[^"\\]|\\.)*"|[-a-zA-Z$._0-9]+)\([^\n]*'
    for match in re.finditer(pattern, text, re.M):
        name = match[1].strip('"')
        if name not in wanted:
            continue
        line = match[0].strip().removesuffix("{").rstrip()
        # Expand numbered attribute groups so module-local numbering cannot hide differences.
        line = re.sub(r"#(\d+)\b", lambda m: attrs.get(m[1], m[0]), line)
        result[name].add(line)
    return {name: sorted(lines) for name, lines in result.items()}

def signature_samples(audit, names, limit=3):
    chosen = defaultdict(set)
    counts = Counter()
    inspections = audit.get("inspections", {})
    for row in audit["entries"]:
        if row.get("llvm_status") != "verified":
            continue
        info = inspections.get(row.get("inspection_key"), {})
        for name in set(info.get("declared_functions", ())) | set(info.get("defined_functions", ())):
            name = name.strip('"')
            if name in names and counts[name] < limit:
                chosen[row["bitcode"]].add(name)
                counts[name] += 1
    return chosen

def inspect_signatures(dis, directory, audit, wanted, workers):
    selected = signature_samples(audit, wanted)
    expected = {row.get("bitcode"): row.get("artifact_sha256") for row in audit["entries"]}
    def inspect(item):
        relative, names = item
        path = directory / relative
        try:
            if digest(path.read_bytes()) != expected.get(relative):
                raise ValueError("bitcode changed since audit")
            run = subprocess.run([str(dis), str(path), "-o", "-"], capture_output=True,
                                 text=True, errors="replace", timeout=120)
            if run.returncode:
                raise ValueError(run.stderr[-1000:])
            return relative, signature_lines(run.stdout, names), None
        except (OSError, ValueError, subprocess.TimeoutExpired) as error:
            return relative, {}, str(error)
    evidence = defaultdict(dict)
    errors = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for relative, results, error in pool.map(inspect, sorted(selected.items())):
            if error:
                errors.append({"bitcode": relative, "error": error})
            for name, lines in results.items():
                for line in lines:
                    evidence[name].setdefault(line, []).append(relative)
    return {name: [{"llvm_declaration_or_definition": line, "sample_modules": modules}
                   for line, modules in sorted(lines.items())]
            for name, lines in sorted(evidence.items())}, errors, len(selected)

def header_evidence(roots, names):
    if not names:
        return {}
    pattern = re.compile(r"\b(?:" + "|".join(re.escape(name) for name in sorted(names)) + r")\b")
    results = defaultdict(list)
    visited = set()
    for root in roots:
        for path in sorted(root.rglob("*")):
            if path.suffix.lower() not in {".h", ".hpp", ".inc", ".c", ".cpp"} or not path.is_file():
                continue
            resolved = path.resolve()
            if resolved in visited:
                continue
            visited.add(resolved)
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            for number, line in enumerate(lines):
                for name in sorted(set(pattern.findall(line))):
                    if len(results[name]) < 8:
                        results[name].append({"path": str(path), "line": number + 1,
                                              "excerpt": "\n".join(lines[max(0, number - 2):number + 4])})
    return dict(results)

def dispatch_worklist(dependencies, objects, ir):
    wanted = {row["guest_address"]: row for row in dependencies
              if row["availability"] == "not_defined_in_batch"}
    manifest = read_json(ir / "manifest.json")
    by_shard = defaultdict(set)
    for address in wanted:
        by_shard[f"shard_{address >> 16:04x}.json"].add(address)
    native = {}
    for name, addresses in sorted(by_shard.items()):
        meta = manifest["shard_inputs"].get(name)
        if not meta:
            continue
        data = (ir / name).read_bytes()
        if digest(data) != meta["sha256"]:
            raise ValueError(f"IR shard content mismatch: {name}")
        for root, _, blocks in json.loads(data):
            if root not in addresses:
                continue
            for start, end, status, _, instructions in blocks:
                if start == root and instructions and instructions[0][0] == root:
                    native[root] = {"shard": name, "start": start, "end": end, "block_status": status}
                    break
    remill = defaultdict(list)
    for row in objects["entries"]:
        if row["status"] in {"compiled", "reused"} and row["start"] in wanted:
            remill[row["start"]].append({"start": row["start"], "end": row["end"],
                                         "object": row["object"], "defined_symbols": row["defined_symbols"]})
    outside = defaultdict(list)
    for row in read_json(ir / "outside_flowchart.json"):
        if row["address"] in wanted:
            outside[row["address"]].append({"function": row["function"], "status": row["status"]})
    result = []
    for address, dependency in wanted.items():
        providers = remill[address]
        native_entry = native.get(address)
        isolated = outside[address]
        status = ("native_ir_entry" if native_entry else "remill_range_at_entry" if providers else
                  "isolated_instruction_at_entry" if isolated else "entry_artifact_not_found")
        result.append({"address": address, "symbol": dependency["symbol"],
                       "referencing_objects": dependency["referencing_objects"],
                       "target_kind": dependency["target_kind"], "status": status,
                       "native_ir": native_entry, "remill_objects": providers,
                       "outside_flowchart": isolated})
    return sorted(result, key=lambda row: (-row["referencing_objects"], row["address"]))

def archive_symbols(path, wanted):
    """Read the first COFF archive linker member, then confirm referenced member machine."""
    matches = set()
    with path.open("rb") as stream:
        if stream.read(8) != b"!<arch>\n":
            return matches
        header = stream.read(60)
        if len(header) != 60 or header[:16].strip() != b"/" or header[58:] != b"\x60\n":
            return matches
        size = int(header[48:58].strip())
        if size < 4 or size > path.stat().st_size - 68:
            raise ValueError("invalid archive linker member size")
        body = stream.read(size)
        count = unpack_from(">I", body)[0]
        if count > (size - 4) // 4:
            raise ValueError("invalid archive linker symbol count")
        names = body[4 + 4 * count:].split(b"\0", count)
        if len(names) <= count:
            raise ValueError("truncated archive linker names")
        for i, raw in enumerate(names[:count]):
            name = raw.decode("ascii", errors="replace")
            if name not in wanted:
                continue
            offset = unpack_from(">I", body, 4 + 4 * i)[0]
            stream.seek(offset)
            member = stream.read(60)
            if len(member) != 60 or member[58:] != b"\x60\n":
                continue
            obj = stream.read(8)
            if len(obj) == 8:
                machine = unpack_from("<H", obj, 6 if obj[:4] == b"\0\0\xff\xff" else 0)[0]
                if machine == 0x14c:
                    matches.add(name)
    return matches

def library_paths(extra_dirs, extra_files, dis):
    dirs = set(sdk_lib_dirs()) | set(extra_dirs)
    for kits in (Path(r"D:\Windows Kits\10\Lib"),):
        for version in kits.glob("*"):
            dirs.update((version / "um/x86", version / "ucrt/x86"))
    if os.environ.get("VCToolsInstallDir"):
        dirs.add(Path(os.environ["VCToolsInstallDir"]) / "lib/x86")
    for root in (Path(os.environ.get("ProgramFiles", r"C:\Program Files")),
                 Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))):
        dirs.update(root.glob("Microsoft Visual Studio/*/*/VC/Tools/MSVC/*/lib/x86"))
    libraries = set(extra_files)
    for directory in dirs:
        libraries.update(directory.glob("*.lib"))
    if dis:
        libraries.update(dis.parent.parent.glob("lib/clang/*/lib/windows/*i386*.lib"))
    return sorted(path for path in libraries if path.is_file())

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dependencies", type=Path, default=Path("target/remill-link-dependencies.json"))
    parser.add_argument("--objects", type=Path, default=Path("target/remill-objects/manifest.json"))
    parser.add_argument("--audit", type=Path, default=Path("target/remill-audit.json"))
    parser.add_argument("--bitcode-dir", type=Path, default=Path("target/remill-frontier"))
    parser.add_argument("--ir", type=Path, default=Path("target/translation-ir"))
    parser.add_argument("--output", type=Path, default=Path("target/remill-integration-evidence.json"))
    parser.add_argument("--llvm-dis", type=Path)
    parser.add_argument("--remill-root", type=Path, default=Path(r"C:\Tools\remill"))
    parser.add_argument("--lib-dir", type=Path, action="append", default=[])
    parser.add_argument("--library", type=Path, action="append", default=[])
    parser.add_argument("--workers", type=int, default=max(1, min(8, os.cpu_count() or 1)))
    args = parser.parse_args(argv)
    started = perf_counter()
    dependencies, objects, audit = map(read_json, (args.dependencies, args.objects, args.audit))
    sha = dependencies["executable_sha256"]
    if any(report["executable_sha256"] != sha for report in (objects, audit)):
        parser.error("input reports belong to different executables")
    if dependencies["source_sha256"]["objects"] != digest(args.objects.read_bytes()):
        parser.error("refresh oldframe-remill-link-dependencies for the current object report")
    categories = dependencies["categories"]
    helpers = {row["symbol"] for category, rows in categories.items() if category.startswith("remill_")
               for row in rows if row["availability"] == "not_defined_in_batch"}
    other = {row["symbol"] for category, rows in categories.items()
             if category != "guest_address" and not category.startswith("remill_")
             for row in rows if row["availability"] == "not_defined_in_batch"}
    names = {llvm_name(symbol) for symbol in helpers | other}
    dis = args.llvm_dis or find_tool("llvm-dis", audit["summary"].get("llvm_opt"))
    if not dis or not dis.is_file():
        parser.error("llvm-dis not found; supply --llvm-dis")
    signatures, errors, sampled = inspect_signatures(dis, args.bitcode_dir, audit, names, max(1, args.workers))
    roots = [args.remill_root / name for name in ("include", "install/include", "lib/Arch/Runtime", "lib/Arch/X86/Runtime")]
    headers = header_evidence(roots, {llvm_name(symbol) for symbol in helpers})
    dispatch = dispatch_worklist(categories.get("guest_address", []), objects, args.ir)
    libraries = library_paths(args.lib_dir, args.library, dis)
    providers = defaultdict(list)
    library_errors = []
    for library in libraries:
        try:
            for symbol in archive_symbols(library, other):
                providers[symbol].append(str(library))
        except (OSError, ValueError) as error:
            library_errors.append({"library": str(library), "error": str(error)})
    runtime = [{"symbol": symbol, "llvm_samples": signatures.get(llvm_name(symbol), []),
                "remill_source_evidence": headers.get(llvm_name(symbol), []),
                "x86_library_candidates": providers.get(symbol, [])}
               for symbol in sorted(helpers | other)]
    summary = {"guest_dispatch_targets": len(dispatch),
               "guest_entry_artifacts": dict(Counter(row["status"] for row in dispatch)),
               "remill_helpers": len(helpers), "other_runtime_symbols": len(other),
               "sampled_llvm_modules": sampled, "llvm_sample_errors": len(errors),
               "helpers_with_llvm_signatures": sum(bool(signatures.get(llvm_name(s))) for s in helpers),
               "helpers_with_source_evidence": sum(bool(headers.get(llvm_name(s))) for s in helpers),
               "other_symbols_with_x86_library_candidates": len(providers),
               "other_symbols_without_library_candidates": sorted(other - providers.keys()),
               "x86_libraries_scanned": len(libraries), "library_scan_errors": len(library_errors)}
    payload = {"executable_sha256": sha, "status": "integration_evidence_not_verified_abi_or_dispatch",
               "summary": summary, "runtime_symbols": runtime, "guest_dispatch": dispatch,
               "llvm_sample_errors": errors, "library_scan_errors": library_errors}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(payload, separators=(",", ":")) + "\n"
    if not args.output.exists() or args.output.read_text(encoding="utf-8") != rendered:
        args.output.write_text(rendered, encoding="utf-8")
    print(json.dumps({**summary, "elapsed_seconds": round(perf_counter() - started, 3)}, indent=2))

if __name__ == "__main__":
    main()

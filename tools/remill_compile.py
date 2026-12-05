"""Compile audited Remill modules to objects and inventory external linker symbols."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from analysis_index import content_digest, read_cache  # noqa: E402

def find_tool(name, opt):
    if opt:
        for filename in (f"{name}.exe", name, f"{name}-17.exe", f"{name}-17"):
            path = Path(opt).parent / filename
            if path.is_file():
                return path
    for filename in (f"{name}-17", name):
        path = shutil.which(filename)
        if path:
            return Path(path)
    return None

def file_digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def select_entries(manifest, limit):
    rows = [{**row, "kind": "instruction"} for row in manifest.get("outside_instructions", ())]
    rows.extend({**row, "kind": "block"} for row in manifest.get("blocks", ()))
    # Cover standalone instructions and distinct blocker combinations before
    # filling the rest of the batch. Reuse identical artifacts only once.
    seen, groups, first, rest = set(), set(), [], []
    for row in rows:
        identity = row.get("bitcode") or (row["kind"], row["start"], row["end"])
        if identity in seen:
            continue
        seen.add(identity)
        group = (row["kind"], tuple(sorted(row["blockers"])))
        if row["kind"] == "instruction" or group not in groups:
            first.append(row)
            groups.add(group)
        else:
            rest.append(row)
    ordered = first + rest
    return ordered[:limit] if limit else ordered

def object_format(data):
    if data.startswith(b"\x7fELF"):
        return "ELF"
    if data[:4] in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe",
                    b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf"):
        return "Mach-O"
    # Normal COFF header or the anonymous bigobj header.
    if len(data) >= 20:
        machine = int.from_bytes(data[:2], "little")
        if data[:4] == b"\0\0\xff\xff" and len(data) >= 56:
            machine = int.from_bytes(data[6:8], "little")
        if machine in (0x14c, 0x8664, 0xaa64):
            return {0x14c: "COFF-x86", 0x8664: "COFF-x64", 0xaa64: "COFF-arm64"}[machine]
    return "unknown"

def run_tool(command):
    return subprocess.run([str(value) for value in command], capture_output=True,
                          text=True, errors="replace", timeout=120)

def external_symbols(nm, path, mode):
    process = run_tool([nm, "--extern-only", f"--{mode}-only", "--format=posix", path])
    if process.returncode:
        raise ValueError((process.stderr or process.stdout)[-2000:])
    result = []
    for line in process.stdout.splitlines():
        if line.strip():
            fields = line.split()
            if len(fields) < 2:
                raise ValueError(f"unrecognized llvm-nm output: {line[:200]}")
            result.append(fields[0])
    return sorted(set(result))

def compile_one(row, evidence, directory, output, llc, nm, tool_key, cached):
    result = {key: row[key] for key in ("start", "end", "kind", "blockers")}
    if row["status"] == "failed":
        return {**result, "status": "lifting_failed"}
    if not evidence or evidence.get("llvm_status") != "verified":
        return {**result, "status": "not_llvm_verified"}
    path = directory / row["bitcode"]
    try:
        digest = file_digest(path)
    except OSError:
        return {**result, "status": "missing_bitcode"}
    if digest != evidence.get("artifact_sha256"):
        return {**result, "status": "bitcode_changed_since_audit"}
    key = content_digest([tool_key, digest, row["start"], row["end"]])
    relative = Path(key[:2]) / f"{key}.obj"
    destination = output / relative
    previous = cached.get(key)
    if previous and destination.is_file() and file_digest(destination) == previous["object_sha256"]:
        return {**result, **previous, "status": "reused"}
    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        # Keep the bitcode's target and data layout: do not silently retarget.
        process = run_tool([llc, "-O2", "-filetype=obj", path, "-o", destination])
        if process.returncode or not destination.is_file() or not destination.stat().st_size:
            raise ValueError((process.stderr or process.stdout)[-2000:] or "no object output")
        body = destination.read_bytes()
        defined = external_symbols(nm, destination, "defined")
        undefined = external_symbols(nm, destination, "undefined")
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        destination.unlink(missing_ok=True)
        return {**result, "status": "compile_or_symbol_error", "error": str(error)}
    return {**result, "status": "compiled", "cache_key": key, "object": str(relative),
            "object_sha256": hashlib.sha256(body).hexdigest(), "object_format": object_format(body),
            "object_bytes": len(body), "defined_symbols": defined, "undefined_symbols": undefined}

def summarize(rows, total):
    successful = [row for row in rows if row["status"] in {"compiled", "reused"}]
    undefined = Counter(symbol for row in successful for symbol in row["undefined_symbols"])
    defined = Counter(symbol for row in successful for symbol in row["defined_symbols"])
    return {"manifest_unique_artifacts": total, "selected_artifacts": len(rows),
            "statuses": dict(Counter(row["status"] for row in rows)),
            "object_formats": dict(Counter(row["object_format"] for row in successful)),
            "object_bytes": sum(row["object_bytes"] for row in successful),
            "distinct_undefined_symbols": len(undefined),
            "undefined_not_defined_in_batch": len(undefined.keys() - defined.keys()),
            "repeated_external_definitions": sum(count > 1 for count in defined.values()),
            "top_undefined_symbols": undefined.most_common(20),
            "top_repeated_definitions": [(name, count) for name, count in defined.most_common(20) if count > 1]}

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=Path("target/remill-frontier/manifest.json"))
    parser.add_argument("--audit", type=Path, default=Path("target/remill-audit.json"))
    parser.add_argument("--output", type=Path, default=Path("target/remill-objects"))
    parser.add_argument("--llc", type=Path)
    parser.add_argument("--nm", type=Path)
    parser.add_argument("--limit", type=int, default=64, help="0 compiles every distinct artifact")
    parser.add_argument("--workers", type=int, default=max(1, min(4, os.cpu_count() or 1)))
    args = parser.parse_args(argv)
    if args.limit < 0:
        parser.error("--limit cannot be negative")
    started = perf_counter()
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    audit = json.loads(args.audit.read_text(encoding="utf-8"))
    if manifest["executable_sha256"] != audit["executable_sha256"]:
        parser.error("manifest and audit belong to different executables")
    opt = audit["summary"].get("llvm_opt")
    llc, nm = args.llc or find_tool("llc", opt), args.nm or find_tool("llvm-nm", opt)
    if not llc or not llc.is_file() or not nm or not nm.is_file():
        parser.error("LLVM llc and llvm-nm not found; supply --llc and --nm")
    tool_key = content_digest([file_digest(llc), file_digest(nm), file_digest(Path(__file__))])
    evidence = {(row["start"], row["end"], row.get("bitcode")): row for row in audit["entries"]}
    entries = select_entries(manifest, 0)
    selected = entries[:args.limit] if args.limit else entries
    report_path = args.output / "manifest.json"
    previous = read_cache(report_path).get("objects", {})
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        rows = list(pool.map(lambda row: compile_one(
            row, evidence.get((row["start"], row["end"], row.get("bitcode"))),
            args.manifest.parent, args.output, llc, nm, tool_key, previous), selected))
    objects = dict(previous)
    for row in rows:
        if row["status"] in {"compiled", "reused"}:
            objects[row["cache_key"]] = {key: row[key] for key in
                ("cache_key", "object", "object_sha256", "object_format", "object_bytes",
                 "defined_symbols", "undefined_symbols")}
    summary = summarize(rows, len(entries))
    payload = {"executable_sha256": manifest["executable_sha256"],
               "status": "objects_not_linked_or_execution_verified", "llc": str(llc), "llvm_nm": str(nm),
               "summary": summary, "entries": rows, "objects": objects}
    args.output.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(payload, separators=(",", ":")) + "\n", encoding="utf-8")
    print(json.dumps({**summary, "llc": str(llc), "llvm_nm": str(nm),
                      "elapsed_seconds": round(perf_counter() - started, 3)}, indent=2))

if __name__ == "__main__":
    main()

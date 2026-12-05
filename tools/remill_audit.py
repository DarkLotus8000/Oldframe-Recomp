"""Audit Remill artifact inputs and optionally inspect LLVM-verified modules."""

import argparse
import hashlib
import json
import os
import re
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
from lift import pe_sections  # noqa: E402

def find_opt():
    for directory in (Path(r"C:\Tools\remill\dependencies\install\bin"),
                      Path(r"C:\Tools\remill\install\bin"), Path(r"C:\Program Files\LLVM\bin")):
        for name in ("opt-17.exe", "opt.exe"):
            path = directory / name
            if path.is_file():
                return path
    for name in ("opt-17", "opt"):
        path = shutil.which(name)
        if path:
            return Path(path)
    return None

def exact_body(image, base, mappings, start, end):
    if start < end:
        for rva, size, offset in mappings:
            if base + rva <= start < end <= base + rva + size:
                begin = offset + start - base - rva
                finish = begin + end - start
                if finish <= len(image):
                    return image[begin:finish]
    return None

def inspect_module(opt, path):
    try:
        process = subprocess.run([str(opt), "-passes=verify", "-S", str(path), "-o", "-"],
                                 capture_output=True, text=True, errors="replace", timeout=120)
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"llvm_status": "tool_error", "error": str(error)}
    if process.returncode:
        return {"llvm_status": "rejected", "error": (process.stderr or process.stdout)[-2000:]}
    text = process.stdout
    symbols = re.compile(r'^ *(define|declare)\b[^@\n]*@("(?:[^"\\]|\\.)*"|[-a-zA-Z$._0-9]+)\(', re.M)
    definitions, declarations = [], []
    for kind, name in symbols.findall(text):
        (definitions if kind == "define" else declarations).append(name)
    triple = re.search(r'^target triple = "([^"]+)"', text, re.M)
    return {"llvm_status": "verified" if definitions else "verified_no_definitions",
            "target_triple": triple[1] if triple else None,
            "defined_functions": sorted(set(definitions)),
            "declared_functions": sorted(set(declarations))}

def audit_one(row, image, base, mappings, tool_digest, directory, opt, cached, verifier_key):
    result = {"start": row["start"], "end": row["end"]}
    if row["status"] == "failed":
        return {**result, "artifact_status": "lifting_failed"}
    body = exact_body(image, base, mappings, row["start"], row["end"])
    if body is None:
        return {**result, "artifact_status": "unmapped_input"}
    expected = hashlib.sha256(tool_digest + row["start"].to_bytes(8, "little") + body).hexdigest()
    if expected != row.get("sha256"):
        return {**result, "artifact_status": "input_key_mismatch"}
    path = directory / row["bitcode"]
    try:
        artifact = path.read_bytes()
    except OSError:
        return {**result, "artifact_status": "missing_artifact"}
    digest = hashlib.sha256(artifact).hexdigest()
    result.update(bitcode=row["bitcode"], artifact_sha256=digest)
    if not artifact.startswith((b"BC\xc0\xde", b"\xde\xc0\x17\x0b")):
        return {**result, "artifact_status": "invalid_bitcode_header"}
    result["artifact_status"] = "input_key_and_header_match"
    if opt is None:
        return {**result, "llvm_status": "not_checked"}
    key = content_digest([digest, verifier_key])
    previous = cached.get(key)
    inspection = previous if previous else inspect_module(opt, path)
    return {**result, **inspection, "inspection_key": key, "reused_inspection": previous is not None}

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installation", type=Path)
    parser.add_argument("--manifest", type=Path, default=Path("target/remill-frontier/manifest.json"))
    parser.add_argument("--output", type=Path, default=Path("target/remill-audit.json"))
    parser.add_argument("--opt", type=Path, help="LLVM opt executable; auto-detected if omitted")
    parser.add_argument("--limit", type=int, default=0, help="0 audits every artifact")
    parser.add_argument("--workers", type=int, default=max(1, min(12, os.cpu_count() or 1)))
    args = parser.parse_args(argv)
    if args.limit < 0:
        parser.error("--limit cannot be negative")
    started = perf_counter()
    image = (args.installation / "Warframe.exe").read_bytes()
    digest = hashlib.sha256(image).hexdigest()
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    if manifest["executable_sha256"] != digest:
        parser.error("Remill manifest belongs to a different executable")
    tool_digest = bytes.fromhex(manifest["remill_sha256"])
    opt = args.opt or find_opt()
    if opt and not opt.is_file():
        parser.error("LLVM opt executable not found")
    verifier_key = content_digest([hashlib.sha256(opt.read_bytes()).hexdigest(),
                                   hashlib.sha256(Path(__file__).read_bytes()).hexdigest()]) if opt else None
    cached = read_cache(args.output).get("inspections", {})
    base, mappings = pe_sections(image)
    entries = manifest.get("blocks", []) + manifest.get("outside_instructions", [])
    selected = entries[:args.limit] if args.limit else entries
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        rows = list(pool.map(lambda row: audit_one(row, image, base, mappings, tool_digest,
                                                  args.manifest.parent, opt, cached, verifier_key), selected))
    inspections = dict(cached)
    for row in rows:
        if row.get("llvm_status") in {"verified", "verified_no_definitions"}:
            inspections[row["inspection_key"]] = {key: row[key] for key in
                ("llvm_status", "target_triple", "defined_functions", "declared_functions")}
            row["defined_function_count"] = len(row.pop("defined_functions"))
            row["declared_function_count"] = len(row.pop("declared_functions"))
            row.pop("target_triple")
    summary = {"manifest_entries": len(entries), "audited_entries": len(rows),
               "artifact_statuses": dict(Counter(row["artifact_status"] for row in rows)),
               "llvm_statuses": dict(Counter(row.get("llvm_status", "not_checked") for row in rows)),
               "reused_llvm_inspections": sum(row.get("reused_inspection", False) for row in rows),
               "llvm_opt": str(opt) if opt else None}
    payload = {"executable_sha256": digest, "status": "artifact_audit_not_execution_verification",
               "summary": summary, "entries": rows, "inspections": inspections}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, separators=(",", ":")) + "\n", encoding="utf-8")
    print(json.dumps({**summary, "elapsed_seconds": round(perf_counter() - started, 3)}, indent=2))

if __name__ == "__main__":
    main()

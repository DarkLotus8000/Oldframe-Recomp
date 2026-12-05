"""Match Warframe functions to a symbolized EE database by exact instruction bytes."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from analysis_index import decode_address_deltas, load_index  # noqa: E402
from tools.bulk_translation import _address_bytes, _initialize_worker, worker_decoder  # noqa: E402

def fingerprint(function):
    decoder = worker_decoder()
    body = bytearray()
    addresses = decode_address_deltas(function["instruction_deltas"], function["start"])
    for address in addresses:
        encoded = _address_bytes(address)
        instruction = next(decoder.disasm(encoded, address, count=1), None)
        if instruction is None:
            return function["start"], len(addresses), None, None
        body.extend(encoded[:instruction.size])
    return function["start"], len(addresses), len(body), hashlib.sha256(body).hexdigest()

def match(executable, index, ee_index, workers):
    functions = index["functions"]
    if workers == 1:
        _initialize_worker(executable)
        fingerprints = map(fingerprint, functions)
    else:
        pool = ProcessPoolExecutor(max_workers=workers, initializer=_initialize_worker,
                                   initargs=(executable,))
        fingerprints = pool.map(fingerprint, functions, chunksize=64)
    ee_by_fingerprint = defaultdict(list)
    for function in ee_index["functions"]:
        key = (function["instruction_count"], function["byte_length"], function["sha256"])
        ee_by_fingerprint[key].append(function)
    matches = []
    failures = 0
    for start, count, byte_length, digest in fingerprints:
        if digest is None:
            failures += 1
            continue
        candidates = ee_by_fingerprint.get((count, byte_length, digest), ())
        contracts = {(item["name"], item.get("signature")) for item in candidates}
        if len(contracts) != 1:
            continue
        name, signature = next(iter(contracts))
        matches.append({"warframe_start": start, "instruction_count": count,
                        "byte_length": byte_length, "sha256": digest,
                        "ee_name": name, "ee_signature": signature,
                        "ee_addresses": [item["start"] for item in candidates]})
    if workers != 1:
        pool.shutdown()
    return matches, failures

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installation", type=Path)
    parser.add_argument("--analysis-index", type=Path, default=Path("target/ida-analysis.json"))
    parser.add_argument("--ee-index", type=Path, default=Path("target/ee-function-index.json"))
    parser.add_argument("--output", type=Path, default=Path("target/cross-version-matches.json"))
    parser.add_argument("--workers", type=int, default=max(1, min(12, os.cpu_count() or 1)))
    args = parser.parse_args(argv)
    started = perf_counter()
    executable = args.installation / "Warframe.exe"
    image = executable.read_bytes()
    executable_sha = hashlib.sha256(image).hexdigest()
    input_key = hashlib.sha256(b"".join((
        bytes.fromhex(executable_sha),
        hashlib.sha256(args.analysis_index.read_bytes()).digest(),
        hashlib.sha256(args.ee_index.read_bytes()).digest(),
        hashlib.sha256(Path(__file__).read_bytes()).digest(),
    ))).hexdigest()
    if args.output.exists():
        previous = json.loads(args.output.read_text(encoding="utf-8"))
        if previous.get("input_key") == input_key:
            summary = {key: value for key, value in previous.items()
                       if key not in ("matches", "elapsed_seconds")}
            summary["elapsed_seconds"] = round(perf_counter() - started, 3)
            summary["reused"] = True
            print(json.dumps(summary, indent=2))
            return
    index = load_index(args.analysis_index, executable_sha)
    ee_index = json.loads(args.ee_index.read_text(encoding="utf-8"))
    matches, failures = match(executable, index, ee_index, max(1, args.workers))
    payload = {
        "input_key": input_key,
        "warframe_sha256": executable_sha,
        "ee_input_path": ee_index.get("input_path"),
        "warframe_functions": len(index["functions"]),
        "ee_named_functions": len(ee_index["functions"]),
        "exact_contract_matches": len(matches),
        "decode_failures": failures,
        "elapsed_seconds": round(perf_counter() - started, 3),
        "matches": matches,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(payload, indent=2) + "\n"
    if not args.output.exists() or args.output.read_text(encoding="utf-8") != rendered:
        args.output.write_text(rendered, encoding="utf-8", newline="\n")
    print(json.dumps({key: value for key, value in payload.items() if key != "matches"}, indent=2))

if __name__ == "__main__":
    main()

"""Conservative rel32-normalized donor candidates from validated contiguous functions."""

import argparse
import hashlib
import json
import os
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from time import perf_counter

from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_GRP_CALL, CS_GRP_JUMP, __version__
from capstone.x86 import X86_OP_IMM

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from analysis_index import content_digest, decode_address_deltas, load_index, read_cache  # noqa: E402
from tools.pe_imports import pe_tables  # noqa: E402

_IMAGE = None
_REGION = None
_BASE = None
_DECODER = None

def initialize(executable):
    global _IMAGE, _REGION, _BASE, _DECODER
    _IMAGE = Path(executable).read_bytes()
    _BASE, _, _REGION, _, _ = pe_tables(_IMAGE)
    _DECODER = Cs(CS_ARCH_X86, CS_MODE_32)
    _DECODER.detail = True

def read_body(start, size):
    try:
        offset, end = _REGION(start - _BASE)
    except ValueError:
        return None
    if offset + size <= end:
        return _IMAGE[offset:offset + size]
    return None

def normalized_body(instructions, start, end):
    """Mask only external near-relative control displacements; preserve all other bytes."""
    normalized = []
    external = {}
    for instruction in instructions:
        body = bytearray(instruction.bytes)
        operands = instruction.operands
        target_id = None
        if (len(operands) == 1 and operands[0].type == X86_OP_IMM
                and instruction.imm_size == 4
                and (instruction.group(CS_GRP_CALL) or instruction.group(CS_GRP_JUMP))):
            target = operands[0].imm & 0xffffffff
            if not start <= target < end:
                offset = instruction.imm_offset
                # Only E8/E9 and 0F 8x near-relative branches, not absolute far transfers.
                prefix = body[:offset]
                if (prefix[-1:] in (b"\xe8", b"\xe9")
                        or len(prefix) >= 2 and prefix[-2] == 0x0f and 0x80 <= prefix[-1] <= 0x8f):
                    body[offset:offset + 4] = b"\0" * 4
                    target_id = external.setdefault(target, len(external))
        normalized.append([body.hex(), target_id])
    return content_digest(normalized), len(external)

def fingerprint(task):
    function, donor, minimum = task
    count = function["instruction_count"]
    if count < minimum:
        return "too_short", None
    start = function["start"]
    if donor:
        body = read_body(start, function["byte_length"])
        if body is None or hashlib.sha256(body).hexdigest() != function["sha256"]:
            return "donor_not_contiguous_or_hash_mismatch", None
    else:
        addresses = decode_address_deltas(function["instruction_deltas"], start)
        if len(addresses) != count or addresses[0] != start:
            return "index_mismatch", None
        try:
            offset, end = _REGION(addresses[-1] - _BASE)
        except ValueError:
            return "not_file_backed", None
        last = next(_DECODER.disasm(_IMAGE[offset:min(end, offset + 15)], addresses[-1], count=1), None)
        if last is None:
            return "decode_failure", None
        body = read_body(start, addresses[-1] + last.size - start)
        if body is None:
            return "not_file_backed", None
    instructions = list(_DECODER.disasm(body, start))
    if (len(instructions) != count or sum(item.size for item in instructions) != len(body)
            or not donor and [item.address for item in instructions] != addresses):
        return "noncontiguous_or_decode_mismatch", None
    digest, external = normalized_body(instructions, start, start + len(body))
    if not external:
        return "no_external_rel32", None
    return "candidate", {"start": start, "count": count, "size": len(body),
                         "sha256": hashlib.sha256(body).hexdigest(), "normalized_sha256": digest,
                         "external_targets": external}

def fingerprints(executable, functions, donor, minimum, workers):
    tasks = ((function, donor, minimum) for function in functions)
    if workers == 1:
        initialize(executable)
        return list(map(fingerprint, tasks))
    with ProcessPoolExecutor(max_workers=workers, initializer=initialize, initargs=(executable,)) as pool:
        return list(pool.map(fingerprint, tasks, chunksize=64))

def unique_candidates(warframe, donor, donor_functions):
    by_key = defaultdict(list)
    for status, item in donor:
        if status == "candidate":
            by_key[item["normalized_sha256"]].append(item)
    wf_by_key = defaultdict(list)
    for status, item in warframe:
        if status == "candidate":
            wf_by_key[item["normalized_sha256"]].append(item)
    names = {item["start"]: item for item in donor_functions}
    matches = []
    for key, items in wf_by_key.items():
        candidates = by_key.get(key, [])
        if len(items) != 1 or len(candidates) != 1:
            continue
        wf, ee = items[0], candidates[0]
        if wf["sha256"] == ee["sha256"]:
            continue
        metadata = names[ee["start"]]
        matches.append({"warframe_start": wf["start"], "ee_start": ee["start"],
                        "ee_name": metadata["name"], "ee_signature": metadata.get("signature"),
                        "instruction_count": wf["count"], "byte_length": wf["size"],
                        "warframe_body_sha256": wf["sha256"], "ee_body_sha256": ee["sha256"],
                        "normalized_sha256": key, "external_targets": wf["external_targets"],
                        "status": "normalized_candidate_not_verified"})
    return sorted(matches, key=lambda item: item["warframe_start"])

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installation", type=Path)
    parser.add_argument("--analysis-index", type=Path, default=Path("target/ida-analysis.json"))
    parser.add_argument("--ee-index", type=Path, default=Path("target/ee-function-index.json"))
    parser.add_argument("--ee-executable", type=Path)
    parser.add_argument("--output", type=Path, default=Path("target/normalized-donor-matches.json"))
    parser.add_argument("--minimum-instructions", type=int, default=12)
    parser.add_argument("--workers", type=int, default=max(1, min(12, os.cpu_count() or 1)))
    args = parser.parse_args(argv)
    if args.minimum_instructions < 1:
        parser.error("--minimum-instructions must be positive")
    started = perf_counter()
    executable = args.installation / "Warframe.exe"
    ee_index = read_cache(args.ee_index)
    donor = args.ee_executable or Path(ee_index.get("input_path") or "")
    if not donor.is_file():
        parser.error("donor EE executable not found; supply --ee-executable")
    digest = hashlib.sha256(executable.read_bytes()).hexdigest()
    donor_digest = hashlib.sha256(donor.read_bytes()).hexdigest()
    key = content_digest([digest, donor_digest, args.minimum_instructions, __version__,
                          *[hashlib.sha256(path.read_bytes()).hexdigest() for path in
                            (args.analysis_index, args.ee_index, Path(__file__),
                             ROOT / "analysis_index.py", ROOT / "tools/pe_imports.py")]])
    previous = read_cache(args.output)
    if previous.get("input_key") == key:
        print(json.dumps({**previous["summary"], "reused": True,
                          "elapsed_seconds": round(perf_counter() - started, 3)}, indent=2))
        return
    index = load_index(args.analysis_index, digest)
    workers = max(1, args.workers)
    wf = fingerprints(executable, index["functions"], False, args.minimum_instructions, workers)
    ee = fingerprints(donor, ee_index["functions"], True, args.minimum_instructions, workers)
    matches = unique_candidates(wf, ee, ee_index["functions"])
    summary = {"warframe": dict(Counter(status for status, _ in wf)),
               "donor": dict(Counter(status for status, _ in ee)),
               "normalized_candidates": len(matches),
               "elapsed_seconds": round(perf_counter() - started, 3)}
    payload = {"input_key": key, "warframe_sha256": digest, "ee_sha256": donor_digest,
               "summary": summary, "matches": matches}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))

if __name__ == "__main__":
    main()

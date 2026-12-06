"""Find uncovered file-backed executable bytes without guessing code boundaries."""

import argparse
import bisect
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path
from struct import unpack_from
from time import perf_counter

from capstone import Cs, CS_ARCH_X86, CS_MODE_32, __version__

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from analysis_index import content_digest, decode_address_deltas, load_index, read_cache  # noqa: E402
from lift import pe_sections  # noqa: E402
from tools.native_scan import SOURCE as SCAN_SOURCE, decode_lengths  # noqa: E402

def executable_sections(image):
    base, mappings = pe_sections(image)
    pe = unpack_from("<I", image, 0x3c)[0]
    table = pe + 24 + unpack_from("<H", image, pe + 20)[0]
    for index, (rva, size, offset) in enumerate(mappings):
        header = table + index * 40
        flags = unpack_from("<I", image, header + 36)[0]
        if flags & 0x20000000 and offset < len(image):
            name = image[header:header + 8].rstrip(b"\0").decode("ascii", errors="replace")
            yield name, base + rva, image[offset:offset + size]

def section_gaps(start, body, addresses, targets, decoder):
    end = start + len(body)
    cursor = start
    gaps = []
    failures = []
    overlaps = 0
    covered = 0
    def add_gap(first, last):
        evidence = targets[bisect.bisect_left(targets, first):bisect.bisect_left(targets, last)]
        data = body[first - start:last - start]
        category = "referenced" if evidence else "padding_like" if set(data) <= {0, 0x90, 0xcc} else "unclassified"
        gaps.append({"start": first, "end": last, "bytes": last - first,
                     "category": category, "target_addresses": evidence})
    selected = addresses[bisect.bisect_left(addresses, start):bisect.bisect_left(addresses, end)]
    for address, length in zip(selected, decode_lengths(body, start, selected, decoder), strict=True):
        if not length:
            failures.append(address)
            continue
        if address > cursor:
            add_gap(cursor, address)
        elif address < cursor:
            overlaps += 1
        instruction_end = address + length
        covered += max(0, instruction_end - max(cursor, address))
        cursor = max(cursor, instruction_end)
    if cursor < end:
        add_gap(cursor, end)
    return gaps, failures, covered, overlaps

def inventory(image, index):
    addresses = set()
    targets = set()
    for function in index["functions"]:
        root = function["start"]
        addresses.update(decode_address_deltas(function["instruction_deltas"], root))
        targets.update(function.get("direct_callees", ()))
        for _, _, successors in function.get("basic_blocks", ()):
            targets.update(root + delta for delta in successors)
        for site in function.get("indirect_sites", ()):
            targets.update(site["resolved_targets"])
    base, _ = pe_sections(image)
    pe = unpack_from("<I", image, 0x3c)[0]
    entry_rva = unpack_from("<I", image, pe + 24 + 16)[0]
    if entry_rva:
        targets.add(base + entry_rva)
    targets.difference_update(addresses)
    ordered, target_list = sorted(addresses), sorted(targets)
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    sections, gaps, failures = [], [], []
    for name, start, body in executable_sections(image):
        rows, errors, covered, overlaps = section_gaps(start, body, ordered, target_list, decoder)
        gaps.extend({"section": name, **row} for row in rows)
        failures.extend(errors)
        sections.append({"name": name, "start": start, "end": start + len(body),
                         "file_backed_bytes": len(body), "indexed_instruction_bytes": covered,
                         "uncovered_bytes": len(body) - covered, "overlapping_instruction_starts": overlaps})
    gap_bytes = Counter()
    for row in gaps:
        gap_bytes[row["category"]] += row["bytes"]
    uncovered_targets = {target for row in gaps for target in row["target_addresses"]}
    interior = [target for target in target_list if target not in uncovered_targets
                and any(section["start"] <= target < section["end"] for section in sections)]
    summary = {"unique_indexed_addresses": len(addresses),
               "executable_file_backed_bytes": sum(section["file_backed_bytes"] for section in sections),
               "indexed_instruction_bytes": sum(section["indexed_instruction_bytes"] for section in sections),
               "uncovered_bytes": sum(gap_bytes.values()),
               "gap_ranges": len(gaps), "gap_bytes_by_category": dict(sorted(gap_bytes.items())),
               "unindexed_targets_in_gaps": len(uncovered_targets),
               "unindexed_targets_inside_indexed_bytes": len(interior),
               "indexed_decode_failures_in_executable_sections": len(failures)}
    return {"summary": summary, "sections": sections,
            "gaps": sorted(gaps, key=lambda row: (row["category"] != "referenced",
                                                   row["category"] == "padding_like", -row["bytes"], row["start"])),
            "decode_failures": failures, "interior_targets": interior}

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installation", type=Path)
    parser.add_argument("--analysis-index", type=Path, default=Path("target/ida-analysis.json"))
    parser.add_argument("--output", type=Path, default=Path("target/executable-gaps.json"))
    args = parser.parse_args(argv)
    started = perf_counter()
    image = (args.installation / "Warframe.exe").read_bytes()
    digest = hashlib.sha256(image).hexdigest()
    key = content_digest([digest, __version__, *[hashlib.sha256(path.read_bytes()).hexdigest()
                          for path in (args.analysis_index, Path(__file__), ROOT / "analysis_index.py", ROOT / "lift.py", SCAN_SOURCE, ROOT / "tools/native_scan.py")]])
    previous = read_cache(args.output)
    if previous.get("input_key") == key:
        print(json.dumps({**previous["summary"], "reused": True,
                          "elapsed_seconds": round(perf_counter() - started, 3)}, indent=2))
        return
    index = load_index(args.analysis_index, digest)
    result = inventory(image, index)
    payload = {"input_key": key, "executable_sha256": digest,
               "status": "byte_coverage_not_code_discovery", **result}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, separators=(",", ":")) + "\n", encoding="utf-8")
    print(json.dumps({**result["summary"], "elapsed_seconds": round(perf_counter() - started, 3)}, indent=2))

if __name__ == "__main__":
    main()

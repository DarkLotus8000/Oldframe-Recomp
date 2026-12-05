"""Index donor Lua API declarations and exact executable string evidence."""

import argparse
import hashlib
import json
import re
from collections import defaultdict
from pathlib import Path

def parse_catalog(text):
    declarations = []
    types = []
    for line in dict.fromkeys(text.splitlines()):
        line = line.strip()
        if not line:
            continue
        if line.startswith("\x60"):
            child, _, parent = line[1:].partition(" ")
            types.append({"type": child, "base": parent or None})
            continue
        name, sep, _ = line.partition("(")
        owner, separator, member = name.replace(":", ".").rpartition(".")
        declarations.append({"owner": owner if separator else None,
                             "name": member if separator else name,
                             "kind": "call" if sep else "member",
                             "declaration": line})
    return declarations, types

def evidence(image, declarations, types):
    wanted = {entry["name"] for entry in declarations}
    wanted.update(entry["owner"] for entry in declarations if entry["owner"])
    wanted.update(entry["type"] for entry in types)
    wanted.update(entry["base"] for entry in types if entry["base"])
    offsets = defaultdict(list)
    for match in re.finditer(rb"[\x20-\x7e]+\x00", image):
        name = match[0][:-1].decode("ascii")
        if name in wanted:
            offsets[name].append(match.start())
    return dict(sorted(offsets.items()))

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installation", type=Path)
    parser.add_argument("catalog", type=Path)
    parser.add_argument("--output", type=Path, default=Path("target/lua-api-evidence.json"))
    args = parser.parse_args(argv)
    raw = args.catalog.read_bytes()
    image = (args.installation / "Warframe.exe").read_bytes()
    declarations, types = parse_catalog(raw.decode("utf-8-sig"))
    strings = evidence(image, declarations, types)
    summary = {"executable_sha256": hashlib.sha256(image).hexdigest(),
               "catalog_sha256": hashlib.sha256(raw).hexdigest(),
               "declarations": len(declarations), "type_entries": len(types),
               "matching_string_names": len(strings),
               "matching_string_occurrences": sum(map(len, strings.values()))}
    payload = {**summary, "status": "donor_catalog_and_string_evidence_only",
               "catalog": declarations, "types": types, "file_offsets": strings}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(payload, indent=2) + "\n"
    if not args.output.exists() or args.output.read_text(encoding="utf-8") != rendered:
        args.output.write_text(rendered, encoding="utf-8", newline="\n")
    print(json.dumps(summary, indent=2))

if __name__ == "__main__":
    main()

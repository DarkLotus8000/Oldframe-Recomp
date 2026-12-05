"""Index donor Lua declarations, script call sites and executable string evidence."""

import argparse
import hashlib
import json
import os
import re
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

LUA_TOKEN = re.compile(
    r"(?P<comment>--(?:\[(?P<comment_level>=*)\[.*?\](?P=comment_level)\]|[^\r\n]*))|"
    r"(?P<string>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|\[(?P<string_level>=*)\[.*?\](?P=string_level)\])|"
    r"(?P<name>[A-Za-z_][A-Za-z_0-9]*)|(?P<space>\s+)|(?P<other>\.\.\.?|.)", re.S)
LUA_KEYWORDS = set("and break do else elseif end false for function if in local nil not or repeat return then true until while".split())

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

def string_offsets(image, wanted):
    offsets = defaultdict(list)
    for match in re.finditer(rb"[\x20-\x7e]+\x00", image):
        name = match[0][:-1].decode("ascii")
        if name in wanted:
            offsets[name].append(match.start())
    return dict(sorted(offsets.items()))

def evidence(image, declarations, types):
    wanted = {entry["name"] for entry in declarations}
    wanted.update(entry["owner"] for entry in declarations if entry["owner"])
    wanted.update(entry["type"] for entry in types)
    wanted.update(entry["base"] for entry in types if entry["base"])
    return string_offsets(image, wanted)

def script_calls(text):
    tokens = [(match.lastgroup, match[0]) for match in LUA_TOKEN.finditer(text)
              if match.lastgroup not in ("comment", "space")]
    calls = Counter()
    for i, (kind, name) in enumerate(tokens[:-1]):
        next_kind, next_text = tokens[i + 1]
        if kind != "name" or name in LUA_KEYWORDS or (
                next_kind != "string" and next_text not in ("(", "{")):
            continue
        start = i
        while start >= 2 and tokens[start - 1][1] in (".", ":") and tokens[start - 2][0] == "name":
            start -= 2
        if start and tokens[start - 1] == ("name", "function"):
            continue
        prefix = tokens[i - 1][1] if i else None
        form = {":": "method", ".": "qualified"}.get(prefix, "bare")
        calls[name, form] += 1
    return calls

def script_usage(scripts):
    usage = {}
    for path, text in scripts:
        for (name, form), count in script_calls(text).items():
            entry = usage.setdefault(name, {"forms": Counter(), "paths": set()})
            entry["forms"][form] += count
            entry["paths"].add(path)
    return usage

def script_evidence(usage, catalog, offsets):
    names = {item["name"] for item in catalog if item["kind"] == "call"}
    result = []
    for name, entry in usage.items():
        result.append({"name": name, "occurrences": sum(entry["forms"].values()),
                       "forms": dict(sorted(entry["forms"].items())),
                       "script_count": len(entry["paths"]), "sample_scripts": sorted(entry["paths"])[:3],
                       "donor_call_name_match": name in names, "file_offsets": offsets.get(name, [])})
    return sorted(result, key=lambda item: (-item["script_count"], -item["occurrences"], item["name"]))

def ensure_scripts(installation, directory):
    root = Path(__file__).resolve().parents[1]
    default = root / "target/lua-scripts"
    if directory.resolve() == default.resolve():
        binary = root / "target" / ("extract-lua.exe" if os.name == "nt" else "extract-lua")
        binary.parent.mkdir(parents=True, exist_ok=True)
        sources = [root / "tools/extract_lua.rs", root / "src/cache.rs"]
        digest = hashlib.sha256(b"".join(source.read_bytes() for source in sources)).hexdigest()
        stamp = binary.with_suffix(".sha256")
        if not binary.is_file() or not stamp.is_file() or stamp.read_text() != digest:
            subprocess.run(["rustc", "--edition=2021", "-O", str(sources[0]), "-o", str(binary)],
                           check=True)
            stamp.write_text(digest)
        subprocess.run([str(binary), str(installation), str(directory)], check=True)
    return sorted(path for path in directory.rglob("*.lua") if path.is_file())

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installation", type=Path)
    parser.add_argument("catalog", type=Path)
    parser.add_argument("--scripts", type=Path, default=Path(__file__).resolve().parents[1] / "target/lua-scripts")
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
    payload = {"status": "donor_catalog_and_string_evidence_only",
               "catalog": declarations, "types": types, "file_offsets": strings}
    if args.scripts is not None:
        try:
            paths = ensure_scripts(args.installation, args.scripts)
        except subprocess.CalledProcessError as error:
            parser.exit(error.returncode, "Lua extraction failed; see the error above.\n")
        if not paths:
            parser.error("no readable Lua script files found under --scripts")
        usage = script_usage((path.relative_to(args.scripts).as_posix(), path.read_text(encoding="utf-8-sig"))
                             for path in paths)
        candidates = script_evidence(usage, declarations, string_offsets(image, set(usage)))
        summary.update({"script_files": len(paths), "script_call_names": len(candidates),
                        "script_call_name_catalog_matches": sum(item["donor_call_name_match"] for item in candidates),
                        "script_call_name_string_matches": sum(bool(item["file_offsets"]) for item in candidates),
                        "script_call_names_with_string_not_catalog": sum(bool(item["file_offsets"]) and
                                                                         not item["donor_call_name_match"]
                                                                         for item in candidates)})
        payload["script_calls"] = candidates
        payload["status"] = "donor_catalog_script_calls_and_string_evidence_only"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps({**summary, **payload}, indent=2) + "\n"
    if not args.output.exists() or args.output.read_text(encoding="utf-8") != rendered:
        args.output.write_text(rendered, encoding="utf-8", newline="\n")
    print(json.dumps(summary, indent=2))

if __name__ == "__main__":
    main()

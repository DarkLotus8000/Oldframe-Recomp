"""Cached dependency planning for executable-wide static analysis indexes."""

from __future__ import annotations

import hashlib
import base64
import json
import re
from collections import Counter, deque
from pathlib import Path

def decode_address_deltas(encoded, base):
    """Decode the compact monotonic instruction stream from index v3."""
    addresses = []
    address = base
    value = shift = 0
    for byte in base64.b64decode(encoded):
        value |= (byte & 0x7f) << shift
        if byte & 0x80:
            shift += 7
            continue
        delta = (value >> 1) ^ -(value & 1)
        address += delta
        addresses.append(address)
        value = shift = 0
    if shift:
        raise ValueError("truncated instruction-address varint")
    return addresses

def load_index(path: Path, executable_sha256: str | None = None):
    payload = json.loads(path.read_text(encoding="utf-8"))
    if payload.get("format_version", 0) < 1:
        raise ValueError("unsupported analysis-index format")
    recorded = payload.get("executable_sha256")
    if executable_sha256 and recorded and recorded != executable_sha256:
        raise ValueError("analysis index belongs to a different executable")
    return payload

def strongly_connected_components(graph):
    """Return dependency cycles in deterministic topological discovery order."""
    index = 0
    indices, low, stack, active, result = {}, {}, [], set(), []

    def visit(node):
        nonlocal index
        indices[node] = low[node] = index
        index += 1
        stack.append(node)
        active.add(node)
        for child in sorted(graph.get(node, ())):
            if child not in graph:
                continue
            if child not in indices:
                visit(child)
                low[node] = min(low[node], low[child])
            elif child in active:
                low[node] = min(low[node], indices[child])
        if low[node] == indices[node]:
            component = []
            while True:
                child = stack.pop()
                active.remove(child)
                component.append(child)
                if child == node:
                    break
            result.append(tuple(sorted(component)))

    for node in sorted(graph):
        if node not in indices:
            visit(node)
    return result

def dependency_worklist(index, seeds, excluded=(), limit=None):
    """Breadth-first function worklist with explicit cycles and missing targets."""
    functions = {item["start"]: item for item in index["functions"]}
    excluded = set(excluded)
    pending = deque(sorted(set(seeds)))
    ordered, seen, missing = [], set(), set()
    while pending and (limit is None or len(ordered) < limit):
        address = pending.popleft()
        if address in seen or address in excluded:
            continue
        seen.add(address)
        function = functions.get(address)
        if function is None:
            missing.add(address)
            continue
        ordered.append(address)
        for child in function.get("direct_callees", ()):
            if child not in seen and child not in excluded:
                pending.append(child)
    selected = set(ordered)
    graph = {node: set(functions[node].get("direct_callees", ())) & selected
             for node in ordered}
    cycles = [part for part in strongly_connected_components(graph)
              if len(part) > 1 or (part and part[0] in graph[part[0]])]
    return ordered, cycles, sorted(missing)

def rank_unsupported(failures, functions):
    """Rank forms by frequency and instructions potentially unlocked."""
    sizes = {item["start"]: item.get("instruction_count", 0) for item in functions}
    totals, roots = Counter(), Counter()
    for failure in failures:
        form = failure.get("form") or failure.get("error", "unknown")
        match = re.search(r"(?:unsupported instruction|unresolved) ([a-z0-9_]+)", form)
        if match:
            form = match.group(1)
        root = int(failure["root"], 0) if isinstance(failure["root"], str) else failure["root"]
        totals[form] += sizes.get(root, 0)
        roots[form] += 1
    return [{"form": form, "blocked_functions": roots[form],
             "potential_instructions": totals[form]}
            for form in sorted(roots, key=lambda x: (-totals[x], -roots[x], x))]

def cache_key(executable_sha256, index):
    identity = {"executable_sha256": executable_sha256,
                "format_version": index.get("format_version"),
                "database_identity": index.get("database_identity")}
    return hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()

def cached_worklist(cache_path, index, executable_sha256, seeds, excluded=(), limit=None):
    """Reuse a dependency plan until the executable, index, or inputs change."""
    path = Path(cache_path)
    key = hashlib.sha256((cache_key(executable_sha256, index) +
                          json.dumps([sorted(seeds), sorted(excluded), limit])).encode()).hexdigest()
    if path.exists():
        cached = json.loads(path.read_text(encoding="utf-8"))
        if cached.get("key") == key:
            return cached["work"], [tuple(part) for part in cached["cycles"]], cached["missing"], True
    work, cycles, missing = dependency_worklist(index, seeds, excluded, limit)
    payload = {"key": key, "work": work, "cycles": cycles, "missing": missing}
    rendered = json.dumps(payload, indent=2) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists() or path.read_text(encoding="utf-8") != rendered:
        path.write_text(rendered, encoding="utf-8", newline="\n")
    return work, cycles, missing, False

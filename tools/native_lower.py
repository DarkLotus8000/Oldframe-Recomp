"""Temporary Python client for the persistent native lowering command."""

import atexit
import base64
import json
import subprocess
from functools import lru_cache
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "tools/native-cli/Cargo.toml"
TARGET = ROOT / "target/native-cli"
BINARY = TARGET / "release/oldframe-native-lower.exe"
BLOCK_NAMES = ("blocked", "fully_supported", "supported_with_unresolved_exit", "translated_trap")

class NativeLowerError(ValueError):
    pass

@lru_cache(maxsize=1)
def server():
    subprocess.run(["cargo", "build", "--release", "--offline", "--locked",
                    "--manifest-path", MANIFEST, "--target-dir", TARGET,
                    "--bin", "oldframe-native-lower"], cwd=ROOT, check=True,
                   stdout=subprocess.DEVNULL)
    process = subprocess.Popen([BINARY], cwd=ROOT, stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, text=True, encoding="utf-8")
    atexit.register(process.terminate)
    return process

def request(operation, **fields):
    process = server()
    process.stdin.write(json.dumps({"operation": operation, **fields}, separators=(",", ":")) + "\n")
    process.stdin.flush()
    line = process.stdout.readline()
    if not line:
        raise NativeLowerError(f"native lowering process exited with {process.poll()}")
    response = json.loads(line)
    if "error" in response:
        raise NativeLowerError(response["error"])
    return response["ok"]

def encoded_image(image):
    return base64.b64encode(image).decode("ascii")

def decode_address_deltas(encoded, base):
    try:
        return request("decode", encoded=encoded, base=base)
    except NativeLowerError:
        from analysis_index import decode_address_deltas as reference
        return reference(encoded, base)

def summarize_blocks(root, blocks, addresses, kinds, unsupported_at):
    if not blocks:
        return [], {}
    result = request("summarize", root=root, blocks=blocks, addresses=addresses,
                     kinds=list(kinds), unsupported=list(unsupported_at.items()))
    return [BLOCK_NAMES[code] for code in result["statuses"]], result["unlockable"]

def render_ir_function(image, base, mappings, addresses, import_slots, function, statuses):
    result = request("render", image=encoded_image(image), base=base, mappings=mappings,
                     addresses=addresses, imports=sorted(import_slots), root=function["start"],
                     function=function, statuses=statuses)
    if result is None:
        return None
    return (base64.b64decode(result["data"]), result["blocks"], result["instructions"],
            result["unresolved"], result["traps"])

def batch(image, base, mappings, addresses, classification=False, import_slots=()):
    if not addresses:
        return ()
    result = request("classify" if classification else "lower", image=encoded_image(image),
                     base=base, mappings=mappings, addresses=addresses,
                     imports=sorted(import_slots))
    if classification:
        return bytes(result)
    return tuple(SimpleNamespace(size=row["size"], kind=row["kind"],
                                 text=row["text"].encode("ascii")) for row in result)

def lower_batch(image, base, mappings, addresses, import_slots=()):
    return batch(image, base, mappings, addresses, import_slots=import_slots)

def classify_batch(image, base, mappings, addresses, import_slots=()):
    return batch(image, base, mappings, addresses, classification=True, import_slots=import_slots)

def as_ir(row):
    if row.kind == 1:
        return ["rust", *row.text.decode("ascii").splitlines()]
    if row.kind == 2:
        return ["ret", int(row.text)]
    if row.kind == 3:
        return ["trap", "int3"]
    if row.kind == 4:
        mnemonic, target = row.text.decode("ascii").split()
        return [mnemonic, int(target)]
    if row.kind in (5, 6):
        return ["import", "call" if row.kind == 5 else "jmp", int(row.text)]
    if row.kind in (7, 8):
        return ["unresolved", "call" if row.kind == 7 else "jmp", row.text.decode("ascii")]
    raise ValueError("no native lowering")

"""Shared Rust fast path for bulk classification and IR generation."""

import base64
import ctypes
from array import array
from functools import lru_cache
from pathlib import Path

from tools.rust_tool import build_library

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tools/native_lower.rs"

class Section(ctypes.Structure):
    _fields_ = [("rva", ctypes.c_uint64), ("size", ctypes.c_uint64), ("raw", ctypes.c_uint64)]

class Lowered(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint8), ("kind", ctypes.c_uint8),
                ("length", ctypes.c_uint16), ("text", ctypes.c_char * 768)]

BLOCK_NAMES = ("blocked", "fully_supported", "supported_with_unresolved_exit", "translated_trap")
BLOCK_CODES = {name: i for i, name in enumerate(BLOCK_NAMES)}

class Rendered(ctypes.Structure):
    _fields_ = [("data", ctypes.c_void_p), ("len", ctypes.c_size_t),
                ("blocks", ctypes.c_size_t), ("instructions", ctypes.c_size_t),
                ("unresolved", ctypes.c_size_t), ("traps", ctypes.c_size_t)]

@lru_cache(maxsize=1)
def library():
    lib = ctypes.CDLL(str(build_library(SOURCE, ROOT / "target/native-lower")))
    lib.lower_batch.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint64,
                                ctypes.POINTER(Section), ctypes.c_size_t,
                                ctypes.POINTER(ctypes.c_uint64), ctypes.c_size_t,
                                ctypes.POINTER(ctypes.c_uint32), ctypes.c_size_t,
                                ctypes.POINTER(Lowered)]
    lib.lower_batch.restype = None
    lib.classify_batch.argtypes = [*lib.lower_batch.argtypes[:-1], ctypes.POINTER(ctypes.c_uint8)]
    lib.classify_batch.restype = None
    lib.decode_deltas.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint64,
                                  ctypes.POINTER(ctypes.c_uint64)]
    lib.decode_deltas.restype = ctypes.c_size_t
    lib.summarize_blocks.argtypes = [ctypes.POINTER(ctypes.c_uint64), ctypes.c_size_t,
                                     ctypes.POINTER(ctypes.c_uint8), ctypes.POINTER(ctypes.c_uint32),
                                     ctypes.POINTER(ctypes.c_uint64), ctypes.c_size_t,
                                     ctypes.POINTER(ctypes.c_uint32)]
    lib.summarize_blocks.restype = None
    lib.render_ir_function.argtypes = [*lib.lower_batch.argtypes[:-1], ctypes.c_uint64,
                                       ctypes.POINTER(ctypes.c_uint64), ctypes.c_size_t,
                                       ctypes.POINTER(ctypes.c_uint64), ctypes.c_size_t,
                                       ctypes.POINTER(Rendered)]
    lib.render_ir_function.restype = ctypes.c_bool
    lib.free_ir.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    lib.free_ir.restype = None
    return lib

def decode_address_deltas(encoded, base):
    raw = base64.b64decode(encoded)
    if not raw:
        return []
    output = (ctypes.c_uint64 * len(raw))()
    count = library().decode_deltas(ctypes.c_char_p(raw), len(raw), base, output)
    if count > len(raw) or not 0 <= base <= 0xffffffffffffffff:
        # Preserve the generic reference behavior for malformed/oversized
        # inputs or synthetic addresses outside the native representation.
        from analysis_index import decode_address_deltas as reference
        return reference(encoded, base)
    return output[:count]

@lru_cache(maxsize=8)
def import_array(slots):
    return (ctypes.c_uint32 * len(slots))(*sorted(slots))

@lru_cache(maxsize=8)
def section_array(mappings):
    return (Section * len(mappings))(*(Section(*row) for row in mappings))

def u64_array(values):
    values = array("Q", values)
    return (ctypes.c_uint64 * len(values)).from_buffer(values) if values else (ctypes.c_uint64 * 0)()

def summarize_blocks(root, blocks, addresses, kinds, unsupported_at):
    if not blocks:
        return [], {}
    inputs = u64_array(addresses)
    bounds = u64_array(root + delta for start, end, _ in blocks for delta in (start, end))
    status = ((ctypes.c_uint8 * len(addresses)).from_buffer(kinds)
              if addresses else (ctypes.c_uint8 * 0)())
    forms = list(dict.fromkeys(unsupported_at.values()))
    form_ids = {name: i + 1 for i, name in enumerate(forms)}
    blockers = (ctypes.c_uint32 * len(addresses))()
    for i, name in unsupported_at.items():
        blockers[i] = form_ids[name]
    output = (ctypes.c_uint32 * (len(blocks) * 2))()
    library().summarize_blocks(inputs, len(inputs), status, blockers, bounds, len(blocks), output)
    statuses, unlockable = [], {}
    for i in range(len(blocks)):
        statuses.append(BLOCK_NAMES[output[i * 2]])
        blocker = output[i * 2 + 1]
        if blocker:
            name = forms[blocker - 1]
            unlockable[name] = unlockable.get(name, 0) + 1
    return statuses, unlockable

def render_ir_function(image, base, mappings, addresses, import_slots, function, statuses):
    root = function["start"]
    inputs = u64_array(addresses)
    sections = section_array(tuple(mappings))
    imports = import_array(tuple(import_slots))
    callees = u64_array(function.get("direct_callees", ()))
    words = []
    for (start, end, successors), status in zip(function.get("basic_blocks", ()), statuses, strict=True):
        words.extend((root + start, root + end, BLOCK_CODES[status], len(successors)))
        words.extend(root + delta for delta in successors)
    blocks = u64_array(words)
    output = Rendered()
    lib = library()
    if not lib.render_ir_function(ctypes.c_char_p(image), len(image), base, sections, len(sections),
                                  inputs, len(inputs), imports, len(imports), root,
                                  callees, len(callees), blocks, len(blocks), ctypes.byref(output)):
        return None
    try:
        return (ctypes.string_at(output.data, output.len), output.blocks, output.instructions,
                output.unresolved, output.traps)
    finally:
        lib.free_ir(output.data, output.len)

def batch(image, base, mappings, addresses, classification=False, import_slots=()):
    if not addresses:
        return ()
    inputs = u64_array(addresses)
    sections = section_array(tuple(mappings))
    imports = import_array(tuple(import_slots))
    lib = library()
    output_type = ctypes.c_uint8 if classification else Lowered
    output = (output_type * len(inputs))()
    call = lib.classify_batch if classification else lib.lower_batch
    call(ctypes.c_char_p(image), len(image), base, sections, len(sections),
         inputs, len(inputs), imports, len(imports), output)
    return bytes(output) if classification else output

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

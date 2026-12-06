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

def batch(image, base, mappings, addresses, classification=False, import_slots=()):
    if not addresses:
        return ()
    values = array("Q", addresses)
    inputs = (ctypes.c_uint64 * len(values)).from_buffer(values)
    sections = (Section * len(mappings))(*(Section(*row) for row in mappings))
    imports = import_array(tuple(import_slots))
    lib = library()
    output_type = ctypes.c_uint8 if classification else Lowered
    output = (output_type * len(values))()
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

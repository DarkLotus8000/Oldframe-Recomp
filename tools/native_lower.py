"""Shared Rust fast path for bulk classification and IR generation."""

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
                ("length", ctypes.c_uint16), ("text", ctypes.c_char * 256)]

@lru_cache(maxsize=1)
def library():
    lib = ctypes.CDLL(str(build_library(SOURCE, ROOT / "target/native-lower")))
    lib.lower_batch.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint64,
                                ctypes.POINTER(Section), ctypes.c_size_t,
                                ctypes.POINTER(ctypes.c_uint64), ctypes.c_size_t,
                                ctypes.POINTER(Lowered)]
    lib.lower_batch.restype = None
    return lib

def lower_batch(image, base, mappings, addresses):
    if not addresses:
        return ()
    values = array("Q", addresses)
    inputs = (ctypes.c_uint64 * len(values)).from_buffer(values)
    sections = (Section * len(mappings))(*(Section(*row) for row in mappings))
    output = (Lowered * len(values))()
    library().lower_batch(ctypes.c_char_p(image), len(image), base, sections, len(sections),
                          inputs, len(inputs), output)
    return output

def as_ir(row):
    if row.kind == 1:
        return ["rust", *row.text.decode("ascii").splitlines()]
    if row.kind == 2:
        return ["ret", int(row.text)]
    if row.kind == 3:
        return ["trap", "int3"]
    raise ValueError("no native lowering")

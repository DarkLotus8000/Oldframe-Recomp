"""Rust hot loops for executable scanning; Capstone remains the decoder."""

import ctypes
from array import array
from functools import lru_cache
from pathlib import Path

from tools.rust_tool import build_library

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tools/native_scan.rs"

class Hit(ctypes.Structure):
    _fields_ = [("offset", ctypes.c_size_t), ("value", ctypes.c_uint32)]

@lru_cache(maxsize=1)
def library():
    lib = ctypes.CDLL(str(build_library(SOURCE, ROOT / "target/native-scan")))
    lib.decode_lengths.argtypes = [
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_uint64), ctypes.c_size_t, ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.c_size_t, ctypes.c_size_t,
    ]
    lib.decode_lengths.restype = ctypes.c_int
    lib.scan_pointers.argtypes = [
        ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_size_t, ctypes.POINTER(Hit), ctypes.c_size_t,
    ]
    lib.scan_pointers.restype = ctypes.c_size_t
    return lib

def decode_lengths(body, start, addresses, decoder):
    if not addresses:
        return b""
    from capstone import CsError, _cs, _cs_insn
    values = array("Q", addresses)
    inputs = (ctypes.c_uint64 * len(values)).from_buffer(values)
    lengths = (ctypes.c_uint8 * len(values))()
    # Read the layout from the installed Python binding, not assumed offsets.
    _cs.cs_malloc.argtypes = [ctypes.c_size_t]
    _cs.cs_malloc.restype = ctypes.c_void_p
    instruction = _cs.cs_malloc(decoder.csh)
    if not instruction:
        raise MemoryError("Capstone instruction allocation failed")
    try:
        error = library().decode_lengths(
            ctypes.c_char_p(body), len(body), start, inputs, len(inputs), lengths,
            decoder.csh, instruction, ctypes.cast(_cs.cs_disasm_iter, ctypes.c_void_p),
            ctypes.cast(_cs.cs_errno, ctypes.c_void_p),
            _cs_insn.address.offset, _cs_insn.size.offset)
        if error:
            raise CsError(error)
        return bytes(lengths)
    finally:
        _cs.cs_free(instruction, 1)

def scan_pointers(body, targets):
    if len(body) < 4 or not targets:
        return {}
    values = (ctypes.c_uint32 * len(targets))(*targets)
    capacity = min(4096, len(body) - 3)
    output = (Hit * capacity)()
    lib = library()
    count = lib.scan_pointers(ctypes.c_char_p(body), len(body), values, len(values), output, capacity)
    if count > capacity:
        output = (Hit * count)()
        actual = lib.scan_pointers(ctypes.c_char_p(body), len(body), values, len(values), output, count)
        if actual != count:
            raise RuntimeError("native pointer scan changed between passes")
    return {hit.offset: hit.value for hit in output[:count]}

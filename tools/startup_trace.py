"""Build a Rust coverage hook and use the same Unicorn instance as Python."""

import ctypes
import importlib
from pathlib import Path
from functools import lru_cache
import subprocess

ROOT = Path(__file__).resolve().parents[1]

@lru_cache(maxsize=1)
def prepare_trace_library():
    return Path(subprocess.check_output(
        ['cargo', 'run', '--quiet', '--release', '--offline', '--locked',
         '--manifest-path', ROOT / 'tools/native-cli/Cargo.toml',
         '--target-dir', ROOT / 'target/native-cli',
         '--bin', 'oldframe-startup-verification', '--', '--trace-library',
         str(ctypes.sizeof(ctypes.c_void_p) * 8)], cwd=ROOT, text=True).strip())

def unicorn_binding():
    # Unicorn 2.1's Python binding exposes the C API and exception-aware
    # callback wrapper here. Keep this integration isolated from fixture logic.
    return importlib.import_module("unicorn.unicorn_py3.unicorn")

class NativeTrace:
    def __init__(self, path):
        self.binding = unicorn_binding()
        self.library = ctypes.CDLL(str(path))
        self.library.trace_new.argtypes = [ctypes.POINTER(ctypes.c_uint64), ctypes.c_size_t,
                                          self.binding.HOOK_CODE_CFUNC]
        self.library.trace_new.restype = ctypes.c_void_p
        self.library.trace_addresses.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t)]
        self.library.trace_addresses.restype = ctypes.POINTER(ctypes.c_uint64)
        self.library.trace_free.argtypes = [ctypes.c_void_p]
        self.library.trace_free.restype = None
        self.library.trace_dirty_pages.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t,
                                                  ctypes.c_size_t, ctypes.c_size_t, ctypes.c_size_t]
        self.library.trace_dirty_pages.restype = ctypes.c_void_p
        self.library.trace_free_text.argtypes = [ctypes.c_void_p]
        self.library.trace_free_text.restype = None

    def dirty_pages(self, before, after, live_stack, page_size, detailed):
        if len(before) != len(after):
            raise ValueError('snapshot lengths differ')
        pointer = self.library.trace_dirty_pages(before, after, len(before), live_stack, page_size,
                                                 ctypes.c_size_t(-1).value if detailed is None else detailed)
        if not pointer:
            raise ValueError('native dirty-page hashing failed')
        try:
            return ctypes.string_at(pointer).decode('ascii')
        finally:
            self.library.trace_free_text(pointer)

    def execute(self, uc, hook, events, start, end, budget):
        from unicorn import UC_HOOK_CODE, UcError
        binding = self.binding
        callback = binding.uccallback(uc, binding.HOOK_CODE_CFUNC)(hook)
        addresses = (ctypes.c_uint64 * len(events))(*events)
        trace = self.library.trace_new(addresses, len(addresses), callback)
        if not trace:
            raise ValueError("native trace event outside the mapped guest range")
        handle = binding.uc_hook_h()
        try:
            status = binding.uclib.uc_hook_add(
                uc._uch, ctypes.byref(handle), UC_HOOK_CODE,
                ctypes.cast(self.library.trace_hook, ctypes.c_void_p), trace,
                ctypes.c_uint64(1), ctypes.c_uint64(0))
            if status:
                raise UcError(status)
            try:
                uc.emu_start(start, end, count=budget)
                count = ctypes.c_size_t()
                pointer = self.library.trace_addresses(trace, ctypes.byref(count))
                return set(pointer[:count.value])
            finally:
                status = binding.uclib.uc_hook_del(uc._uch, handle)
                if status:
                    raise UcError(status)
        finally:
            self.library.trace_free(trace)

# The parent prepares the library once, then each worker loads it locally.
native_trace = None

def configure_trace(path):
    global native_trace
    native_trace = NativeTrace(path) if path else None

@lru_cache(maxsize=1)
def snapshot_library():
    return NativeTrace(prepare_trace_library())

def dirty_page_hashes(before, after, live_stack, page_size=0x1000, detailed=None):
    library = native_trace if native_trace is not None else snapshot_library()
    return library.dirty_pages(bytes(before), bytes(after), live_stack, page_size, detailed)

def execute_reference(uc, hook, events, start, end, budget):
    if native_trace is not None:
        return native_trace.execute(uc, hook, events, start, end, budget)
    from unicorn import UC_HOOK_CODE
    visited = set()
    def python_hook(uc, pc, size, data):
        visited.add(pc)
        hook(uc, pc, size, data)
    handle = uc.hook_add(UC_HOOK_CODE, python_hook)
    try:
        uc.emu_start(start, end, count=budget)
    finally:
        uc.hook_del(handle)
    return visited

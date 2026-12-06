"""Build a Rust coverage hook and use the same Unicorn instance as Python."""

import ctypes
import hashlib
import importlib
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tools/startup_trace.rs"
OUTPUT = ROOT / "target/startup-trace"

def prepare_trace_library():
    compiler = subprocess.check_output(["rustc", "-vV"])
    host = next(line.split(": ", 1)[1] for line in compiler.decode().splitlines()
                if line.startswith("host: "))
    # The tracing library runs in the Python process, not the x86 guest.
    pointer_width = struct.calcsize("P") * 8
    if sys.platform == "win32" and host.endswith("-windows-msvc"):
        target = ("x86_64" if pointer_width == 64 else "i686") + "-pc-windows-msvc"
        if host.startswith("aarch64") and pointer_width == 64:
            target = host
    else:
        target = host
    key = hashlib.sha256(SOURCE.read_bytes() + compiler + target.encode()).hexdigest()
    suffix = ".dll" if sys.platform == "win32" else ".dylib" if sys.platform == "darwin" else ".so"
    output = OUTPUT / key / ("startup_trace" + suffix)
    if not output.is_file():
        output.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["rustc", "--edition=2021", "--crate-type=cdylib", "--target", target,
                        "-O", str(SOURCE), "-o", str(output)], check=True)
    return output.resolve()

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

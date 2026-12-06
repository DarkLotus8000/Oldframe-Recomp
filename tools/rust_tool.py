"""Compile dependency-free Rust tool libraries for the Python host process."""

import hashlib
import struct
import subprocess
import sys

def build_library(source, output_root):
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
    key = hashlib.sha256(source.read_bytes() + compiler + target.encode()).hexdigest()
    suffix = ".dll" if sys.platform == "win32" else ".dylib" if sys.platform == "darwin" else ".so"
    output = output_root / key / (source.stem + suffix)
    if not output.is_file():
        output.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["rustc", "--edition=2021", "--crate-type=cdylib", "--target", target,
                        "-O", str(source), "-o", str(output)], check=True)
    return output.resolve()


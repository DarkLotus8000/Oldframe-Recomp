"""LLVM helpers retained for the Python differential bridge probe."""

import shutil
import subprocess
from pathlib import Path

def find_tool(name, opt):
    if opt:
        for filename in (f"{name}.exe", name, f"{name}-17.exe", f"{name}-17"):
            path = Path(opt).parent / filename
            if path.is_file():
                return path
    for filename in (f"{name}-17", name):
        path = shutil.which(filename)
        if path:
            return Path(path)
    return None

def object_format(data):
    if data.startswith(b"\x7fELF"):
        return "ELF"
    if data[:4] in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe",
                    b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf"):
        return "Mach-O"
    # Normal COFF header or the anonymous bigobj header.
    if len(data) >= 20:
        machine = int.from_bytes(data[:2], "little")
        if data[:4] == b"\0\0\xff\xff" and len(data) >= 56:
            machine = int.from_bytes(data[6:8], "little")
        if machine in (0x14c, 0x8664, 0xaa64):
            return {0x14c: "COFF-x86", 0x8664: "COFF-x64", 0xaa64: "COFF-arm64"}[machine]
    return "unknown"

def run_tool(command):
    return subprocess.run([str(value) for value in command], capture_output=True,
                          text=True, errors="replace", timeout=120)

def external_symbols(nm, path, mode):
    process = run_tool([nm, "--extern-only", f"--{mode}-only", "--format=posix", path])
    if process.returncode:
        raise ValueError((process.stderr or process.stdout)[-2000:])
    result = []
    for line in process.stdout.splitlines():
        if line.strip():
            fields = line.split()
            if len(fields) < 2:
                raise ValueError(f"unrecognized llvm-nm output: {line[:200]}")
            result.append(fields[0])
    return sorted(set(result))

import hashlib
import json
import unittest
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory

from tools.remill_integration_evidence import archive_symbols, dispatch_worklist, signature_lines, signature_samples

def archive_member(name, body):
    header = (name.encode().ljust(16) + b"0".ljust(12) + b"0".ljust(6) +
              b"0".ljust(6) + b"0".ljust(8) + str(len(body)).encode().ljust(10) + b"\x60\n")
    return header + body + (b"\n" if len(body) % 2 else b"")

class IntegrationEvidenceTests(unittest.TestCase):
    def test_exact_llvm_declaration_and_attributes(self):
        text = 'declare i32 @__remill_read_memory_32(ptr, i32) #3\nattributes #3 = { nounwind }\n'
        self.assertEqual(signature_lines(text, {"__remill_read_memory_32"}),
                         {"__remill_read_memory_32": ["declare i32 @__remill_read_memory_32(ptr, i32) { nounwind }"]})
        self.assertEqual(signature_lines(text, {"__remill_read_memory_8"}), {})

    def test_module_samples_use_existing_audit_names(self):
        audit = {"entries": [{"llvm_status": "verified", "inspection_key": "a", "bitcode": f"{i}.bc"}
                             for i in range(5)],
                 "inspections": {"a": {"declared_functions": ["helper"], "defined_functions": []}}}
        self.assertEqual(signature_samples(audit, {"helper"}, 2),
                         {"0.bc": {"helper"}, "1.bc": {"helper"}})

    def test_library_exact_symbol_and_machine(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "runtime.lib"
            names = b"_sqrtf\0"
            offset = 8 + len(archive_member("/", pack(">II", 1, 0) + names))
            linker = archive_member("/", pack(">II", 1, offset) + names)
            for machine in (0x14c, 0x8664):
                path.write_bytes(b"!<arch>\n" + linker + archive_member("obj/", pack("<H", machine) + bytes(18)))
                self.assertEqual(archive_symbols(path, {"_sqrtf", "_sqrt"}),
                                 {"_sqrtf"} if machine == 0x14c else set())

    def test_dispatch_requires_entry_instruction(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            rows = [[0x10, [], [[0x10, 0x11, "supported", [], [[0x10, 1, ["ret", 0]]]]]],
                    [0x20, [], [[0x21, 0x22, "supported", [], [[0x21, 1, ["ret", 0]]]]]]]
            data = json.dumps(rows).encode()
            (root / "shard_0000.json").write_bytes(data)
            (root / "manifest.json").write_text(json.dumps({"shard_inputs": {
                "shard_0000.json": {"sha256": hashlib.sha256(data).hexdigest()}}}))
            (root / "outside_flowchart.json").write_text("[]")
            deps = [{"guest_address": address, "symbol": f"_sub_{address:x}", "referencing_objects": 1,
                     "target_kind": "function_entry", "availability": "not_defined_in_batch"}
                    for address in (0x10, 0x20, 0x30)]
            objects = {"entries": [{"start": 0x20, "end": 0x21, "status": "compiled",
                                    "object": "a.obj", "defined_symbols": ["_other"]}]}
            self.assertEqual([row["status"] for row in dispatch_worklist(deps, objects, root)],
                             ["native_ir_entry", "remill_range_at_entry", "entry_artifact_not_found"])

if __name__ == "__main__":
    unittest.main()

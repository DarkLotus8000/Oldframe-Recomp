import hashlib
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tools.remill_audit import audit_one, inspect_module

class ExecutableAuditTests(unittest.TestCase):
    def test_audit_checks_input_key_and_actual_bitcode_header(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            image = b"\xc3"
            start = 0x401000
            tool = b"tool"
            row = {"start": start, "end": start + 1, "status": "generated",
                   "bitcode": "block.bc", "sha256": hashlib.sha256(tool + start.to_bytes(8, "little") + image).hexdigest()}
            def audit():
                return audit_one(row, image, 0x400000, [(0x1000, 1, 0)], tool, root, None, {}, None)
            self.assertEqual(audit()["artifact_status"], "missing_artifact")
            (root / "block.bc").write_bytes(b"not bitcode")
            self.assertEqual(audit()["artifact_status"], "invalid_bitcode_header")
            (root / "block.bc").write_bytes(b"BC\xc0\xde")
            self.assertEqual(audit()["llvm_status"], "not_checked")
            row["sha256"] = "wrong"
            self.assertEqual(audit()["artifact_status"], "input_key_mismatch")

    def test_llvm_inspection_distinguishes_definitions_and_declarations(self):
        text = 'target triple = "i386-pc-windows-msvc"\ndefine void @lifted() {\n ret void\n}\ndeclare void @helper()\n'
        with patch("tools.remill_audit.subprocess.run", return_value=subprocess.CompletedProcess([], 0, text, "")):
            report = inspect_module(Path("opt"), Path("block.bc"))
        self.assertEqual(report["llvm_status"], "verified")
        self.assertEqual(report["defined_functions"], ["lifted"])
        self.assertEqual(report["declared_functions"], ["helper"])
        with patch("tools.remill_audit.subprocess.run", return_value=subprocess.CompletedProcess([], 1, "", "invalid")):
            self.assertEqual(inspect_module(Path("opt"), Path("block.bc"))["llvm_status"], "rejected")

if __name__ == "__main__":
    unittest.main()

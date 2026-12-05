import hashlib
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from tools.executable_gaps import section_gaps
from tools.remill_audit import audit_one, inspect_module

class ExecutableAuditTests(unittest.TestCase):
    def test_gap_union_preserves_referenced_padding_and_unclassified_bytes(self):
        start = 0x401000
        # mov eax, 1; padding; unindexed ret; indexed ret
        body = bytes.fromhex("b8010000009090c3c3")
        gaps, failures, covered, overlaps = section_gaps(
            start, body, [start, start + 8], [start + 6], Cs(CS_ARCH_X86, CS_MODE_32))
        self.assertEqual((failures, covered, overlaps), ([], 6, 0))
        self.assertEqual(gaps, [{"start": start + 5, "end": start + 8, "bytes": 3,
                                 "category": "referenced", "target_addresses": [start + 6]}])
        gaps, _, covered, _ = section_gaps(
            start, body, [start, start + 7, start + 8], [], Cs(CS_ARCH_X86, CS_MODE_32))
        self.assertEqual(covered, 7)
        self.assertEqual(gaps[0]["category"], "padding_like")
        gaps, _, covered, overlaps = section_gaps(
            start, body, [start, start + 1, start + 8], [], Cs(CS_ARCH_X86, CS_MODE_32))
        self.assertEqual((covered, overlaps), (6, 1))
        self.assertEqual(gaps[0]["category"], "unclassified")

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

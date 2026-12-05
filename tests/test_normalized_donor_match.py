import hashlib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from tests.test_startup_lift import pe
from tools.normalized_donor_match import fingerprint, initialize, normalized_body, unique_candidates

class NormalizedDonorTests(unittest.TestCase):
    def normalized(self, body, start=0x401000):
        body = bytes.fromhex(body)
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        return normalized_body(list(decoder.disasm(body, start)), start, start + len(body))

    def test_external_relative_calls_change_but_constants_do_not(self):
        a = self.normalized("e800010000b801000000c3")
        b = self.normalized("e800020000b801000000c3")
        self.assertEqual(a, b)
        self.assertEqual(a[1], 1)
        self.assertNotEqual(a, self.normalized("e800020000b802000000c3"))
        self.assertNotEqual(self.normalized("e80000000090c3"),
                            self.normalized("e80100000090c3"))

    def test_repeated_external_target_pattern_is_retained(self):
        a = self.normalized("e800010000e8fb000000c3")
        b = self.normalized("e800020000e8fb010000c3")
        c = self.normalized("e800020000e800030000c3")
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)

    def test_donor_requires_exact_contiguous_hash_and_decode_count(self):
        with TemporaryDirectory() as directory:
            executable = Path(directory) / "EE.exe"
            body = bytes.fromhex("e800010000c3")
            executable.write_bytes(pe(body))
            initialize(executable)
            function = {"start": 0x401000, "instruction_count": 2, "byte_length": len(body),
                        "sha256": hashlib.sha256(body).hexdigest()}
            self.assertEqual(fingerprint((function, True, 1))[0], "candidate")
            function["instruction_count"] = 3
            self.assertEqual(fingerprint((function, True, 1))[0], "noncontiguous_or_decode_mismatch")
            function["sha256"] = "other"
            self.assertEqual(fingerprint((function, True, 1))[0], "donor_not_contiguous_or_hash_mismatch")

    def test_only_unique_nonexact_candidates_are_emitted(self):
        def row(start, digest):
            return ("candidate", {"start": start, "count": 12, "size": 20,
                                  "sha256": digest, "normalized_sha256": "same",
                                  "external_targets": 1})
        wf, ee = row(10, "wf"), row(20, "ee")
        functions = [{"start": 20, "name": "Name"}]
        matches = unique_candidates([wf], [ee], functions)
        self.assertEqual(matches[0]["status"], "normalized_candidate_not_verified")
        self.assertEqual(unique_candidates([wf, row(11, "other")], [ee], functions), [])
        self.assertEqual(unique_candidates([wf], [row(20, "wf")], functions), [])

if __name__ == "__main__":
    unittest.main()

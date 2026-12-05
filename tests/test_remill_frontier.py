import json
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tests.test_startup_lift import pe
from tools.export_ida_analysis import encode_address_deltas
from tools.remill_frontier import block_frontier, frontier_rank_digest, image_slice, lift_one, select_candidates

class RemillFrontierTests(unittest.TestCase):
    def test_image_slice_requires_one_file_backed_section(self):
        image = bytes(range(64))
        mappings = [(0x1000, 16, 8)]
        self.assertEqual(image_slice(image, mappings, 0x400000, 0x401002, 0x401006),
                         image[10:14])
        self.assertIsNone(image_slice(image, mappings, 0x400000, 0x400fff, 0x401002))

        self.assertIsNone(image_slice(image, mappings, 0x400000, 0x401002, 0x401002))
        self.assertIsNone(image_slice(image[:10], mappings, 0x400000, 0x401002, 0x401006))

    def test_frontier_reports_excluded_ranges(self):
        image = pe(b"\xc3\x90\x90\x90")
        root = 0x401000
        function = {"start": root, "instruction_deltas": encode_address_deltas([root, root + 3], root),
                    "basic_blocks": [[0, 1, []], [1, 3, []], [3, 5, []]]}
        index = {"functions": [function]}
        with TemporaryDirectory() as directory:
            cache = Path(directory) / "cache.json"
            cache.write_text(json.dumps({"functions": {str(root): {"result": {
                "block_statuses": ["blocked", "blocked", "blocked"]}}}}), encoding="utf-8")
            with patch("tools.remill_frontier.translate", side_effect=ValueError("unsupported")):
                candidates, excluded, eligible, outside = block_frontier(
                    image, index, cache, {"unsupported_forms": []}, 0)
        self.assertEqual(candidates, [])
        self.assertEqual(outside, [])
        self.assertEqual(eligible, 0)
        self.assertEqual([(row["start"], row["owners"][0]["reason"]) for row in excluded], [
            (root, "no_reproduced_semantic_blocker"),
            (root + 1, "no_indexed_instructions"),
            (root + 3, "range_not_file_backed"),
        ])

    def test_outside_frontier_uses_exact_instruction_bytes(self):
        image = pe(bytes.fromhex("c3d9057856341290"))
        root = 0x401000
        function = {"start": root, "instruction_deltas": encode_address_deltas([root, root + 1, root + 7], root),
                    "basic_blocks": [[0, 1, []]]}
        with TemporaryDirectory() as directory:
            cache = Path(directory) / "cache.json"
            cache.write_text(json.dumps({"functions": {str(root): {"result": {
                "block_statuses": ["fully_supported"], "unsupported": {"fld mem:4": 1}}}}}), encoding="utf-8")
            with patch("tools.remill_frontier.translate", side_effect=[ValueError("unsupported"), []]):
                candidates, excluded, eligible, outside = block_frontier(
                    image, {"functions": [function]}, cache, {"unsupported_forms": []}, 0)
        self.assertEqual((candidates, excluded, eligible), ([], [], 0))
        self.assertEqual(outside, [(0, root + 1, root + 7, ("fld mem:4",), bytes.fromhex("d90578563412"))])

    def test_rank_digest_ignores_report_statistics(self):
        forms = [{"form": "a", "instances": 2}, {"form": "b", "instances": 1}]
        report = {"unsupported_forms": forms, "elapsed_seconds": 1, "cache_hits": 0}
        digest = frontier_rank_digest(report)
        report.update(elapsed_seconds=2, cache_hits=10)
        self.assertEqual(frontier_rank_digest(report), digest)
        report["unsupported_forms"] = forms[::-1]
        self.assertNotEqual(frontier_rank_digest(report), digest)

    def test_unique_frontier_and_unlimited_batch(self):
        candidates = [
            (2, 0x401000, 0x401001, ("a",), b"\x90"),
            (1, 0x401000, 0x401001, ("b",), b"\x90"),
            (0, 0x401010, 0x401011, ("c",), b"\xc3"),
        ]
        self.assertEqual(select_candidates(candidates, 0), [
            candidates[2], (1, 0x401000, 0x401001, ("a", "b"), b"\x90"),
        ])
        self.assertEqual(select_candidates(candidates, 1), [candidates[2]])

    def test_timeout_is_an_individual_failure(self):
        candidate = (0, 0x401000, 0x401001, ("sample",), b"\x90")
        with TemporaryDirectory() as directory:
            with patch("tools.remill_frontier.subprocess.run",
                       side_effect=subprocess.TimeoutExpired("remill", 120)):
                result = lift_one(Path("remill"), Path(directory), b"digest", candidate)
            self.assertEqual(result["status"], "failed")
            self.assertEqual(result["error"], "Remill timed out")

if __name__ == "__main__":
    unittest.main()

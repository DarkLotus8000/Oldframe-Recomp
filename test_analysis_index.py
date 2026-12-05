import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from analysis_index import (cached_worklist, decode_address_deltas, dependency_worklist,
                            load_index, rank_unsupported, strongly_connected_components)
from tools.export_ida_analysis import encode_address_deltas

class AnalysisIndexTests(unittest.TestCase):
    def test_instruction_addresses_round_trip_compact_index(self):
        addresses = [0x400ff0, 0x401001, 0x401080, 0x402000]
        encoded = encode_address_deltas(addresses, 0x401000)
        self.assertEqual(decode_address_deltas(encoded, 0x401000), addresses)

    def test_dependency_worklist_handles_cycles_and_missing_targets(self):
        index = {"functions": [
            {"start": 1, "direct_callees": [2, 9], "instruction_count": 4},
            {"start": 2, "direct_callees": [3], "instruction_count": 5},
            {"start": 3, "direct_callees": [2], "instruction_count": 6},
        ]}
        work, cycles, missing = dependency_worklist(index, [1])
        self.assertEqual(work, [1, 2, 3])
        self.assertEqual(cycles, [(2, 3)])
        self.assertEqual(missing, [9])

    def test_index_requires_exact_instruction_metadata_and_identity(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "index.json"
            index = {"executable_sha256": "exe", "functions": [
                {"start": 1, "instruction_deltas": "", "basic_blocks": []},
            ]}
            path.write_text(json.dumps(index), encoding="utf-8")
            self.assertEqual(load_index(path, "exe"), index)
            with self.assertRaisesRegex(ValueError, "different executable"):
                load_index(path, "other")
            del index["functions"][0]["instruction_deltas"]
            path.write_text(json.dumps(index), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "regenerate"):
                load_index(path, "exe")

    def test_worklist_cache_tracks_index_content(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "worklist.json"
            index = {"functions": [{"start": 1, "direct_callees": [2]},
                                   {"start": 2, "direct_callees": []}]}
            self.assertEqual(cached_worklist(path, index, "exe", [1]), ([1, 2], [], [], False))
            self.assertTrue(cached_worklist(path, index, "exe", [1])[-1])
            index["functions"][0]["direct_callees"] = [3]
            self.assertEqual(cached_worklist(path, index, "exe", [1]), ([1], [], [3], False))
            path.write_text("{", encoding="utf-8")
            self.assertFalse(cached_worklist(path, index, "exe", [1])[-1])

    def test_dependency_cycles_do_not_exhaust_python_stack(self):
        graph = {node: [node + 1] for node in range(2000)}
        graph[2000] = [1000]
        components = strongly_connected_components(graph)
        self.assertIn(tuple(range(1000, 2001)), components)
        self.assertEqual(sum(map(len, components)), 2001)

    def test_unsupported_ranking_uses_potential_coverage(self):
        functions = [{"start": 1, "instruction_count": 100},
                     {"start": 2, "instruction_count": 5}]
        ranked = rank_unsupported([
            {"root": "0x1", "form": "cpuid"},
            {"root": "0x2", "form": "xsave"},
        ], functions)
        self.assertEqual(ranked[0]["form"], "cpuid")
        self.assertEqual(ranked[0]["potential_instructions"], 100)

if __name__ == "__main__":
    unittest.main()

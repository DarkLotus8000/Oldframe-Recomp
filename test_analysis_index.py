import unittest

from analysis_index import decode_address_deltas, dependency_worklist, rank_unsupported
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

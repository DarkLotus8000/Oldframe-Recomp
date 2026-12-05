import unittest

from tools.export_ida_analysis import encode_address_deltas
from tools.index_coverage import coverage

class IndexCoverageTests(unittest.TestCase):
    def test_counts_unique_addresses_and_classifies_targets(self):
        index = {"functions": [
            {"start": 10, "instruction_deltas": encode_address_deltas([10, 11, 12], 10),
             "direct_callees": [20, 12, 30, 40],
             "indirect_sites": [{"address": 12, "resolved_targets": [20]}]},
            {"start": 20, "instruction_deltas": encode_address_deltas([20, 12], 20),
             "direct_callees": [40],
             "indirect_sites": [{"address": 12, "resolved_targets": [30]},
                                {"address": 20, "resolved_targets": []}]},
        ]}
        report = coverage(index, {30: {}})
        self.assertEqual(report["indexed_instruction_instances"], 5)
        self.assertEqual(report["unique_indexed_instruction_addresses"], 4)
        self.assertEqual(report["duplicate_instruction_instances"], 1)
        self.assertEqual(report["target_categories"],
                         {"indexed_instruction": 1, "import_slot": 1, "not_indexed": 1})
        self.assertEqual(report["call_targets"][0]["address"], 40)
        self.assertEqual(report["call_targets"][0]["referencing_functions"], 2)
        self.assertEqual(report["call_targets"][0]["caller_samples"], [10, 20])
        self.assertEqual(report["unique_indirect_sites"], 2)
        self.assertEqual(report["indirect_sites_with_indexed_target_evidence"], 1)
        self.assertEqual(report["indirect_target_evidence"], [{"address": 12, "targets": [20, 30]}])
        self.assertEqual(report["indirect_target_candidate_categories"], {"function_entry": 1, "import_slot": 1})
        self.assertEqual(report["indirect_target_groups"], [
            {"target": 20, "category": "function_entry", "site_count": 1, "sample_sites": [12]},
            {"target": 30, "category": "import_slot", "site_count": 1, "sample_sites": [12]},
        ])

    def test_flowchart_gaps_distinguish_empty_ranges_and_shared_code(self):
        index = {"functions": [
            {"start": 10, "instruction_deltas": encode_address_deltas([10, 11, 12, 14], 10),
             "basic_blocks": [[0, 2, []], [1, 3, []], [6, 6, []], [10, 12, []], [20, 21, []]]},
            {"start": 20, "instruction_deltas": encode_address_deltas([20, 21], 20),
             "basic_blocks": [[0, 2, []]]},
        ]}
        report = coverage(index, {})
        self.assertEqual(report["empty_flowchart_range_categories"],
                         {"zero_length": 1, "indexed_elsewhere": 1, "nonempty_unindexed": 1})
        self.assertEqual(report["empty_flowchart_ranges"], 3)
        self.assertEqual(report["instructions_outside_own_flowchart"], 1)
        self.assertEqual(report["instructions_outside_flowchart_details"],
                         [{"function": 10, "addresses": [14]}])
        self.assertEqual(report["empty_flowchart_details"][1]["global_instruction_count"], 2)

if __name__ == "__main__":
    unittest.main()

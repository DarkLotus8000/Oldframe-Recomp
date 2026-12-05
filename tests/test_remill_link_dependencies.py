import base64
import unittest

from tools.remill_link_dependencies import guest_address, symbol_category, worklist

class RemillLinkDependencyTests(unittest.TestCase):
    def test_coff_symbol_categories_are_conservative(self):
        for symbol, expected in (
                ("___remill_read_memory_f32", "remill_memory"),
                ("__remill_fpu_exception_clear", "remill_floating_point"),
                ("___remill_flag_computation_sign", "remill_flags_and_undefined"),
                ("___remill_missing_block", "remill_control_flow"),
                ("___remill_unknown_helper", "remill_other"),
                ("__fltused", "compiler_runtime_candidate"),
                ("__imp__GetTickCount@0", "host_import_candidate"),
                ("_sub_421970", "guest_address"),
                ("_sub_421970_extra", "unknown"),
                ("_unrecognized", "unknown")):
            self.assertEqual(symbol_category(symbol), expected)
        self.assertEqual(guest_address("_sub_421970"), 0x421970)
        self.assertIsNone(guest_address("_sub_123456789"))

    def test_worklist_separates_providers_and_indexed_guest_targets(self):
        def row(start, undefined, defined, status="compiled"):
            return {"start": start, "end": start + 1, "kind": "block", "status": status,
                    "undefined_symbols": undefined, "defined_symbols": defined}
        # Signed-delta varints: 0, +2, +2.
        index = {"functions": [{"start": 0x10,
                                "instruction_deltas": base64.b64encode(bytes([0, 4, 4])).decode(),
                                "basic_blocks": [[0, 2, [2]], [2, 5, []]]}]}
        report = {"entries": [
            row(0x20, ["_sub_10", "_sub_12", "_sub_14", "_sub_16", "_sub_30", "___remill_error"],
                ["constant"]),
            row(0x10, ["___remill_error", "__fltused"], ["_sub_10", "constant"], "reused"),
            row(0x40, ["ignored"], [], "compile_or_symbol_error"),
        ]}
        result = worklist(report, index, [{"slot": "0x30", "dll": "test.dll", "name": "F"}])
        summary = result["summary"]
        self.assertEqual(summary["compiled_objects"], 2)
        self.assertEqual(summary["distinct_undefined_symbols"], 7)
        self.assertEqual(summary["defined_in_batch"], 1)
        self.assertEqual(summary["not_defined_in_batch"], 6)
        self.assertEqual(summary["repeated_external_definitions"], 1)
        targets = {row["symbol"]: row for row in result["categories"]["guest_address"]}
        self.assertEqual(targets["_sub_10"]["availability"], "defined_in_batch")
        self.assertEqual(targets["_sub_12"]["target_kind"], "block_entry")
        self.assertEqual(targets["_sub_14"]["target_kind"], "indexed_instruction")
        self.assertEqual(targets["_sub_16"]["target_kind"], "not_indexed")
        self.assertEqual(targets["_sub_30"]["target_kind"], "import_slot")
        self.assertEqual(targets["_sub_14"]["indexed_owners"], [0x10])
        self.assertEqual(summary["categories"]["remill_control_flow"]["referencing_objects"], 2)
        self.assertEqual(result["repeated_definitions"][0]["symbol"], "constant")

    def test_object_counts_are_not_symbol_reference_sums(self):
        report = {"entries": [{"start": 1, "end": 2, "kind": "block", "status": "compiled",
                               "undefined_symbols": ["___remill_read_memory_8", "___remill_read_memory_32",
                                                     "___remill_read_memory_8"],
                               "defined_symbols": []}]}
        counts = worklist(report, {"functions": []}, [])["summary"]["categories"]["remill_memory"]
        self.assertEqual(counts["symbols"], 2)
        self.assertEqual(counts["referencing_objects"], 1)
        self.assertEqual(counts["objects_with_missing_symbols"], 1)

if __name__ == "__main__":
    unittest.main()

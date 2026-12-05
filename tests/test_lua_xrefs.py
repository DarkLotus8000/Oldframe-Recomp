import unittest
from struct import pack_into

from tests.test_startup_lift import pe
from tools.export_ida_analysis import encode_address_deltas
from tools.lua_xrefs import locate, registration_candidates

class LuaXrefsTests(unittest.TestCase):
    def test_distinguishes_indexed_operands_from_raw_pointer_values(self):
        image = pe(bytes(0x40))
        target = 0x401020
        image[0x200:0x205] = b"\x68" + target.to_bytes(4, "little")
        image[0x205:0x20a] = b"\xa1" + target.to_bytes(4, "little")
        image[0x20a:0x20f] = b"\xe8" + target.to_bytes(4, "little")
        pack_into("<I", image, 0x218, target)
        image[0x220:0x224] = b"Run\0"
        start = 0x401000
        index = {"functions": [
            {"start": start, "instruction_deltas": encode_address_deltas([start, start + 5, start + 10], start)},
            {"start": start + 5, "instruction_deltas": encode_address_deltas([start + 5], start + 5)},
        ]}
        calls = [{"name": "Run", "file_offsets": [0x220], "script_count": 1,
                  "donor_call_name_match": False}]
        result = locate(image, index, calls)
        self.assertEqual(result["mapped_string_addresses"], 1)
        self.assertEqual(result["raw_pointer_locations"], 4)
        self.assertEqual(result["indexed_operand_locations"], 2)
        location = result["candidates"][0]["locations"][0]
        self.assertEqual(location["string_address"], target)
        self.assertEqual(location["indexed_operands"], [
            {"instruction": start, "operand_location": start + 1,
             "kind": "immediate", "indexed_functions": [start]},
            {"instruction": start + 5, "operand_location": start + 6,
             "kind": "absolute_memory", "indexed_functions": [start, start + 5]},
        ])
        self.assertEqual(location["unclassified_pointer_locations"], [start + 11, start + 24])
        calls[0]["file_offsets"] = [0x221]
        with self.assertRaises(ValueError):
            locate(image, index, calls)

    def test_registration_candidates_group_pairs_and_exclude_code(self):
        image = pe(bytes(0x40))
        base = 0x400000
        start = 0x401000
        sections = [(0x1000, 0x40, 0x200)]
        targets = {0x401030: {"A"}, 0x401034: {"B"}}
        hits = {start: 0x401030, start + 8: 0x401034, start + 24: 0x401030}
        functions = {0x402000, 0x402010}
        pack_into("<IIII", image, 0x200, 0x401030, 0x402000, 0x401034, 0x402010)
        pack_into("<II", image, 0x218, 0x401030, 0x402020)
        groups = registration_candidates(image, base, sections, hits, targets, functions)
        forward = [group for group in groups if group["function_pointer_displacement"] == 4]
        self.assertEqual(len(forward), 1)
        self.assertEqual(forward[0]["entries"], [
            {"names": ["A"], "name_pointer": start, "string_address": 0x401030,
             "function_candidate": 0x402000},
            {"names": ["B"], "name_pointer": start + 8, "string_address": 0x401034,
             "function_candidate": 0x402010},
        ])
        pack_into("<I", image, 0x19c, 0x20000000)
        self.assertEqual(registration_candidates(image, base, sections, hits, targets, functions), [])

if __name__ == "__main__":
    unittest.main()

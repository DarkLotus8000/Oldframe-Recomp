import hashlib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tests.test_startup_lift import pe
from tools.bulk_translation import _classify, _form, census, import_inventory
from tools.export_ida_analysis import encode_address_deltas

class BulkTranslationTests(unittest.TestCase):
    def test_supported_and_unsupported_forms_are_counted_independently(self):
        # mov eax, ebx; cpuid; ret
        result = _classify((0x401000, bytes.fromhex("89d80fa2c3"), 3))
        self.assertEqual(result["decoded"], 3)
        self.assertEqual(result["supported"], 2)
        self.assertEqual(result["unsupported"], {"cpuid": 1})
        self.assertEqual(result["unresolved_control"], {})
        self.assertEqual(result["block_statuses"], ["blocked"])
        self.assertEqual(result["unlockable_blocks"], {"cpuid": 1})
        self.assertEqual(result["unsupported_samples"], {"cpuid": 0x401002})

    def test_indirect_control_is_not_an_instruction_semantic_gap(self):
        result = _classify((0x401000, bytes.fromhex("ffd0ff20"), 2))
        self.assertEqual(result["supported"], 0)
        self.assertEqual(result["unsupported"], {})
        self.assertEqual(result["unresolved_control"], {"call reg:4": 1, "jmp mem:4": 1})
        self.assertEqual(result["block_statuses"], ["supported_with_unresolved_exit"])

    def test_pe_validated_iat_call_is_resolved_control(self):
        slot = 0x10a7000
        body = bytes.fromhex("ff1500700a01")
        function = {"start": 0x401000, "instruction_count": 1,
                    "instruction_deltas": encode_address_deltas([0x401000], 0x401000),
                    "basic_blocks": [[0, len(body), []]]}
        with (patch("tools.bulk_translation._IMAGE", body),
              patch("tools.bulk_translation._IMAGE_BASE", 0x400000),
              patch("tools.bulk_translation._MAPPINGS", [(0x1000, len(body), 0)]),
              patch("tools.bulk_translation._IAT", {slot: {}})):
            result = _classify(function)
        self.assertEqual(result["supported"], 1)
        self.assertEqual(result["native_lowered"], 1)
        self.assertEqual(result["import_refs"], {slot: {"references": 1, "calls": 1,
                                                       "jumps": 0, "sample": 0x401000}})
        self.assertEqual(result["unresolved_control"], {})
        self.assertEqual(result["block_statuses"], ["fully_supported"])

    def test_native_import_thunk_and_non_control_reference_accounting(self):
        slot = 0x10a7000
        start = 0x401000
        for code, thunk, refs, unresolved, native in (
            ("ff2500700a01", slot, {slot: {"references": 1, "calls": 0, "jumps": 1, "sample": start}}, {}, 1),
            ("a100700a01", None, {slot: {"references": 1, "calls": 0, "jumps": 0, "sample": start}}, {}, 0),
            ("ffd0", None, {}, {"call reg:4": 1}, 1),
            ("ffe7", None, {}, {"jmp reg:4": 1}, 1),
        ):
            body = bytes.fromhex(code)
            function = {"start": start, "instruction_count": 1,
                        "instruction_deltas": encode_address_deltas([start], start),
                        "basic_blocks": [[0, len(body), []]]}
            with (patch("tools.bulk_translation._IMAGE", body),
                  patch("tools.bulk_translation._IMAGE_BASE", 0x400000),
                  patch("tools.bulk_translation._MAPPINGS", [(0x1000, len(body), 0)]),
                  patch("tools.bulk_translation._IAT", {slot: {}})):
                result = _classify(function)
            self.assertEqual(result["native_lowered"], native, code)
            self.assertEqual(result["import_refs"], refs, code)
            self.assertEqual(result["import_thunk"], thunk, code)
            self.assertEqual(result["unresolved_control"], unresolved, code)
            self.assertEqual(result["supported"], 0 if unresolved else 1, code)

    def test_signed_greater_branches_use_shared_control_semantics(self):
        # jg +2; jle +0
        result = _classify((0x401000, bytes.fromhex("7f027e00"), 2))
        self.assertEqual(result["supported"], 2)
        self.assertEqual(result["unsupported"], {})
        self.assertEqual(result["block_statuses"], ["fully_supported"])

    def test_int3_is_an_explicit_translated_trap(self):
        result = _classify((0x401000, b'\xcc', 1))
        self.assertEqual(result["supported"], 1)
        self.assertEqual(result["unsupported"], {})
        self.assertEqual(result["block_statuses"], ["translated_trap"])

    def test_semantic_cache_uses_content_and_skips_empty_work(self):
        with TemporaryDirectory() as directory:
            executable = Path(directory) / "Warframe.exe"
            image = pe(bytes.fromhex("89d8c3"))
            executable.write_bytes(image)
            cache = Path(directory) / "cache.json"
            function = {"start": 0x401000, "instruction_count": 2,
                        "instruction_deltas": encode_address_deltas([0x401000, 0x401002], 0x401000),
                        "basic_blocks": [[0, 3, []]]}
            index = {"executable_sha256": hashlib.sha256(image).hexdigest(),
                     "functions": [function]}
            self.assertEqual(census(executable, index, cache, 1)["cache_misses"], 1)
            with patch("tools.bulk_translation.ProcessPoolExecutor") as pool:
                self.assertEqual(census(executable, index, cache, 12)["cache_hits"], 1)
                pool.assert_not_called()
            function["basic_blocks"] = [[0, 2, []], [2, 3, []]]
            self.assertEqual(census(executable, index, cache, 1)["cache_misses"], 1)
            with patch("tools.bulk_translation._translator_digest", return_value="changed"):
                self.assertEqual(census(executable, index, cache, 1)["cache_misses"], 1)

    def test_import_inventory_distinguishes_thunk_and_direct_references(self):
        slot = 0x10a7304
        slots = {slot: {"dll": "kernel32.dll", "name": "GetTickCount",
                        "ordinal": None, "delay": False}}
        functions = [{"start": 0x401000, "call_sites": [[0, [0x100]]]},
                     {"start": 0x401100}]
        results = [{"start": 0x401100, "import_thunk": slot,
                    "import_refs": {str(slot): {"references": 1, "calls": 0,
                                               "jumps": 1, "sample": 0x401100}}}]
        entry = import_inventory(slots, functions, results)[0]
        self.assertEqual(entry["fixture_binding"], "present")
        self.assertEqual(entry["jumps"], 1)
        self.assertEqual(entry["thunk_references"], 1)

    def test_operand_form_is_stable(self):
        from capstone import Cs, CS_ARCH_X86, CS_MODE_32
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        instruction = next(decoder.disasm(bytes.fromhex("8b4304"), 0x401000))
        self.assertEqual(_form(instruction), "mov reg:4,mem:4")

if __name__ == "__main__":
    unittest.main()

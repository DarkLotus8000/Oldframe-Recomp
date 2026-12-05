import unittest

from tools.bulk_translation import _classify, _form

class BulkTranslationTests(unittest.TestCase):
    def test_supported_and_unsupported_forms_are_counted_independently(self):
        # mov eax, ebx; cpuid; ret
        result = _classify((0x401000, bytes.fromhex("89d80fa2c3"), 3))
        self.assertEqual(result["decoded"], 3)
        self.assertEqual(result["supported"], 2)
        self.assertEqual(result["unsupported"], {"cpuid": 1})
        self.assertEqual(result["unresolved_control"], {})
        self.assertEqual(result["block_statuses"], ["blocked"])

    def test_indirect_control_is_not_an_instruction_semantic_gap(self):
        result = _classify((0x401000, bytes.fromhex("ffd0ff20"), 2))
        self.assertEqual(result["supported"], 0)
        self.assertEqual(result["unsupported"], {})
        self.assertEqual(result["unresolved_control"], {"call reg:4": 1, "jmp mem:4": 1})
        self.assertEqual(result["block_statuses"], ["supported_with_unresolved_exit"])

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

    def test_operand_form_is_stable(self):
        from capstone import Cs, CS_ARCH_X86, CS_MODE_32
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        instruction = next(decoder.disasm(bytes.fromhex("8b4304"), 0x401000))
        self.assertEqual(_form(instruction), "mov reg:4,mem:4")

if __name__ == "__main__":
    unittest.main()

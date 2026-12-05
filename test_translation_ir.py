import unittest

from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from tools.generate_translation_ir import lower_instruction

class TranslationIrTests(unittest.TestCase):
    def setUp(self):
        self.decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        self.decoder.detail = True

    def lower(self, code):
        return lower_instruction(next(self.decoder.disasm(bytes.fromhex(code), 0x401000)))

    def test_control_flow_is_explicit(self):
        self.assertEqual(self.lower("e8fb0f0000"), ["call", 0x402000])
        self.assertEqual(self.lower("ffd0"), ["unresolved", "call", "eax"])
        self.assertEqual(self.lower("c20800"), ["ret", 8])
        self.assertEqual(self.lower("cc"), ["trap", "int3"])

    def test_supported_instruction_contains_generated_rust(self):
        lowered = self.lower("99")
        self.assertEqual(lowered[0], "rust")
        self.assertIn("r.edx", "\n".join(lowered[1:]))

if __name__ == "__main__":
    unittest.main()

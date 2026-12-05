import hashlib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from test_startup_lift import pe
from tools.bulk_translation import census
from tools.export_ida_analysis import encode_address_deltas
from tools.generate_translation_ir import generate, lower_instruction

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

    def test_generation_rejects_stale_semantic_cache(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            executable = root / "Warframe.exe"
            image = pe(bytes.fromhex("89d8c3"))
            executable.write_bytes(image)
            function = {"start": 0x401000, "instruction_count": 2,
                        "instruction_deltas": encode_address_deltas([0x401000, 0x401002], 0x401000),
                        "basic_blocks": [[0, 3, []]]}
            index = {"executable_sha256": hashlib.sha256(image).hexdigest(),
                     "functions": [function]}
            cache = root / "cache.json"
            census(executable, index, cache, 1)
            args = (executable, index, cache, root / "ir", [0x401000], 1, 1)
            self.assertEqual(generate(*args)["generated_instruction_instances"], 2)
            function["basic_blocks"][0][2] = [0]
            with self.assertRaisesRegex(ValueError, "regenerate semantic cache"):
                generate(*args)

    def test_supported_instruction_contains_generated_rust(self):
        lowered = self.lower("99")
        self.assertEqual(lowered[0], "rust")
        self.assertIn("r.edx", "\n".join(lowered[1:]))

if __name__ == "__main__":
    unittest.main()

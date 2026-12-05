import importlib.util
import shutil
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from startup_lift import translate

from tools.native_ir_probe import compare, flag_mask, rust_source, run_probe, test_inputs

class NativeIrProbeTests(unittest.TestCase):
    def test_comparison_preserves_modeled_flags(self):
        expected = [0] * 9
        actual = expected.copy()
        actual[0] = 1
        actual[8] = 0x80 | 0x1
        self.assertEqual(compare({"mnemonic": "add"}, expected, actual),
                         ["eax", "carry", "sign"])
        self.assertEqual(compare({"mnemonic": "imul"}, expected, actual),
                         ["eax", "carry"])
        self.assertFalse(flag_mask("add") & 0x10)

    def test_inputs_are_reproducible_and_cover_edge_values(self):
        a = list(test_inputs(40, 81))
        self.assertEqual(a, list(test_inputs(40, 81)))
        self.assertEqual(len(a), 40)
        self.assertIn(0xffffffff, [row[0][0] for row in a])
        self.assertIn(0x80000000, [row[0][0] for row in a])

    def test_rust_source_uses_existing_ir_not_new_semantics(self):
        case = {"lines": ["r.eax = r.eax.wrapping_add(1);"]}
        source = rust_source([case])
        self.assertIn("0 => {\nr.eax = r.eax.wrapping_add(1);", source)
        self.assertIn("execute(&mut r, values[0] as usize);", source)
        self.assertIn("direction: flags & 0x400 != 0,", source)

    @unittest.skipUnless(shutil.which("rustc") and importlib.util.find_spec("unicorn"),
                         "requires rustc and Unicorn")
    def test_integer_width_and_flag_regressions_execute(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        cases = []
        for body in ("00d8", "6601d8", "01d8", "80c0ff", "83d0ff", "80d4ff",
                     "18d8", "6683d8ff", "f6d0", "f6d4", "f6d8", "f7d8",
                     "6639d8", "6631d8", "660dffff", "29d8", "6629d8"):
            instruction = next(decoder.disasm(bytes.fromhex(body), 0x401000))
            cases.append({"address": instruction.address, "bytes": body,
                          "mnemonic": instruction.mnemonic, "form": instruction.mnemonic,
                          "lines": translate(instruction)})
        inputs = list(test_inputs(80, 0x51))
        with TemporaryDirectory() as directory:
            failures, _ = run_probe(cases, inputs, Path(directory))
        self.assertEqual(failures, [], msg=str(failures[:1]))

if __name__ == "__main__":
    unittest.main()

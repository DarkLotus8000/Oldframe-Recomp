import unittest

from tools.native_ir_probe import compare, flag_mask, rust_source, test_inputs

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

if __name__ == "__main__":
    unittest.main()

import unittest
from pathlib import Path

from tools.check_formatting import formatted

class FormattingTests(unittest.TestCase):
    def test_python_strings_remain_meaningful_while_prose_is_normalized(self):
        source = '"""First.  Second."""\nVALUE = "Keep.  Exact"\n# Third.  Fourth.\n'
        expected = '"""First. Second."""\nVALUE = "Keep.  Exact"\n# Third. Fourth.\n'
        self.assertEqual(formatted(Path("sample.py"), source), expected)

    def test_consecutive_blank_lines_collapse_to_one(self):
        self.assertEqual(formatted(Path("sample.rs"), "fn a() {}\n\n\nfn b() {}\n"),
                         "fn a() {}\n\nfn b() {}\n")

if __name__ == "__main__":
    unittest.main()

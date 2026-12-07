import unittest
from collections import Counter
from unittest.mock import patch

from verify_startup import verify_lines

class StartupVerificationTests(unittest.TestCase):
    def test_reference_preserves_counts_coverage_and_output(self):
        lines = [
            'STARTUP_COOKIE_READY initial=bb40e64e entropy=12345678 cookie=12345678 complement=edcba987 stack=00020000 calls=',
            'unrelated output',
        ] * 5
        result = ((0x12345678, 0xedcba987, 0x20000, []), {0x401000, 0x401001})
        with patch('verify_startup.original', return_value=result) as original:
            counts, visited, messages, _ = verify_lines(b'', lines, '0')
            self.assertEqual(original.call_count, 5)
            self.assertEqual(counts, Counter(cases=5))
            self.assertEqual(visited, result[1])
            self.assertEqual(messages, [lines[0] + ' original-x86=MATCH'] * 5)

if __name__ == '__main__':
    unittest.main()

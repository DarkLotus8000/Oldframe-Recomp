import io
import unittest
from collections import Counter
from contextlib import redirect_stdout
from unittest.mock import patch

from verify_startup import verify_batches, verify_lines, validate_case_counts

class StartupVerificationTests(unittest.TestCase):
    def test_batch_preserves_counts_coverage_and_output(self):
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
            with redirect_stdout(io.StringIO()) as output:
                batch_counts, batch_visited, _ = verify_batches(b'', lines, '0', 1)
            self.assertEqual(batch_counts, counts)
            self.assertEqual(batch_visited, visited)
            self.assertEqual(output.getvalue().splitlines(), messages)

    def test_parallel_dispatch_of_independent_batches(self):
        with redirect_stdout(io.StringIO()):
            counts, visited, _ = verify_batches(b'', ['unrelated output'] * 9, '0', 2)
        self.assertEqual(counts, Counter())
        self.assertEqual(visited, set())

    def test_count_check_rejects_missing_cases(self):
        with self.assertRaisesRegex(RuntimeError, 'expected 6 cases, got 0'):
            validate_case_counts(Counter())

if __name__ == '__main__':
    unittest.main()

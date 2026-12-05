import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tools.remill_frontier import image_slice, lift_one

class RemillFrontierTests(unittest.TestCase):
    def test_image_slice_requires_one_file_backed_section(self):
        image = bytes(range(64))
        mappings = [(0x1000, 16, 8)]
        self.assertEqual(image_slice(image, mappings, 0x400000, 0x401002, 0x401006),
                         image[10:14])
        self.assertIsNone(image_slice(image, mappings, 0x400000, 0x400fff, 0x401002))

    def test_timeout_is_an_individual_failure(self):
        candidate = (0, 0x401000, 0x401001, ("sample",), b"\x90")
        with TemporaryDirectory() as directory:
            with patch("tools.remill_frontier.subprocess.run",
                       side_effect=subprocess.TimeoutExpired("remill", 120)):
                result = lift_one(Path("remill"), Path(directory), b"digest", candidate)
            self.assertEqual(result["status"], "failed")
            self.assertEqual(result["error"], "Remill timed out")

if __name__ == "__main__":
    unittest.main()

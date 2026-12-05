import unittest

from tools.remill_frontier import image_slice

class RemillFrontierTests(unittest.TestCase):
    def test_image_slice_requires_one_file_backed_section(self):
        image = bytes(range(64))
        mappings = [(0x1000, 16, 8)]
        self.assertEqual(image_slice(image, mappings, 0x400000, 0x401002, 0x401006),
                         image[10:14])
        self.assertIsNone(image_slice(image, mappings, 0x400000, 0x400fff, 0x401002))

if __name__ == "__main__":
    unittest.main()

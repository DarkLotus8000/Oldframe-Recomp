import unittest
from struct import pack_into

from tests.test_startup_lift import pe
from tools.pe_imports import pe_exports, pe_imports

def import_image():
    image = pe(bytes(0x200))
    # Synthetic PE32 with import directory in its sole file-backed section.
    pack_into("<I", image, 0xf4, 16)
    pack_into("<II", image, 0x100, 0x1000, 40)
    pack_into("<IIIII", image, 0x200, 0x1040, 0, 0, 0x1080, 0x1060)
    pack_into("<III", image, 0x240, 0x10a0, 0x80000007, 0)
    image[0x280:0x28d] = b"KERNEL32.dll\0"
    image[0x2a0:0x2af] = b"\0\0GetTickCount\0"
    return image

def export_image():
    image = pe(bytes(0x200))
    pack_into("<I", image, 0xf4, 16)
    pack_into("<II", image, 0xf8, 0x1000, 0x100)
    pack_into("<IIHHIIIIIII", image, 0x200, 0, 0, 0, 0, 0, 5, 3, 2,
              0x1040, 0x1050, 0x1060)
    pack_into("<III", image, 0x240, 0x1100, 0, 0x1080)
    pack_into("<II", image, 0x250, 0x1090, 0x10a0)
    pack_into("<HH", image, 0x260, 0, 2)
    image[0x280:0x28c] = b"OTHER.Func\0".ljust(12, b"\0")
    image[0x290:0x296] = b"First\0"
    image[0x2a0:0x2a7] = b"Second\0"
    return image

class PeImportsTests(unittest.TestCase):
    def test_exports_preserve_ordinals_names_and_forwarders(self):
        exports = pe_exports(export_image())
        self.assertEqual(exports, {
            5: {"rva": 0x1100, "names": ["First"], "forwarder": None},
            7: {"rva": 0x1080, "names": ["Second"], "forwarder": "OTHER.Func"},
        })
        self.assertEqual(pe_exports(pe(b"\xc3")), {})

    def test_named_and_ordinal_imports(self):
        imports = pe_imports(import_image())
        self.assertEqual(imports, {
            0x401060: {"dll": "kernel32.dll", "name": "GetTickCount",
                       "ordinal": None, "delay": False},
            0x401064: {"dll": "kernel32.dll", "name": None,
                       "ordinal": 7, "delay": False},
        })

    def test_delay_import(self):
        image = import_image()
        pack_into("<II", image, 0x160, 0x1100, 64)
        pack_into("<8I", image, 0x300, 1, 0x1080, 0, 0x1160, 0x1040, 0, 0, 0)
        imports = pe_imports(image)
        self.assertEqual(imports[0x401160]["name"], "GetTickCount")
        self.assertTrue(imports[0x401160]["delay"])

    def test_no_imports(self):
        self.assertEqual(pe_imports(pe(b"\xc3")), {})

if __name__ == "__main__":
    unittest.main()

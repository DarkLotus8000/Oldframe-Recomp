import unittest
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory

from tools.winapi_abi import library_imports, match_imports, sdk_libraries, short_import

def member(symbol, name_type=3, ordinal=0, kind=0, machine=0x14c):
    strings = symbol.encode() + b"\0kernel32.dll\0"
    return pack("<4H2I2H", 0, 0xffff, 0, machine, 0, len(strings),
                ordinal, name_type << 2 | kind) + strings

def archive(*members):
    result = bytearray(b"!<arch>\n")
    for body in members:
        header = (b"kernel32.dll/".ljust(16) + b"0".ljust(12) + b"0".ljust(6)
                  + b"0".ljust(6) + b"0".ljust(8) + str(len(body)).encode().ljust(10)
                  + b"`\n")
        result.extend(header + body)
        if len(body) & 1:
            result.extend(b"\n")
    return bytes(result)

class WinapiAbiTests(unittest.TestCase):
    def test_short_import_calling_conventions(self):
        entry = short_import(member("_Example@12"))
        self.assertEqual((entry["name"], entry["convention"], entry["stack_bytes"]),
                         ("Example", "stdcall", 12))
        entry = short_import(member("_Example"))
        self.assertEqual((entry["convention"], entry["stack_bytes"]), ("cdecl", None))
        entry = short_import(member("@Example@12"))
        self.assertEqual((entry["convention"], entry["stack_bytes"]), ("fastcall", None))
        self.assertIsNone(short_import(member("_Example@12", machine=0x8664)))
        self.assertIsNone(short_import(member("_Example", kind=1))["convention"])

    def test_ordinal_and_exact_export(self):
        self.assertEqual(short_import(member("_Foo@4", name_type=0, ordinal=17))["ordinal"], 17)
        self.assertEqual(short_import(member("_Foo@4", name_type=1))["name"], "_Foo@4")

    def test_library_name_need_not_match_dll(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "umbrella.lib"
            path.write_bytes(archive(member("_Foo@4")))
            libraries = sdk_libraries([root], [path])
            self.assertEqual(libraries, [path])
            imported = {"dll": "kernel32.dll", "name": "Foo", "ordinal": None}
            self.assertEqual(match_imports([imported], libraries)[0]["sdk_contract"]["stack_bytes"], 4)

    def test_archive_and_fixture_mismatch(self):
        image = archive(member("_Foo@12"), member("_Bar@0"))
        self.assertEqual([entry["name"] for entry in library_imports(image)], ["Foo", "Bar"])
        with TemporaryDirectory() as directory:
            path = Path(directory) / "kernel32.lib"
            path.write_bytes(image)
            imports = [{"dll": "kernel32.dll", "name": "Foo", "ordinal": None,
                        "fixture_binding": "present", "fixture_convention": "callee_cleanup",
                        "fixture_stack_slots": 2}]
            entry = match_imports(imports, [path])[0]
            self.assertFalse(entry["fixture_abi_agrees"])
            self.assertEqual(entry["sdk_contract"]["stack_bytes"], 12)
            imports[0]["fixture_stack_slots"] = 3
            self.assertTrue(match_imports(imports, [path])[0]["fixture_abi_agrees"])

if __name__ == "__main__":
    unittest.main()

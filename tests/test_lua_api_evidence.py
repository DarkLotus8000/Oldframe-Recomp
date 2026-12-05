import unittest

from tools.lua_api_evidence import evidence, parse_catalog

class LuaApiEvidenceTests(unittest.TestCase):
    def test_catalog_preserves_declarations_and_inheritance(self):
        declarations, types = parse_catalog(
            "Global(value)\nSample:Run(a, b) description\nSample.Field\n"
            "\x60Sample Base\n\x60Base\n\x60Sample Base\n")
        self.assertEqual(declarations, [
            {"owner": None, "name": "Global", "kind": "call", "declaration": "Global(value)"},
            {"owner": "Sample", "name": "Run", "kind": "call",
             "declaration": "Sample:Run(a, b) description"},
            {"owner": "Sample", "name": "Field", "kind": "member",
             "declaration": "Sample.Field"},
        ])
        self.assertEqual(types, [{"type": "Sample", "base": "Base"},
                                 {"type": "Base", "base": None}])

    def test_only_exact_string_matches_are_reported(self):
        declarations, types = parse_catalog("Sample:Run()\n\x60Sample Base\n")
        image = b"LongRun\x00Run\x00Sample\x00Run\x00"
        self.assertEqual(evidence(image, declarations, types),
                         {"Run": [8, 19], "Sample": [12]})

if __name__ == "__main__":
    unittest.main()

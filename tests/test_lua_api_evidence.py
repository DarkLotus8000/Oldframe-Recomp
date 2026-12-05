import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tools.lua_api_evidence import ensure_scripts, evidence, parse_catalog, script_calls, script_evidence, script_usage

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

    def test_script_calls_exclude_comments_strings_and_declarations(self):
        text = ('-- Fake()\n--[=[obj:Ignore()]=]\nlocal s="str:Fake()"\n'
                'local t=[=[Fake()]=]\nfunction obj:Declared() obj:Run() end\n'
                'function a.b.foo() end\nlocal function hidden() end\n'
                'obj:Run(); lib.Go{}; require "foo"; Local()\n'
                'if (ok) then obj:Run() end')
        self.assertEqual(script_calls(text), {("Run", "method"): 3, ("Go", "qualified"): 1,
                                               ("require", "bare"): 1, ("Local", "bare"): 1})

    def test_script_evidence_preserves_frequency_and_separate_matches(self):
        catalog, _ = parse_catalog("Sample:Run()\nSample.Field\n")
        usage = script_usage([("a.lua", "obj:Run(); obj:Run(); obj:Field()"),
                              ("b.lua", "Run(); Other()")])
        result = script_evidence(usage, catalog, {"Run": [10], "Other": [20]})
        self.assertEqual(result[0], {"name": "Run", "occurrences": 3,
                                    "forms": {"bare": 1, "method": 2}, "script_count": 2,
                                    "sample_scripts": ["a.lua", "b.lua"],
                                    "donor_call_name_match": True, "file_offsets": [10]})
        by_name = {item["name"]: item for item in result}
        self.assertFalse(by_name["Field"]["donor_call_name_match"])
        self.assertEqual(by_name["Other"]["file_offsets"], [20])
        self.assertFalse(by_name["Other"]["donor_call_name_match"])

    def test_explicit_script_directory_is_not_modified(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "test.lua"
            path.write_text("return true", encoding="utf-8")
            with patch("tools.lua_api_evidence.subprocess.run") as run:
                self.assertEqual(ensure_scripts(root, root), [path])
                run.assert_not_called()

if __name__ == "__main__":
    unittest.main()

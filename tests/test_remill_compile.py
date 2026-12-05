import hashlib
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tools.remill_compile import compile_one, object_format, select_entries, summarize

class RemillCompileTests(unittest.TestCase):
    def test_batch_prioritizes_distinct_blockers_and_standalone(self):
        def row(start, blocker):
            return {"start": start, "end": start + 1, "blockers": [blocker],
                    "status": "generated", "bitcode": f"{start}.bc"}
        manifest = {"blocks": [row(1, "a"), row(2, "a"), row(3, "b")],
                    "outside_instructions": [row(4, "a")]}
        self.assertEqual([item["start"] for item in select_entries(manifest, 3)], [4, 1, 3])
        self.assertEqual([item["start"] for item in select_entries(manifest, 0)], [4, 1, 3, 2])

    def test_compile_caches_objects_and_checks_audited_hash(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            artifact = root / "block.bc"
            artifact.write_bytes(b"bitcode")
            row = {"start": 1, "end": 2, "kind": "block", "blockers": ["x"],
                   "status": "generated", "bitcode": "block.bc"}
            evidence = {"llvm_status": "verified", "artifact_sha256": hashlib.sha256(b"bitcode").hexdigest()}
            def run(command):
                if command[0] == "llc":
                    Path(command[-1]).write_bytes(b"\x4c\x01" + bytes(18))
                    return subprocess.CompletedProcess(command, 0, "", "")
                symbols = "entry T 0 0\n" if "--defined-only" in command else "helper U 0 0\n"
                return subprocess.CompletedProcess(command, 0, symbols, "")
            args = (row, evidence, root, root / "objects", "llc", "nm", "key")
            with patch("tools.remill_compile.run_tool", side_effect=run) as tool:
                first = compile_one(*args, {})
                self.assertEqual(first["status"], "compiled")
                self.assertEqual(first["object_format"], "COFF-x86")
                self.assertEqual(first["defined_symbols"], ["entry"])
                self.assertEqual(first["undefined_symbols"], ["helper"])
                cached = {first["cache_key"]: {key: first[key] for key in
                    ("cache_key", "object", "object_sha256", "object_format", "object_bytes",
                     "defined_symbols", "undefined_symbols")}}
                second = compile_one(*args, cached)
                self.assertEqual(second["status"], "reused")
                self.assertEqual(tool.call_count, 3)
                artifact.write_bytes(b"changed")
                self.assertEqual(compile_one(*args, cached)["status"], "bitcode_changed_since_audit")
                self.assertEqual(tool.call_count, 3)

    def test_unverified_artifacts_are_not_compiled(self):
        row = {"start": 1, "end": 2, "kind": "block", "blockers": [],
               "status": "generated", "bitcode": "block.bc"}
        with patch("tools.remill_compile.run_tool") as tool:
            report = compile_one(row, None, Path("."), Path("."), "llc", "nm", "key", {})
            self.assertEqual(report["status"], "not_llvm_verified")
            tool.assert_not_called()

    def test_summary_separates_repeated_definitions_and_missing_symbols(self):
        row = {"status": "compiled", "object_format": "COFF-x64", "object_bytes": 100,
               "defined_symbols": ["entry"], "undefined_symbols": ["helper"]}
        summary = summarize([row, {**row, "status": "reused"}], 10)
        self.assertEqual(summary["repeated_external_definitions"], 1)
        self.assertEqual(summary["undefined_not_defined_in_batch"], 1)
        self.assertEqual(summary["top_undefined_symbols"], [("helper", 2)])
        self.assertEqual(summary["manifest_unique_artifacts"], 10)
        self.assertEqual(object_format(b"\x7fELF"), "ELF")

if __name__ == "__main__":
    unittest.main()

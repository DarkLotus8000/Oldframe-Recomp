import hashlib
import io
from contextlib import redirect_stdout
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from tests.test_startup_lift import pe
from tools.bulk_translation import census
from tools.export_ida_analysis import encode_address_deltas
from tools.generate_translation_ir import (
    blocked_worklist, generate, load_cross_version_contracts, load_remill_blocks, load_winapi_bindings, lower_instruction, main,
    _initialize_ir_worker, _lower_function, render_function,
)

class TranslationIrTests(unittest.TestCase):
    def setUp(self):
        self.decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        self.decoder.detail = True

    def lower(self, code):
        return lower_instruction(next(self.decoder.disasm(bytes.fromhex(code), 0x401000)))

    def test_control_flow_is_explicit(self):
        self.assertEqual(self.lower("e8fb0f0000"), ["call", 0x402000])
        self.assertEqual(self.lower("ffd0"), ["unresolved", "call", "eax"])
        self.assertEqual(self.lower("c20800"), ["ret", 8])
        self.assertEqual(self.lower("cc"), ["trap", "int3"])

    def test_validated_iat_control_flow_is_explicit(self):
        with patch("tools.generate_translation_ir._IMPORT_SLOTS", {0x12345678}):
            self.assertEqual(self.lower("ff1578563412"),
                             ["import", "call", 0x12345678])

    def test_generation_rejects_stale_semantic_cache(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            executable = root / "Warframe.exe"
            image = pe(bytes.fromhex("89d8c3"))
            executable.write_bytes(image)
            function = {"start": 0x401000, "instruction_count": 2,
                        "instruction_deltas": encode_address_deltas([0x401000, 0x401002], 0x401000),
                        "basic_blocks": [[0, 3, []]]}
            index = {"executable_sha256": hashlib.sha256(image).hexdigest(),
                     "functions": [function]}
            cache = root / "cache.json"
            census(executable, index, cache, 1)
            args = (executable, index, cache, root / "ir", [0x401000], 1, 1)
            binding_manifest = root / "bindings.json"
            bindings = [{"slot": "0x1234", "name": "Example"}]
            binding_manifest.write_text(json.dumps({"executable_sha256": index["executable_sha256"],
                                                    "bindings": bindings}), encoding="utf-8")
            first = generate(*args, winapi_manifest=binding_manifest)
            self.assertEqual(first["winapi_binding_records"], 1)
            self.assertEqual(json.loads((root / "ir" / "winapi_bindings.json").read_text()), bindings)
            with self.assertRaisesRegex(ValueError, "different executable"):
                load_winapi_bindings(binding_manifest, "other")
            self.assertEqual(first["generated_instruction_instances"], 2)
            self.assertEqual(first["changed_shards"], 1)
            with patch("tools.generate_translation_ir._lower_function") as lower:
                warm = generate(*args)
                self.assertEqual(warm["reused_shards"], 1)
                self.assertEqual(warm["changed_shards"], 0)
                lower.assert_not_called()
            shard = next((root / "ir").glob("shard_*.json"))
            shard.write_text("[]\n", encoding="utf-8")
            self.assertEqual(generate(*args)["changed_shards"], 1)
            function["basic_blocks"][0][2] = [0]
            with self.assertRaisesRegex(ValueError, "regenerate semantic cache"):
                generate(*args)

    def test_cli_refreshes_missing_semantic_cache(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            image = pe(bytes.fromhex("89d8c3"))
            (root / "Warframe.exe").write_bytes(image)
            start = 0x401000
            index = {"executable_sha256": hashlib.sha256(image).hexdigest(),
                     "functions": [{"start": start, "instruction_count": 2,
                                    "instruction_deltas": encode_address_deltas([start, start + 2], start),
                                    "basic_blocks": [[0, 3, []]]}]}
            (root / "index.json").write_text(json.dumps(index), encoding="utf-8")
            args = [str(root), "--analysis-index", str(root / "index.json"),
                    "--semantic-cache", str(root / "cache.json"), "--output", str(root / "ir"),
                    "--workers", "1", "--remill-manifest", str(root / "missing-remill"),
                    "--cross-version-matches", str(root / "missing-donor"),
                    "--winapi-manifest", str(root / "missing-bindings")]
            with redirect_stdout(io.StringIO()) as output:
                main(args)
            self.assertIn("Refreshing stale semantic cache", output.getvalue())
            self.assertIn("2 Rust fast-path instruction instances", output.getvalue())
            manifest = json.loads((root / "ir/manifest.json").read_text())
            self.assertEqual(manifest["generated_instruction_instances"], 2)

    def test_parallel_shards_match_serial_bytes_and_metadata(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            executable = root / "Warframe.exe"
            image = pe(b"\x89\xd8\xc3" + bytes(0xf000 - 3) + b"\x99\xc3")
            executable.write_bytes(image)
            functions = [
                {"start": 0x401000, "instruction_count": 2,
                 "instruction_deltas": encode_address_deltas([0x401000, 0x401002], 0x401000),
                 "basic_blocks": [[0, 3, []]]},
                {"start": 0x410000, "instruction_count": 2,
                 "instruction_deltas": encode_address_deltas([0x410000, 0x410001], 0x410000),
                 "basic_blocks": [[0, 2, []]]},
            ]
            index = {"executable_sha256": hashlib.sha256(image).hexdigest(), "functions": functions}
            cache = root / "cache.json"
            census(executable, index, cache, 1)
            serial = generate(executable, index, cache, root / "serial", [], None, 1)
            parallel = generate(executable, index, cache, root / "parallel", [], None, 2)
            self.assertEqual(serial, parallel)
            self.assertEqual(serial["shards"], 2)
            self.assertEqual(serial["generated_instruction_instances"], 4)
            for name in serial["shard_inputs"]:
                self.assertEqual((root / "serial" / name).read_bytes(),
                                 (root / "parallel" / name).read_bytes())

    def test_native_function_rendering_matches_reference_and_falls_back(self):
        with TemporaryDirectory() as directory:
            executable = Path(directory) / "Warframe.exe"
            # nop; int3; div ecx; call [slot]; call eax; ret; call [eax]; ret; cpuid
            code = bytes.fromhex("90ccf7f1ff1578563412ffd0c3ff10c30fa2")
            executable.write_bytes(pe(code))
            root = 0x401000
            addresses = [root + offset for offset in (0, 1, 2, 4, 10, 12, 13, 15, 16)]
            function = {"start": root, "instruction_count": len(addresses),
                        "instruction_deltas": encode_address_deltas(addresses, root),
                        "direct_callees": [0x12345678, root + 13],
                        "basic_blocks": [[0, 2, [2]], [2, 13, [13]], [13, 16, []], [16, 18, []]]}
            _initialize_ir_worker(executable, {0x12345678})
            for statuses, native in ((["translated_trap", "supported_with_unresolved_exit", "blocked", "blocked"], True),
                                     (["translated_trap", "supported_with_unresolved_exit", "supported_with_unresolved_exit", "blocked"], False)):
                task = function, statuses
                expected = _lower_function(task)
                row, blocks, instructions, unresolved, traps, rendered = render_function(task)
                self.assertEqual(row, json.dumps(expected, separators=(",", ":")).encode())
                self.assertEqual(rendered, native)
                self.assertEqual(blocks, len(expected[2]))
                self.assertEqual(instructions, sum(len(block[4]) for block in expected[2]))
                self.assertEqual(unresolved, statuses.count("supported_with_unresolved_exit"))
                self.assertEqual(traps, 1)

    def test_supported_instruction_contains_generated_rust(self):
        lowered = self.lower("99")
        self.assertEqual(lowered[0], "rust")
        self.assertIn("r.edx", "\n".join(lowered[1:]))

    def test_blocked_worklist_matches_exact_ranges_and_preserves_owners(self):
        def function(root, addresses, blocks):
            return {"start": root, "instruction_deltas": encode_address_deltas(addresses, root),
                    "basic_blocks": blocks}
        tasks = {0: [
            (function(10, [10, 11, 12, 14], [[0, 3, [4]], [4, 5, []]]), ["blocked", "fully_supported"]),
            (function(8, [10, 11, 12, 20], [[2, 5, [12]], [12, 13, []]]), ["blocked", "blocked"]),
        ]}
        remill = [{"start": 10, "end": 13, "cache_key": "matched"},
                  {"start": 20, "end": 22, "cache_key": "wrong_end"}]
        rows, summary = blocked_worklist(tasks, remill)
        self.assertEqual(summary, {"unique_blocked_ranges": 2, "remill_matched_block_ranges": 1,
                                   "remaining_blocked_ranges": 1, "remill_unmatched_ranges": 1,
                                   "blocked_block_instances": 3, "remill_matched_block_instances": 2,
                                   "remill_matched_instruction_instances": 6})
        self.assertEqual(rows[0], {"start": 10, "end": 13, "status": "remill_generated_unverified",
                                   "remill_cache_key": "matched", "owners": [
                                       {"function": 8, "successors": [20], "instruction_count": 3},
                                       {"function": 10, "successors": [14], "instruction_count": 3},
                                   ]})
        self.assertEqual(rows[1]["status"], "blocked")

    def test_outside_flowchart_instructions_are_lowered_without_invented_edges(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            executable = root / "Warframe.exe"
            image = pe(bytes.fromhex("c390ffd0cc"))
            executable.write_bytes(image)
            start = 0x401000
            function = {"start": start, "instruction_count": 4,
                        "instruction_deltas": encode_address_deltas([start, start + 1, start + 2, start + 4], start),
                        "basic_blocks": [[0, 1, []], [1, 1, []]]}
            index = {"executable_sha256": hashlib.sha256(image).hexdigest(),
                     "functions": [function]}
            cache = root / "cache.json"
            census(executable, index, cache, 1)
            report = generate(executable, index, cache, root / "ir", [start], 1, 1)
            rows = json.loads((root / "ir" / "outside_flowchart.json").read_text())
            self.assertEqual(report["generated_instruction_instances"], 1)
            self.assertEqual(report["remaining_nonempty_blocked_ranges"], 0)
            self.assertEqual(report["outside_flowchart_instruction_instances"], 3)
            self.assertEqual(report["outside_flowchart_statuses"],
                             {"generated_unverified": 1, "translated_trap": 1, "unresolved_control": 1})
            self.assertEqual([row["address"] for row in rows], [start + 1, start + 2, start + 4])
            self.assertEqual(rows[1]["ir"], ["unresolved", "call", "eax"])
            self.assertTrue(all("successors" not in row for row in rows))

    def test_outside_remill_matches_exact_instruction_range(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            executable = root / "Warframe.exe"
            image = pe(bytes.fromhex("c3d90578563412"))
            executable.write_bytes(image)
            start = 0x401000
            function = {"start": start, "instruction_count": 2,
                        "instruction_deltas": encode_address_deltas([start, start + 1], start),
                        "basic_blocks": [[0, 1, []]]}
            index = {"executable_sha256": hashlib.sha256(image).hexdigest(),
                     "functions": [function]}
            cache = root / "cache.json"
            census(executable, index, cache, 1)
            (root / "block.bc").write_bytes(b"bitcode")
            manifest = root / "remill.json"
            manifest.write_text(json.dumps({"executable_sha256": index["executable_sha256"],
                                            "outside_instructions": [
                                                {"start": start + 1, "end": start + 7,
                                                 "blockers": ["fld mem:4"], "status": "generated",
                                                 "bitcode": "block.bc", "sha256": "key"}]}))
            with patch("tools.generate_translation_ir.translate", side_effect=ValueError("unsupported")):
                report = generate(executable, index, cache, root / "ir", [start], 1, 1,
                                  remill_manifest=manifest)
            rows = json.loads((root / "ir" / "outside_flowchart.json").read_text())
            self.assertEqual(report["remill_generated_unverified_blocks"], 0)
            self.assertEqual(report["outside_flowchart_statuses"], {"remill_generated_unverified": 1})
            self.assertEqual(rows[0]["remill"]["cache_key"], "key")

    def test_remill_blocks_remain_explicitly_unverified(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            bitcode = root / "block.bc"
            bitcode.write_bytes(b"bitcode")
            manifest = root / "manifest.json"
            manifest.write_text('{"executable_sha256":"abc","blocks":[{'
                                '"start":1,"end":2,"blockers":["x"],'
                                '"status":"reused","bitcode":"block.bc","sha256":"key"}]}',
                                encoding="utf-8")
            blocks = load_remill_blocks(manifest, "abc")
            self.assertEqual(blocks[0]["status"], "remill_generated_unverified")
            with self.assertRaisesRegex(ValueError, "different executable"):
                load_remill_blocks(manifest, "def")

    def test_cross_version_contracts_are_evidence(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "matches.json"
            path.write_text('{"warframe_sha256":"abc","matches":[{'
                            '"warframe_start":1,"ee_name":"Name","ee_signature":"Sig"}]}',
                            encoding="utf-8")
            contracts = load_cross_version_contracts(path, "abc")
            self.assertEqual(contracts[0]["status"], "exact_byte_validated_evidence")

if __name__ == "__main__":
    unittest.main()

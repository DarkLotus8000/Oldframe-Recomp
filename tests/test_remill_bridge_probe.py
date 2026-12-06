import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tools.remill_bridge_probe import entry_signature, clang_version, lift_synthetic, xmm_words

class RemillBridgeProbeTests(unittest.TestCase):
    def test_entry_signature_requires_ordinary_c_abi(self):
        ir = "define dso_local ptr @sub_401000(ptr noalias %state, i32 %pc, ptr %memory) {"
        self.assertIn("@sub_401000", entry_signature(ir, "sub_401000"))
        attributed = ir.replace("ptr noalias", "ptr noalias align 16 dereferenceable(3584)")
        self.assertIn("dereferenceable(3584)", entry_signature(attributed, "sub_401000"))
        self.assertIn("i32", entry_signature("declare i32 @read(ptr, i32)", "read",
                                            "declare", "i32", ("ptr", "i32")))
        for bad in (ir.replace("dso_local", "fastcc"), ir.replace("i32", "i64"),
                    ir.replace("ptr noalias", "ptr inreg")):
            with self.assertRaises(ValueError):
                entry_signature(bad, "sub_401000")

    def test_clang_version_comparison(self):
        self.assertEqual(clang_version("clang version 21.1.0 (build)"), (21, 1, 0))
        self.assertGreater(clang_version("clang version 20.0.0"), clang_version("clang version 17.0.6"))
        self.assertEqual(clang_version("unknown compiler"), (0, 0, 0))

    def test_synthetic_lift_rejects_empty_output_before_compilation(self):
        with TemporaryDirectory() as root:
            directory = Path(root)
            for name in ("lifted.bc", "lifted.obj", "lifted.tmp"):
                (directory / name).write_bytes(b"stale")
            def fake_run(command):
                self.assertEqual(command[0], "lifter")
                path = Path(next(arg.split("=", 1)[1] for arg in command if arg.startswith("--bc_out=")))
                self.assertFalse(path.exists())
                path.write_bytes(b"")
            with patch("tools.remill_bridge_probe.run", side_effect=fake_run) as execute:
                with self.assertRaisesRegex(ValueError, "invalid bitcode: .*lifted.tmp.*0 bytes"):
                    lift_synthetic("lifter", "llc", "dis", directory)
                self.assertEqual(execute.call_count, 1)
            self.assertFalse((directory / "lifted.bc").exists())
            self.assertFalse((directory / "lifted.obj").exists())

    def test_xmm_word_layout(self):
        self.assertEqual(xmm_words(0x0123456789abcdefdeadbeefcafebabe),
                         [0xcafebabe, 0xdeadbeef, 0x89abcdef, 0x01234567])
if __name__ == "__main__":
    unittest.main()

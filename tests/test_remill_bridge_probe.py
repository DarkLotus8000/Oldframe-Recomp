import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tools.remill_bridge_probe import entry_signature, register_only, native_steps, clang_version, lift_synthetic, dispatch_source, bounded_memory_operand, xmm_words, CALL_PC, CALL_BODY, CALLEE_PC, leaf_function, original_call_path, split_guest_dependencies, straight_original_call_path

class RemillBridgeProbeTests(unittest.TestCase):
    def test_guest_dependencies_do_not_misclassify_remill_intrinsics(self):
        guest, runtime = split_guest_dependencies([
            "_sub_542dd0", "___remill_flag_computation_overflow",
            "___remill_read_memory_32", "__fltused",
        ])
        self.assertEqual(guest, {"_sub_542dd0"})
        self.assertEqual(runtime, {
            "___remill_flag_computation_overflow", "___remill_read_memory_32", "__fltused",
        })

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

    def test_native_steps_reuse_existing_lowering(self):
        source = native_steps()
        self.assertIn("r[3] = !r[3];", source)
        self.assertIn("r[6] = r[0];", source)
        self.assertIn("fn native_callee(", source)
        self.assertIn("r[0] = r[1];", source)
        self.assertIn("r[0] = !r[0];", source)

    def test_leaf_admission_uses_existing_ir(self):
        root = 0x501000
        body = bytes.fromhex("8b4104c20400")
        rows = [[root, 3, ["rust", "r.eax = m.read32(r.ecx.wrapping_add(0x4u32));"]],
                [root + 3, 3, ["ret", 4]]]
        blocks = [[root, root + len(body), "fully_supported", [], rows]]
        leaf = leaf_function(root, blocks, body)
        self.assertEqual(leaf["cleanup"], 4)
        self.assertEqual(leaf["memory"], {"base": "ecx", "disp": 4})
        self.assertIn("leaf_501000", native_steps([leaf]))
        rows[0][2] = ["rust", "r.eax = 0;"]
        self.assertIsNone(leaf_function(root, blocks, body))

    def test_original_caller_stack_and_leaf_base(self):
        root = 0x501000
        target = 0x502000
        leaf = {"start": target, "cleanup": 4, "memory": {"base": "ecx", "disp": 0}}
        def call_at(pc):
            return b"\xe8" + (target - pc - 5).to_bytes(4, "little", signed=True)
        self.assertEqual(original_call_path(b"\x50" + call_at(root + 1) + b"\x90", root, leaf), root + 6)
        self.assertIsNone(original_call_path(b"\x59" + call_at(root + 1), root, leaf))
        self.assertIsNone(original_call_path(b"\x50" * 13 + call_at(root + 13), root, leaf))
        self.assertIsNone(original_call_path(call_at(root) + b"\xc3", root, leaf))

    def test_straight_original_caller_accepts_lifted_arithmetic(self):
        root = 0x501000
        target = 0x502000
        leaf = {"start": target}
        call = b"\xe8" + (target - root - 8).to_bytes(4, "little", signed=True)
        body = bytes.fromhex("8b4304") + call + bytes.fromhex("f721d1ea")
        self.assertEqual(straight_original_call_path(body, root, leaf), root + 8)
        self.assertIsNone(straight_original_call_path(body + b"\x75\x00", root, leaf))

    def test_native_leaf_wrapper_shared_by_multiple_callers(self):
        leaf = {"start": 0x502000}
        blocks = [{"start": 0x501000, "name": "sub_501000", "leaf": leaf, "return_pc": 0x501006},
                  {"start": 0x503000, "name": "sub_503000", "leaf": leaf, "return_pc": 0x503005}]
        source = dispatch_source(blocks)
        self.assertEqual(source.count('Memory *sub_502000('), 1)
        self.assertIn("0x501006, 0x503005", source)

    def test_synthetic_call_target(self):
        self.assertEqual(CALL_BODY[0], 0xe8)
        self.assertEqual(CALL_PC + 5 + int.from_bytes(CALL_BODY[1:5], "little", signed=True),
                         CALLEE_PC)

    def test_dispatch_source_uses_unique_guest_addresses(self):
        blocks = [{"start": 0x401000, "name": "sub_401000"},
                  {"start": 0x401010, "name": "sub_401010"}]
        source = dispatch_source(blocks)
        self.assertIn("case 0x401010: return sub_401010(state, pc, memory);", source)
        self.assertIn("default: return nullptr;", source)
        with self.assertRaises(ValueError):
            dispatch_source([blocks[0], blocks[0]])

    def test_bounded_memory_operand(self):
        self.assertEqual(bounded_memory_operand(bytes.fromhex("8b4304"), 0x401000),
                         {"base": "ebx", "disp": 4, "aligned": False})
        self.assertEqual(bounded_memory_operand(bytes.fromhex("0f2800"), 0x401000),
                         {"base": "eax", "disp": 0, "aligned": True})
        for body in ("a100100000", "8b048b", "648b00", "8b0090"):
            self.assertIsNone(bounded_memory_operand(bytes.fromhex(body), 0x401000))

    def test_xmm_word_layout(self):
        self.assertEqual(xmm_words(0x0123456789abcdefdeadbeefcafebabe),
                         [0xcafebabe, 0xdeadbeef, 0x89abcdef, 0x01234567])
        self.assertTrue(register_only(bytes.fromhex("0f57c1f30f10d0"), 0x401000))
        self.assertFalse(register_only(bytes.fromhex("0f58c1"), 0x401000))
        self.assertFalse(register_only(bytes.fromhex("0fefc1"), 0x401000))  # MMX

    def test_existing_candidate_rejects_control_flow_and_memory(self):
        self.assertTrue(register_only(bytes.fromhex("0fc8918d440804"), 0x401000))
        self.assertFalse(register_only(bytes.fromhex("8b00"), 0x401000))
        self.assertFalse(register_only(bytes.fromhex("c3"), 0x401000))
        self.assertFalse(register_only(bytes.fromhex("0f"), 0x401000))

if __name__ == "__main__":
    unittest.main()

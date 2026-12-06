import importlib.util
import shutil
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from startup_lift import translate

from tools.native_ir_probe import (compare, flag_mask, rust_source, run_probe, test_inputs,
                                   shift_count, shift_inputs, memory_operand, memory_inputs, MEMORY_BASE)

class NativeIrProbeTests(unittest.TestCase):
    def test_comparison_preserves_modeled_flags(self):
        expected = [0] * 9
        actual = expected.copy()
        actual[0] = 1
        actual[8] = 0x80 | 0x1
        self.assertEqual(compare({"mnemonic": "add"}, expected, actual),
                         ["eax", "carry", "sign"])
        self.assertEqual(compare({"mnemonic": "imul"}, expected, actual),
                         ["eax", "carry"])
        self.assertFalse(flag_mask("add") & 0x10)

    def test_inputs_are_reproducible_and_cover_edge_values(self):
        a = list(test_inputs(40, 81))
        self.assertEqual(a, list(test_inputs(40, 81)))
        self.assertEqual(len(a), 40)
        self.assertIn(0xffffffff, [row[0][0] for row in a])
        self.assertIn(0x80000000, [row[0][0] for row in a])

    def test_rust_source_uses_existing_ir_not_new_semantics(self):
        case = {"lines": ["r.eax = r.eax.wrapping_add(1);"]}
        source = rust_source([case])
        self.assertIn("0 => {\nr.eax = r.eax.wrapping_add(1);", source)
        self.assertIn("execute(&mut r, values[0] as usize);", source)
        self.assertIn("direction: flags & 0x400 != 0,", source)

    @unittest.skipUnless(shutil.which("rustc") and importlib.util.find_spec("unicorn"),
                         "requires rustc and Unicorn")
    def test_integer_width_and_flag_regressions_execute(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        cases = []
        for body in ("00d8", "6601d8", "01d8", "80c0ff", "83d0ff", "80d4ff",
                     "18d8", "6683d8ff", "f6d0", "f6d4", "f6d8", "f7d8",
                     "6639d8", "6631d8", "660dffff", "29d8", "6629d8"):
            instruction = next(decoder.disasm(bytes.fromhex(body), 0x401000))
            cases.append({"address": instruction.address, "bytes": body,
                          "mnemonic": instruction.mnemonic, "form": instruction.mnemonic,
                          "lines": translate(instruction)})
        inputs = list(test_inputs(80, 0x51))
        with TemporaryDirectory() as directory:
            failures, _ = run_probe(cases, inputs, Path(directory))
        self.assertEqual(failures, [], msg=str(failures[:1]))

    def test_shift_defined_flags_and_count_coverage(self):
        self.assertEqual(flag_mask("shl", 0), flag_mask("add"))
        self.assertEqual(flag_mask("shr", 1), flag_mask("add"))
        self.assertFalse(flag_mask("sar", 2) & 0x800)
        self.assertTrue(flag_mask("shrd", 33) & 0x800)
        self.assertEqual({values[1] & 31 for values, _ in shift_inputs(64, 81)}, set(range(32)))
        case = {"mnemonic": "shl", "shift_count": "cl"}
        expected = [0] * 9
        actual = expected[:8] + [0x800]
        self.assertEqual(compare(case, expected, actual, [0, 2] + [0] * 6), [])
        self.assertEqual(compare(case, expected, actual, [0, 1] + [0] * 6), ["overflow"])

    @unittest.skipUnless(shutil.which("rustc") and importlib.util.find_spec("unicorn"),
                         "requires rustc and Unicorn")
    def test_shift_regressions_execute(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        cases = []
        for body in ("d1e0", "d3e0", "c1e020", "c1e005", "d1e8", "d3e8", "c1e81f",
                     "d1f8", "d3f8", "c1f801", "0fa4d801", "0fa4d805", "0facd801",
                     "0facd81f", "0facd820"):
            insn = next(decoder.disasm(bytes.fromhex(body), 0x401000))
            cases.append({"address": insn.address, "bytes": body, "mnemonic": insn.mnemonic,
                          "form": insn.mnemonic, "lines": translate(insn), "shift_count": shift_count(insn)})
        with TemporaryDirectory() as directory:
            failures, _ = run_probe(cases, list(shift_inputs(96, 0x51)), Path(directory))
        self.assertEqual(failures, [], msg=str(failures[:1]))

    def test_memory_inputs_cover_base_index_and_stack(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        for body in ("8b448bf0", "8b048500000000", "8b0480", "8b442404", "ff742404", "c9"):
            insn = next(decoder.disasm(bytes.fromhex(body), 0x401000))
            spec = memory_operand(insn)
            self.assertIsNotNone(spec)
            case = {"mnemonic": insn.mnemonic, "memory": spec}
            for values, _ in memory_inputs(case, list(test_inputs(40, 81))):
                regs = dict(zip(("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"), values))
                if spec.get("base") or spec.get("index"):
                    address = (regs.get(spec.get("base"), 0) + regs.get(spec.get("index"), 0) *
                               spec["scale"] + spec["disp"]) & 0xffffffff
                    self.assertTrue(MEMORY_BASE <= address < MEMORY_BASE + 252)
                if spec["stack"]:
                    self.assertTrue(MEMORY_BASE + 4 <= values[4] < MEMORY_BASE + 252)

    @unittest.skipUnless(shutil.which("rustc") and importlib.util.find_spec("unicorn"),
                         "requires rustc and Unicorn")
    def test_memory_probe_compares_actual_memory_and_registers(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        cases = []
        for body in ("8b448bf0", "88442404", "6601442404", "50", "58", "c9", "8d448bf0"):
            insn = next(decoder.disasm(bytes.fromhex(body), 0x401000))
            cases.append({"address": insn.address, "bytes": body, "mnemonic": insn.mnemonic,
                          "form": insn.mnemonic, "lines": translate(insn), "memory": memory_operand(insn)})
        inputs = list(test_inputs(40, 81))
        with TemporaryDirectory() as directory:
            failures, _ = run_probe(cases, inputs, Path(directory), memory=True)
            self.assertEqual(failures, [], msg=str(failures[:1]))
            wrong = {**cases[1], "lines": []}
            failures, _ = run_probe([wrong], inputs, Path(directory), memory=True)
        self.assertIn("memory", failures[0]["first_divergence"]["differences"])

    @unittest.skipUnless(shutil.which("rustc") and importlib.util.find_spec("unicorn"),
                         "requires rustc and Unicorn")
    def test_stack_pointer_aliasing(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        cases = []
        # PUSH ESP, POP ESP, PUSH [ESP], POP [ESP], POP [ESP+4], POP [ESP-4].
        for body in ("54", "5c", "ff3424", "8f0424", "8f442404", "8f4424fc"):
            insn = next(decoder.disasm(bytes.fromhex(body), 0x401000))
            cases.append({"address": insn.address, "bytes": body, "mnemonic": insn.mnemonic,
                          "form": insn.mnemonic, "lines": translate(insn), "memory": memory_operand(insn)})
        with TemporaryDirectory() as directory:
            failures, _ = run_probe(cases, list(test_inputs(64, 81)), Path(directory), memory=True)
        self.assertEqual(failures, [], msg=str(failures[:1]))

    @unittest.skipUnless(shutil.which("rustc") and importlib.util.find_spec("unicorn"),
                         "requires rustc and Unicorn")
    def test_sse_probe_compares_all_xmm_lanes_and_memory(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        cases = []
        # Register copy, zero, shuffle, unpack, AND, load/store, scalar load.
        for body in ("0f28c1", "0f57c0", "0fc6c11b", "0f14c1", "0f54c1",
                     "0f2800", "0f2900", "f30f1000", "f30f1100", "f30f7ec1"):
            insn = next(decoder.disasm(bytes.fromhex(body), 0x401000))
            cases.append({"address": insn.address, "bytes": body, "mnemonic": insn.mnemonic,
                          "form": insn.mnemonic, "lines": translate(insn),
                          "memory": memory_operand(insn, simd=True), "sse": True})
        inputs = list(test_inputs(32, 81))
        with TemporaryDirectory() as directory:
            failures, _ = run_probe(cases, inputs, Path(directory), memory=True)
            self.assertEqual(failures, [], msg=str(failures[:1]))
            wrong = {**cases[0], "lines": []}
            failures, _ = run_probe([wrong], inputs, Path(directory), memory=True)
        self.assertIn("xmm0", failures[0]["first_divergence"]["differences"])

    @unittest.skipUnless(shutil.which("rustc") and importlib.util.find_spec("unicorn"),
                         "requires rustc and Unicorn")
    def test_sse_low_qword_load_semantics(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        cases = []
        # MOVLPD preserves high lanes; memory MOVSD and MOVQ clear them.
        for body in ("660f1200", "660f124304", "660f1300", "f20f1000", "f30f7e00"):
            insn = next(decoder.disasm(bytes.fromhex(body), 0x401000))
            cases.append({"address": insn.address, "bytes": body, "mnemonic": insn.mnemonic,
                          "form": insn.mnemonic, "lines": translate(insn),
                          "memory": memory_operand(insn, simd=True), "sse": True})
        with TemporaryDirectory() as directory:
            failures, _ = run_probe(cases, list(test_inputs(64, 81)), Path(directory), memory=True)
        self.assertEqual(failures, [], msg=str(failures[:1]))

if __name__ == "__main__":
    unittest.main()

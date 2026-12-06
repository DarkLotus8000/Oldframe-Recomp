import random
import unittest
from unittest.mock import patch

from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from tools.native_lower import as_ir, classify_batch, decode_address_deltas, lower_batch
from analysis_index import decode_address_deltas as reference_deltas
from tools.export_ida_analysis import encode_address_deltas
import lift
from startup_lift import translate
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

_IMPORT_SLOTS = set()

def lower_instruction(instruction):
    """Return compact generated IR while keeping unresolved exits explicit."""
    operands = instruction.operands
    if instruction.mnemonic == "ret":
        return ["ret", operands[0].imm if operands else 0]
    if instruction.mnemonic == "int3":
        return ["trap", "int3"]
    if instruction.mnemonic in {"call", "jmp", *lift.CONDITIONS}:
        if len(operands) == 1 and operands[0].type == X86_OP_IMM:
            return [instruction.mnemonic, operands[0].imm]
        if (instruction.mnemonic in {"call", "jmp"} and len(operands) == 1
                and operands[0].type == X86_OP_MEM and not operands[0].mem.base
                and not operands[0].mem.index and not operands[0].mem.segment
                and operands[0].mem.disp & 0xffffffff in _IMPORT_SLOTS):
            return ["import", instruction.mnemonic, operands[0].mem.disp & 0xffffffff]
        return ["unresolved", instruction.mnemonic, instruction.op_str]
    return ["rust", *translate(instruction)]

class NativeLowerTests(unittest.TestCase):
    def test_exact_native_lowering_matches_reference(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        bodies = [bytes([op]) for op in range(0x50, 0x60)]
        bodies += [bytes.fromhex(code) for code in (
            "90", "99", "c9", "fc", "fd", "c3", "c2ffff", "cc",
            "8d00", "8d4000", "8d8000000000", "8d2424", "8b4300", "894c2400",
        )]
        bodies += [bytes([op]) + value.to_bytes(4, "little")
                   for op in range(0xb8, 0xc0) for value in (0, 1, 0x80000000, 0xffffffff)]
        for op in (0x89, 0x8b, 0x8d):
            for modrm in range(256):
                # Full SIB space for SIB modes; representative signed displacements.
                sibs = range(256) if modrm & 7 == 4 and modrm >> 6 != 3 else (0,)
                for sib in sibs:
                    suffix = bytes([sib]) if modrm & 7 == 4 and modrm >> 6 != 3 else b""
                    bodies.append(bytes([op, modrm]) + suffix + b"\x80\xff\xff\xff")
        # One independent file-backed section per instruction, so padding cannot
        # complete a truncated instruction.
        image = b"".join(bodies)
        sections, addresses = [], []
        raw = 0
        for i, body in enumerate(bodies):
            rva = i * 16
            sections.append((rva, len(body), raw))
            addresses.append(0x400000 + rva)
            raw += len(body)
        # Keep mapping cost small by passing bounded batches.
        admitted = 0
        for i in range(0, len(bodies), 256):
            subset = bodies[i:i+256]
            pcs = addresses[i:i+256]
            rows = lower_batch(image, 0x400000, sections[i:i+256], pcs)
            for body, pc, row in zip(subset, pcs, rows, strict=True):
                if not row.kind:
                    continue
                instruction = next(decoder.disasm(body, pc, count=1))
                self.assertEqual(row.size, instruction.size, body.hex())
                self.assertEqual(as_ir(row), lower_instruction(instruction), body.hex())
                admitted += 1
        self.assertGreater(admitted, 10000)

    def test_arithmetic_stack_and_control_match_reference(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        bodies = [bytes([op]) for op in range(0x40, 0x50)]
        bodies += [bytes([op, disp]) for op in (0x6a, 0xeb, *range(0x72, 0x80))
                   for disp in (0, 1, 0x7f, 0x80, 0xff)]
        for op in (0x05, 0x0d, 0x15, 0x1d, 0x25, 0x2d, 0x35, 0x3d, 0xa9, 0x68, 0xe8, 0xe9):
            for imm in (0, 1, 0x7fffffff, 0x80000000, 0xffffffff):
                if op in (0xe8, 0xe9) and imm == 0x80000000:
                    continue
                bodies.append(bytes([op]) + imm.to_bytes(4, "little"))
        bodies += [bytes([0x0f, op]) + bytes.fromhex("80ffffff") for op in range(0x82, 0x90)]
        for op in (0x01, 0x03, 0x09, 0x0b, 0x11, 0x13, 0x19, 0x1b, 0x21, 0x23,
                   0x29, 0x2b, 0x31, 0x33, 0x39, 0x3b, 0x85, 0x81, 0x83, 0xc7, 0xf7, 0xff, 0x8f):
            for modrm in range(256):
                group = (modrm >> 3) & 7
                mode, rm = modrm >> 6, modrm & 7
                if (op in (0xc7, 0x8f) and group != 0 or op == 0xf7 and group not in (0, 2, 3)
                        or op == 0xff and group not in (0, 1, 6)
                        or mode == 0 and rm == 5):
                    continue
                for sib in (0x24, 0x8b, 0xe2) if rm == 4 and mode != 3 else (None,):
                    displacement = (b"\x80" if mode == 1 else b"\x80\xff\xff\xff" if mode == 2 else b"")
                    immediate = (b"\xff" if op == 0x83 else b"\x80\xff\xff\xff"
                                 if op in (0x81, 0xc7) or op == 0xf7 and group == 0 else b"")
                    bodies.append(bytes([op, modrm]) + (bytes([sib]) if sib is not None else b"")
                                  + displacement + immediate)
        for i in range(0, len(bodies), 256):
            subset = bodies[i:i+256]
            image = b"".join(subset)
            sections, addresses = [], []
            raw = 0
            for j, body in enumerate(subset):
                rva = j * 16
                sections.append((rva, len(body), raw))
                addresses.append(0x400000 + rva)
                raw += len(body)
            rows = lower_batch(image, 0x400000, sections, addresses)
            kinds = classify_batch(image, 0x400000, sections, addresses)
            self.assertEqual(kinds, bytes(row.kind for row in rows))
            for body, pc, row in zip(subset, addresses, rows, strict=True):
                self.assertNotEqual(row.kind, 0, body.hex())
                instruction = next(decoder.disasm(body, pc, count=1))
                self.assertEqual(row.size, instruction.size, body.hex())
                self.assertEqual(as_ir(row), lower_instruction(instruction), body.hex())

    def test_narrow_integer_extensions_and_shifts_match_reference(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        bodies = []
        for word in (False, True):
            prefix = b"\x66" if word else b""
            bit = int(word)
            for op in [*(base + bit + direction for base in range(0, 0x40, 8) for direction in (0, 2)),
                       0x84 + bit, 0x88 + bit, 0x8a + bit,
                       0x80 + bit, 0xc6 + bit, 0xf6 + bit, 0xfe + bit, *([0x83] if word else [])]:
                for modrm in range(256):
                    group, mode, rm = (modrm >> 3) & 7, modrm >> 6, modrm & 7
                    if (mode == 0 and rm == 5 or op in (0xc6, 0xc7) and group != 0
                            or op in (0xf6, 0xf7) and group not in (0, 2, 3)
                            or op in (0xfe, 0xff) and group not in (0, 1)):
                        continue
                    sib = b"\x24" if rm == 4 and mode != 3 else b""
                    disp = b"\x80" if mode == 1 else b"\x80\xff\xff\xff" if mode == 2 else b""
                    has_imm = op in (0x80, 0x81, 0x83, 0xc6, 0xc7) or op in (0xf6, 0xf7) and group == 0
                    imm = (b"\x7f\x12" if word and op != 0x83 else b"\x7f") if has_imm else b""
                    bodies.append(prefix + bytes([op, modrm]) + sib + disp + imm)
                    if has_imm and not word:
                        bodies.append(prefix + bytes([op, modrm]) + sib + disp + b"\xff")
            bodies += [prefix + bytes([op]) + (b"\x7f\x12" if word else b"\xff")
                       for op in range(0xb8 if word else 0xb0, 0xc0 if word else 0xb8)]
            bodies += [prefix + bytes([op]) + (b"\x7f\x12" if word else b"\xff")
                       for op in [*(base + 4 + bit for base in range(0, 0x40, 8)), 0xa8 + bit]]
            if word:
                bodies += [prefix + bytes([op]) for op in range(0x40, 0x50)]
        for op in (0xb6, 0xb7, 0xbe, 0xbf, 0x92, 0x94, 0x95, 0x43):
            for modrm in range(256):
                if op in (0x92, 0x94, 0x95) and modrm & 0x38:
                    continue
                mode, rm = modrm >> 6, modrm & 7
                if mode == 0 and rm == 5:
                    continue
                bodies.append(bytes([0x0f, op, modrm]) + (b"\x24" if rm == 4 and mode != 3 else b"")
                              + (b"\xfc" if mode == 1 else b"\xfc\xff\xff\xff" if mode == 2 else b""))
        for op in (0xc1, 0xd1, 0xd3):
            for group in (4, 5, 7):
                for modrm in (0xc0, 0xc4, 0x00, 0x44):
                    code = bytes([op, modrm | group << 3]) + (b"\x24\xfc" if modrm == 0x44 else b"")
                    if op == 0xc1:
                        bodies.extend(code + bytes([count]) for count in (0, 1, 2, 31, 32, 255))
                    else:
                        bodies.append(code)
        for i in range(0, len(bodies), 256):
            subset = bodies[i:i+256]
            image = b"".join(subset)
            sections, addresses = [], []
            raw = 0
            for j, body in enumerate(subset):
                rva = j * 16
                sections.append((rva, len(body), raw))
                addresses.append(0x400000 + rva)
                raw += len(body)
            rows = lower_batch(image, 0x400000, sections, addresses)
            self.assertEqual(classify_batch(image, 0x400000, sections, addresses), bytes(row.kind for row in rows))
            for body, pc, row in zip(subset, addresses, rows, strict=True):
                self.assertNotEqual(row.kind, 0, body.hex())
                instruction = next(decoder.disasm(body, pc, count=1))
                self.assertEqual(row.size, instruction.size, body.hex())
                self.assertEqual(as_ir(row), lower_instruction(instruction), body.hex())

    def test_vector_float_and_remaining_integer_forms_match_reference(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        bodies = []
        # Check both register and representative GPR-based memory encodings.
        for prefix, op in (
            (0, 0x28), (0, 0x29), (0, 0x10), (0, 0x11), (0x66, 0x6f), (0x66, 0x7f),
            (0xf3, 0x10), (0xf3, 0x11), (0xf3, 0x7e), (0x66, 0xd6),
            (0xf2, 0x10), (0xf2, 0x11), (0x66, 0x12), (0x66, 0x13),
            (0, 0x57), (0x66, 0x57), (0x66, 0xef), (0, 0x54),
            (0xf2, 0x2a), (0xf2, 0x59), (0x66, 0x5a), (0xf2, 0x5a),
            (0xf3, 0x58), (0xf3, 0x59), (0xf3, 0x5c), (0xf3, 0x5e),
            (0, 0x58), (0, 0x59), (0, 0x5c), (0, 0x5e), (0xf3, 0x51),
            (0, 0x14), (0, 0xc6), (0, 0x2f), (0, 0xaf), (0, 0xbd), (0, 0xa4), (0, 0xac),
        ):
            for modrm in range(256):
                mode, rm = modrm >> 6, modrm & 7
                if mode == 0 and rm == 5:
                    continue
                code = (bytes([prefix]) if prefix else b"") + bytes([0x0f, op, modrm])
                code += b"\x24" if rm == 4 and mode != 3 else b""
                code += b"\xf8" if mode == 1 else b"\xf8\xff\xff\xff" if mode == 2 else b""
                if op in (0xc6, 0xa4, 0xac):
                    bodies.extend(code + bytes([imm]) for imm in (0, 1, 31, 255))
                else:
                    bodies.append(code)
        for op in (0x69, 0x6b, 0xf7, 0xd8, 0xd9, 0xdf, 0xde):
            for modrm in range(256):
                mode, rm = modrm >> 6, modrm & 7
                if mode == 0 and rm == 5:
                    continue
                code = bytes([op, modrm]) + (b"\x24" if rm == 4 and mode != 3 else b"")
                code += b"\xf8" if mode == 1 else b"\xf8\xff\xff\xff" if mode == 2 else b""
                code += b"\xff" if op == 0x6b else b"\xff\xff\xff\xff" if op == 0x69 else b""
                bodies.append(code)
        bodies.extend((b"\xab", b"\xf3\xa5"))
        admitted = 0
        for i in range(0, len(bodies), 256):
            subset = bodies[i:i+256]
            image = b"".join(subset)
            sections, addresses = [], []
            raw = 0
            for j, body in enumerate(subset):
                rva = j * 16
                sections.append((rva, len(body), raw))
                addresses.append(0x400000 + rva)
                raw += len(body)
            rows = lower_batch(image, 0x400000, sections, addresses)
            self.assertEqual(classify_batch(image, 0x400000, sections, addresses), bytes(row.kind for row in rows))
            for body, pc, row in zip(subset, addresses, rows, strict=True):
                if not row.kind:
                    continue
                instruction = next(decoder.disasm(body, pc, count=1), None)
                self.assertIsNotNone(instruction, body.hex())
                self.assertEqual(row.size, instruction.size, body.hex())
                self.assertEqual(as_ir(row), lower_instruction(instruction), body.hex())
                admitted += 1
        self.assertGreater(admitted, 3000)

    def test_native_address_delta_decoder_matches_reference(self):
        randomizer = random.Random(51)
        for base, addresses in ((0x401000, []), (0x401000, [0x400ff0, 0x401001, 0x401080, 0x401080]),
                                (0, [0, 0xffffffff, 0, 0x80000000]),
                                (0x400000, [randomizer.randrange(1 << 32) for _ in range(5000)])):
            encoded = encode_address_deltas(addresses, base)
            self.assertEqual(decode_address_deltas(encoded, base), reference_deltas(encoded, base))
        with self.assertRaisesRegex(ValueError, "truncated"):
            decode_address_deltas("gA==", 0)

    def test_absolute_memory_imports_and_register_control_match_reference(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        slot = 0x12345678
        bodies = [bytes.fromhex(code) for code in (
            "8b0578563412", "8b042578563412", "890578563412", "8d0578563412",
            "a078563412", "a178563412", "a278563412", "a378563412",
            "803d785634127f", "668b0578563412", "f30f100578563412",
            "0f2f0578563412", "d90578563412", "ff1578563412", "ff2578563412",
            "ffd0", "ffd7", "ffe0", "ffe7",
        )]
        for slots in ((), (slot,)):
            for body in bodies:
                instruction = next(decoder.disasm(body, 0x401000, count=1))
                row = lower_batch(body, 0x400000, [(0x1000, len(body), 0)],
                                  [0x401000], slots)[0]
                kinds = classify_batch(body, 0x400000, [(0x1000, len(body), 0)],
                                       [0x401000], slots)
                self.assertEqual(kinds, bytes([row.kind]))
                with patch(__name__ + "._IMPORT_SLOTS", set(slots)):
                    if slots and instruction.mnemonic not in ("call", "jmp"):
                        self.assertEqual(row.kind, 0, body.hex())
                    elif not slots and body[:2] in (b"\xff\x15", b"\xff\x25"):
                        self.assertEqual(row.kind, 0, body.hex())
                    else:
                        self.assertNotEqual(row.kind, 0, body.hex())
                        self.assertEqual(row.size, instruction.size, body.hex())
                        self.assertEqual(as_ir(row), lower_instruction(instruction), body.hex())

    def test_native_block_summary_matches_reference(self):
        from tools.native_lower import summarize_blocks
        from collections import Counter
        import bisect
        randomizer = random.Random(51)
        for size in (0, 1, 10, 500):
            root = 0x401000
            addresses = [root + 3 * i for i in range(size)]
            kinds = bytearray(randomizer.randrange(9) for _ in addresses)
            unsupported = {i: ("cpuid" if i % 2 else "xsave") for i, kind in enumerate(kinds) if kind == 0}
            ranges = [[0, 0, []], [0, size * 3, []]]
            for _ in range(100):
                first = randomizer.randrange(size * 3 + 1)
                last = randomizer.randrange(first, size * 3 + 1)
                ranges.append([first, last, []])
            expected, unlockable = [], Counter()
            for first, last, _ in ranges:
                lo = bisect.bisect_left(addresses, root + first)
                hi = bisect.bisect_left(addresses, root + last, lo)
                span = kinds[lo:hi]
                if not span or 0 in span:
                    expected.append("blocked")
                    blockers = {unsupported[i] for i in range(lo, hi) if i in unsupported}
                    if len(blockers) == 1 and 7 not in span and 8 not in span:
                        unlockable[next(iter(blockers))] += 1
                elif 7 in span or 8 in span:
                    expected.append("supported_with_unresolved_exit")
                elif 3 in span:
                    expected.append("translated_trap")
                else:
                    expected.append("fully_supported")
            self.assertEqual(summarize_blocks(root, ranges, addresses, kinds, unsupported),
                             (expected, dict(unlockable)))

    def test_unsupported_and_truncated_encodings_fall_back(self):
        for body in (b"", b"\x89", b"\xb8\x01", b"\xc2\x00",
                     bytes.fromhex("6650"), bytes.fromhex("8b05"),
                     bytes.fromhex("8b044d78563412"), bytes.fromhex("0fa2"),
                     bytes.fromhex("e800000080"), bytes.fromhex("7000"),
                     bytes.fromhex("6683c0ff"), bytes.fromhex("66b8ffff"),
                     bytes.fromhex("d1c0"), bytes.fromhex("648a00")):
            rows = lower_batch(body, 0x400000, [(0, len(body), 0)], [0x400000])
            self.assertEqual(rows[0].kind, 0, body.hex())

if __name__ == "__main__":
    unittest.main()

import unittest

from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from tools.native_lower import as_ir, classify_batch, lower_batch
from tools.generate_translation_ir import lower_instruction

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

    def test_unsupported_and_truncated_encodings_fall_back(self):
        for body in (b"", b"\x89", b"\xb8\x01", b"\xc2\x00",
                     bytes.fromhex("6689d8"), bytes.fromhex("8b0578563412"),
                     bytes.fromhex("8b042578563412"), bytes.fromhex("0fa2"),
                     bytes.fromhex("e800000080"), bytes.fromhex("7000")):
            rows = lower_batch(body, 0x400000, [(0, len(body), 0)], [0x400000])
            self.assertEqual(rows[0].kind, 0, body.hex())

if __name__ == "__main__":
    unittest.main()

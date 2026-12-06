import unittest

from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from tools.native_lower import as_ir, lower_batch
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

    def test_unsupported_and_truncated_encodings_fall_back(self):
        for body in (b"", b"\x89", b"\xb8\x01", b"\xc2\x00",
                     bytes.fromhex("6689d8"), bytes.fromhex("8b0578563412"),
                     bytes.fromhex("8b042578563412"), bytes.fromhex("0fa2")):
            rows = lower_batch(body, 0x400000, [(0, len(body), 0)], [0x400000])
            self.assertEqual(rows[0].kind, 0, body.hex())

if __name__ == "__main__":
    unittest.main()

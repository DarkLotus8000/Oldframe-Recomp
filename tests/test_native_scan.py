import random
import unittest

from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from tools.native_scan import decode_lengths, scan_pointers

class NativeScanTests(unittest.TestCase):
    def test_instruction_lengths_match_capstone_at_every_offset(self):
        randomizer = random.Random(51)
        body = bytes.fromhex("b8010000009090c3c3") + randomizer.randbytes(1024) + b"\x0f"
        start = 0x401000
        addresses = list(range(start, start + len(body)))
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        expected = []
        for address in addresses:
            offset = address - start
            insn = next(decoder.disasm_lite(body[offset:offset + 15], address, count=1), None)
            expected.append(insn[1] if insn is not None else 0)
        self.assertEqual(decode_lengths(body, start, addresses, decoder), bytes(expected))
        self.assertEqual(decode_lengths(body, start, [], decoder), b"")

    def test_pointer_scan_matches_all_alignments_and_grows_output(self):
        randomizer = random.Random(52)
        body = randomizer.randbytes(128) + b"\x00" * 5000 + b"\x12\x34\x56\x78"
        targets = {0, 0x78563412, int.from_bytes(body[3:7], "little")}
        expected = {i: int.from_bytes(body[i:i+4], "little") for i in range(len(body) - 3)
                    if int.from_bytes(body[i:i+4], "little") in targets}
        self.assertEqual(scan_pointers(body, targets), expected)
        self.assertEqual(scan_pointers(b"\x00" * 3, targets), {})
        self.assertEqual(scan_pointers(body, set()), {})

if __name__ == "__main__":
    unittest.main()

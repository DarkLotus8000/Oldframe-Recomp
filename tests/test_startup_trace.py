import unittest

from unicorn import Uc, UC_ARCH_X86, UC_MODE_32
from unicorn.x86_const import UC_X86_REG_EAX

from tools.startup_trace import configure_trace, execute_reference, prepare_trace_library

class StartupTraceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = prepare_trace_library()

    def tearDown(self):
        configure_trace(None)

    def run_trace(self, library, fail=False):
        configure_trace(library)
        uc = Uc(UC_ARCH_X86, UC_MODE_32)
        uc.mem_map(0x1000, 0x1000)
        # mov ecx,3; inc eax; loop -3; nop; nop (stop before second NOP).
        uc.mem_write(0x1000, bytes.fromhex("b90300000040e2fd9090"))
        events = []
        def hook(uc, pc, size, _):
            if pc == 0x1005:
                events.append((pc, uc.reg_read(UC_X86_REG_EAX)))
                if fail:
                    raise RuntimeError("fixture failure")
            if pc == 0x1009:
                uc.emu_stop()
        trace = execute_reference(uc, hook, [0x1005, 0x1009], 0x1000, 0x1fff, 100)
        return trace, events, uc.reg_read(UC_X86_REG_EAX)

    def test_exact_coverage_and_event_order(self):
        python = self.run_trace(None)
        self.assertEqual(python, ({0x1000, 0x1005, 0x1006, 0x1008, 0x1009},
                                  [(0x1005, 0), (0x1005, 1), (0x1005, 2)], 3))
        self.assertEqual(self.run_trace(self.library), python)

    def test_callback_exception_propagates(self):
        with self.assertRaisesRegex(RuntimeError, "fixture failure"):
            self.run_trace(self.library, fail=True)

if __name__ == "__main__":
    unittest.main()

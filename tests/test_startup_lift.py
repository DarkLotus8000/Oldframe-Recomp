"""Focused synthetic PE tests for bounded recursive discovery (no game files)."""
import struct
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
import lift
from lift import write_text_if_changed
from startup_lift import (automatic_factory_roots, automatic_untaken_assertion_stops,
                          discover, scan_function_scope, tail_import_lines, translate,
                          FIXTURE_IMPORTS, IMPORTS, PRODUCTION_ONLY_ROOTS, fixture_dispatch_lines)

def pe(code):
    image = bytearray(0x200) + code
    image[:2] = b'MZ'
    struct.pack_into('<I', image, 60, 0x80)
    image[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<HH', image, 0x84, 0x14c, 1)
    struct.pack_into('<H', image, 0x94, 0xe0)
    struct.pack_into('<H', image, 0x98, 0x10b)
    struct.pack_into('<I', image, 0xb4, 0x400000)
    struct.pack_into('<III', image, 0x184, 0x1000, len(code), 0x200)
    return image

class DiscoveryTests(unittest.TestCase):
    def test_discovers_validated_indirect_assertion_boundary(self):
        body = bytes.fromhex(
            '6800104000'          # push 0x401000
            'ff1538d42801'        # call dword ptr [0x128d438]
            '85c0'                # test eax,eax
            '7401'                # je normal
            'cc'                  # int3
            'c3')                 # normal: ret
        self.assertEqual(
            automatic_untaken_assertion_stops(pe(body), (0x401000,)),
            {0x401000})

    def test_generated_text_is_not_rewritten_when_unchanged(self):
        with TemporaryDirectory() as directory:
            target = Path(directory) / 'generated.rs'
            self.assertTrue(write_text_if_changed(target, 'first\n'))
            timestamp = target.stat().st_mtime_ns
            self.assertFalse(write_text_if_changed(target, 'first\n'))
            self.assertEqual(target.stat().st_mtime_ns, timestamp)
            self.assertTrue(write_text_if_changed(target, 'second\n'))

    def test_x87_sincos_and_sse_matrix_translation(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        instructions = [next(decoder.disasm(code, 0x43a170)) for code in (
            bytes.fromhex('d9442418'), bytes.fromhex('d9fb'), bytes.fromhex('d91a'),
            bytes.fromhex('f30f100c24'), bytes.fromhex('f30f1109'),
            bytes.fromhex('0f28da'), bytes.fromhex('0f571db09b0a01'))]
        bodies = ['\n'.join(translate(insn)) for insn in instructions]
        self.assertIn('f32::from_bits', bodies[0])
        self.assertIn('sin_cos', bodies[1])
        self.assertIn('as f32', bodies[2])
        self.assertIn('r.xmm1', bodies[3])
        self.assertIn('r.xmm1 as u32', bodies[4])
        self.assertEqual(bodies[5], 'r.xmm3 = r.xmm2;')
        self.assertIn('m.read128', bodies[6])

    def test_high_byte_register_translation(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        load, compare = list(decoder.disasm(bytes.fromhex('8a710184f6'), 0x401000))
        load_body = '\n'.join(translate(load))
        compare_body = '\n'.join(translate(compare))
        self.assertIn('r.edx & !0xff00', load_body)
        self.assertIn('<< 8', load_body)
        self.assertIn('(r.edx >> 8) as u8', compare_body)

    def test_xchg_reads_both_registers_before_writing_either(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        instruction = next(decoder.disasm(bytes.fromhex('94'), 0xf196eb))
        self.assertEqual(translate(instruction), [
            'let xchg_left = r.esp;', 'let xchg_right = r.eax;',
            'r.esp = xchg_right;', 'r.eax = xchg_left;'])

    def test_fnclex_is_bounded_to_unmodeled_exception_flags(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        instruction = next(decoder.disasm(bytes.fromhex('dbe2'), 0xf18126))
        self.assertEqual(translate(instruction), [])

    def test_sse_lane_arithmetic_and_unpack_translation(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        instructions = [next(decoder.disasm(code, 0x43f080)) for code in (
            bytes.fromhex('f30f5c5d0c'), bytes.fromhex('f30f5ecb'),
            bytes.fromhex('0f14f4'), bytes.fromhex('0f2900'), bytes.fromhex('0f281c24'),
            bytes.fromhex('0fc6c900'))]
        bodies = ['\n'.join(translate(insn)) for insn in instructions]
        self.assertIn('lhs - rhs', bodies[0])
        self.assertIn('lhs / rhs', bodies[1])
        self.assertIn('<< 96', bodies[2])
        self.assertIn('m.write128', bodies[3])
        self.assertIn('m.read128', bodies[4])
        self.assertIn('r.xmm1 = ((destination >> 0)', bodies[5])

    def test_packed_sse_translation(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        instructions = [next(decoder.disasm(code, 0x108f671)) for code in (
            bytes.fromhex('0fc6d055'), bytes.fromhex('0f58d0'),
            bytes.fromhex('f30f51d2'), bytes.fromhex('0f5ec8'))]
        bodies = ['\n'.join(translate(insn)) for insn in instructions]
        self.assertIn('destination >> 32', bodies[0])
        self.assertIn('for lane in 0..4', bodies[1])
        self.assertIn('.sqrt()', bodies[2])
        self.assertIn('lhs / rhs', bodies[3])

    def test_general_sse_multiply_compare_and_mask_translation(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        instructions = [next(decoder.disasm(code, 0x401000)) for code in (
            bytes.fromhex('f30f59cb'), bytes.fromhex('0f59d1'),
            bytes.fromhex('0f5905b09b0a01'), bytes.fromhex('0f54e5'),
            bytes.fromhex('0f2fcb'))]
        bodies = ['\n'.join(translate(insn)) for insn in instructions]
        self.assertIn('lhs * rhs', bodies[0])
        self.assertIn('for lane in 0..4', bodies[1])
        self.assertIn('m.read128', bodies[2])
        self.assertEqual(bodies[3], 'r.xmm4 &= r.xmm5;')
        self.assertIn('r.xmm1', bodies[4])
        self.assertIn('r.xmm3', bodies[4])
        self.assertIn('r.parity = unordered', bodies[4])

    def test_general_movq_subps_cdq_and_js_translation(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        movq, subps, cdq = [next(decoder.disasm(code, 0x401000)) for code in (
            bytes.fromhex('660fd60c24'), bytes.fromhex('0f5cda'), b'\x99')]
        self.assertIn('m.write64', '\n'.join(translate(movq)))
        self.assertIn('lhs - rhs', '\n'.join(translate(subps)))
        self.assertIn('0x80000000', '\n'.join(translate(cdq)))
        self.assertEqual(lift.CONDITIONS['js'], 'r.sign')

    def test_imul_forms_preserve_wide_product_and_overflow(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        one, three = [next(decoder.disasm(code, 0x401000)) for code in (
            bytes.fromhex('f7eb'), bytes.fromhex('6bc807'))]
        one_body = '\n'.join(translate(one))
        three_body = '\n'.join(translate(three))
        self.assertIn('r.edx = (bits >> 32) as u32', one_body)
        self.assertIn('i64::from(r.eax as i32)', one_body)
        self.assertIn('i64::from(r.eax as i32)', three_body)
        self.assertIn('* i64::from(0x7 as i32)', three_body)
        self.assertIn('r.ecx = result', three_body)

    def test_timing_sse_and_x87_translation(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        instructions = [next(decoder.disasm(code, 0x417170)) for code in (
            bytes.fromhex('f20f2ac0'), bytes.fromhex('f20f5905d0b50a01'),
            bytes.fromhex('660f5ac0'), bytes.fromhex('660f57c0'),
            bytes.fromhex('660f13442404'), bytes.fromhex('df6c2404'),
            bytes.fromhex('d9e0'), bytes.fromhex('dec1'), bytes.fromhex('d84c2410'))]
        bodies = ['\n'.join(translate(insn)) for insn in instructions]
        self.assertIn('as i32', bodies[0])
        self.assertIn('f64::from_bits', bodies[1])
        self.assertIn('u128::from(high) << 32', bodies[2])
        self.assertEqual(bodies[3], 'r.xmm0 = 0;')
        self.assertIn('m.write64', bodies[4])
        self.assertIn('as i64 as f64', bodies[5])
        self.assertEqual(bodies[6], 'r.x87_st0 = -r.x87_st0;')
        self.assertIn('r.x87_st1 + r.x87_st0', bodies[7])
        self.assertIn('f32::from_bits', bodies[8])

    def test_direction_flag_and_rep_movsd_translation(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        cld, std, movsd = [next(decoder.disasm(code, 0x401000))
                           for code in (b'\xfc', b'\xfd', b'\xf3\xa5')]
        self.assertEqual(translate(cld), ['r.direction = false;'])
        self.assertEqual(translate(std), ['r.direction = true;'])
        body = '\n'.join(translate(movsd))
        self.assertIn('if r.direction', body)
        self.assertIn('wrapping_sub(4)', body)
        self.assertIn('wrapping_add(4)', body)
        self.assertTrue(body.endswith('r.ecx = 0;'))

    def test_stosd_honors_direction_without_consuming_count(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        instruction = next(decoder.disasm(b'\xab', 0x401000))
        body = '\n'.join(translate(instruction))
        self.assertIn('m.write32(r.edi, r.eax)', body)
        self.assertIn('if r.direction', body)
        self.assertNotIn('r.ecx', body)

    def test_bit_scan_reverse_translation_preserves_zero_destination(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        insn = next(decoder.disasm(bytes.fromhex('0fbdca'), 0x401000))
        body = '\n'.join(translate(insn))
        self.assertIn('r.zero = value == 0', body)
        self.assertIn('31 - value.leading_zeros()', body)
        self.assertIn('if value != 0', body)

    def test_register_count_shift_masks_cl_and_preserves_zero_count(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        insn = next(decoder.disasm(bytes.fromhex('d3e5'), 0x401000))
        body = '\n'.join(translate(insn))
        self.assertIn('u32::from(r.ecx as u8)', body)
        self.assertIn('& 31', body)
        self.assertIn('if count != 0', body)
        self.assertIn('wrapping_shl(count)', body)

    def test_aligned_integer_xmm_copy_translation(self):
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        decoder.detail = True
        load, store = [next(decoder.disasm(code, 0x401000)) for code in
                       (bytes.fromhex('660f6f442410'),
                        bytes.fromhex('660f7f442410'))]
        self.assertIn('m.read128', '\n'.join(translate(load)))
        self.assertIn('m.write128', '\n'.join(translate(store)))

    def test_signed_branch_requires_supported_flags(self):
        with self.assertRaisesRegex(ValueError, 'signed flag producer'):
            discover(pe(bytes.fromhex('83c0017c00c3')), 0x401000,
                     [(0x401000, 0x401006)], set(), {})
        code = bytes.fromhex('83f8247c00c3')
        self.assertEqual(len(discover(pe(code), 0x401000,
                                     [(0x401000, 0x401006)], set(), {})), 3)
        # MOV and LEA preserve the producer's flags.
        code = bytes.fromhex('85c08b4424048d4c24087900c3')
        self.assertEqual(len(discover(pe(code), 0x401000,
                                     [(0x401000, 0x40100d)], set(), {})), 5)
    def test_calls_branches_and_unreachable_bytes(self):
        # call +3; jmp +3; unreachable int3; xor eax,eax; ret
        image = pe(bytes.fromhex('e803000000eb03cc31c0c3'))
        found = discover(image, 0x401000, [(0x401000, 0x40100b)], set(), {})
        self.assertEqual(set(found), {0x401000, 0x401005, 0x401008, 0x40100a})

    def test_automatic_function_scope_keeps_direct_callees_as_boundaries(self):
        # test eax,eax; jz return; call external; xor eax,eax; return
        image = pe(bytes.fromhex('85c07407e8f70f000031c0c3'))
        addresses, boundaries = scan_function_scope(image, 0x401000, 0x100)
        self.assertEqual(addresses, {0x401000, 0x401002, 0x401004, 0x40100b})
        self.assertEqual(boundaries, {0x402000})
        found = discover(image, 0x401000, (), set(), {},
                         auto_function_roots=(0x401000,))
        self.assertEqual(set(found), addresses)

    def test_automatic_factory_batch_accepts_only_exact_leaf_factories(self):
        code = bytearray(b'\x90' * 0x40)
        # 401000: call 401020; call common registration helper; return.
        code[0:11] = bytes.fromhex('e81b000000e836fd0100c3')
        # 401020: mov eax, descriptor; return.
        code[0x20:0x26] = bytes.fromhex('b878563412c3')
        self.assertEqual(automatic_factory_roots(pe(code), (0x401000,)),
                         (0x401020,))

    def test_automatic_caller_waits_for_incomplete_child(self):
        # parent calls child; child calls unresolved external. The parent's
        # post-call instruction is withheld until the child can return.
        code = bytearray(b'\x90' * 0x30)
        code[0:6] = bytes.fromhex('e80b000000c3')       # 401000 -> 401010
        code[0x10:0x16] = bytes.fromhex('e8eb0f0000c3') # 401010 -> 402000
        found = discover(pe(code), 0x401000, ((0x401000, 0x40100a),), set(), {},
                         auto_function_roots=(0x401000, 0x401010))
        self.assertEqual(set(found), {0x401000, 0x401010})

    def test_automatic_boundary_does_not_remove_explicitly_admitted_callee(self):
        code = bytearray(b'\x90' * 0x30)
        code[:11] = bytes.fromhex('e81b000000e806000000c3')
        code[0x10:0x16] = bytes.fromhex('e80b000000c3')
        code[0x20] = 0xc3
        ranges = ((0x401000, 0x40100b), (0x401020, 0x401021))
        report = {}
        found = discover(pe(code), 0x401000, ranges, set(), {},
                         auto_function_roots=(0x401010,), report=report)
        self.assertIn(0x401020, found)
        self.assertNotIn(0x401015, found)
        self.assertNotIn('0x00401020', report['unresolved_direct_targets'])
        stopped = discover(pe(code), 0x401000, ranges, {0x401020}, {},
                           auto_function_roots=(0x401010,))
        self.assertNotIn(0x401020, stopped)

    def test_production_only_initializer_is_not_a_production_import(self):
        self.assertIn(0xf25852, PRODUCTION_ONLY_ROOTS)
        self.assertEqual(FIXTURE_IMPORTS[0xf25852], ('initialize_ctype', 0))
        self.assertNotIn(0xf25852, IMPORTS)
        self.assertIn('if !m.production && pc == 0xf25852 { r.eax = m.import(pc, r.esp + 4, r.ecx)?; pc = m.read32(r.esp); r.esp += 4; continue; }', fixture_dispatch_lines())
        self.assertTrue(any('pc == 0xf18111' in line for line in fixture_dispatch_lines()))

    def test_verified_returning_call_site_admits_only_its_continuation(self):
        code = bytearray(b'\x90' * 0x30)
        code[0:6] = bytes.fromhex('e80b000000c3')
        code[0x10:0x16] = bytes.fromhex('e8eb0f0000c3')
        addresses, boundaries = scan_function_scope(
            pe(code), 0x401000, 0x100, returning_call_sites=(0x401000,))
        self.assertIn(0x401005, addresses)
        self.assertEqual(boundaries, {0x401010})

    def test_indexed_return_target_keeps_caller_continuation_and_boundary(self):
        code = bytearray(b'\x90' * 0x30)
        code[0:6] = bytes.fromhex('e80b000000c3')
        code[0x10:0x16] = bytes.fromhex('e8eb0f0000c3')
        addresses, boundaries = scan_function_scope(
            pe(code), 0x401000, 0x100, returning_targets=(0x401010,))
        self.assertIn(0x401005, addresses)
        self.assertEqual(boundaries, {0x401010})

    def test_indexed_function_bounds_admit_local_call_labels(self):
        code = bytearray(b'\x90' * 0x20)
        code[0:6] = bytes.fromhex('e80b000000c3')
        code[0x10] = 0xc3
        addresses, boundaries = scan_function_scope(
            pe(code), 0x401000, function_end=0x401011)
        self.assertEqual(addresses, {0x401000, 0x401005, 0x401010})
        self.assertEqual(boundaries, set())

    def test_discovery_report_separates_translation_from_execution_verification(self):
        report = {}
        found = discover(pe(bytes.fromhex('31c0c3')), 0x401000,
                         [(0x401000, 0x401003)], set(), {}, report=report)
        self.assertEqual(report['discovered_instructions'], len(found))
        self.assertEqual(report['translated_instructions'], len(found))
        self.assertIsNone(report['execution_verified_instructions'])
        self.assertEqual(report['unresolved_direct_targets'], [])

    def test_unsupported_automatic_function_is_reported_without_blocking_others(self):
        code = bytearray(b'\x90' * 0x30)
        code[0:10] = bytes.fromhex('85c0741ce807000000c3')
        code[0x10:0x13] = bytes.fromhex('0fa2c3')  # unsupported CPUID child
        code[0x20:0x23] = bytes.fromhex('31c0c3')  # independent supported root
        report = {}
        found = discover(pe(code), 0x401000, ((0x401000, 0x40100a),), set(), {},
                         auto_function_roots=(0x401010, 0x401020), report=report)
        self.assertIn(0x401020, found)
        self.assertNotIn(0x401010, found)
        self.assertEqual(report['automatic_scan_errors'][0]['root'], '0x00401010')
        self.assertIn('unsupported instruction cpuid',
                      report['automatic_scan_errors'][0]['error'])

    def test_automatic_tail_jump_to_import_is_resolved(self):
        image = pe(bytes.fromhex('e9fb0f0000'))
        found = discover(image, 0x401000, (), set(),
                         {0x402000: ('free', 1)},
                         auto_function_roots=(0x401000,))
        self.assertEqual(set(found), {0x401000})

    def test_tail_import_jump_uses_callee_stack_convention(self):
        stdcall = tail_import_lines(0x50080)  # DeactivateActCtx(flags, cookie)
        cdecl = tail_import_lines(0xF1F0DC)   # free(pointer)
        self.assertEqual(stdcall[-2:], ['pc = m.read32(r.esp);', 'r.esp += 12;'])
        self.assertEqual(cdecl[-2:], ['pc = m.read32(r.esp);', 'r.esp += 4;'])

    def test_unresolved_direct_target_and_checkpoint(self):
        image = pe(bytes.fromhex('eb7f'))
        with self.assertRaisesRegex(ValueError, '0x401081'):
            discover(image, 0x401000, [(0x401000, 0x401002)], set(), {})
        self.assertEqual(len(discover(image, 0x401000, [(0x401000, 0x401002)], {0x401081}, {})), 1)

    def test_unsupported_instruction_and_import(self):
        for code, message in [('0fa2', 'unsupported instruction cpuid at 0x401000'),
                              ('ff1578563412', 'unresolved call at 0x401000')]:
            with self.assertRaisesRegex(ValueError, message):
                discover(pe(bytes.fromhex(code)), 0x401000, [(0x401000, 0x401010)], set(), {})

    def test_overlap_truncation_and_budget(self):
        for code, limit, message in [('7501b800000000c3', 20, 'overlapping'),
                                      ('e8', 20, 'incomplete'),
                                      ('90c3', 1, 'budget')]:
            body = bytes.fromhex(code)
            with self.assertRaisesRegex(ValueError, message):
                discover(pe(body), 0x401000, [(0x401000, 0x401000+len(body))], set(), {}, limit)

if __name__ == '__main__':
    unittest.main()

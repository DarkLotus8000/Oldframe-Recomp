"""Compare native translated startup with original x86 under identical API fixtures."""
import argparse
import os
from pathlib import Path
import struct
import subprocess
import hashlib
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE
from unicorn.x86_const import (UC_X86_REG_ESP, UC_X86_REG_EIP, UC_X86_REG_EAX,
                              UC_X86_REG_EBP, UC_X86_REG_ECX, UC_X86_REG_ESI, UC_X86_REG_FS, UC_X86_REG_GDTR,
                              UC_X86_REG_CS, UC_X86_REG_DS, UC_X86_REG_SS, UC_X86_REG_ES)
from startup_lift import (ENTRY, CHECKPOINT, PE_READY, COOKIE, IMPORTS,
                          CDECL_IMPORTS, DIGEST, startup_indirect_targets)
from lift import pe_sections


# Reversible stand-in used only by the deterministic startup fixture.
STARTUP_FIXTURE_POINTER_XOR = 0xa5a55a5a
ORIGINAL_X86_INSTRUCTION_BUDGET = int(
    os.environ.get('OLDFRAME_ORIGINAL_X86_BUDGET', '1048576'), 0)
if not 524288 <= ORIGINAL_X86_INSTRUCTION_BUDGET <= 16777216:
    raise ValueError(
        'OLDFRAME_ORIGINAL_X86_BUDGET must be between 524288 and 16777216')
BATCHED_CONSTRUCTOR_CHECKPOINTS = {456, 457, 458, 459, 460, 465, 466, 471, 473, 476, 478, 479, 480, 483, 487, 491, 494, 500, 506, 512, 526, 555, 585, 625, 675, 688, 690, 724, 725, 736, 754, 778, 798, 807, 808, 847, 852, 854, 855, 864, 870, 880, 897, 916, 919, 928, 933, 940, 947, 952, 959, 968, 978, 999, 1009, 1021, 1072, 1125, 1126, 1130, 1154, 1155, 1159, 1195, 1196, 1197, 1199, 1200, 1202, 1210, 1213, 1214, 1234, 1256, 1265, 1268, 1278, 1301, 1373, 1395, 1526, 1600, 1650, 1886, 1887, 1891, 1892, 1986, 1987, 2037, 2144, 2213, 2290}
WINMAIN_REGISTRATION_GLOBALS = (
    0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
    0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
    0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
    0x131a908, 0x131c7c4, 0x13260e0, 0x132470c, 0x131e324,
    0x131c7b0, 0x131c7b4, 0x131c7b8, 0x1326929, 0x132409c,
    0x131c98c, 0x1346494, 0x133a704, 0x133daf4, 0x133b350,
    0x1351cf1, 0x134dbbc, 0x134dfc2, 0x1357f80, 0x134eb68,
    0x134e358, 0x1351920, 0x13524ec, 0x13524ce,
)


def dirty_page_hashes(before, after, live_stack, page_size=0x1000):
    detailed = os.environ.get('OLDFRAME_VERIFY_DIRTY_PAGE')
    detailed_page = int(detailed, 16) if detailed else None
    pages = []
    for address in range(0, min(len(before), len(after)), page_size):
        old = before[address:address+page_size]
        new = bytearray(after[address:address+page_size])
        if address < live_stack and address + len(new) > 0x10000:
            start = max(0, 0x10000-address)
            end = min(len(new), live_stack-address)
            new[start:end] = old[start:end]
        new = bytes(new)
        if old == new:
            continue
        value = 0xcbf29ce484222325
        for old_byte, new_byte in zip(old, new):
            changed = old_byte != new_byte
            for byte in (int(changed), new_byte if changed else 0):
                value = ((value ^ byte) * 0x100000001b3) & 0xffffffffffffffff
        suffix = f':{new.hex()}' if address == detailed_page else ''
        pages.append(f'{address:08x}:{value:016x}{suffix}')
    return ','.join(pages)


def original(image, initial, entropy, stop=CHECKPOINT, variant=0, previous=0xffffffff, runtime_variant=None, allocator_variant=None, locale_case=False, environment_variant=None, argv_case=False, envp_case=False, cinit_case=False, preinitializer_case=False, atexit_case=False, constructor_case=False, constructor_two_case=False, constructor_three_case=False, constructor_four_case=False, constructor_eight_case=False, constructor_nine_case=False, constructor_twelve_case=False, constructor_twenty_two_case=False, constructor_twenty_two_seed=0, constructor_twenty_four_case=False, constructor_twenty_five_case=False, constructor_thirty_two_case=False, constructor_thirty_three_case=False, constructor_thirty_seven_case=False, constructor_forty_one_case=False, constructor_forty_three_case=False, constructor_forty_four_case=False, constructor_forty_five_case=False, constructor_forty_six_case=False, constructor_forty_seven_case=False, constructor_forty_eight_case=False, constructor_forty_nine_case=False, constructor_fifty_case=False, constructor_fifty_one_case=False, constructor_fifty_two_case=False, constructor_fifty_three_case=False, constructor_fifty_five_case=False, constructor_fifty_six_case=False, constructor_fifty_seven_case=False, constructor_fifty_eight_case=False, constructor_fifty_nine_case=False, constructor_sixty_case=False, constructor_sixty_one_case=False, constructor_sixty_two_case=False, constructor_sixty_five_case=False, constructor_seventy_three_case=False, constructor_seventy_four_case=False, constructor_eighty_seven_case=False, constructor_ninety_one_case=False, constructor_ninety_two_case=False, constructor_one_hundred_two_case=False, constructor_one_hundred_ten_case=False, constructor_one_hundred_eleven_case=False, constructor_one_hundred_sixteen_case=False, constructor_one_hundred_seventeen_case=False, constructor_one_hundred_twenty_eight_case=False, constructor_one_hundred_twenty_nine_case=False, constructor_one_hundred_thirty_case=False, constructor_one_hundred_thirty_one_case=False, constructor_one_hundred_thirty_seven_case=False, constructor_one_hundred_forty_three_case=False, constructor_one_hundred_forty_four_case=False, constructor_one_hundred_forty_five_case=False, constructor_one_hundred_forty_six_case=False, constructor_one_hundred_forty_seven_case=False, constructor_one_hundred_forty_eight_case=False, constructor_one_hundred_fifty_case=False, constructor_one_hundred_fifty_four_case=False, constructor_one_hundred_fifty_six_case=False, constructor_one_hundred_sixty_four_case=False, constructor_one_hundred_sixty_eight_case=False, constructor_one_hundred_seventy_eight_case=False, constructor_one_hundred_eighty_five_case=False, constructor_one_hundred_eighty_seven_case=False, constructor_two_hundred_twenty_nine_case=False, constructor_two_hundred_thirty_three_case=False, constructor_two_hundred_sixty_seven_case=False, constructor_two_hundred_sixty_eight_case=False, constructor_two_hundred_eighty_four_case=False, constructor_three_hundred_five_case=False, constructor_three_hundred_twenty_one_case=False, constructor_three_hundred_twenty_six_case=False, constructor_three_hundred_thirty_six_case=False, constructor_three_hundred_forty_case=False, constructor_three_hundred_forty_five_case=False, constructor_three_hundred_fifty_four_case=False, constructor_three_hundred_eighty_eight_case=False, constructor_four_hundred_case=False, constructor_four_hundred_one_case=False, constructor_four_hundred_sixteen_case=False, constructor_four_hundred_fifty_four_case=False, constructor_four_hundred_fifty_five_case=False, constructor_four_hundred_fifty_six_case=False, constructor_four_hundred_fifty_seven_case=False, constructor_four_hundred_fifty_eight_case=False, constructor_four_hundred_fifty_nine_case=False, constructor_four_hundred_sixty_case=False, constructor_four_hundred_sixty_five_case=False, constructor_four_hundred_sixty_six_case=False, constructor_four_hundred_seventy_one_case=False, constructor_batch_case=False, dirty_memory=False, checkpoint_globals=(), checkpoint_stack_ranges=(), checkpoint_pointer_ranges=(), checkpoint_registers=(), checkpoint_eax_size=0):
    base, sections = pe_sections(image)
    uc = Uc(UC_ARCH_X86, UC_MODE_32)
    uc.mem_map(0, 0x2000000)
    pe = struct.unpack_from('<I', image, 60)[0]
    header_size = struct.unpack_from('<I', image, pe+24+60)[0]
    uc.mem_write(base, image[:header_size])
    for rva, size, offset in sections:
        uc.mem_write(base+rva, image[offset:offset+size])
    def read(addr):
        return struct.unpack('<I', uc.mem_read(addr, 4))[0]
    def write(addr, value):
        uc.mem_write(addr, struct.pack('<I', value))
    write(COOKIE, initial)
    write(COOKIE+4, 0xdeadbeef)
    # A real 32-bit FS descriptor, rather than redirecting individual opcodes.
    descriptor = struct.pack('<HHBBBB', 0xfff, 0, 1, 0x93, 0x40, 0)
    uc.mem_write(0x40008, struct.pack('<Q', 0x00cf9b000000ffff))
    uc.mem_write(0x40010, descriptor)
    uc.mem_write(0x40018, struct.pack('<Q', 0x00cf93000000ffff))
    uc.reg_write(UC_X86_REG_GDTR, (0, 0x40000, 0x1f, 0))
    uc.reg_write(UC_X86_REG_CS, 8)
    for reg in (UC_X86_REG_DS, UC_X86_REG_ES, UC_X86_REG_SS):
        uc.reg_write(reg, 0x18)
    uc.reg_write(UC_X86_REG_FS, 0x10)
    write(0x10000, previous)
    write(0x1359dbc, variant & 1)
    if variant == 1: write(base, 0)
    elif variant == 2: write(base+pe, 0)
    elif variant == 3: write(base+pe+24, 0x20b)
    elif variant == 4: write(base+pe+0x74, 14)
    elif variant == 5: write(base+pe+0xe8, 0x1000)
    for slot in (0x10a72ec, 0x10a72f0, 0x10a72f4): write(slot, slot)
    for addr in (0x1358c68, 0x1358c6c, 0x1358c70, 0x1358c74, 0x1358c78): write(addr, 0)
    extra_globals = (0x1358d7c, 0x1358048, 0x1358c7c, 0x1358d90, 0x1358d68,
                     0x1358d6c, 0x1358d70, 0x1358d74, 0x1358d8c)
    for addr in extra_globals: write(addr, 0)
    uc.mem_write(0x18000, b'Warframe.exe -language:ru -fullscreen:0\0')
    uc.mem_write(0x18100, 'A=B\0LANG=ru\0\0'.encode('utf-16le'))
    uc.reg_write(UC_X86_REG_ESP, 0x20000)
    start = ENTRY
    allocation_failures = 1 if runtime_variant == 20 else 0
    if allocator_variant is not None:
        start, count, size, allocation_failures, retry, handler, stop = [
            (0xf3038d, 0, 123, 0, 0, 0, 0),
            (0xf3038d, 1, 32, 1, 0, 0, 0),
            (0xf3038d, 0xffffffff, 2, 0, 0, 0, 0xf303a5),
            (0xf3038d, 1, 32, 1, 0, 1, 0xf303e3),
            (0xf22053, 2, 16, 1, 2000, 0, 0),
            (0xf22053, 2, 16, 2, 1, 0, 0),
        ][allocator_variant]
        write(0x1358c78, 0x60000)
        write(0x1358208, retry)
        write(0x1358d80, handler)
        uc.mem_write(0x80000, bytes([0xa5])*0x400)
        for n, value in enumerate((0, count, size, 0x18000)): write(0x20000 + n*4, value)
    if locale_case:
        start, stop, obj = 0xf25870, 0, 0x70000
        write(obj, 3)
        for n, offset in enumerate((0xb0, 0xb8, 0xb4, 0xc0)):
            ptr = 0x70800+n*4
            write(obj+offset, ptr); write(ptr, 42)
        for n in range(6):
            field = obj+0x50+n*16
            write(field-8, 0x1311454 if n == 0 else 0)
            write(field-4, 0 if n == 2 else 1)
            write(field, 0 if n == 1 else 0x70820+n*8)
            write(field+4, 0 if n == 3 else 0x70824+n*8)
        write(obj+0xd4, 0x70a00)
        write(0x20000, 0); write(0x20004, obj)
    thunks = {}
    for index, (slot, (name, argc)) in enumerate(IMPORTS.items()):
        if slot == 0x41d560:
            continue
        thunk = slot
        write(slot, thunk)
        thunks[thunk] = (slot, name, argc)
    calls = []
    visited = set()
    tls = {}
    locks = []
    tls_allocations = []
    heap_state = {'next': 0x80000, 'attempts': 0, 'game_allocations': {}}
    if constructor_twenty_two_seed:
        # Match the native fixture and force the two-byte-at-a-time name
        # comparison to continue past its first pair.
        write(0x1316920, 0x70000)
        write(0x70004, 0x70100)
        write(0x70038, 0)
        uc.mem_write(0x70100, b'SysX\0' if constructor_twenty_two_seed == 1 else b'Sys\0')
    if constructor_forty_five_case == 2:
        write(0x131c364, 1)
        write(0x131c360, 0x10ba030)
    if constructor_fifty_seven_case == 2:
        uc.mem_write(0x131b234, b'\x01')
        write(0x131b1f0, 0x80000); write(0x131b1f4, 0x80000); write(0x131b1f8, 0x80004)
    if constructor_sixty_case == 2:
        uc.mem_write(0x131b234, b'\x01')
        write(0x131b1f0, 0x80000); write(0x131b1f4, 0x80000); write(0x131b1f8, 0x80008)
    if constructor_batch_case or constructor_one_hundred_forty_five_case or constructor_one_hundred_forty_six_case or constructor_one_hundred_forty_seven_case or constructor_one_hundred_forty_eight_case or constructor_one_hundred_fifty_case or constructor_one_hundred_fifty_four_case or constructor_one_hundred_fifty_six_case or constructor_one_hundred_sixty_four_case or constructor_one_hundred_sixty_eight_case or constructor_one_hundred_seventy_eight_case or constructor_one_hundred_eighty_five_case or constructor_one_hundred_eighty_seven_case or constructor_two_hundred_twenty_nine_case or constructor_two_hundred_thirty_three_case or constructor_two_hundred_sixty_seven_case or constructor_two_hundred_sixty_eight_case or constructor_two_hundred_eighty_four_case or constructor_three_hundred_five_case or constructor_three_hundred_twenty_one_case or constructor_three_hundred_twenty_six_case or constructor_three_hundred_thirty_six_case or constructor_three_hundred_forty_case or constructor_three_hundred_forty_five_case or constructor_three_hundred_fifty_four_case or constructor_three_hundred_eighty_eight_case or constructor_four_hundred_case or constructor_four_hundred_one_case or constructor_four_hundred_sixteen_case or constructor_four_hundred_fifty_four_case or constructor_four_hundred_fifty_five_case or constructor_four_hundred_fifty_six_case or constructor_four_hundred_fifty_seven_case or constructor_four_hundred_fifty_eight_case or constructor_four_hundred_fifty_nine_case or constructor_four_hundred_sixty_case or constructor_four_hundred_sixty_five_case or constructor_four_hundred_sixty_six_case or constructor_four_hundred_seventy_one_case:
        write(0x1317f10, 1)
        write(0x1317f18, 42)
    dirty_before = bytes(uc.mem_read(0, 0x1400000)) if dirty_memory else None
    def hook(uc, pc, size, _):
        nonlocal dirty_before
        visited.add(pc)
        if dirty_memory and pc == 0x401140 and stop != 0x401140:
            dirty_before = bytes(uc.mem_read(0, 0x1400000))
        if pc == stop:
            uc.emu_stop()
        elif pc == 0x41d560:
            calls.append(pc)
        elif pc in thunks:
            slot, name, argc = thunks[pc]
            calls.append(slot)
            sp = uc.reg_read(UC_X86_REG_ESP)
            if name in ('GetSystemTimeAsFileTime', 'QueryPerformanceCounter'):
                ptr = read(sp+4)
                value = 0x1122334455667788 if name == 'GetSystemTimeAsFileTime' else 0x0102030405060708
                uc.mem_write(ptr, struct.pack('<Q', value))
                result = 1
            elif name == 'GetCurrentProcessId':
                result = 0x1234
            elif name == 'GetCurrentThreadId':
                result = 0x5678
            elif name == 'GetVersion':
                result = 0x00060001
            elif name == 'GetModuleFileNameW':
                module, output, capacity = [read(sp+4+n*4) for n in range(3)]
                if module != 0x400000 or capacity != 260:
                    raise RuntimeError(f'unexpected original GetModuleFileNameW arguments {[module, output, capacity]}')
                path = 'D:\\Warframe 2012\\Warframe.exe'.encode('utf-16le')
                uc.mem_write(output, path + b'\0\0')
                result = len(path) // 2
            elif name in ('GetFullPathNameW', 'GetLongPathNameW'):
                source = read(sp+4)
                if name == 'GetFullPathNameW':
                    capacity, output = read(sp+8), read(sp+12)
                else:
                    output, capacity = read(sp+8), read(sp+12)
                if capacity != 260 or (name == 'GetFullPathNameW' and read(sp+16) != 0):
                    raise RuntimeError(f'unexpected original {name} arguments')
                data = bytearray()
                for offset in range(0, capacity*2, 2):
                    unit = bytes(uc.mem_read(source+offset, 2))
                    if unit == b'\0\0': break
                    data.extend(unit)
                uc.mem_write(output, bytes(data) + b'\0\0')
                result = len(data) // 2
            elif name == 'QueryActCtxW':
                arguments = [read(sp+4+n*4) for n in range(7)]
                if (arguments[:4] != [0x80000010, 0x128b000, 0, 1]
                        or arguments[5:] != [8, 0]):
                    raise RuntimeError(f'unexpected original QueryActCtxW arguments {arguments}')
                write(arguments[4], 0x70003)
                write(arguments[4]+4, 0)
                result = 1
            elif name == 'ActivateActCtx':
                handle, cookie = read(sp+4), read(sp+8)
                if handle != 0x70003:
                    raise RuntimeError(f'unexpected original activation-context handle {handle:#x}')
                write(cookie, 0x70004)
                result = 1
            elif name == 'FindActCtxSectionStringW':
                arguments = [read(sp+4+n*4) for n in range(5)]
                if arguments[:4] != [0, 0, 2, 0x10abcc4]:
                    raise RuntimeError(f'unexpected original FindActCtxSectionStringW arguments {arguments}')
                result = 0
            elif name == 'DeactivateActCtx':
                flags, cookie = read(sp+4), read(sp+8)
                if flags != 0 or cookie != 0x70004:
                    raise RuntimeError(f'unexpected original DeactivateActCtx arguments [{flags:#x}, {cookie:#x}]')
                result = 1
            elif name == 'GetSystemInfo':
                ptr = read(sp+4)
                uc.mem_write(ptr, bytes(36))
                write(ptr+20, 4)
                result = 0
            elif name == 'CreateIoCompletionPort':
                arguments = [read(sp+4+n*4) for n in range(4)]
                if arguments != [0xffffffff, 0, 0, 4]:
                    raise RuntimeError(f'unexpected original CreateIoCompletionPort arguments {arguments}')
                result = 0x70001
            elif name == 'CreateSemaphoreW':
                arguments = [read(sp+4+n*4) for n in range(4)]
                if arguments != [0, 1, 1, 0x11d4180]:
                    raise RuntimeError(f'unexpected original CreateSemaphoreW arguments {arguments}')
                result = 0x70002
            elif name == 'CreateMutexW':
                arguments = [read(sp+4+n*4) for n in range(3)]
                if arguments[0] != 0 or arguments[1] != 1 or arguments[2] == 0:
                    raise RuntimeError(f'unexpected original CreateMutexW arguments {arguments}')
                mutex_name = bytes(uc.mem_read(arguments[2], 0x20a)).decode('utf-16le').split('\0')[0]
                if mutex_name != 'D:_Warframe 2012_':
                    raise RuntimeError(f'unexpected original mutex name {mutex_name!r}')
                result = 0x70005
            elif name == 'GetLastError':
                result = 0
            elif name == 'CloseHandle':
                result = 1
            elif name == 'name_thread':
                thread_name = bytes(uc.mem_read(read(sp+4), 64)).split(b'\0')[0]
                if thread_name != b'ServerFramework':
                    raise RuntimeError(f'unexpected original thread name {thread_name!r}')
                result = 0
            elif name == 'OleInitialize':
                if read(sp+4) != 0:
                    raise RuntimeError('unexpected original OleInitialize argument')
                result = 0
            elif name == 'GetTickCount':
                result = entropy ^ 0x11223344 ^ 0x55667788 ^ 0x1234 ^ 0x5678 ^ 0x01020304 ^ 0x05060708
            elif name == 'GetStartupInfoW':
                uc.mem_write(read(sp+4), struct.pack('<I', 68) + bytes(64))
                if runtime_variant in (28,33):
                    uc.mem_write(read(sp+4)+50, struct.pack('<H', 1))
                if runtime_variant == 33: write(read(sp+4)+52, 0x18000)
                result = 0
            elif name == 'HeapSetInformation':
                if [read(sp+4+n*4) for n in range(4)] != [0, 1, 0, 0]:
                    raise RuntimeError('unexpected original heap arguments')
                result = 1
            elif name == 'HeapCreate':
                if [read(sp+4+n*4) for n in range(3)] != [0, 0x1000, 0]:
                    raise RuntimeError('unexpected original HeapCreate arguments')
                result = 0 if runtime_variant == 0 else 0x60000
            elif name == 'GetModuleHandleW':
                if bytes(uc.mem_read(read(sp+4), 26)).decode('utf-16le').casefold() != 'kernel32.dll\0':
                    raise RuntimeError('unexpected module name')
                result = 0 if runtime_variant == 1 else 0x70000000
            elif name == 'LoadLibraryW':
                if bytes(uc.mem_read(read(sp+4), 26)).decode('utf-16le').casefold() != 'comctl32.dll\0':
                    raise RuntimeError('unexpected library name')
                result = 0x70010000
            elif name == 'GetProcAddress':
                module = read(sp+4)
                ptr = read(sp+8)
                name_bytes = bytes(uc.mem_read(ptr, 32)).split(b'\0')[0]
                index = [b'FlsAlloc', b'FlsGetValue', b'FlsSetValue', b'FlsFree', b'GetFinalPathNameByHandleW', b'QueryActCtxW', b'ActivateActCtx', b'FindActCtxSectionStringW', b'DeactivateActCtx', b'InitCommonControlsEx'].index(name_bytes)
                expected_module = 0x90000 if index == 4 else 0x70010000 if index == 9 else 0x70000000
                if module != expected_module:
                    raise RuntimeError('unexpected module handle')
                mask = ((0 if runtime_variant in (9,16,18,22,27) else 15) if runtime_variant >= 8 else
                        15 if runtime_variant < 3 else 0 if runtime_variant == 3 else 15 ^ (1 << (runtime_variant-4)))
                result = 0x50000 + index*16 if index >= 4 or mask & (1 << index) else 0
            elif name == 'InitCommonControlsEx':
                controls = read(sp+4)
                arguments = [read(controls), read(controls+4)]
                if arguments != [8, 0x6ff]:
                    raise RuntimeError(f'unexpected original InitCommonControlsEx arguments {arguments}')
                result = 1
            elif name == 'TlsAlloc':
                result = (0xffffffff if runtime_variant == 10 else 7) if not tls_allocations else (0xffffffff if runtime_variant == 18 else 8)
                tls_allocations.append(result)
            elif name == 'TlsSetValue':
                if read(sp+4) not in (7,8): raise RuntimeError('unexpected original TLS index')
                result = 0 if runtime_variant == 11 else 1
                if result: tls[read(sp+4)] = read(sp+8)
            elif name in ('EncodePointer', 'DecodePointer'): result = read(sp+4) ^ STARTUP_FIXTURE_POINTER_XOR
            elif name == 'security_cookie_check':
                if uc.reg_read(UC_X86_REG_ECX) != read(COOKIE): raise RuntimeError('original security cookie mismatch')
                result = uc.reg_read(UC_X86_REG_ECX)
            elif name == 'concat_small_string':
                destination_obj, source_obj, suffix = read(sp+4), read(sp+8), read(sp+12)
                source_ptr, source_len = read(source_obj), read(source_obj+4)
                suffix_bytes = bytes(uc.mem_read(suffix, 256)).split(b'\0')[0]
                data = bytes(uc.mem_read(source_ptr, source_len)) + suffix_bytes
                destination = destination_obj+12
                if len(data) > 15:
                    destination = heap_state['next']; heap_state['next'] = (destination+len(data)+1+15)&~15
                write(destination_obj, destination); write(destination_obj+4, len(data)); write(destination_obj+8, len(data) if len(data)>15 else 15)
                uc.mem_write(destination, data+b'\0'); result = destination_obj
            elif name == 'concat_two_strings':
                destination_obj, left_obj, right_obj = read(sp+4), read(sp+8), read(sp+12)
                left_ptr, left_len = read(left_obj), read(left_obj+4)
                right_ptr, right_len = read(right_obj), read(right_obj+4)
                data = bytes(uc.mem_read(left_ptr, left_len)) + bytes(uc.mem_read(right_ptr, right_len))
                destination = destination_obj+12
                if len(data) > 15:
                    destination = heap_state['next']; heap_state['next'] = (destination+len(data)+1+15)&~15
                write(destination_obj, destination); write(destination_obj+4, len(data)); write(destination_obj+8, len(data) if len(data)>15 else 15)
                uc.mem_write(destination, data+b'\0'); result = destination_obj
            elif name == 'copy_small_string':
                obj, source = uc.reg_read(UC_X86_REG_ECX), read(sp+4)
                source_ptr, length = read(source), read(source+4)
                destination = obj+12
                if length > 15:
                    destination = heap_state['next']; heap_state['next'] = (destination+length+1+15)&~15
                write(obj, destination); write(obj+4, length); write(obj+8, length if length > 15 else 15)
                uc.mem_write(destination, bytes(uc.mem_read(source_ptr, length+1)))
                result = obj
            elif name == 'game_free':
                if read(sp+4) not in (0, 0x128cad0, 0x128cd2c): raise RuntimeError('unexpected original game-free descriptor')
                result = 0
            elif name == 'inline_small_string':
                obj, source = uc.reg_read(UC_X86_REG_ECX), read(sp+4)
                data = bytes(uc.mem_read(source, 256))
                length = data.index(0)
                destination = obj+12
                if length > 15:
                    destination = heap_state['next']
                    heap_state['next'] = (destination+length+1+15)&~15
                write(obj, destination); write(obj+4, length); write(obj+8, length if length > 15 else 15)
                uc.mem_write(destination, data[:length+1])
                result = obj
            elif name == 'reserve_small_string':
                obj, requested = uc.reg_read(UC_X86_REG_ECX), read(sp+4)
                current, length, capacity = read(obj), read(obj+4), read(obj+8)
                if requested > capacity:
                    destination = heap_state['next']
                    uc.mem_write(destination, bytes(uc.mem_read(current, length+1)))
                    write(obj, destination); write(obj+8, requested)
                    heap_state['next'] = (destination+requested+1+15)&~15
                    heap_state['game_allocations'][destination] = requested + 1
                result = obj
            elif name in ('memmove', 'memcpy'):
                destination, source, count = read(sp+4), read(sp+8), read(sp+12)
                uc.mem_write(destination, bytes(uc.mem_read(source, count)))
                result = destination
            elif name == 'memset':
                destination, value, count = read(sp+4), read(sp+8) & 0xff, read(sp+12)
                uc.mem_write(destination, bytes([value]) * count)
                result = destination
            elif name == 'FlsAlloc':
                if read(sp+4) != 0xf22d03: raise RuntimeError('unexpected FLS cleanup callback')
                result = 0xffffffff if runtime_variant == 17 else 9
            elif name == 'FlsSetValue':
                if read(sp+4) != 9: raise RuntimeError('unexpected FLS slot')
                result = 0 if runtime_variant == 23 else 1
                if result: tls[9] = read(sp+8)
            elif name == 'assertion_predicate':
                if read(sp+4) != 0x12940b4: raise RuntimeError('unexpected original registry assertion descriptor')
                result = 0
            elif name == 'InterlockedIncrement':
                ptr = read(sp+4)
                result = (read(ptr)+1)&0xffffffff
                write(ptr, result)
            elif name in ('EnterCriticalSection', 'LeaveCriticalSection'):
                ptr = read(sp+4)
                if ptr not in locks: raise RuntimeError('original lock is uninitialized')
                delta = 1 if name == 'EnterCriticalSection' else -1
                if delta < 0 and read(ptr+8) == 0: raise RuntimeError('unbalanced original lock')
                write(ptr+4, (read(ptr+4)+delta)&0xffffffff)
                write(ptr+8, (read(ptr+8)+delta)&0xffffffff)
                write(ptr+12, 0x5678 if read(ptr+8) else 0)
                result = 0
            elif name == 'HeapAlloc':
                flags = read(sp+8)
                if read(sp+4) != 0x60000 or flags not in (0, 8): raise RuntimeError('unexpected original HeapAlloc arguments')
                heap_state['attempts'] += 1
                result = 0
                if heap_state['attempts'] > allocation_failures and not (runtime_variant == 25 and heap_state['attempts'] == 2):
                    result = heap_state['next']
                    size = read(sp+12)
                    if result + size > 0x100000: raise RuntimeError('original heap arena exhausted')
                    if flags & 8: uc.mem_write(result, bytes(size))
                    heap_state['next'] = (result+size+15)&~15
            elif name == 'Sleep': result = 0
            elif name == 'GetStdHandle':
                selector = read(sp+4)
                index = [0xfffffff6, 0xfffffff5, 0xfffffff4].index(selector)
                result = 0 if runtime_variant == 29 else 0xffffffff if runtime_variant == 30 else 0x90000+index*4
            elif name == 'GetFileType':
                index = [0x90000,0x90004,0x90008].index(read(sp+4))
                result = 0 if runtime_variant == 31 else [2,3,1][index]
            elif name == 'SetHandleCount':
                if read(sp+4) != 32: raise RuntimeError('unexpected handle count')
                result = 32
            elif name == 'GetCommandLineA': result = 0x18000
            elif name == 'GetEnvironmentStringsW': result = 0 if environment_variant == 1 else 0x18100
            elif name == 'WideCharToMultiByte':
                args = [read(sp+4+n*4) for n in range(8)]
                if args[:4] != [0,0,0x18100,13] or args[6:] != [0,0]:
                    raise RuntimeError(f'unexpected original WideCharToMultiByte arguments {args}')
                converted = b'A=B\0LANG=ru\0\0'
                result = 0 if environment_variant == 2 else len(converted)
                if result and args[4]: uc.mem_write(args[4], converted)
            elif name == 'FreeEnvironmentStringsW':
                if read(sp+4) != 0x18100: raise RuntimeError('unexpected original environment token')
                result = 1
            elif name == 'GetModuleFileNameA':
                if [read(sp+4+n*4) for n in range(3)] != [0,0x1358b60,0x104]:
                    raise RuntimeError('unexpected original GetModuleFileNameA arguments')
                uc.mem_write(0x1358b60, b'Warframe.exe\0')
                result = 12
            elif name == 'initialize_ctype':
                write(0x1359dac, 1)
                result = 0
            elif name == 'isleadbyte': result = 0
            elif name == 'strlen':
                ptr = read(sp+4)
                result = bytes(uc.mem_read(ptr, 0x1000)).index(0)
            elif name == 'strchr':
                ptr, needle = read(sp+4), read(sp+8) & 0xff
                data = bytes(uc.mem_read(ptr, 0x1000))
                end = data.index(0)
                offset = data[:end+1].find(bytes((needle,)))
                result = ptr + offset if offset >= 0 else 0
            elif name == 'toupper':
                value = read(sp+4) & 0xff
                result = ord(chr(value).upper()) if value < 0x80 else value
            elif name == 'tolower':
                value = read(sp+4) & 0xff
                result = ord(chr(value).lower()) if value < 0x80 else value
            elif name == 'copy_s':
                destination, size, source = [read(sp+4+n*4) for n in range(3)]
                source_bytes = bytes(uc.mem_read(source, size))
                length = source_bytes.index(0) + 1
                uc.mem_write(destination, source_bytes[:length])
                result = 0
            elif name == 'free': result = 0
            elif name == 'is_nonwritable_image_pointer':
                if read(sp+4) != 0x1210d58: raise RuntimeError('unexpected image-pointer slot')
                result = 1
            elif name == 'raw_dll_main':
                if read(sp+4) != 1: raise RuntimeError('unexpected raw DLL reason')
                result = 0
            elif name == 'IsProcessorFeaturePresent':
                if read(sp+4) != 10: raise RuntimeError('unexpected processor feature')
                result = 1
            elif name == 'SetUnhandledExceptionFilter':
                if read(sp+4) not in (0xf222e1, 0x420870):
                    raise RuntimeError('unexpected exception filter')
                result = 0
            elif name == 'timeGetDevCaps':
                caps, size = read(sp+4), read(sp+8)
                if size != 8: raise RuntimeError('unexpected timeGetDevCaps size')
                uc.mem_write(caps, struct.pack('<II', 1, 1))
                result = 0
            elif name == 'timeBeginPeriod':
                if read(sp+4) != 1: raise RuntimeError('unexpected timer period')
                result = 0
            elif name == 'allocation_size':
                if not read(sp+4): raise RuntimeError('unexpected null allocation')
                result = 128
            elif name == 'reallocate':
                old, size = read(sp+4), read(sp+8)
                if size != 256: raise RuntimeError(f'unexpected original atexit growth size {size}')
                result = heap_state['next']
                uc.mem_write(result, bytes(uc.mem_read(old, 128)) + bytes(size-128))
                heap_state['next'] = (result+size+15)&~15
            elif name == 'game_allocate':
                descriptor, size, count = read(sp+4), read(sp+8), read(sp+12)
                if descriptor not in (0x128cad0, 0x128cd2c, 0x128f238, 0x129a4c8, 0x129ea6c, 0x12a18a8, 0x1313c98, 0x12a79f0, 0x12cacec, 0x12cdb7c, 0x12cde28, 0x12d0b1c, 0x12e1930, 0x12ea368, 0x130f57c, 0x12f2278) or count != 1 or not size or (descriptor == 0x128cad0 and size != 28) or (descriptor == 0x129a4c8 and size != 8) or (descriptor == 0x129ea6c and size not in (4, 8, 12, 16, 24, 36, 52, 76, 112)) or (descriptor == 0x12a18a8 and size != 0x30) or (descriptor == 0x1313c98 and size != 0x38) or (descriptor == 0x12a79f0 and size != 0x30) or (descriptor == 0x12cacec and size not in (8, 44)) or (descriptor == 0x12cdb7c and size != 8) or (descriptor == 0x12cde28 and size not in (8, 20, 24, 36)) or (descriptor == 0x12d0b1c and size != 32) or (descriptor == 0x12e1930 and size != 8) or (descriptor == 0x12ea368 and size != 8) or (descriptor == 0x130f57c and size != 8) or (descriptor == 0x12f2278 and size not in (0x2c, 0x30, 0x48, 0x130)):
                    raise RuntimeError(f'unexpected original game allocation {[descriptor, size, count]}')
                result = 0 if descriptor == 0x129a4c8 and (constructor_one_hundred_thirty_one_case == 2 or constructor_one_hundred_thirty_seven_case == 2 or constructor_one_hundred_forty_three_case == 2 or constructor_one_hundred_forty_four_case == 2 or constructor_one_hundred_fifty_case == 2) else heap_state['next']
                total = size * count
                if result:
                    uc.mem_write(result, bytes(total))
                    heap_state['next'] = (result+total+15)&~15
                    heap_state['game_allocations'][result] = total
            elif name == 'game_reallocate':
                descriptor, old, size, count = [read(sp+4+n*4) for n in range(4)]
                if descriptor != 0x128cad0 or count != 1 or not size or old not in heap_state['game_allocations']:
                    raise RuntimeError(f'unexpected original game reallocation {[descriptor, old, size, count]}')
                old_size = heap_state['game_allocations'].pop(old)
                result = heap_state['next']
                copied = min(old_size, size)
                uc.mem_write(result, bytes(uc.mem_read(old, copied)) + bytes(size-copied))
                heap_state['next'] = (result+size+15)&~15
                heap_state['game_allocations'][result] = size
            elif name == 'load_library_w':
                ptr = read(sp+4)
                units = []
                for offset in range(0, 520, 2):
                    unit = struct.unpack('<H', bytes(uc.mem_read(ptr+offset, 2)))[0]
                    if not unit: break
                    units.append(unit)
                library_name = b''.join(struct.pack('<H', unit) for unit in units).decode('utf-16le')
                if library_name.casefold() not in ('kernel32.dll', 'riched20.dll'):
                    raise RuntimeError(f'unexpected original library name {library_name!r}')
                result = 0x90000
            elif name == 'copy_bounded':
                destination, capacity, source = [read(sp+4+n*4) for n in range(3)]
                if not capacity:
                    result = 0
                else:
                    data = bytes(uc.mem_read(source, capacity)).split(b'\0', 1)[0][:capacity-1]
                    uc.mem_write(destination, data+b'\0')
                    result = len(data)
            elif name == 'lower_bound_empty':
                output, begin, end = [read(sp+4+n*4) for n in range(3)]
                key = read(read(sp+16))
                low, high = 0, (end-begin)//4
                def object_key(obj):
                    first = bytes(uc.mem_read(read(obj+4), 256)).split(b'\0',1)[0]
                    second = bytes(uc.mem_read(read(obj+8), 256)).split(b'\0',1)[0]
                    return first, second
                wanted = object_key(key)
                while low < high:
                    mid = low + (high-low)//2
                    if object_key(read(begin+mid*4)) < wanted: low = mid+1
                    else: high = mid
                write(output, begin+low*4)
                result = output
            elif name == 'vector_insert_ptr':
                vector = uc.reg_read(UC_X86_REG_ECX)
                position, count, source = [read(sp+4+n*4) for n in range(3)]
                begin, end, capacity = read(vector), read(vector+4), read(vector+8)
                if vector != read(0x131c580) or position < begin or position > end or (position-begin)%4 or count != 1 or end+4 > capacity or not begin:
                    raise RuntimeError(f'unexpected original registry-vector insertion {[vector, position, count, source]}')
                tail = bytes(uc.mem_read(position, end-position))
                uc.mem_write(position+4, tail)
                write(position, read(source)); write(vector+4, end+4)
                result = 0
            elif name == 'manager_register':
                manager = uc.reg_read(UC_X86_REG_ECX)
                obj, name_ptr = read(sp+4), read(sp+8)
                if manager != read(0x131ad88) or obj not in (0x131ad98, 0x131ae20, 0x131aec0, 0x131af48) or name_ptr not in (0x10b0a38, 0x10b07d4):
                    raise RuntimeError(f'unexpected original manager registration {[manager, obj, name_ptr]}')
                item, cursor = read(manager), read(manager+4)
                existing = 0
                while item < cursor:
                    node = read(item)
                    if read(node+0x14) == name_ptr:
                        existing = node
                        break
                    item += 4
                if existing:
                    write(obj+0x10, existing)
                else:
                    node = heap_state['next']
                    uc.mem_write(node, bytes(0x20))
                    write(node+0x14, name_ptr); write(node+0x1c, 0xffffffff)
                    cursor = read(manager+4)
                    if not cursor or cursor+4 > read(manager+8):
                        raise RuntimeError('original manager vector was not initialized')
                    write(cursor, node); write(manager+4, cursor+4); write(obj+0x10, node)
                    heap_state['next'] = (node+0x20+15)&~15
                result = 0
            elif name == 'vector_insert_u32':
                vector = uc.reg_read(UC_X86_REG_ECX)
                position, count, source = read(sp+4), read(sp+8), read(sp+12)
                begin, end, capacity = read(vector), read(vector+4), read(vector+8)
                if vector != 0x131b1f0 or position != end or count != 1 or end != capacity:
                    raise RuntimeError(f'unexpected original singleton vector insertion {[vector, position, count, source]}')
                existing = 0 if not begin else (end-begin)//4
                result = heap_state['next']
                if existing: uc.mem_write(result, bytes(uc.mem_read(begin, existing*4)))
                length = existing + 1
                capacity = length * 2 if existing >= 2 else length
                write(result+existing*4, read(source)); write(vector, result); write(vector+4, result+length*4); write(vector+8, result+capacity*4)
                heap_state['next'] = (result+capacity*4+15)&~15
            elif name == 'vector_insert_u8':
                vector = uc.reg_read(UC_X86_REG_ECX)
                position, count, source = read(sp+4), read(sp+8), read(sp+12)
                begin, end, capacity = read(vector), read(vector+4), read(vector+8)
                if vector not in (0x131c2ac, 0x131c2c4) or position != begin or count != 1 or begin != end or end != capacity:
                    raise RuntimeError(f'unexpected original byte-vector insertion {[vector, position, count, source]}')
                result = heap_state['next']
                uc.mem_write(result, bytes(uc.mem_read(source, 1)))
                write(vector, result); write(vector+4, result+1); write(vector+8, result+1)
                heap_state['next'] = (result+1+15)&~15
            elif name == 'strrchr':
                ptr, needle = read(sp+4), read(sp+8) & 0xff
                value = bytes(uc.mem_read(ptr, 0x1000)).split(b'\0')[0]
                offset = value.rfind(bytes([needle]))
                result = ptr + offset if offset >= 0 else 0
            elif name == 'string_pool_init': result = 0x131a960
            elif name == 'intern_string': result = read(sp+4)
            elif name == 'InitializeCriticalSectionAndSpinCount':
                ptr = read(sp+4)
                if read(sp+8) != 4000: raise RuntimeError('unexpected original lock spin count')
                locks.append(ptr)
                fail = 1 if runtime_variant == 13 else 7 if runtime_variant == 14 else 15 if runtime_variant == 32 else -1
                result = int(len(locks) != fail)
                if result: uc.mem_write(ptr, struct.pack('<6I', 0, 0xffffffff, 0, 0, 0, 4000))
            else:
                raise RuntimeError(f'unimplemented original fixture {name}')
            uc.reg_write(UC_X86_REG_EAX, result)
            uc.reg_write(UC_X86_REG_EIP, read(sp))
            uc.reg_write(UC_X86_REG_ESP, sp+4+(0 if slot in CDECL_IMPORTS else argc*4))
    uc.hook_add(UC_HOOK_CODE, hook)
    uc.emu_start(start, 0x1ffffff, count=ORIGINAL_X86_INSTRUCTION_BUDGET)
    if uc.reg_read(UC_X86_REG_EIP) != stop:
        raise RuntimeError(f'original x86 failed to reach checkpoint within budget: eip={uc.reg_read(UC_X86_REG_EIP):#x} stop={stop:#x}')
    if stop == CHECKPOINT:
        return (read(COOKIE), read(COOKIE+4), uc.reg_read(UC_X86_REG_ESP), calls), visited
    if allocator_variant is not None:
        return (uc.reg_read(UC_X86_REG_EAX), uc.reg_read(UC_X86_REG_ESP), read(0x18000),
                heap_state['next'], heap_state['attempts'], bytes(uc.mem_read(0x80000, 0x400)).hex(), calls), visited
    if locale_case:
        return (uc.reg_read(UC_X86_REG_EAX), uc.reg_read(UC_X86_REG_ESP), bytes(uc.mem_read(0x70000, 0x1000)).hex(), calls), visited
    if environment_variant is not None:
        environment = read(0x1358030)
        data = bytes(uc.mem_read(environment, 13)).hex() if environment else ''
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), read(0x1359db8), environment,
                 heap_state['next'], data, calls), visited)
    if argv_case:
        argc, argv = read(0x135806c), read(0x1358070)
        pointers = [read(argv+index*4) for index in range(argc+1)]
        data = bytes(uc.mem_read(argv, heap_state['next']-argv)).hex()
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), argc, argv, heap_state['next'],
                 pointers, data, calls), visited)
    if constructor_batch_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        live_stack = uc.reg_read(UC_X86_REG_ESP)
        dirty = dirty_page_hashes(dirty_before, bytes(uc.mem_read(0, 0x1400000)), live_stack) if dirty_memory else '-'
        result = (uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x1327000, 0x1000)).hex(),
                 bytes(uc.mem_read(0x80000, heap_state['next']-0x80000)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), dirty, calls)
        if checkpoint_globals:
            result += ([read(address) for address in checkpoint_globals],)
        if checkpoint_eax_size:
            result += (bytes(uc.mem_read(uc.reg_read(UC_X86_REG_EAX), checkpoint_eax_size)).hex(),)
        if checkpoint_stack_ranges:
            result += ([bytes(uc.mem_read(live_stack + offset, size)).hex()
                        for offset, size in checkpoint_stack_ranges],)
        if checkpoint_pointer_ranges:
            result += ([(pointer := read(live_stack + offset),
                         bytes(uc.mem_read(pointer, size)).hex())
                        for offset, size in checkpoint_pointer_ranges],)
        if checkpoint_registers:
            register_ids = {'ecx': UC_X86_REG_ECX, 'esi': UC_X86_REG_ESI}
            result += ([uc.reg_read(register_ids[name])
                        for name in checkpoint_registers],)
        return result, visited
    if constructor_four_hundred_sixty_five_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x1327000, 0x1000)).hex(),
                 bytes(uc.mem_read(0x80000, heap_state['next']-0x80000)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_four_hundred_sixty_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x1327000, 0x1000)).hex(),
                 bytes(uc.mem_read(0x80000, heap_state['next']-0x80000)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_four_hundred_fifty_nine_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x1327000, 0x1000)).hex(),
                 bytes(uc.mem_read(0x80000, heap_state['next']-0x80000)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_four_hundred_fifty_eight_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x1327000, 0x1000)).hex(),
                 bytes(uc.mem_read(0x80000, heap_state['next']-0x80000)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_four_hundred_fifty_seven_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x1327000, 0x1000)).hex(),
                 bytes(uc.mem_read(0x80000, heap_state['next']-0x80000)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_four_hundred_fifty_six_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x1327000, 0x1000)).hex(),
                 bytes(uc.mem_read(0x80000, heap_state['next']-0x80000)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_four_hundred_fifty_five_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x1328000, 0x1000)).hex(),
                 bytes(uc.mem_read(0x80000, heap_state['next']-0x80000)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_four_hundred_fifty_four_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x1326080, 0x1f80)).hex(),
                 bytes(uc.mem_read(0x80000, heap_state['next']-0x80000)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_four_hundred_sixteen_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        state = bytes(uc.mem_read(0x128d970, 0x90)) + bytes(uc.mem_read(0x1327000, 0x1000))
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], state.hex(),
                 bytes(uc.mem_read(0x80000, heap_state['next']-0x80000)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_four_hundred_one_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x12a7794, 0x10)).hex(),
                 bytes(uc.mem_read(0x80000, heap_state['next']-0x80000)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_four_hundred_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x1326000, 0x1000)).hex(),
                 bytes(uc.mem_read(0x80000, heap_state['next']-0x80000)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_three_hundred_eighty_eight_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x1324ac0, 0x1540)).hex(),
                 bytes(uc.mem_read(0x80000, heap_state['next']-0x80000)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_three_hundred_fifty_four_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x13242b0, 0x750)).hex(),
                 bytes(uc.mem_read(0x80000, heap_state['next']-0x80000)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_three_hundred_forty_five_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x13240c0, 0x1e0)).hex(),
                 bytes(uc.mem_read(0x80000, heap_state['next']-0x80000)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_three_hundred_forty_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x1324028, 0x98)).hex(),
                 bytes(uc.mem_read(0x80000, heap_state['next']-0x80000)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_three_hundred_thirty_six_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x1323720, 0x690)).hex(),
                 bytes(uc.mem_read(0x80000, heap_state['next']-0x80000)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_three_hundred_twenty_six_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 bytes(uc.mem_read(0x129ff7c, 0xa4)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_three_hundred_twenty_one_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x1322e5c, 0x8c0)).hex(),
                 bytes(uc.mem_read(0x80000, heap_state['next']-0x80000)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_three_hundred_five_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x13223d8, 0xa80)).hex(),
                 bytes(uc.mem_read(0x80000, heap_state['next']-0x80000)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_two_hundred_eighty_four_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        registry_object = read(0x131c580)
        registry = [read(registry_object+n*4) for n in range(3)]
        registry_data = bytes(uc.mem_read(registry[0], registry[1]-registry[0])).hex()
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], registry_object, registry, registry_data, bytes(uc.mem_read(0x13220c8, 0x30c)).hex(),
                 bytes(uc.mem_read(0x80000, heap_state['next']-0x80000)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_two_hundred_sixty_eight_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        registry = [read(0x131c580+n*4) for n in range(3)]
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], registry, bytes(uc.mem_read(0x13220c8, 0x2c)).hex(),
                 bytes(uc.mem_read(0x80000, heap_state['next']-0x80000)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_two_hundred_sixty_seven_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 bytes(uc.mem_read(0x131f0a0, 0x3018)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_two_hundred_thirty_three_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 bytes(uc.mem_read(0x131ed24, 0x378)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_two_hundred_twenty_nine_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 bytes(uc.mem_read(0x131ed24, 0x1d0)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_one_hundred_eighty_seven_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 bytes(uc.mem_read(0x131ed28, 0x128)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_one_hundred_eighty_five_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x131e978, 0x3b0)).hex(),
                 bytes(uc.mem_read(0x80000, heap_state['next']-0x80000)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_one_hundred_seventy_eight_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 bytes(uc.mem_read(0x131e400, 0x578)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_one_hundred_sixty_eight_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x131def8, 0x1e0)).hex(),
                 bytes(uc.mem_read(0x80000, heap_state['next']-0x80000)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_one_hundred_sixty_four_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 bytes(uc.mem_read(0x131d9e8, 0x4f0)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_one_hundred_fifty_six_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x131d99c, 0x48)).hex(),
                 bytes(uc.mem_read(0x80000, heap_state['next']-0x80000)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_one_hundred_fifty_four_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 bytes(uc.mem_read(0x131d738, 0x260)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_one_hundred_fifty_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x131d5f0, 0x144)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_one_hundred_forty_eight_case:
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 read(0x131d6e0), calls), visited)
    if constructor_one_hundred_forty_seven_case:
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x131d5f0, 0x28)).hex(),
                 bytes(uc.mem_read(0x80000, heap_state['next']-0x80000)).hex(), calls), visited)
    if constructor_one_hundred_forty_six_case:
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x131d5f0, 0x24)).hex(),
                 bytes(uc.mem_read(0x80000, heap_state['next']-0x80000)).hex(), calls), visited)
    if constructor_one_hundred_forty_five_case:
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 bytes(uc.mem_read(0x131d5f0, 9)).hex(), calls), visited)
    if constructor_one_hundred_forty_four_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x131d17c, 0x474)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_one_hundred_forty_three_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x131d17c, 0x44c)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_one_hundred_thirty_seven_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x131d048, 0x1e8)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_one_hundred_thirty_one_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        callback_ptr = read(0x131d044)
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x131d020, 0x28)).hex(),
                 bytes(uc.mem_read(callback_ptr, 8)).hex(), bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_one_hundred_thirty_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        string_ptr, string_len = read(0x131d004), read(0x131d008)
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x131cffc, 0x18)).hex(),
                 bytes(uc.mem_read(string_ptr, string_len+1)).hex(), bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_one_hundred_twenty_nine_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        string_ptr, string_len = read(0x131cfe0), read(0x131cfe4)
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x131cfd8, 0x18)).hex(),
                 bytes(uc.mem_read(string_ptr, string_len+1)).hex(), bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_one_hundred_twenty_eight_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 bytes(uc.mem_read(0x131cad0, 0x508)).hex(), bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_one_hundred_seventeen_case:
        tail_start = max(heap_state['next']-128, 0x80000)
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], tail_start, bytes(uc.mem_read(0x131ca94, 0x3c)).hex(),
                 bytes(uc.mem_read(tail_start, heap_state['next']-tail_start)).hex(), calls), visited)
    if constructor_one_hundred_sixteen_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 bytes(uc.mem_read(0x131c7c8, 0x2cc)).hex(), bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_one_hundred_eleven_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        string_ptr, string_len = read(0x131c564), read(0x131c568)
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x131c55c, 0x18)).hex(),
                 bytes(uc.mem_read(string_ptr, string_len+1)).hex(), bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_one_hundred_ten_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        object_ptr = read(0x131c524)
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x131c4d4, 0x8c)).hex(),
                 bytes(uc.mem_read(0x1293e24, 0x10)).hex(), bytes(uc.mem_read(object_ptr, 24)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_one_hundred_two_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        string_ptr, string_len = read(0x131c4a8), read(0x131c4ac)
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], bytes(uc.mem_read(0x131c2e4, 0x1f0)).hex(),
                 bytes(uc.mem_read(string_ptr, string_len+1)).hex(), bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_ninety_two_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        first, second = read(0x131c2ac), read(0x131c2c4)
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], read(0x128d970), bytes(uc.mem_read(0x131c198, 0x14c)).hex(),
                 bytes(uc.mem_read(first, 1) + uc.mem_read(second, 1)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_ninety_one_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 bytes(uc.mem_read(0x131be38, 0x360)).hex(), bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_eighty_seven_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        string_ptr = read(0x131ba9c)
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 heap_state['next'], read(0x128d970), bytes(uc.mem_read(0x131b878, 0x5c0)).hex(),
                 bytes(uc.mem_read(string_ptr, 24)).hex(), bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_seventy_four_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 read(0x128d96c), read(0x128d970), bytes(uc.mem_read(0x131b808, 0x70)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_seventy_three_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 bytes(uc.mem_read(0x131b358, 0x4b0)).hex(), bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_sixty_five_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 bytes(uc.mem_read(0x131b26c, 0xe4)).hex(), bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_sixty_two_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 bytes(uc.mem_read(0x131b25c, 0x10)).hex(), bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_sixty_one_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), uc.reg_read(UC_X86_REG_EAX),
                 bytes(uc.mem_read(0x131b24c, 0x10)).hex(), bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_sixty_case:
        vector = read(0x131b1f0)
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), heap_state['next'], read(0x128fbb0),
                 bytes(uc.mem_read(0x131b1e0, 0x50)).hex(),
                 bytes(uc.mem_read(vector, read(0x131b1f4)-vector)).hex(), calls), visited)
    if constructor_fifty_nine_case:
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), bytes(uc.mem_read(0x131b23c, 0x10)).hex(), calls), visited)
    if constructor_fifty_eight_case:
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), read(0x131b238), calls), visited)
    if constructor_fifty_seven_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), heap_state['next'], read(0x80000),
                 bytes(uc.mem_read(0x131b1e0, 0x50)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_fifty_six_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), read(0x131b1c8), read(0x128d970),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_fifty_five_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_fifty_three_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), read(0x131b1b8), read(0x131b1bc),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_fifty_two_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX),
                 bytes(uc.mem_read(0x131aff8, 0x19c)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_fifty_one_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), heap_state['next'],
                 bytes(uc.mem_read(0x128eb94, 12)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_fifty_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        shared = read(0x131ad88)
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), shared, heap_state['next'],
                 bytes(uc.mem_read(0x131af48, 0x98)).hex(),
                 bytes(uc.mem_read(shared, heap_state['next']-shared)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_forty_nine_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        shared = read(0x131ad88)
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), shared, heap_state['next'],
                 bytes(uc.mem_read(0x131aec0, 0x88)).hex(),
                 bytes(uc.mem_read(shared, heap_state['next']-shared)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_forty_eight_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        shared = read(0x131ad88)
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), shared, heap_state['next'],
                 bytes(uc.mem_read(0x131ae20, 0xa0)).hex(),
                 bytes(uc.mem_read(shared, heap_state['next']-shared)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_forty_seven_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), read(0x131ad88), heap_state['next'],
                 bytes(uc.mem_read(0x131ad98, 0x88)).hex(),
                 bytes(uc.mem_read(read(0x131ad88), heap_state['next']-read(0x131ad88))).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_forty_six_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), read(0x131acb0),
                 bytes(uc.mem_read(0x80000, 0x1c)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_forty_five_case:
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), read(0x131c360),
                 bytes(uc.mem_read(0x131ac9c, 20)).hex(), calls), visited)
    if constructor_forty_four_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX),
                 bytes(uc.mem_read(0x131ac80, 20)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_forty_three_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), read(0x128d96c),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_forty_one_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX),
                 bytes(uc.mem_read(0x131a958, 0x1d0)).hex(),
                 bytes(uc.mem_read(0x128d594, 8)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_thirty_seven_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX),
                 bytes(uc.mem_read(0x131a024, 0x58)).hex(),
                 read(0x131a950), read(0x131a9e0), read(0x131a954),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_thirty_three_case:
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), read(0x1317f3c),
                 read(0x1317f38), calls), visited)
    if constructor_thirty_two_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX),
                 bytes(uc.mem_read(0x1316d7c, 16)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_twenty_five_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX),
                 bytes(uc.mem_read(0x1316bc0, 0x1a5)).hex(),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_twenty_four_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX),
                 bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if constructor_twenty_two_case:
        begin = read(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR
        end = read(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), read(0x1316920),
                 bytes(uc.mem_read(0x1316924,0x268)).hex(),
                 bytes(uc.mem_read(begin,end-begin)).hex(), calls), visited)
    if constructor_twelve_case:
        begin = read(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR
        end = read(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), bytes(uc.mem_read(0x1316618,0x30c)).hex(),
                 bytes(uc.mem_read(begin,end-begin)).hex(), calls), visited)
    if constructor_nine_case:
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), bytes(uc.mem_read(0x13165d0,0x40)).hex(), calls), visited)
    if constructor_eight_case:
        begin = read(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR
        end = read(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), bytes(uc.mem_read(0x13163e0,0x1f0)).hex(),
                 bytes(uc.mem_read(begin,end-begin)).hex(), calls), visited)
    if constructor_four_case:
        begin = read(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR
        end = read(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), read(0x131a9e0),
                 bytes(uc.mem_read(0x1316358,0x84)).hex(),
                 bytes(uc.mem_read(begin,end-begin)).hex(), calls), visited)
    if constructor_three_case:
        begin = read(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR
        end = read(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), bytes(uc.mem_read(0x1316344,13)).hex(),
                 bytes(uc.mem_read(begin,end-begin)).hex(), calls), visited)
    if constructor_two_case:
        begin = read(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR
        end = read(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), bytes(uc.mem_read(0x1316334,13)).hex(),
                 bytes(uc.mem_read(begin,end-begin)).hex(), calls), visited)
    if constructor_case:
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), read(0x128b0fc), read(0x10a9cc8),
                 read(0x1316330), calls), visited)
    if atexit_case:
        encoded_begin, encoded_end = read(0x1359da8), read(0x1359da4)
        begin, end = encoded_begin ^ STARTUP_FIXTURE_POINTER_XOR, encoded_end ^ STARTUP_FIXTURE_POINTER_XOR
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), begin, end, encoded_begin,
                 encoded_end, bytes(uc.mem_read(begin, end-begin)).hex(), calls), visited)
    if preinitializer_case:
        fields = [read(addr) for addr in (0x135ade0,0x1359dc0,0x1359da8,0x1359da4,
                  0x1358040,0x1358044,0x1359c84,0x1359c7c,0x1359dac)]
        table, count = fields[1], fields[0]
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), heap_state['next'], fields,
                 bytes(uc.mem_read(table, count*4)).hex(), calls), visited)
    if cinit_case:
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX),
                 [read(0x1310ef8 + index*4) for index in range(10)], calls), visited)
    if envp_case:
        envp = read(0x1358078)
        pointers = [read(envp+index*4) for index in range(3)]
        data = bytes(uc.mem_read(envp, heap_state['next']-envp)).hex()
        return ((uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP),
                 uc.reg_read(UC_X86_REG_EAX), envp, read(0x1359da0),
                 heap_state['next'], pointers, data, calls), visited)
    if runtime_variant is not None:
        state = [uc.reg_read(UC_X86_REG_EAX)] + [read(addr) for addr in (0x1358c78, 0x1358c68, 0x1358c6c, 0x1358c70, 0x1358c74, 0x1310ef4)] + [tls.get(7, 0)] + [read(addr) for addr in extra_globals] + [read(0x1310ef0), heap_state['next'], heap_state['attempts'], tls.get(8, tls.get(9, 0)), read(0x10000), read(0x1359ca0), read(0x1359c88)]
        lock_state = bytes(uc.mem_read(0x1310d90, 36*8) + uc.mem_read(0x13580b8, 36*24)).hex()
        thread_state = bytes(uc.mem_read(0x80000, 0x214)+uc.mem_read(0x1310f30, 0x770)).hex()
        return (uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), state, calls, lock_state, thread_state, bytes(uc.mem_read(0x80220, 0x800)).hex()), visited
    return (uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_EBP), read(0x10000),
            bytes(uc.mem_read(0x1ff70, 0x90)).hex(), calls), visited


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('executable', type=Path)
    parser.add_argument('--native', type=Path, default=Path('target/release/warframe-u51-decoder-recomp.exe'))
    args = parser.parse_args()
    image = args.executable.read_bytes()
    dirty_selector = os.environ.get('OLDFRAME_VERIFY_DIRTY_CHECKPOINT', '0')
    dirty_checkpoint = int(dirty_selector) if dirty_selector.isdecimal() else 0
    verify_only = os.environ.get('OLDFRAME_VERIFY_ONLY_CHECKPOINT')
    if hashlib.sha256(image).hexdigest() != DIGEST:
        raise RuntimeError('reference executable hash mismatch')
    output = subprocess.check_output([str(args.native.resolve()), '.', '--startup'], text=True)
    cases, frame_cases, runtime_cases, allocator_cases, locale_cases, environment_cases, argv_cases, envp_cases, cinit_cases, preinitializer_cases, atexit_cases, constructor_cases, constructor_two_cases, constructor_three_cases, constructor_four_cases, constructor_eight_cases, constructor_nine_cases, constructor_twelve_cases, constructor_twenty_two_cases, constructor_twenty_four_cases, constructor_twenty_five_cases, constructor_thirty_two_cases, constructor_thirty_three_cases, constructor_thirty_seven_cases, constructor_forty_one_cases, constructor_forty_three_cases, constructor_forty_four_cases, constructor_forty_five_cases, constructor_forty_six_cases, constructor_forty_seven_cases, constructor_forty_eight_cases, constructor_forty_nine_cases, constructor_fifty_cases, constructor_fifty_one_cases, constructor_fifty_two_cases, constructor_fifty_three_cases, constructor_fifty_five_cases, constructor_fifty_six_cases, constructor_fifty_seven_cases, constructor_fifty_eight_cases, constructor_fifty_nine_cases, constructor_sixty_cases, constructor_sixty_one_cases, constructor_sixty_two_cases, constructor_sixty_five_cases, constructor_seventy_three_cases, constructor_seventy_four_cases, constructor_eighty_seven_cases, constructor_ninety_one_cases, constructor_ninety_two_cases, constructor_one_hundred_two_cases, constructor_one_hundred_ten_cases, constructor_one_hundred_eleven_cases, constructor_one_hundred_sixteen_cases, constructor_one_hundred_seventeen_cases, constructor_one_hundred_twenty_eight_cases, constructor_one_hundred_twenty_nine_cases, constructor_one_hundred_thirty_cases, constructor_one_hundred_thirty_one_cases, constructor_one_hundred_thirty_seven_cases, constructor_one_hundred_forty_three_cases, constructor_one_hundred_forty_four_cases, constructor_one_hundred_forty_five_cases, constructor_one_hundred_forty_six_cases, constructor_one_hundred_forty_seven_cases, constructor_one_hundred_forty_eight_cases, constructor_one_hundred_fifty_cases, constructor_one_hundred_fifty_four_cases, constructor_one_hundred_fifty_six_cases, constructor_one_hundred_sixty_four_cases, constructor_one_hundred_sixty_eight_cases, constructor_one_hundred_seventy_eight_cases, constructor_one_hundred_eighty_five_cases, constructor_one_hundred_eighty_seven_cases, constructor_two_hundred_twenty_nine_cases, constructor_two_hundred_thirty_three_cases, constructor_two_hundred_sixty_seven_cases, constructor_two_hundred_sixty_eight_cases, constructor_two_hundred_eighty_four_cases, constructor_three_hundred_five_cases, constructor_three_hundred_twenty_one_cases, constructor_three_hundred_twenty_six_cases, constructor_three_hundred_thirty_six_cases, constructor_three_hundred_forty_cases, constructor_three_hundred_forty_five_cases, constructor_three_hundred_fifty_four_cases, constructor_three_hundred_eighty_eight_cases, constructor_four_hundred_cases, constructor_four_hundred_one_cases, constructor_four_hundred_sixteen_cases, constructor_four_hundred_fifty_four_cases, constructor_four_hundred_fifty_five_cases, constructor_four_hundred_fifty_six_cases, constructor_four_hundred_fifty_seven_cases, constructor_four_hundred_fifty_eight_cases, constructor_four_hundred_fifty_nine_cases, constructor_four_hundred_sixty_cases, constructor_four_hundred_sixty_five_cases, constructor_four_hundred_sixty_six_cases, constructor_four_hundred_seventy_one_cases, visited = 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, set()
    batched_constructor_cases = 0
    def verify_continuous_checkpoint(line, selector, description):
        fields = dict(item.split('=') for item in line.split()[1:])
        stop = int(fields['stop'], 16)
        expected, trace = original(
            image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34,
            constructor_batch_case=True, dirty_memory=dirty_selector == selector)
        actual = tuple(int(fields[key], 16) for key in ('stack', 'frame', 'eax', 'next')) + (
            fields['state'], fields['heap'], fields['callbacks'], fields['dirty'],
            [int(value, 16) for value in fields['calls'].split(',') if value])
        if actual != expected:
            names = ('stack', 'frame', 'eax', 'next', 'state@01327000',
                     'heap@00080000', 'callbacks', 'dirty-pages', 'calls')
            name, got, wanted = next(
                (name, got, wanted) for name, got, wanted
                in zip(names, actual, expected) if got != wanted)
            raise RuntimeError(
                f'{description} first differing field: {name} actual={got} original={wanted}')
        return trace

    def verify_global_checkpoint(line, selector, description, globals_, stack_ranges=(), stack_fields=(), register_fields=(), eax_size=0):
        fields = dict(item.split('=') for item in line.split()[1:])
        stop = int(fields['stop'], 16)
        expected, trace = original(
            image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34,
            constructor_batch_case=True, checkpoint_globals=globals_,
            checkpoint_stack_ranges=stack_ranges,
            dirty_memory=dirty_selector == selector,
            checkpoint_registers=register_fields,
            checkpoint_eax_size=eax_size)
        actual = tuple(int(fields[key], 16) for key in ('stack', 'frame', 'eax', 'next')) + (
            fields['state'], fields['heap'], fields['callbacks'], fields['dirty'],
            [int(value, 16) for value in fields['calls'].split(',') if value],
            [int(value, 16) for value in fields['winmain'].split(',')][:len(globals_)])
        if eax_size:
            actual += (fields['eaxbytes'],)
        if stack_fields:
            actual += ([fields[name] for name in stack_fields],)
        if register_fields:
            actual += ([int(fields[name], 16) for name in register_fields],)
        if actual != expected:
            names = ['stack', 'frame', 'eax', 'next', 'state@01327000',
                     'heap@00080000', 'callbacks', 'dirty-pages', 'calls',
                     'globals']
            if eax_size:
                names.append('eax-memory')
            if stack_fields:
                names.append('stack-fields')
            if register_fields:
                names.append('registers')
            name, got, wanted = next(
                (name, got, wanted) for name, got, wanted
                in zip(names, actual, expected) if got != wanted)
            raise RuntimeError(
                f'{description} first differing field: {name} '
                f'actual={got} original={wanted}')
        return trace

    def verify_pointer_checkpoint(line, selector, description, globals_, pointer_ranges):
        fields = dict(item.split('=') for item in line.split()[1:])
        stop = int(fields['stop'], 16)
        expected, trace = original(
            image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34,
            constructor_batch_case=True, checkpoint_globals=globals_,
            checkpoint_pointer_ranges=pointer_ranges,
            dirty_memory=dirty_selector == selector)
        actual = tuple(int(fields[key], 16) for key in ('stack', 'frame', 'eax', 'next')) + (
            fields['state'], fields['heap'], fields['callbacks'], fields['dirty'],
            [int(value, 16) for value in fields['calls'].split(',') if value],
            [int(value, 16) for value in fields['winmain'].split(',')][:len(globals_)],
            [(int(fields['arg0'], 16), fields['arg0bytes'])])
        if actual != expected:
            names = ('stack', 'frame', 'eax', 'next', 'state@01327000',
                     'heap@00080000', 'callbacks', 'dirty-pages', 'calls',
                     'globals', 'pointer-ranges')
            name, got, wanted = next(
                (name, got, wanted) for name, got, wanted
                in zip(names, actual, expected) if got != wanted)
            raise RuntimeError(
                f'{description} first differing field: {name} '
                f'actual={got} original={wanted}')
        return trace

    output_lines = output.splitlines()
    if verify_only:
        output_lines = [line for line in output_lines
                        if line.startswith(verify_only + ' ')]
        if len(output_lines) != 1:
            raise RuntimeError(
                f'expected exactly one native checkpoint named {verify_only}, '
                f'got {len(output_lines)}')
    for line in output_lines:
        if line.startswith('STARTUP_WINMAIN_CA9110_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-ca9110',
                'WinMain 00CA9110 entry',
                WINMAIN_REGISTRATION_GLOBALS,
                register_fields=('ecx',)))
            print('STARTUP_WINMAIN_CA9110_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_CA9110_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-ca9110-ready',
                'WinMain 00CA9110 return',
                WINMAIN_REGISTRATION_GLOBALS,
                register_fields=('ecx',), eax_size=0x130))
            print('STARTUP_WINMAIN_CA9110_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_VIRTUAL_SETUP_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-virtual-setup',
                'WinMain virtual setup entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('ecx',)))
            print('STARTUP_WINMAIN_VIRTUAL_SETUP_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_VIRTUAL_SETUP_CALL_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-virtual-setup-call',
                'WinMain virtual setup call entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('ecx',)))
            print('STARTUP_WINMAIN_VIRTUAL_SETUP_CALL_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_SEMAPHORE_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-semaphore-ready',
                'WinMain setup semaphore ready',
                WINMAIN_REGISTRATION_GLOBALS,
                register_fields=('esi',)))
            print('STARTUP_WINMAIN_SEMAPHORE_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_OLE_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-ole-ready',
                'WinMain OLE initialization return',
                WINMAIN_REGISTRATION_GLOBALS,
                register_fields=('esi',)))
            print('STARTUP_WINMAIN_OLE_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_COMMON_CONTROLS_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-common-controls',
                'WinMain common-controls initialization entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('esi',)))
            print('STARTUP_WINMAIN_COMMON_CONTROLS_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ACTIVATION_CONTEXT_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-activation-context',
                'WinMain activation-context helper entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('esi',)))
            print('STARTUP_WINMAIN_ACTIVATION_CONTEXT_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ACTIVATION_CREATE_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-activation-create',
                'WinMain activation-context creation entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('esi',)))
            print('STARTUP_WINMAIN_ACTIVATION_CREATE_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ACTIVATION_RESOLVE_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-activation-resolve',
                'WinMain QueryActCtxW resolver entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('esi',)))
            print('STARTUP_WINMAIN_ACTIVATION_RESOLVE_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_KERNEL32_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-kernel32-ready',
                'WinMain Kernel32 loader return',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('esi',)))
            print('STARTUP_WINMAIN_KERNEL32_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_QUERY_ACTCTX_RESOLVED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-query-actctx-resolved',
                'WinMain QueryActCtxW resolver return',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('esi',)))
            print('STARTUP_WINMAIN_QUERY_ACTCTX_RESOLVED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_QUERY_ACTCTX_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-query-actctx-ready',
                'WinMain QueryActCtxW return',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('esi',)))
            print('STARTUP_WINMAIN_QUERY_ACTCTX_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ACTCTX_ADDREF_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-actctx-addref',
                'WinMain activation-context add-reference entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('esi',)))
            print('STARTUP_WINMAIN_ACTCTX_ADDREF_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ACTCTX_ACTIVATE_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-actctx-activate',
                'WinMain ActivateActCtx thunk entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('esi',)))
            print('STARTUP_WINMAIN_ACTCTX_ACTIVATE_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ACTCTX_ACTIVATED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-actctx-activated',
                'WinMain activation-context activation return',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('esi',)))
            print('STARTUP_WINMAIN_ACTCTX_ACTIVATED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ACTCTX_DLL_PATH_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-actctx-dll-path',
                'WinMain activation-context DLL path helper entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('esi',)))
            print('STARTUP_WINMAIN_ACTCTX_DLL_PATH_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ACTCTX_FIND_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-actctx-find',
                'WinMain FindActCtxSectionStringW thunk entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('esi',)))
            print('STARTUP_WINMAIN_ACTCTX_FIND_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ACTCTX_FIND_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-actctx-find-ready',
                'WinMain FindActCtxSectionStringW return',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('esi',)))
            print('STARTUP_WINMAIN_ACTCTX_FIND_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ACTCTX_CLEANUP_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-actctx-cleanup',
                'WinMain activation-context cleanup entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('esi',)))
            print('STARTUP_WINMAIN_ACTCTX_CLEANUP_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ACTCTX_DEACTIVATE_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-actctx-deactivate',
                'WinMain DeactivateActCtx thunk entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('esi',)))
            print('STARTUP_WINMAIN_ACTCTX_DEACTIVATE_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ACTCTX_DEACTIVATE_CALL_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-actctx-deactivate-call',
                'WinMain DeactivateActCtx call entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('esi',)))
            print('STARTUP_WINMAIN_ACTCTX_DEACTIVATE_CALL_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ACTCTX_DEACTIVATED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-actctx-deactivated',
                'WinMain activation-context deactivation return',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('esi',)))
            print('STARTUP_WINMAIN_ACTCTX_DEACTIVATED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ACTCTX_INITIALIZED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-actctx-initialized',
                'WinMain activation-context initialization return',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('esi',)))
            print('STARTUP_WINMAIN_ACTCTX_INITIALIZED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ACTCTX_WRAPPER_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-actctx-wrapper-ready',
                'WinMain activation-context wrapper return',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('esi',)))
            print('STARTUP_WINMAIN_ACTCTX_WRAPPER_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_COMMON_CONTROLS_RESOLVE_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-common-controls-resolve',
                'WinMain InitCommonControlsEx resolver entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('esi',)))
            print('STARTUP_WINMAIN_COMMON_CONTROLS_RESOLVE_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_COMMON_CONTROLS_RESOLVED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-common-controls-resolved',
                'WinMain InitCommonControlsEx resolver return',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('esi',)))
            print('STARTUP_WINMAIN_COMMON_CONTROLS_RESOLVED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_COMMON_CONTROLS_INITIALIZED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-common-controls-initialized',
                'WinMain InitCommonControlsEx return',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('esi',)))
            print('STARTUP_WINMAIN_COMMON_CONTROLS_INITIALIZED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_COMMON_CONTROLS_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-common-controls-ready',
                'WinMain common-controls helper return',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('esi',)))
            print('STARTUP_WINMAIN_COMMON_CONTROLS_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_RICHEDIT_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-richedit-ready',
                'WinMain RichEdit library ready',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('esi',)))
            print('STARTUP_WINMAIN_RICHEDIT_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ENGINE_SETUP_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-engine-setup',
                'WinMain engine setup entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('ecx',)))
            print('STARTUP_WINMAIN_ENGINE_SETUP_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ENGINE_CORE_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-engine-core',
                'WinMain engine core initialization entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('ecx',)))
            print('STARTUP_WINMAIN_ENGINE_CORE_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ENGINE_PATH_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-engine-path',
                'WinMain engine path initialization entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_ENGINE_PATH_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ENGINE_PATH_BOOTSTRAP_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-engine-path-bootstrap',
                'WinMain engine path bootstrap entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_ENGINE_PATH_BOOTSTRAP_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_CONCRT_PATH_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-concrt-path',
                'WinMain ConCRT path initialization entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_CONCRT_PATH_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_MODULE_FILENAME_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-module-filename',
                'WinMain module filename query return',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_MODULE_FILENAME_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_FULL_PATH_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-full-path',
                'WinMain full path query return',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_FULL_PATH_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_LONG_PATH_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-long-path',
                'WinMain long path query return',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_LONG_PATH_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_EXECUTABLE_DIRECTORY_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-executable-directory',
                'WinMain executable directory extraction return',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_EXECUTABLE_DIRECTORY_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_PATH_STRING_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-path-string',
                'WinMain executable path string conversion entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('ecx',)))
            print('STARTUP_WINMAIN_PATH_STRING_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_PATH_STRING_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-path-string-ready',
                'WinMain executable path string conversion return',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('ecx',)))
            print('STARTUP_WINMAIN_PATH_STRING_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_PATH_GLOBAL_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-path-global-ready',
                'WinMain executable path global assignment',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',),
                register_fields=('ecx',)))
            print('STARTUP_WINMAIN_PATH_GLOBAL_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_PATH_NORMALIZED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-path-normalized',
                'WinMain executable path slash and drive normalization',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_PATH_NORMALIZED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_PATH_TOOLS_REMOVED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-path-tools-removed',
                'WinMain executable path tools-suffix removal',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_PATH_TOOLS_REMOVED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_PATH_INITIALIZED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-path-initialized',
                'WinMain executable path initializer return',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_PATH_INITIALIZED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ENGINE_PATH_SOURCE_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-engine-path-source-ready',
                'WinMain engine path source return',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_ENGINE_PATH_SOURCE_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ENGINE_PATH_COPY_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-engine-path-copy-ready',
                'WinMain engine path global copy',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_ENGINE_PATH_COPY_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ENGINE_PATH_ASSEMBLED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-engine-path-assembled',
                'WinMain engine code path assembly',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_ENGINE_PATH_ASSEMBLED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ENGINE_PATH_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-engine-path-ready',
                'WinMain engine code path initializer return',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_ENGINE_PATH_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ENGINE_PATH_COMPLETE '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-engine-path-complete',
                'WinMain engine code path return to engine initializer',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_ENGINE_PATH_COMPLETE original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ENGINE_MUTEX_CREATED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-engine-mutex-created',
                'WinMain engine instance mutex creation',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_ENGINE_MUTEX_CREATED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ENGINE_MUTEX_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-engine-mutex-ready',
                'WinMain engine instance mutex decision',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_ENGINE_MUTEX_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ENGINE_TLS_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-engine-tls-ready',
                'WinMain engine TLS error-state setup',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_ENGINE_TLS_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ENGINE_THREAD_NAMED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-engine-thread-named',
                'WinMain engine main-thread naming',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_ENGINE_THREAD_NAMED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ENGINE_COMMAND_SETUP_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-engine-command-setup-entered',
                'WinMain engine command-line setup entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_ENGINE_COMMAND_SETUP_ENTERED original-x86=MATCH')
        if line.startswith('STARTUP_WINMAIN_COMMAND_PARSER_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-command-parser-entered',
                'WinMain command-line parser entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_COMMAND_PARSER_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_COMMAND_ISSPACE_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-command-isspace-entered',
                'WinMain command-line whitespace classifier entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_COMMAND_ISSPACE_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_COMMAND_ISSPACE_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-command-isspace-ready',
                'WinMain command-line whitespace classifier return',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_COMMAND_ISSPACE_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_COMMAND_TOKEN_TRIM_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-command-token-trim-entered',
                'WinMain command token trimming entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_COMMAND_TOKEN_TRIM_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_COMMAND_APPEND_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-command-append-entered',
                'WinMain command token append entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_COMMAND_APPEND_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_COMMAND_PATH_PROBE_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-command-path-probe-entered',
                'WinMain command path writability probe entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_COMMAND_PATH_PROBE_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_COMMAND_PATH_CHECK_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-command-path-check-entered',
                'WinMain command path availability check entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_COMMAND_PATH_CHECK_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_COMMAND_STRSTR_ONE_BYTE '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-command-strstr-one-byte',
                'WinMain command one-byte substring path',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_COMMAND_STRSTR_ONE_BYTE original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_COMMAND_STRCHR_OPTIMIZED_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-command-strchr-optimized-entered',
                'WinMain command optimized character search entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_COMMAND_STRCHR_OPTIMIZED_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_COMMAND_STRSTR_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-command-strstr-ready',
                'WinMain command substring search return',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_COMMAND_STRSTR_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_COMMAND_INSERT_RETURNED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-command-insert-returned',
                'WinMain command token insertion early return',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_COMMAND_INSERT_RETURNED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_COMMAND_INSERT_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-command-insert-entered',
                'WinMain command token insertion entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_COMMAND_INSERT_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_COMMAND_STRICMP_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-command-stricmp-entered',
                'WinMain command token case-insensitive comparison entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_COMMAND_STRICMP_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_COMMAND_ASCII_COMPARE_ENTERED '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-command-ascii-compare-entered',
                'WinMain command token ASCII comparison entry',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_COMMAND_ASCII_COMPARE_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_COMMAND_ASCII_COMPARE_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-command-ascii-compare-ready',
                'WinMain command token ASCII comparison return',
                WINMAIN_REGISTRATION_GLOBALS,
                stack_ranges=((0, 16),), stack_fields=('args',)))
            print('STARTUP_WINMAIN_COMMAND_ASCII_COMPARE_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_SUBSYSTEM_TABLE_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-subsystem-table-ready',
                'WinMain subsystem-table return',
                WINMAIN_REGISTRATION_GLOBALS))
            print('STARTUP_WINMAIN_SUBSYSTEM_TABLE_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_NINTH_SUBSYSTEM_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-ninth-subsystem-ready',
                'WinMain ninth subsystem return',
                WINMAIN_REGISTRATION_GLOBALS))
            print('STARTUP_WINMAIN_NINTH_SUBSYSTEM_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_NINTH_SUBSYSTEM_ENTERED '):
            visited.update(verify_pointer_checkpoint(
                line, 'winmain-ninth-subsystem',
                'WinMain ninth subsystem entry',
                WINMAIN_REGISTRATION_GLOBALS[:38], ((4, 0x40),)))
            print('STARTUP_WINMAIN_NINTH_SUBSYSTEM_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_EIGHTH_SUBSYSTEM_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-eighth-subsystem-ready',
                'WinMain eighth subsystem return',
                WINMAIN_REGISTRATION_GLOBALS))
            print('STARTUP_WINMAIN_EIGHTH_SUBSYSTEM_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_EIGHTH_SUBSYSTEM_ENTERED '):
            visited.update(verify_pointer_checkpoint(
                line, 'winmain-eighth-subsystem',
                'WinMain eighth subsystem entry',
                WINMAIN_REGISTRATION_GLOBALS[:37], ((4, 0x40),)))
            print('STARTUP_WINMAIN_EIGHTH_SUBSYSTEM_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_SEVENTH_SUBSYSTEM_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-seventh-subsystem-ready',
                'WinMain seventh subsystem return',
                WINMAIN_REGISTRATION_GLOBALS))
            print('STARTUP_WINMAIN_SEVENTH_SUBSYSTEM_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_SEVENTH_SUBSYSTEM_ENTERED '):
            visited.update(verify_pointer_checkpoint(
                line, 'winmain-seventh-subsystem',
                'WinMain seventh subsystem entry',
                WINMAIN_REGISTRATION_GLOBALS[:36], ((4, 0x40),)))
            print('STARTUP_WINMAIN_SEVENTH_SUBSYSTEM_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_SIXTH_SUBSYSTEM_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-sixth-subsystem-ready',
                'WinMain sixth subsystem return',
                WINMAIN_REGISTRATION_GLOBALS))
            print('STARTUP_WINMAIN_SIXTH_SUBSYSTEM_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_SIXTH_SUBSYSTEM_ENTERED '):
            visited.update(verify_pointer_checkpoint(
                line, 'winmain-sixth-subsystem',
                'WinMain sixth subsystem entry',
                WINMAIN_REGISTRATION_GLOBALS[:34], ((4, 0x40),)))
            print('STARTUP_WINMAIN_SIXTH_SUBSYSTEM_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_FIFTH_SUBSYSTEM_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-fifth-subsystem-ready',
                'WinMain fifth subsystem return',
                WINMAIN_REGISTRATION_GLOBALS))
            print('STARTUP_WINMAIN_FIFTH_SUBSYSTEM_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_FIFTH_SUBSYSTEM_ENTERED '):
            visited.update(verify_pointer_checkpoint(
                line, 'winmain-fifth-subsystem',
                'WinMain fifth subsystem entry',
                WINMAIN_REGISTRATION_GLOBALS[:33], ((4, 0x40),)))
            print('STARTUP_WINMAIN_FIFTH_SUBSYSTEM_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_FOURTH_SUBSYSTEM_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-fourth-subsystem-ready',
                'WinMain fourth subsystem return',
                WINMAIN_REGISTRATION_GLOBALS))
            print('STARTUP_WINMAIN_FOURTH_SUBSYSTEM_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_FOURTH_SUBSYSTEM_ENTERED '):
            visited.update(verify_pointer_checkpoint(
                line, 'winmain-fourth-subsystem',
                'WinMain fourth subsystem entry',
                WINMAIN_REGISTRATION_GLOBALS[:32], ((4, 0x40),)))
            print('STARTUP_WINMAIN_FOURTH_SUBSYSTEM_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_THIRD_SUBSYSTEM_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-third-subsystem-ready',
                'WinMain third subsystem return',
                WINMAIN_REGISTRATION_GLOBALS))
            print('STARTUP_WINMAIN_THIRD_SUBSYSTEM_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_THIRD_SUBSYSTEM_ENTERED '):
            visited.update(verify_pointer_checkpoint(
                line, 'winmain-third-subsystem',
                'WinMain third subsystem entry',
                WINMAIN_REGISTRATION_GLOBALS[:31], ((4, 0x40),)))
            print('STARTUP_WINMAIN_THIRD_SUBSYSTEM_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_SECOND_SUBSYSTEM_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-second-subsystem-ready',
                'WinMain second subsystem return',
                WINMAIN_REGISTRATION_GLOBALS))
            print('STARTUP_WINMAIN_SECOND_SUBSYSTEM_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_SECOND_SUBSYSTEM_ENTERED '):
            visited.update(verify_pointer_checkpoint(
                line, 'winmain-second-subsystem',
                'WinMain second subsystem entry',
                WINMAIN_REGISTRATION_GLOBALS[:30], ((4, 0x40),)))
            print('STARTUP_WINMAIN_SECOND_SUBSYSTEM_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_FIRST_SUBSYSTEM_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-first-subsystem-ready',
                'WinMain first subsystem registration return',
                WINMAIN_REGISTRATION_GLOBALS))
            print('STARTUP_WINMAIN_FIRST_SUBSYSTEM_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_FOURTH_REGISTRATION_GROUP_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-fourth-registration-group-ready',
                'WinMain fourth registration-group return',
                WINMAIN_REGISTRATION_GLOBALS))
            print('STARTUP_WINMAIN_FOURTH_REGISTRATION_GROUP_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_FOURTH_REGISTRATION_GROUP_ENTERED '):
            visited.update(verify_pointer_checkpoint(
                line, 'winmain-fourth-registration-group',
                'WinMain fourth registration-group entry',
                WINMAIN_REGISTRATION_GLOBALS[:28], ((4, 0x40),)))
            print('STARTUP_WINMAIN_FOURTH_REGISTRATION_GROUP_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_THIRD_REGISTRATION_GROUP_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-third-registration-group-ready',
                'WinMain third registration-group return',
                WINMAIN_REGISTRATION_GLOBALS[:28]))
            print('STARTUP_WINMAIN_THIRD_REGISTRATION_GROUP_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_THIRD_REGISTRATION_GROUP_ENTERED '):
            visited.update(verify_pointer_checkpoint(
                line, 'winmain-third-registration-group',
                'WinMain third registration-group entry',
                WINMAIN_REGISTRATION_GLOBALS[:26], ((4, 0x40),)))
            print('STARTUP_WINMAIN_THIRD_REGISTRATION_GROUP_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_SECOND_REGISTRATION_GROUP_READY '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908, 0x131c7c4, 0x13260e0, 0x132470c, 0x131e324,
                        0x131c7b0, 0x131c7b4, 0x131c7b8, 0x1326929, 0x132409c,
                        0x131c98c)
            visited.update(verify_global_checkpoint(
                line, 'winmain-second-registration-group-ready',
                'WinMain second registration-group return', globals_))
            print('STARTUP_WINMAIN_SECOND_REGISTRATION_GROUP_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_SECOND_REGISTRATION_GROUP_ENTERED '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908, 0x131c7c4, 0x13260e0, 0x132470c, 0x131e324,
                        0x131c7b0, 0x131c7b4, 0x131c7b8, 0x1326929, 0x132409c)
            visited.update(verify_pointer_checkpoint(
                line, 'winmain-second-registration-group',
                'WinMain second registration-group entry', globals_, ((4, 0x40),)))
            print('STARTUP_WINMAIN_SECOND_REGISTRATION_GROUP_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_FIRST_REGISTRATION_GROUP_READY '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908, 0x131c7c4, 0x13260e0, 0x132470c, 0x131e324,
                        0x131c7b0, 0x131c7b4, 0x131c7b8, 0x1326929, 0x132409c)
            visited.update(verify_global_checkpoint(
                line, 'winmain-first-registration-group-ready',
                'WinMain first registration group return', globals_))
            print('STARTUP_WINMAIN_FIRST_REGISTRATION_GROUP_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_NAMED_REGISTRATION_BATCH_READY '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908, 0x131c7c4, 0x13260e0, 0x132470c, 0x131e324,
                        0x131c7b0, 0x131c7b4, 0x131c7b8, 0x1326929, 0x132409c)
            visited.update(verify_global_checkpoint(
                line, 'winmain-named-registration-batch',
                'WinMain named registration batch', globals_))
            print('STARTUP_WINMAIN_NAMED_REGISTRATION_BATCH_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_TENTH_REGISTRATION_BATCH_READY '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908, 0x131c7c4, 0x13260e0, 0x132470c, 0x131e324,
                        0x131c7b0, 0x131c7b4, 0x131c7b8, 0x1326929, 0x132409c)
            visited.update(verify_global_checkpoint(
                line, 'winmain-tenth-registration-batch',
                'WinMain tenth registration batch', globals_))
            print('STARTUP_WINMAIN_TENTH_REGISTRATION_BATCH_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_TENTH_REGISTRATION_GROUP_ENTERED '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908, 0x131c7c4, 0x13260e0, 0x132470c, 0x131e324,
                        0x131c7b0, 0x131c7b4, 0x131c7b8, 0x1326929, 0x132409c)
            visited.update(verify_global_checkpoint(
                line, 'winmain-tenth-registration-group',
                'WinMain tenth registration group entry', globals_))
            print('STARTUP_WINMAIN_TENTH_REGISTRATION_GROUP_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_NINTH_REGISTRATION_BATCH_READY '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908, 0x131c7c4, 0x13260e0, 0x132470c, 0x131e324,
                        0x131c7b0, 0x131c7b4, 0x131c7b8, 0x1326929, 0x132409c)
            visited.update(verify_pointer_checkpoint(
                line, 'winmain-ninth-registration-batch',
                'WinMain ninth registration batch', globals_, ((4, 0x40),)))
            print('STARTUP_WINMAIN_NINTH_REGISTRATION_BATCH_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_NINTH_REGISTRATION_GROUP_ENTERED '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908, 0x131c7c4, 0x13260e0, 0x132470c, 0x131e324,
                        0x131c7b0, 0x131c7b4, 0x131c7b8, 0x1326929)
            visited.update(verify_pointer_checkpoint(
                line, 'winmain-ninth-registration-group',
                'WinMain ninth registration group entry', globals_, ((4, 0x40),)))
            print('STARTUP_WINMAIN_NINTH_REGISTRATION_GROUP_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_EIGHTH_REGISTRATION_BATCH_READY '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908, 0x131c7c4, 0x13260e0, 0x132470c, 0x131e324,
                        0x131c7b0, 0x131c7b4, 0x131c7b8, 0x1326929)
            visited.update(verify_pointer_checkpoint(
                line, 'winmain-eighth-registration-batch',
                'WinMain eighth registration batch', globals_, ((4, 0x40),)))
            print('STARTUP_WINMAIN_EIGHTH_REGISTRATION_BATCH_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_EIGHTH_DESCRIPTOR_BATCH_READY '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908, 0x131c7c4, 0x13260e0, 0x132470c, 0x131e324,
                        0x131c7b0, 0x131c7b4, 0x131c7b8, 0x1326929)
            visited.update(verify_global_checkpoint(
                line, 'winmain-eighth-descriptor-batch',
                'WinMain eighth descriptor batch', globals_))
            print('STARTUP_WINMAIN_EIGHTH_DESCRIPTOR_BATCH_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_EIGHTH_REGISTRATION_GROUP_ENTERED '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908, 0x131c7c4, 0x13260e0, 0x132470c, 0x131e324,
                        0x131c7b0, 0x131c7b4, 0x131c7b8)
            visited.update(verify_pointer_checkpoint(
                line, 'winmain-eighth-registration-group',
                'WinMain eighth registration group entry', globals_, ((4, 0x40),)))
            print('STARTUP_WINMAIN_EIGHTH_REGISTRATION_GROUP_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_SEVENTH_REGISTRATION_BATCH_READY '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908, 0x131c7c4, 0x13260e0, 0x132470c, 0x131e324,
                        0x131c7b0, 0x131c7b4, 0x131c7b8)
            visited.update(verify_pointer_checkpoint(
                line, 'winmain-seventh-registration-batch',
                'WinMain seventh registration batch', globals_, ((4, 0x40),)))
            print('STARTUP_WINMAIN_SEVENTH_REGISTRATION_BATCH_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_LINKED_VECTOR_GROWTH_READY '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908, 0x131c7c4, 0x13260e0, 0x132470c, 0x131e324,
                        0x131c7b0, 0x131c7b4, 0x131c7b8)
            visited.update(verify_global_checkpoint(
                line, 'winmain-linked-vector-growth-ready',
                'WinMain linked-vector growth result', globals_))
            print('STARTUP_WINMAIN_LINKED_VECTOR_GROWTH_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_LINKED_VECTOR_GROWTH_ENTERED '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908, 0x131c7c4, 0x13260e0, 0x132470c, 0x131e324,
                        0x131c7b0, 0x131c7b4, 0x131c7b8)
            visited.update(verify_global_checkpoint(
                line, 'winmain-linked-vector-growth',
                'WinMain linked-vector growth entry', globals_))
            print('STARTUP_WINMAIN_LINKED_VECTOR_GROWTH_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_JOB_VECTORS_READY '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908, 0x131c7c4, 0x13260e0, 0x132470c, 0x131e324,
                        0x131c7b0, 0x131c7b4, 0x131c7b8)
            visited.update(verify_global_checkpoint(
                line, 'winmain-job-vectors', 'WinMain job vectors', globals_))
            print('STARTUP_WINMAIN_JOB_VECTORS_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_JOB_VECTOR_GROWTH_ENTERED '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908, 0x131c7c4, 0x13260e0, 0x132470c, 0x131e324,
                        0x131c7b0, 0x131c7b4, 0x131c7b8)
            visited.update(verify_global_checkpoint(
                line, 'winmain-job-vector-growth',
                'WinMain job-vector growth entry', globals_,
                ((0, 0x10),), ('args',)))
            print('STARTUP_WINMAIN_JOB_VECTOR_GROWTH_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_SIXTH_REGISTRATION_BATCH_READY '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908, 0x131c7c4, 0x13260e0, 0x132470c)
            visited.update(verify_pointer_checkpoint(
                line, 'winmain-sixth-registration-batch',
                'WinMain sixth registration batch', globals_, ((4, 0x40),)))
            print('STARTUP_WINMAIN_SIXTH_REGISTRATION_BATCH_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_FIFTH_REGISTRATION_BATCH_READY '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908, 0x131c7c4, 0x13260e0)
            visited.update(verify_pointer_checkpoint(
                line, 'winmain-fifth-registration-batch',
                'WinMain fifth registration batch', globals_, ((4, 0x40),)))
            print('STARTUP_WINMAIN_FIFTH_REGISTRATION_BATCH_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_PAIRED_VECTOR_GROWTH_ENTERED '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908, 0x131c7c4, 0x13260e0)
            visited.update(verify_global_checkpoint(
                line, 'winmain-paired-vector-growth',
                'WinMain paired-vector growth entry', globals_,
                ((0, 0x10),), ('args',)))
            print('STARTUP_WINMAIN_PAIRED_VECTOR_GROWTH_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_FOURTH_DESCRIPTOR_BATCH_READY '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908, 0x131c7c4)
            visited.update(verify_pointer_checkpoint(
                line, 'winmain-fourth-descriptor-batch',
                'WinMain fourth descriptor batch', globals_, ((4, 0x40),)))
            print('STARTUP_WINMAIN_FOURTH_DESCRIPTOR_BATCH_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_THIRD_DESCRIPTOR_BATCH_READY '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908, 0x131c7c4)
            visited.update(verify_pointer_checkpoint(
                line, 'winmain-third-descriptor-batch',
                'WinMain third descriptor batch', globals_, ((4, 0x40),)))
            print('STARTUP_WINMAIN_THIRD_DESCRIPTOR_BATCH_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_SECOND_DESCRIPTOR_BATCH_READY '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908)
            visited.update(verify_pointer_checkpoint(
                line, 'winmain-second-descriptor-batch',
                'WinMain second descriptor batch', globals_, ((4, 0x40),)))
            print('STARTUP_WINMAIN_SECOND_DESCRIPTOR_BATCH_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_FIRST_DESCRIPTOR_BATCH_READY '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908)
            visited.update(verify_global_checkpoint(
                line, 'winmain-first-descriptor-batch',
                'WinMain first descriptor batch', globals_))
            print('STARTUP_WINMAIN_FIRST_DESCRIPTOR_BATCH_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_SECOND_DESCRIPTOR_ENTERED '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908)
            visited.update(verify_global_checkpoint(
                line, 'winmain-second-descriptor', 'WinMain second descriptor entry', globals_))
            print('STARTUP_WINMAIN_SECOND_DESCRIPTOR_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_REGISTRY_GROWTH_ENTERED '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908)
            visited.update(verify_global_checkpoint(
                line, 'winmain-registry-growth', 'WinMain registry growth entry',
                globals_, ((0, 0x10),), ('args',)))
            print('STARTUP_WINMAIN_REGISTRY_GROWTH_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_FIRST_DESCRIPTOR_REGISTERED '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908)
            visited.update(verify_global_checkpoint(
                line, 'winmain-first-descriptor-register',
                'WinMain first descriptor registration', globals_,
                ((0, 0x10),), ('args',)))
            print('STARTUP_WINMAIN_FIRST_DESCRIPTOR_REGISTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_FIRST_DESCRIPTOR_ENTERED '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908)
            visited.update(verify_global_checkpoint(
                line, 'winmain-first-descriptor', 'WinMain first descriptor entry', globals_))
            print('STARTUP_WINMAIN_FIRST_DESCRIPTOR_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_REGISTRY_LIST_ENTERED '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c,
                        0x131a908)
            visited.update(verify_global_checkpoint(
                line, 'winmain-registry-list', 'WinMain registry-list entry', globals_))
            print('STARTUP_WINMAIN_REGISTRY_LIST_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_REGISTRY_HELPER_ENTERED '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4, 0x132371c)
            visited.update(verify_pointer_checkpoint(
                line, 'winmain-registry-helper', 'WinMain registry-helper entry',
                globals_, ((4, 0x40),)))
            print('STARTUP_WINMAIN_REGISTRY_HELPER_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_FIRST_REGISTRATION_CHILD_ENTERED '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88, 0x13273a4)
            visited.update(verify_pointer_checkpoint(
                line, 'winmain-first-registration-child',
                'WinMain first registration-child entry', globals_, ((4, 0x40),)))
            print('STARTUP_WINMAIN_FIRST_REGISTRATION_CHILD_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_FIRST_REGISTRATION_GROUP_ENTERED '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c, 0x134da88)
            visited.update(verify_pointer_checkpoint(
                line, 'winmain-first-registration-group',
                'WinMain first registration-group entry', globals_, ((4, 0x40),)))
            print('STARTUP_WINMAIN_FIRST_REGISTRATION_GROUP_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_FIRST_SUBSYSTEM_ENTERED '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968,
                        0x128cb34, 0x131632c)
            visited.update(verify_pointer_checkpoint(
                line, 'winmain-first-subsystem', 'WinMain first-subsystem entry',
                globals_, ((4, 0x40),)))
            print('STARTUP_WINMAIN_FIRST_SUBSYSTEM_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_SUBSYSTEM_TABLE_ENTERED '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968, 0x128cb34)
            visited.update(verify_pointer_checkpoint(
                line, 'winmain-subsystem-table', 'WinMain subsystem-table entry',
                globals_, ((4, 0x40),)))
            print('STARTUP_WINMAIN_SUBSYSTEM_TABLE_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_COMMAND_LINE_READY '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968, 0x128cb34)
            visited.update(verify_global_checkpoint(
                line, 'winmain-command-line', 'WinMain command-line string initialization', globals_,
                ((0x54, 0x20),), ('local54',)))
            print('STARTUP_WINMAIN_COMMAND_LINE_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_CLOCK_READY '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
                        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968, 0x128cb34)
            visited.update(verify_global_checkpoint(
                line, 'winmain-clock', 'WinMain clock initialization', globals_))
            print('STARTUP_WINMAIN_CLOCK_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_TIMER_READY '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048, 0x128d438, 0x1317f08)
            visited.update(verify_global_checkpoint(
                line, 'winmain-timer', 'WinMain timer initialization', globals_))
            print('STARTUP_WINMAIN_TIMER_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_HANDLERS_READY '):
            globals_ = (0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048, 0x128d438, 0x1317f08)
            visited.update(verify_global_checkpoint(
                line, 'winmain-handlers', 'WinMain handler initialization', globals_))
            print('STARTUP_WINMAIN_HANDLERS_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_MODULE_READY '):
            visited.update(verify_global_checkpoint(
                line, 'winmain-module', 'WinMain module-handle initialization', (0x134e354,)))
            print('STARTUP_WINMAIN_MODULE_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINMAIN_ENTERED '):
            visited.update(verify_continuous_checkpoint(line, 'winmain', 'WinMain entry'))
            print('STARTUP_WINMAIN_ENTERED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_WINCMDLN_RETURNED '):
            visited.update(verify_continuous_checkpoint(line, 'wincmdln', '__wincmdln'))
            print('STARTUP_WINCMDLN_RETURNED original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CINIT_RETURNED '):
            visited.update(verify_continuous_checkpoint(line, 'post-cinit', 'post-__cinit'))
            print('STARTUP_CINIT_RETURNED original-x86=MATCH')
            continue
        if (line.startswith('STARTUP_CONSTRUCTOR_') and '_READY ' in line
                and int(line.split('_')[2]) in BATCHED_CONSTRUCTOR_CHECKPOINTS):
            number = int(line.split('_')[2])
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            track_dirty = number == dirty_checkpoint
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_batch_case=True, dirty_memory=track_dirty)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['state'], fields['heap'], fields['callbacks'], fields['dirty'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected:
                names = ('stack', 'frame', 'eax', 'next', 'state@01327000', 'heap@00080000', 'callbacks', 'dirty-pages', 'calls')
                for name, actual_value, expected_value in zip(names, actual, expected):
                    if actual_value == expected_value:
                        continue
                    if isinstance(actual_value, str) and isinstance(expected_value, str):
                        if name == 'dirty-pages':
                            actual_pages = actual_value.split(',') if actual_value != '-' else []
                            expected_pages = expected_value.split(',') if expected_value != '-' else []
                            limit = min(len(actual_pages), len(expected_pages))
                            offset = next((i for i in range(limit) if actual_pages[i] != expected_pages[i]), limit)
                            actual_page = actual_pages[offset] if offset < len(actual_pages) else '<end>'
                            expected_page = expected_pages[offset] if offset < len(expected_pages) else '<end>'
                            actual_parts, expected_parts = actual_page.split(':'), expected_page.split(':')
                            if (len(actual_parts) == 3 and len(expected_parts) == 3
                                    and actual_parts[0] == expected_parts[0]):
                                actual_bytes, expected_bytes = actual_parts[2], expected_parts[2]
                                byte_count = min(len(actual_bytes), len(expected_bytes)) // 2
                                byte_offset = next((i for i in range(byte_count)
                                    if actual_bytes[2*i:2*i+2] != expected_bytes[2*i:2*i+2]), byte_count)
                                actual_byte = actual_bytes[2*byte_offset:2*byte_offset+2] if byte_offset < len(actual_bytes)//2 else '<end>'
                                expected_byte = expected_bytes[2*byte_offset:2*byte_offset+2] if byte_offset < len(expected_bytes)//2 else '<end>'
                                address = int(actual_parts[0], 16) + byte_offset
                                raise RuntimeError(f'constructor batch {number} first divergence: memory[{address:08x}] actual={actual_byte} original={expected_byte}')
                            raise RuntimeError(f'constructor batch {number} first divergence: dirty-pages[{offset}] actual={actual_page} original={expected_page}')
                        limit = min(len(actual_value), len(expected_value)) // 2
                        offset = next((i for i in range(limit) if actual_value[2*i:2*i+2] != expected_value[2*i:2*i+2]), limit)
                        actual_byte = actual_value[2*offset:2*offset+2] if offset < len(actual_value)//2 else '<end>'
                        expected_byte = expected_value[2*offset:2*offset+2] if offset < len(expected_value)//2 else '<end>'
                        raise RuntimeError(f'constructor batch {number} first divergence: {name}+{offset:#x} actual={actual_byte} original={expected_byte}')
                    if isinstance(actual_value, list) and isinstance(expected_value, list):
                        limit = min(len(actual_value), len(expected_value))
                        offset = next((i for i in range(limit) if actual_value[i] != expected_value[i]), limit)
                        actual_item = actual_value[offset] if offset < len(actual_value) else '<end>'
                        expected_item = expected_value[offset] if offset < len(expected_value) else '<end>'
                        raise RuntimeError(f'constructor batch {number} first divergence: {name}[{offset}] actual={actual_item} original={expected_item}')
                    raise RuntimeError(f'constructor batch {number} first divergence: {name} actual={actual_value} original={expected_value}')
                raise RuntimeError(f'constructor batch {number} mismatch')
            visited.update(trace); batched_constructor_cases += 1; print(f'STARTUP_CONSTRUCTOR_{number:03}_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_455_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_four_hundred_fifty_five_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['state'], fields['heap'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor four-hundred-fifty-five mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_four_hundred_fifty_five_cases += 1; print('STARTUP_CONSTRUCTOR_455_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_454_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_four_hundred_fifty_four_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['state'], fields['heap'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor four-hundred-fifty-four mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_four_hundred_fifty_four_cases += 1; print('STARTUP_CONSTRUCTOR_454_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_416_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_four_hundred_sixteen_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['state'], fields['heap'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor four-hundred-sixteen mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_four_hundred_sixteen_cases += 1; print('STARTUP_CONSTRUCTOR_416_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_401_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_four_hundred_one_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['state'], fields['heap'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor four-hundred-one mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_four_hundred_one_cases += 1; print('STARTUP_CONSTRUCTOR_401_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_400_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_four_hundred_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['state'], fields['heap'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor four-hundred mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_four_hundred_cases += 1; print('STARTUP_CONSTRUCTOR_400_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_388_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_three_hundred_eighty_eight_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['state'], fields['heap'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor three-hundred-eighty-eight mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_three_hundred_eighty_eight_cases += 1; print('STARTUP_CONSTRUCTOR_388_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_354_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_three_hundred_fifty_four_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['state'], fields['heap'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor three-hundred-fifty-four mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_three_hundred_fifty_four_cases += 1; print('STARTUP_CONSTRUCTOR_354_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_345_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_three_hundred_forty_five_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['state'], fields['heap'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor three-hundred-forty-five mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_three_hundred_forty_five_cases += 1; print('STARTUP_CONSTRUCTOR_345_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_340_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_three_hundred_forty_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['state'], fields['heap'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor three-hundred-forty mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_three_hundred_forty_cases += 1; print('STARTUP_CONSTRUCTOR_340_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_336_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_three_hundred_thirty_six_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['state'], fields['heap'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor three-hundred-thirty-six mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_three_hundred_thirty_six_cases += 1; print('STARTUP_CONSTRUCTOR_336_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_326_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_three_hundred_twenty_six_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['state'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor three-hundred-twenty-six mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_three_hundred_twenty_six_cases += 1; print('STARTUP_CONSTRUCTOR_326_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_321_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_three_hundred_twenty_one_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['state'], fields['heap'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor three-hundred-twenty-one mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_three_hundred_twenty_one_cases += 1; print('STARTUP_CONSTRUCTOR_321_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_305_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_three_hundred_five_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['state'], fields['heap'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor three-hundred-five mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_three_hundred_five_cases += 1; print('STARTUP_CONSTRUCTOR_305_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_284_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_two_hundred_eighty_four_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next','registry_object')) + ([int(x,16) for x in fields['registry'].split(',')], fields['registry_data'], fields['state'], fields['heap'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor two-hundred-eighty-four mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_two_hundred_eighty_four_cases += 1; print('STARTUP_CONSTRUCTOR_284_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_268_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_two_hundred_sixty_eight_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + ([int(x,16) for x in fields['registry'].split(',')], fields['state'], fields['heap'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor two-hundred-sixty-eight mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_two_hundred_sixty_eight_cases += 1; print('STARTUP_CONSTRUCTOR_268_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_267_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_two_hundred_sixty_seven_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['state'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor two-hundred-sixty-seven mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_two_hundred_sixty_seven_cases += 1; print('STARTUP_CONSTRUCTOR_267_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_233_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_two_hundred_thirty_three_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['state'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor two-hundred-thirty-three mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_two_hundred_thirty_three_cases += 1; print('STARTUP_CONSTRUCTOR_233_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_229_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_two_hundred_twenty_nine_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['state'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor two-hundred-twenty-nine mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_two_hundred_twenty_nine_cases += 1; print('STARTUP_CONSTRUCTOR_229_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_187_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_one_hundred_eighty_seven_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['state'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor one-hundred-eighty-seven mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_one_hundred_eighty_seven_cases += 1; print('STARTUP_CONSTRUCTOR_187_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_185_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_one_hundred_eighty_five_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['state'], fields['heap'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor one-hundred-eighty-five mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_one_hundred_eighty_five_cases += 1; print('STARTUP_CONSTRUCTOR_185_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_178_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_one_hundred_seventy_eight_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['state'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor one-hundred-seventy-eight mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_one_hundred_seventy_eight_cases += 1; print('STARTUP_CONSTRUCTOR_178_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_168_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_one_hundred_sixty_eight_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['state'], fields['heap'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor one-hundred-sixty-eight mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_one_hundred_sixty_eight_cases += 1; print('STARTUP_CONSTRUCTOR_168_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_164_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_one_hundred_sixty_four_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['state'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor one-hundred-sixty-four mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_one_hundred_sixty_four_cases += 1; print('STARTUP_CONSTRUCTOR_164_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_156_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_one_hundred_fifty_six_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['state'], fields['heap'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor one-hundred-fifty-six mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_one_hundred_fifty_six_cases += 1; print('STARTUP_CONSTRUCTOR_156_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_154_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_one_hundred_fifty_four_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['state'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor one-hundred-fifty-four mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_one_hundred_fifty_four_cases += 1; print('STARTUP_CONSTRUCTOR_154_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_150_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16); variant = int(fields['variant'])
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_one_hundred_fifty_case=variant+1)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['state'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor one-hundred-fifty mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_one_hundred_fifty_cases += 1; print('STARTUP_CONSTRUCTOR_150_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_148_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_one_hundred_forty_eight_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','value')) + ([int(x,16) for x in fields['calls'].split(',') if x],)
            if actual != expected: raise RuntimeError(f'constructor one-hundred-forty-eight mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_one_hundred_forty_eight_cases += 1; print('STARTUP_CONSTRUCTOR_148_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_147_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_one_hundred_forty_seven_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['state'], fields['heap'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor one-hundred-forty-seven mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_one_hundred_forty_seven_cases += 1; print('STARTUP_CONSTRUCTOR_147_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_146_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_one_hundred_forty_six_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['state'], fields['heap'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor one-hundred-forty-six mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_one_hundred_forty_six_cases += 1; print('STARTUP_CONSTRUCTOR_146_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_145_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_one_hundred_forty_five_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['state'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor one-hundred-forty-five mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_one_hundred_forty_five_cases += 1; print('STARTUP_CONSTRUCTOR_145_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_144_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16); variant = int(fields['variant'])
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_one_hundred_forty_four_case=variant+1)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['state'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor one-hundred-forty-four mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_one_hundred_forty_four_cases += 1; print('STARTUP_CONSTRUCTOR_144_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_143_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16); variant = int(fields['variant'])
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_one_hundred_forty_three_case=variant+1)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['state'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor one-hundred-forty-three mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_one_hundred_forty_three_cases += 1; print('STARTUP_CONSTRUCTOR_143_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_137_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16); variant = int(fields['variant'])
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_one_hundred_thirty_seven_case=variant+1)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['state'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor one-hundred-thirty-seven mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_one_hundred_thirty_seven_cases += 1; print('STARTUP_CONSTRUCTOR_137_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_131_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            variant = int(fields['variant'])
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_one_hundred_thirty_one_case=variant+1)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['object'], fields['callback'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor one-hundred-thirty-one mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_one_hundred_thirty_one_cases += 1; print('STARTUP_CONSTRUCTOR_131_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_130_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_one_hundred_thirty_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['object'], fields['string'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor one-hundred-thirty mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_one_hundred_thirty_cases += 1; print('STARTUP_CONSTRUCTOR_130_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_129_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_one_hundred_twenty_nine_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['object'], fields['string'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor one-hundred-twenty-nine mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_one_hundred_twenty_nine_cases += 1; print('STARTUP_CONSTRUCTOR_129_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_128_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_one_hundred_twenty_eight_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['state'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor one-hundred-twenty-eight mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_one_hundred_twenty_eight_cases += 1; print('STARTUP_CONSTRUCTOR_128_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_117_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_one_hundred_seventeen_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next','tail_start')) + (fields['object'], fields['heap_tail'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor one-hundred-seventeen mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_one_hundred_seventeen_cases += 1; print('STARTUP_CONSTRUCTOR_117_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_116_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_one_hundred_sixteen_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['state'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor one-hundred-sixteen mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_one_hundred_sixteen_cases += 1; print('STARTUP_CONSTRUCTOR_116_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_111_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_one_hundred_eleven_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['state'], fields['string'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor one-hundred-eleven mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_one_hundred_eleven_cases += 1; print('STARTUP_CONSTRUCTOR_111_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_110_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_one_hundred_ten_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['state'], fields['globals'], fields['object'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor one-hundred-ten mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_one_hundred_ten_cases += 1; print('STARTUP_CONSTRUCTOR_110_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_102_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_one_hundred_two_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['state'], fields['string'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor one-hundred-two mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_one_hundred_two_cases += 1; print('STARTUP_CONSTRUCTOR_102_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_092_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_ninety_two_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next','counter')) + (fields['object'], fields['items'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor ninety-two mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_ninety_two_cases += 1; print('STARTUP_CONSTRUCTOR_092_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_091_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_ninety_one_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['state'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor ninety-one mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_ninety_one_cases += 1; print('STARTUP_CONSTRUCTOR_091_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_087_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_eighty_seven_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next','counter')) + (fields['state'], fields['string'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor eighty-seven mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_eighty_seven_cases += 1; print('STARTUP_CONSTRUCTOR_087_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_074_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_seventy_four_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','count_a','count_b')) + (fields['object'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor seventy-four mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_seventy_four_cases += 1; print('STARTUP_CONSTRUCTOR_074_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_073_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_seventy_three_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['objects'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor seventy-three mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_seventy_three_cases += 1; print('STARTUP_CONSTRUCTOR_073_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_065_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_sixty_five_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['objects'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor sixty-five mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_sixty_five_cases += 1; print('STARTUP_CONSTRUCTOR_065_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_062_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_sixty_two_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['object'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor sixty-two mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_sixty_two_cases += 1; print('STARTUP_CONSTRUCTOR_062_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_061_READY '):
            fields = dict(item.split('=') for item in line.split()[1:]); stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_sixty_one_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['object'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor sixty-one mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_sixty_one_cases += 1; print('STARTUP_CONSTRUCTOR_061_READY original-x86=MATCH'); continue
        if line.startswith('STARTUP_CONSTRUCTOR_060_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            variant = int(fields['variant'])
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_sixty_case=variant+1)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next','object')) + (fields['singleton'], fields['items'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor sixty mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_sixty_cases += 1
            print('STARTUP_CONSTRUCTOR_060_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_059_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_fifty_nine_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['object'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor fifty-nine mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_fifty_nine_cases += 1
            print('STARTUP_CONSTRUCTOR_059_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_058_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_fifty_eight_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','value')) + ([int(x,16) for x in fields['calls'].split(',') if x],)
            if actual != expected: raise RuntimeError(f'constructor fifty-eight mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_fifty_eight_cases += 1
            print('STARTUP_CONSTRUCTOR_058_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_057_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            variant = int(fields['variant'])
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_fifty_seven_case=variant+1)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next','item')) + (fields['singleton'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor fifty-seven mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_fifty_seven_cases += 1
            print('STARTUP_CONSTRUCTOR_057_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_056_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_fifty_six_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','object','counter')) + (fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor fifty-six mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_fifty_six_cases += 1
            print('STARTUP_CONSTRUCTOR_056_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_055_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_fifty_five_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor fifty-five mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_fifty_five_cases += 1
            print('STARTUP_CONSTRUCTOR_055_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_053_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_fifty_three_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','module','function')) + (fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor fifty-three mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_fifty_three_cases += 1
            print('STARTUP_CONSTRUCTOR_053_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_052_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_fifty_two_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['object'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor fifty-two mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_fifty_two_cases += 1
            print('STARTUP_CONSTRUCTOR_052_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_051_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_fifty_one_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + (fields['vector'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor fifty-one mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_fifty_one_cases += 1
            print('STARTUP_CONSTRUCTOR_051_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_050_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_fifty_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','shared','next')) + (fields['object'], fields['manager'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor fifty mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_fifty_cases += 1
            print('STARTUP_CONSTRUCTOR_050_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_049_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_forty_nine_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','shared','next')) + (fields['object'], fields['manager'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor forty-nine mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_forty_nine_cases += 1
            print('STARTUP_CONSTRUCTOR_049_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_048_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_forty_eight_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','shared','next')) + (fields['object'], fields['manager'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor forty-eight mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_forty_eight_cases += 1
            print('STARTUP_CONSTRUCTOR_048_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_047_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_forty_seven_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','shared','next')) + (fields['object'], fields['manager'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor forty-seven mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_forty_seven_cases += 1
            print('STARTUP_CONSTRUCTOR_047_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_046_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_forty_six_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','pointer')) + (fields['object'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor forty-six mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_forty_six_cases += 1
            print('STARTUP_CONSTRUCTOR_046_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_045_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            variant = int(fields['variant'])
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_forty_five_case=variant + 1)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','source')) + (fields['object'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor forty-five mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_forty_five_cases += 1
            print('STARTUP_CONSTRUCTOR_045_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_044_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_forty_four_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['object'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor forty-four mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_forty_four_cases += 1
            print('STARTUP_CONSTRUCTOR_044_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_043_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_forty_three_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','counter')) + (fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor forty-three mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_forty_three_cases += 1
            print('STARTUP_CONSTRUCTOR_043_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_041_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_forty_one_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['objects'], fields['scalars'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor forty-one mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_forty_one_cases += 1
            print('STARTUP_CONSTRUCTOR_041_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_037_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_thirty_seven_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['digest'],) + tuple(int(fields[key],16) for key in ('scalar','pool','interned')) + (fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor thirty-seven mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_thirty_seven_cases += 1
            print('STARTUP_CONSTRUCTOR_037_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_033_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_thirty_three_case=True)
            timer = fields['timer']
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (int(timer[:8],16), int(timer[8:],16), [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor thirty-three mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_thirty_three_cases += 1
            print('STARTUP_CONSTRUCTOR_033_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_032_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_thirty_two_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['globals'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor thirty-two mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_thirty_two_cases += 1
            print('STARTUP_CONSTRUCTOR_032_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_025_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_twenty_five_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['object'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor twenty-five mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_twenty_five_cases += 1
            print('STARTUP_CONSTRUCTOR_025_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_024_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_twenty_four_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor twenty-four mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_twenty_four_cases += 1
            print('STARTUP_CONSTRUCTOR_024_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_022_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            variant = int(fields['variant'])
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_twenty_two_case=True, constructor_twenty_two_seed=variant)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','head')) + (fields['objects'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor twenty-two mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_twenty_two_cases += 1
            print('STARTUP_CONSTRUCTOR_022_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_012_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_twelve_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['objects'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor twelve mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_twelve_cases += 1
            print('STARTUP_CONSTRUCTOR_012_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_009_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_nine_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['object'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor nine mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_nine_cases += 1
            print('STARTUP_CONSTRUCTOR_009_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_008_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_eight_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['objects'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor eight mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_eight_cases += 1
            print('STARTUP_CONSTRUCTOR_008_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_004_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_four_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','pool')) + (fields['object'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor four mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_four_cases += 1
            print('STARTUP_CONSTRUCTOR_004_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_003_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_three_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['object'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor three mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_three_cases += 1
            print('STARTUP_CONSTRUCTOR_003_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_002_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_two_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + (fields['object'], fields['callbacks'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'constructor two mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_two_cases += 1
            print('STARTUP_CONSTRUCTOR_002_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CONSTRUCTOR_001_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, constructor_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','lhs','rhs','result')) + ([int(x,16) for x in fields['calls'].split(',') if x],)
            if actual != expected: raise RuntimeError(f'constructor mismatch: actual={actual}; original={expected}')
            visited.update(trace); constructor_cases += 1
            print('STARTUP_CONSTRUCTOR_001_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_ATEXIT_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, atexit_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','begin','end','encoded_begin','encoded_end')) + (fields['data'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'atexit mismatch: actual={actual}; original={expected}')
            visited.update(trace); atexit_cases += 1
            print('STARTUP_ATEXIT_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_PREINITIALIZERS_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, preinitializer_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','next')) + ([int(x,16) for x in fields['fields'].split(',') if x], fields['data'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'preinitializer mismatch: actual={actual}; original={expected}')
            visited.update(trace); preinitializer_cases += 1
            print('STARTUP_PREINITIALIZERS_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_CINIT_POINTERS_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, cinit_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax')) + ([int(x,16) for x in fields['pointers'].split(',') if x], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'cinit pointer mismatch: actual={actual}; original={expected}')
            visited.update(trace); cinit_cases += 1
            print('STARTUP_CINIT_POINTERS_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_ENVP_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, envp_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','envp','initialized','next')) + ([int(x,16) for x in fields['pointers'].split(',') if x], fields['data'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'envp mismatch: actual={actual}; original={expected}')
            visited.update(trace); envp_cases += 1
            print(f'STARTUP_ENVP_READY envp={actual[3]:08x} original-x86=MATCH')
            continue
        if line.startswith('STARTUP_ARGV_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, argv_case=True)
            actual = tuple(int(fields[key],16) for key in ('stack','frame','eax','argc','argv','next')) + ([int(x,16) for x in fields['pointers'].split(',') if x], fields['data'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'argv mismatch: actual={actual}; original={expected}')
            visited.update(trace); argv_cases += 1
            print(f'STARTUP_ARGV_READY argc={actual[3]} argv={actual[4]:08x} original-x86=MATCH')
            continue
        if line.startswith('STARTUP_ENVIRONMENT_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            variant = int(fields['variant'], 16)
            stop = int(fields['stop'], 16)
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=34, environment_variant=variant)
            actual = tuple(int(fields[key], 16) for key in ('stack','frame','eax','command','environment','next')) + (fields['data'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'environment mismatch variant={variant}; actual={actual}; original={expected}')
            visited.update(trace); environment_cases += 1
            print(f'STARTUP_ENVIRONMENT_READY variant={variant} environment={actual[4]:08x} original-x86=MATCH')
            continue
        if line.startswith('STARTUP_LOCALE_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            expected, trace = original(image, 0xbb40e64e, 0x12345678, locale_case=True)
            actual = (int(fields['eax'],16), int(fields['stack'],16), fields['data'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'locale mismatch: actual={actual}; original={expected}')
            visited.update(trace); locale_cases += 1
            print('STARTUP_LOCALE_READY original-x86=MATCH')
            continue
        if line.startswith('STARTUP_ALLOCATOR_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            variant = int(fields['variant'])
            expected, trace = original(image, 0xbb40e64e, 0x12345678, allocator_variant=variant)
            actual = tuple(int(fields[key], 16) for key in ('eax', 'stack', 'error', 'next')) + (int(fields['attempts']), fields['heap'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected: raise RuntimeError(f'allocator mismatch variant={variant}; actual={actual}; original={expected}')
            visited.update(trace)
            allocator_cases += 1
            print(f'STARTUP_ALLOCATOR_READY variant={variant} eax={actual[0]:08x} attempts={actual[4]} original-x86=MATCH')
            continue
        if line.startswith('STARTUP_RUNTIME_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop, variant = (int(fields[key], 16) for key in ('stop', 'variant'))
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop=stop, runtime_variant=variant)
            actual = tuple(int(fields[key], 16) for key in ('stack', 'frame')) + tuple([int(x,16) for x in fields[key].split(',') if x] for key in ('state', 'calls')) + (fields['locks'], fields['thread'], fields['files'])
            if actual != expected: raise RuntimeError(f'runtime mismatch: {line}; original={expected}')
            visited.update(trace)
            runtime_cases += 1
            print(f'STARTUP_RUNTIME_READY variant={variant} stop={stop:08x} eax={actual[2][0]:08x} calls={len(actual[3])} original-x86=MATCH')
            continue
        if line.startswith('STARTUP_FRAME_READY '):
            fields = dict(item.split('=') for item in line.split()[1:])
            stop, variant, previous = (int(fields[key], 16) for key in ('stop', 'variant', 'previous'))
            expected, trace = original(image, 0xbb40e64e, 0x12345678, stop, variant, previous)
            actual = tuple(int(fields[key], 16) for key in ('stack', 'frame', 'head')) + (fields['snapshot'], [int(x,16) for x in fields['calls'].split(',') if x])
            if actual != expected:
                raise RuntimeError(f'frame mismatch: {line}; original={expected}')
            visited.update(trace)
            frame_cases += 1
            print(f'STARTUP_FRAME_READY stop={stop:08x} variant={variant} stack={actual[0]:08x} frame={actual[1]:08x} head={actual[2]:08x} original-x86=MATCH')
            continue
        if not line.startswith('STARTUP_COOKIE_READY '):
            continue
        fields = dict(item.split('=') for item in line.split()[1:])
        initial, entropy = (int(fields[key], 16) for key in ('initial', 'entropy'))
        expected, trace = original(image, initial, entropy)
        visited.update(trace)
        actual = tuple(int(fields[key], 16) for key in ('cookie', 'complement', 'stack')) + ([int(x, 16) for x in fields['calls'].split(',') if x],)
        if actual != expected:
            raise RuntimeError(f'x86 mismatch: {line}; original={expected}')
        cases += 1
        print(line + ' original-x86=MATCH')
    if verify_only:
        print(f'PASS: targeted original-x86 comparison for {verify_only}')
        return
    if cases != 6:
        raise RuntimeError(f'expected six comparison cases, got {cases}')
    if frame_cases != 12:
        raise RuntimeError(f'expected twelve frame cases, got {frame_cases}')
    if runtime_cases != 34: raise RuntimeError(f'expected 34 runtime cases, got {runtime_cases}')
    if allocator_cases != 6: raise RuntimeError(f'expected six allocator cases, got {allocator_cases}')
    if locale_cases != 1: raise RuntimeError(f'expected one locale case, got {locale_cases}')
    if environment_cases != 2: raise RuntimeError(f'expected two environment cases, got {environment_cases}')
    if argv_cases != 1: raise RuntimeError(f'expected one argv case, got {argv_cases}')
    if envp_cases != 1: raise RuntimeError(f'expected one envp case, got {envp_cases}')
    if cinit_cases != 1: raise RuntimeError(f'expected one cinit case, got {cinit_cases}')
    if preinitializer_cases != 1: raise RuntimeError(f'expected one preinitializer case, got {preinitializer_cases}')
    if atexit_cases != 1: raise RuntimeError(f'expected one atexit case, got {atexit_cases}')
    if constructor_cases != 1: raise RuntimeError(f'expected one constructor case, got {constructor_cases}')
    if constructor_two_cases != 1: raise RuntimeError(f'expected one constructor two case, got {constructor_two_cases}')
    if constructor_three_cases != 1: raise RuntimeError(f'expected one constructor three case, got {constructor_three_cases}')
    if constructor_four_cases != 1: raise RuntimeError(f'expected one constructor four case, got {constructor_four_cases}')
    if constructor_eight_cases != 1: raise RuntimeError(f'expected one constructor eight case, got {constructor_eight_cases}')
    if constructor_nine_cases != 1: raise RuntimeError(f'expected one constructor nine case, got {constructor_nine_cases}')
    if constructor_twelve_cases != 1: raise RuntimeError(f'expected one constructor twelve case, got {constructor_twelve_cases}')
    if constructor_twenty_two_cases != 3: raise RuntimeError(f'expected three constructor twenty-two cases, got {constructor_twenty_two_cases}')
    if constructor_twenty_four_cases != 1: raise RuntimeError(f'expected one constructor twenty-four case, got {constructor_twenty_four_cases}')
    if constructor_twenty_five_cases != 1: raise RuntimeError(f'expected one constructor twenty-five case, got {constructor_twenty_five_cases}')
    if constructor_thirty_two_cases != 1: raise RuntimeError(f'expected one constructor thirty-two case, got {constructor_thirty_two_cases}')
    if constructor_thirty_three_cases != 1: raise RuntimeError(f'expected one constructor thirty-three case, got {constructor_thirty_three_cases}')
    if constructor_thirty_seven_cases != 1: raise RuntimeError(f'expected one constructor thirty-seven case, got {constructor_thirty_seven_cases}')
    if constructor_forty_one_cases != 1: raise RuntimeError(f'expected one constructor forty-one case, got {constructor_forty_one_cases}')
    if constructor_forty_three_cases != 1: raise RuntimeError(f'expected one constructor forty-three case, got {constructor_forty_three_cases}')
    if constructor_forty_four_cases != 1: raise RuntimeError(f'expected one constructor forty-four case, got {constructor_forty_four_cases}')
    if constructor_forty_five_cases != 2: raise RuntimeError(f'expected two constructor forty-five cases, got {constructor_forty_five_cases}')
    if constructor_forty_six_cases != 1: raise RuntimeError(f'expected one constructor forty-six case, got {constructor_forty_six_cases}')
    if constructor_forty_seven_cases != 1: raise RuntimeError(f'expected one constructor forty-seven case, got {constructor_forty_seven_cases}')
    if constructor_forty_eight_cases != 1: raise RuntimeError(f'expected one constructor forty-eight case, got {constructor_forty_eight_cases}')
    if constructor_forty_nine_cases != 1: raise RuntimeError(f'expected one constructor forty-nine case, got {constructor_forty_nine_cases}')
    if constructor_fifty_cases != 1: raise RuntimeError(f'expected one constructor fifty case, got {constructor_fifty_cases}')
    if constructor_fifty_one_cases != 1: raise RuntimeError(f'expected one constructor fifty-one case, got {constructor_fifty_one_cases}')
    if constructor_fifty_two_cases != 1: raise RuntimeError(f'expected one constructor fifty-two case, got {constructor_fifty_two_cases}')
    if constructor_fifty_three_cases != 1: raise RuntimeError(f'expected one constructor fifty-three case, got {constructor_fifty_three_cases}')
    if constructor_fifty_five_cases != 1: raise RuntimeError(f'expected one constructor fifty-five case, got {constructor_fifty_five_cases}')
    if constructor_fifty_six_cases != 1: raise RuntimeError(f'expected one constructor fifty-six case, got {constructor_fifty_six_cases}')
    if constructor_fifty_seven_cases != 2: raise RuntimeError(f'expected two constructor fifty-seven cases, got {constructor_fifty_seven_cases}')
    if constructor_fifty_eight_cases != 1: raise RuntimeError(f'expected one constructor fifty-eight case, got {constructor_fifty_eight_cases}')
    if constructor_fifty_nine_cases != 1: raise RuntimeError(f'expected one constructor fifty-nine case, got {constructor_fifty_nine_cases}')
    if constructor_sixty_cases != 2: raise RuntimeError(f'expected two constructor sixty cases, got {constructor_sixty_cases}')
    if constructor_sixty_one_cases != 1: raise RuntimeError(f'expected one constructor sixty-one case, got {constructor_sixty_one_cases}')
    if constructor_sixty_two_cases != 1: raise RuntimeError(f'expected one constructor sixty-two case, got {constructor_sixty_two_cases}')
    if constructor_sixty_five_cases != 1: raise RuntimeError(f'expected one constructor sixty-five case, got {constructor_sixty_five_cases}')
    if constructor_seventy_three_cases != 1: raise RuntimeError(f'expected one constructor seventy-three case, got {constructor_seventy_three_cases}')
    if constructor_seventy_four_cases != 1: raise RuntimeError(f'expected one constructor seventy-four case, got {constructor_seventy_four_cases}')
    if constructor_eighty_seven_cases != 1: raise RuntimeError(f'expected one constructor eighty-seven case, got {constructor_eighty_seven_cases}')
    if constructor_ninety_one_cases != 1: raise RuntimeError(f'expected one constructor ninety-one case, got {constructor_ninety_one_cases}')
    if constructor_ninety_two_cases != 1: raise RuntimeError(f'expected one constructor ninety-two case, got {constructor_ninety_two_cases}')
    if constructor_one_hundred_two_cases != 1: raise RuntimeError(f'expected one constructor one-hundred-two case, got {constructor_one_hundred_two_cases}')
    if constructor_one_hundred_ten_cases != 1: raise RuntimeError(f'expected one constructor one-hundred-ten case, got {constructor_one_hundred_ten_cases}')
    if constructor_one_hundred_eleven_cases != 1: raise RuntimeError(f'expected one constructor one-hundred-eleven case, got {constructor_one_hundred_eleven_cases}')
    if constructor_one_hundred_sixteen_cases != 1: raise RuntimeError(f'expected one constructor one-hundred-sixteen case, got {constructor_one_hundred_sixteen_cases}')
    if constructor_one_hundred_seventeen_cases != 1: raise RuntimeError(f'expected one constructor one-hundred-seventeen case, got {constructor_one_hundred_seventeen_cases}')
    if constructor_one_hundred_twenty_eight_cases != 1: raise RuntimeError(f'expected one constructor one-hundred-twenty-eight case, got {constructor_one_hundred_twenty_eight_cases}')
    if constructor_one_hundred_twenty_nine_cases != 1: raise RuntimeError(f'expected one constructor one-hundred-twenty-nine case, got {constructor_one_hundred_twenty_nine_cases}')
    if constructor_one_hundred_thirty_cases != 1: raise RuntimeError(f'expected one constructor one-hundred-thirty case, got {constructor_one_hundred_thirty_cases}')
    if constructor_one_hundred_thirty_one_cases != 2: raise RuntimeError(f'expected two constructor one-hundred-thirty-one cases, got {constructor_one_hundred_thirty_one_cases}')
    if constructor_one_hundred_thirty_seven_cases != 2: raise RuntimeError(f'expected two constructor one-hundred-thirty-seven cases, got {constructor_one_hundred_thirty_seven_cases}')
    if constructor_one_hundred_forty_three_cases != 2: raise RuntimeError(f'expected two constructor one-hundred-forty-three cases, got {constructor_one_hundred_forty_three_cases}')
    if constructor_one_hundred_forty_four_cases != 2: raise RuntimeError(f'expected two constructor one-hundred-forty-four cases, got {constructor_one_hundred_forty_four_cases}')
    if constructor_one_hundred_forty_five_cases != 1: raise RuntimeError(f'expected one constructor one-hundred-forty-five case, got {constructor_one_hundred_forty_five_cases}')
    if constructor_one_hundred_forty_six_cases != 1: raise RuntimeError(f'expected one constructor one-hundred-forty-six case, got {constructor_one_hundred_forty_six_cases}')
    if constructor_one_hundred_forty_seven_cases != 1: raise RuntimeError(f'expected one constructor one-hundred-forty-seven case, got {constructor_one_hundred_forty_seven_cases}')
    if constructor_one_hundred_forty_eight_cases != 1: raise RuntimeError(f'expected one constructor one-hundred-forty-eight case, got {constructor_one_hundred_forty_eight_cases}')
    if constructor_one_hundred_fifty_cases != 2: raise RuntimeError(f'expected two constructor one-hundred-fifty cases, got {constructor_one_hundred_fifty_cases}')
    if constructor_one_hundred_fifty_four_cases != 1: raise RuntimeError(f'expected one constructor one-hundred-fifty-four case, got {constructor_one_hundred_fifty_four_cases}')
    if constructor_one_hundred_fifty_six_cases != 1: raise RuntimeError(f'expected one constructor one-hundred-fifty-six case, got {constructor_one_hundred_fifty_six_cases}')
    if constructor_one_hundred_sixty_four_cases != 1: raise RuntimeError(f'expected one constructor one-hundred-sixty-four case, got {constructor_one_hundred_sixty_four_cases}')
    if constructor_one_hundred_sixty_eight_cases != 1: raise RuntimeError(f'expected one constructor one-hundred-sixty-eight case, got {constructor_one_hundred_sixty_eight_cases}')
    if constructor_one_hundred_seventy_eight_cases != 1: raise RuntimeError(f'expected one constructor one-hundred-seventy-eight case, got {constructor_one_hundred_seventy_eight_cases}')
    if constructor_one_hundred_eighty_five_cases != 1: raise RuntimeError(f'expected one constructor one-hundred-eighty-five case, got {constructor_one_hundred_eighty_five_cases}')
    if constructor_one_hundred_eighty_seven_cases != 1: raise RuntimeError(f'expected one constructor one-hundred-eighty-seven case, got {constructor_one_hundred_eighty_seven_cases}')
    if constructor_two_hundred_twenty_nine_cases != 1: raise RuntimeError(f'expected one constructor two-hundred-twenty-nine case, got {constructor_two_hundred_twenty_nine_cases}')
    if constructor_two_hundred_thirty_three_cases != 1: raise RuntimeError(f'expected one constructor two-hundred-thirty-three case, got {constructor_two_hundred_thirty_three_cases}')
    if constructor_two_hundred_sixty_seven_cases != 1: raise RuntimeError(f'expected one constructor two-hundred-sixty-seven case, got {constructor_two_hundred_sixty_seven_cases}')
    if constructor_two_hundred_sixty_eight_cases != 1: raise RuntimeError(f'expected one constructor two-hundred-sixty-eight case, got {constructor_two_hundred_sixty_eight_cases}')
    if constructor_two_hundred_eighty_four_cases != 1: raise RuntimeError(f'expected one constructor two-hundred-eighty-four case, got {constructor_two_hundred_eighty_four_cases}')
    if constructor_three_hundred_five_cases != 1: raise RuntimeError(f'expected one constructor three-hundred-five case, got {constructor_three_hundred_five_cases}')
    if constructor_three_hundred_twenty_one_cases != 1: raise RuntimeError(f'expected one constructor three-hundred-twenty-one case, got {constructor_three_hundred_twenty_one_cases}')
    if constructor_three_hundred_twenty_six_cases != 1: raise RuntimeError(f'expected one constructor three-hundred-twenty-six case, got {constructor_three_hundred_twenty_six_cases}')
    if constructor_three_hundred_thirty_six_cases != 1: raise RuntimeError(f'expected one constructor three-hundred-thirty-six case, got {constructor_three_hundred_thirty_six_cases}')
    if constructor_three_hundred_forty_cases != 1: raise RuntimeError(f'expected one constructor three-hundred-forty case, got {constructor_three_hundred_forty_cases}')
    if constructor_three_hundred_forty_five_cases != 1: raise RuntimeError(f'expected one constructor three-hundred-forty-five case, got {constructor_three_hundred_forty_five_cases}')
    if constructor_three_hundred_fifty_four_cases != 1: raise RuntimeError(f'expected one constructor three-hundred-fifty-four case, got {constructor_three_hundred_fifty_four_cases}')
    if constructor_three_hundred_eighty_eight_cases != 1: raise RuntimeError(f'expected one constructor three-hundred-eighty-eight case, got {constructor_three_hundred_eighty_eight_cases}')
    if constructor_four_hundred_cases != 1: raise RuntimeError(f'expected one constructor four-hundred case, got {constructor_four_hundred_cases}')
    if constructor_four_hundred_one_cases != 1: raise RuntimeError(f'expected one constructor four-hundred-one case, got {constructor_four_hundred_one_cases}')
    if constructor_four_hundred_sixteen_cases != 1: raise RuntimeError(f'expected one constructor four-hundred-sixteen case, got {constructor_four_hundred_sixteen_cases}')
    if constructor_four_hundred_fifty_four_cases != 1: raise RuntimeError(f'expected one constructor four-hundred-fifty-four case, got {constructor_four_hundred_fifty_four_cases}')
    if constructor_four_hundred_fifty_five_cases != 1: raise RuntimeError(f'expected one constructor four-hundred-fifty-five case, got {constructor_four_hundred_fifty_five_cases}')
    if batched_constructor_cases != len(BATCHED_CONSTRUCTOR_CHECKPOINTS): raise RuntimeError(f'expected {len(BATCHED_CONSTRUCTOR_CHECKPOINTS)} batched constructor cases, got {batched_constructor_cases}')
    from startup_lift import (TRANSLATED_UNVERIFIED, automatic_function_roots,
                              discover, RANGES, startup_stops)
    code = discover(image, ENTRY, RANGES, startup_stops(image), IMPORTS,
                    indirect_targets=startup_indirect_targets(image, RANGES),
                    auto_function_roots=automatic_function_roots(image))
    missing = set(code)-visited
    unexpected = missing - TRANSLATED_UNVERIFIED
    if unexpected:
        raise RuntimeError(f'unexercised instructions outside translated-unverified set: {sorted(unexpected)}')
    if missing:
        print(f'INFO: {len(missing)} translated instructions are explicitly not execution-verified')
    print(f'PASS: {cases} cookie, {frame_cases} frame, {runtime_cases} runtime, {allocator_cases} allocator, {locale_cases} locale, {environment_cases} environment, {argv_cases} argv, {envp_cases} envp, {cinit_cases} cinit, {preinitializer_cases} preinitializer, {atexit_cases} atexit, {constructor_cases + constructor_two_cases + constructor_three_cases + constructor_four_cases + constructor_eight_cases + constructor_nine_cases + constructor_twelve_cases + constructor_twenty_two_cases + constructor_twenty_four_cases + constructor_twenty_five_cases + constructor_thirty_two_cases + constructor_thirty_three_cases + constructor_thirty_seven_cases + constructor_forty_one_cases + constructor_forty_three_cases + constructor_forty_four_cases + constructor_forty_five_cases + constructor_forty_six_cases + constructor_forty_seven_cases + constructor_forty_eight_cases + constructor_forty_nine_cases + constructor_fifty_cases + constructor_fifty_one_cases + constructor_fifty_two_cases + constructor_fifty_three_cases + constructor_fifty_five_cases + constructor_fifty_six_cases + constructor_fifty_seven_cases + constructor_fifty_eight_cases + constructor_fifty_nine_cases + constructor_sixty_cases + constructor_sixty_one_cases + constructor_sixty_two_cases + constructor_sixty_five_cases + constructor_seventy_three_cases + constructor_seventy_four_cases + constructor_eighty_seven_cases + constructor_ninety_one_cases + constructor_ninety_two_cases + constructor_one_hundred_two_cases + constructor_one_hundred_ten_cases + constructor_one_hundred_eleven_cases + constructor_one_hundred_sixteen_cases + constructor_one_hundred_seventeen_cases + constructor_one_hundred_twenty_eight_cases + constructor_one_hundred_twenty_nine_cases + constructor_one_hundred_thirty_cases + constructor_one_hundred_thirty_one_cases + constructor_one_hundred_thirty_seven_cases + constructor_one_hundred_forty_three_cases + constructor_one_hundred_forty_four_cases + constructor_one_hundred_forty_five_cases + constructor_one_hundred_forty_six_cases + constructor_one_hundred_forty_seven_cases + constructor_one_hundred_forty_eight_cases + constructor_one_hundred_fifty_cases + constructor_one_hundred_fifty_four_cases + constructor_one_hundred_fifty_six_cases + constructor_one_hundred_sixty_four_cases + constructor_one_hundred_sixty_eight_cases + constructor_one_hundred_seventy_eight_cases + constructor_one_hundred_eighty_five_cases + constructor_one_hundred_eighty_seven_cases + constructor_two_hundred_twenty_nine_cases + constructor_two_hundred_thirty_three_cases + constructor_two_hundred_sixty_seven_cases + constructor_two_hundred_sixty_eight_cases + constructor_two_hundred_eighty_four_cases + constructor_three_hundred_five_cases + constructor_three_hundred_twenty_one_cases + constructor_three_hundred_twenty_six_cases + constructor_three_hundred_thirty_six_cases + constructor_three_hundred_forty_cases + constructor_three_hundred_forty_five_cases + constructor_three_hundred_fifty_four_cases + constructor_three_hundred_eighty_eight_cases + constructor_four_hundred_cases + constructor_four_hundred_one_cases + constructor_four_hundred_sixteen_cases + constructor_four_hundred_fifty_four_cases + constructor_four_hundred_fifty_five_cases + constructor_four_hundred_fifty_six_cases + constructor_four_hundred_fifty_seven_cases + constructor_four_hundred_fifty_eight_cases + constructor_four_hundred_fifty_nine_cases + constructor_four_hundred_sixty_cases + constructor_four_hundred_sixty_five_cases + constructor_four_hundred_sixty_six_cases + constructor_four_hundred_seventy_one_cases + batched_constructor_cases} constructor original-x86 comparisons; {len(code)} translated, {len(code)-len(missing)} execution-verified.')

if __name__ == '__main__':
    main()

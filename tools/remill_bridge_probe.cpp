// Isolated x86 ABI probe. The installed Remill header owns the State layout.
#include <cstring>
#include <cstdlib>
#include "remill/Arch/X86/Runtime/State.h"
#include "remill/Arch/Runtime/Intrinsics.h"

extern "C" bool __remill_flag_computation_carry(bool result, ...) { return result; }
extern "C" bool __remill_flag_computation_overflow(bool result, ...) { return result; }
extern "C" bool __remill_flag_computation_sign(bool result, ...) { return result; }
extern "C" bool __remill_flag_computation_zero(bool result, ...) { return result; }
extern "C" uint8_t __remill_undefined_8(void) { return 0; }

#ifndef PROBE_HOST_POINTER_BYTES
#define PROBE_HOST_POINTER_BYTES 4
#endif
static_assert(sizeof(void *) == PROBE_HOST_POINTER_BYTES, "unexpected host pointer width");
static_assert(sizeof(addr_t) == 4, "requires original x86 guest addresses");
static_assert(sizeof(State) >= PROBE_STATE_BYTES, "state smaller than LLVM parameter contract");
static_assert(alignof(State) >= PROBE_STATE_ALIGN, "state alignment below LLVM parameter contract");
static void write_gprs(State &state, const uint32_t *regs) {
    state.gpr.rax.dword = regs[0];
    state.gpr.rcx.dword = regs[1];
    state.gpr.rdx.dword = regs[2];
    state.gpr.rbx.dword = regs[3];
    state.gpr.rsp.dword = regs[4];
    state.gpr.rbp.dword = regs[5];
    state.gpr.rsi.dword = regs[6];
    state.gpr.rdi.dword = regs[7];
}

static void read_gprs(const State &state, uint32_t *regs) {
    regs[0] = state.gpr.rax.dword;
    regs[1] = state.gpr.rcx.dword;
    regs[2] = state.gpr.rdx.dword;
    regs[3] = state.gpr.rbx.dword;
    regs[4] = state.gpr.rsp.dword;
    regs[5] = state.gpr.rbp.dword;
    regs[6] = state.gpr.rsi.dword;
    regs[7] = state.gpr.rdi.dword;
}

#ifndef OLDFRAME_PRODUCTION_REGISTER_BLOCKS
extern "C" uint32_t oldframe_native_callee(uint32_t *regs, Memory *memory);
extern "C" uint32_t oldframe_native_leaf(uint32_t pc, uint32_t *regs, Memory *memory);

static Memory *dispatch_native_leaf(State &state, addr_t pc, Memory *memory,
                                    addr_t entry, const addr_t *returns, size_t count) {
    if (pc != entry) std::abort();
    uint32_t regs[8];
    read_gprs(state, regs);
    uint32_t return_pc = oldframe_native_leaf(pc, regs, memory);
    bool known_return = false;
    for (size_t i = 0; i < count; ++i) {
        known_return |= return_pc == returns[i];
    }
    if (!known_return) std::abort();
    write_gprs(state, regs);
    state.gpr.rip.dword = return_pc;
    return memory;
}

#endif
#include "dispatch.inc"

#ifndef OLDFRAME_PRODUCTION_REGISTER_BLOCKS
// The lifted CALL has already pushed the guest return address. Execute the
// native Rust callee against the same state and pop that address once.
extern "C" Memory *sub_403000(State &state, addr_t pc, Memory *memory) {
    if (pc != 0x403000) std::abort();
    uint32_t regs[8];
    read_gprs(state, regs);
    uint32_t return_pc = oldframe_native_callee(regs, memory);
    if (return_pc != 0x402005) std::abort();
    write_gprs(state, regs);
    state.gpr.rip.dword = return_pc;
    return memory;
}

#endif
extern "C" uint32_t oldframe_remill_step(uint32_t *regs, uint32_t *flags,
                                        uint32_t pc, Memory *memory, uint32_t *xmm) {
    State state;
    std::memset(&state, 0, sizeof(state));
    write_gprs(state, regs);
    state.gpr.rip.dword = pc;
    static_assert(sizeof(state.vec[0].xmm) == 16, "XMM size mismatch");
    for (unsigned i = 0; i < 8; ++i) {
        std::memcpy(&state.vec[i].xmm, xmm + i * 4, 16);
    }
    state.rflag.flat = *flags | 2;
    state.aflag.cf = (*flags & 1) != 0;
    state.aflag.pf = (*flags & 4) != 0;
    state.aflag.af = (*flags & 16) != 0;
    state.aflag.zf = (*flags & 64) != 0;
    state.aflag.sf = (*flags & 128) != 0;
    state.aflag.df = (*flags & 1024) != 0;
    state.aflag.of = (*flags & 2048) != 0;
    if (dispatch(state, pc, memory) != memory) return 0;
    read_gprs(state, regs);
    for (unsigned i = 0; i < 8; ++i) {
        std::memcpy(xmm + i * 4, &state.vec[i].xmm, 16);
    }
    *flags = (state.aflag.cf ? 1u : 0u) | (state.aflag.pf ? 4u : 0u) |
             (state.aflag.af ? 16u : 0u) | (state.aflag.zf ? 64u : 0u) |
             (state.aflag.sf ? 128u : 0u) | (state.aflag.df ? 1024u : 0u) |
             (state.aflag.of ? 2048u : 0u);
    return 1;
}

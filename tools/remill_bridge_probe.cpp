// Isolated x86 ABI probe. The installed Remill header owns the State layout.
#include <cstring>
#include "remill/Arch/X86/Runtime/State.h"
#include "remill/Arch/Runtime/Intrinsics.h"

static_assert(sizeof(void *) == 4 && sizeof(addr_t) == 4, "requires x86 host and guest");
static_assert(sizeof(State) >= PROBE_STATE_BYTES, "state smaller than LLVM parameter contract");
static_assert(alignof(State) >= PROBE_STATE_ALIGN, "state alignment below LLVM parameter contract");
#include "dispatch.inc"

extern "C" uint32_t oldframe_remill_step(uint32_t *regs, uint32_t *flags,
                                        uint32_t pc, Memory *memory, uint32_t *xmm) {
    State state;
    std::memset(&state, 0, sizeof(state));
    state.gpr.rax.dword = regs[0];
    state.gpr.rcx.dword = regs[1];
    state.gpr.rdx.dword = regs[2];
    state.gpr.rbx.dword = regs[3];
    state.gpr.rsp.dword = regs[4];
    state.gpr.rbp.dword = regs[5];
    state.gpr.rsi.dword = regs[6];
    state.gpr.rdi.dword = regs[7];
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
    regs[0] = state.gpr.rax.dword;
    regs[1] = state.gpr.rcx.dword;
    regs[2] = state.gpr.rdx.dword;
    regs[3] = state.gpr.rbx.dword;
    regs[4] = state.gpr.rsp.dword;
    regs[5] = state.gpr.rbp.dword;
    regs[6] = state.gpr.rsi.dword;
    regs[7] = state.gpr.rdi.dword;
    for (unsigned i = 0; i < 8; ++i) {
        std::memcpy(xmm + i * 4, &state.vec[i].xmm, 16);
    }
    *flags = (state.aflag.cf ? 1u : 0u) | (state.aflag.pf ? 4u : 0u) |
             (state.aflag.af ? 16u : 0u) | (state.aflag.zf ? 64u : 0u) |
             (state.aflag.sf ? 128u : 0u) | (state.aflag.df ? 1024u : 0u) |
             (state.aflag.of ? 2048u : 0u);
    return 1;
}

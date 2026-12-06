"""Input vectors retained only for the Python Remill bridge reference."""

import random

REGISTERS = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")
GPR_NAMES = set(REGISTERS) | {"ax", "cx", "dx", "bx", "sp", "bp", "si", "di",
                              "al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"}
FLAGS = {"carry": 0x1, "parity": 0x4, "zero": 0x40, "sign": 0x80,
         "direction": 0x400, "overflow": 0x800}
MODELED_FLAGS = sum(FLAGS.values())
XMM_REGISTERS = tuple(f"xmm{i}" for i in range(8))

def xmm_inputs(index):
    rng = random.Random(0x51 + index)
    return [rng.getrandbits(128) for _ in XMM_REGISTERS]

def test_inputs(count, seed):
    rng = random.Random(seed)
    edges = [0, 1, 0x7f, 0x80, 0xff, 0x100, 0x7fff, 0x8000, 0xffff,
             0x10000, 0x7fffffff, 0x80000000, 0xffffffff]
    for i in range(count):
        if i < len(edges):
            values = [edges[i]] * len(REGISTERS)
        elif i < 2 * len(edges):
            values = [edges[(i + j) % len(edges)] for j in range(len(REGISTERS))]
        else:
            values = [rng.getrandbits(32) for _ in REGISTERS]
        flags = rng.getrandbits(12) & MODELED_FLAGS
        yield values, flags

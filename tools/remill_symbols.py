"""Symbol classification for the remaining Python Remill bridge probe."""

import re

GUEST_SYMBOL = re.compile(r"_?sub_([0-9a-fA-F]{1,8})")
COMPILER_SYMBOLS = {
    "__fltused", "_fltused", "__chkstk", "___chkstk_ms", "_chkstk",
    "__alloca_probe", "__alloca_probe_16", "__security_check_cookie",
    "@__security_check_cookie@4", "___security_cookie",
    "_memcpy", "_memmove", "_memset", "_memcmp",
    "__allmul", "__alldiv", "__aulldiv", "__allrem", "__aullrem",
    "__allshl", "__allshr", "__aullshr", "__ftol", "__ftol2", "__ftol2_sse",
}

def guest_address(symbol):
    match = GUEST_SYMBOL.fullmatch(symbol)
    return int(match[1], 16) if match else None

def symbol_category(symbol):
    name = symbol[1:] if symbol.startswith("___remill_") else symbol
    if name.startswith("__remill_"):
        helper = name.removeprefix("__remill_")
        if helper.startswith(("read_memory_", "write_memory_", "atomic_", "barrier_")):
            return "remill_memory"
        if helper.startswith(("fpu_", "floating_point_", "fenv_")):
            return "remill_floating_point"
        if helper.startswith(("flag_computation_", "compare_", "undefined_")):
            return "remill_flags_and_undefined"
        if helper in {"missing_block", "function_call", "function_return", "jump", "error",
                      "async_hyper_call", "sync_hyper_call"}:
            return "remill_control_flow"
        return "remill_other"
    if guest_address(symbol) is not None:
        return "guest_address"
    if symbol in COMPILER_SYMBOLS:
        return "compiler_runtime_candidate"
    if symbol.startswith(("__imp_", "_imp__")):
        return "host_import_candidate"
    return "unknown"

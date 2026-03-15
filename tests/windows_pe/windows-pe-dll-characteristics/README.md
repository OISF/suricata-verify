Tests the `dll_characteristics` option of the `exec.windows` keyword. All test
PEs have dll_characteristics 0x8500 (TERMINAL_SERVER_AWARE | NO_SEH | NX_COMPAT).
Verifies exact hex match, decimal equivalent, a greater-than comparison, and a
negative exact-match test for 0x0040 (DYNAMIC_BASE alone).

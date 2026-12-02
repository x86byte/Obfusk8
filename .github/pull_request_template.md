## Summary

Describe the change and the problem it addresses.

## Verification Checklist

- [ ] `Obfusk8/tests/run_tests.ps1` passes locally.
- [ ] Single-target CMake build succeeds (`cmake -S Obfusk8 -B build` and `cmake --build build`).
- [ ] Macro compatibility is preserved for `OBFUSCATE_STRING`, `OBFUSCATE_WSTRING`, `STEALTH_API_OBFSTR`, and `K8_SYSCALL`.
- [ ] No plaintext protected literals, static S-box tables, or static FNV seed literals are introduced in compiled output.

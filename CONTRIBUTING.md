# Contributing to Obfusk8

Thank you for helping improve Obfusk8.

## How to Contribute

- Browse open issues tagged `help wanted` to pick a self-contained task.
- Keep pull requests focused on a single bug fix, safeguard, or enhancement.
- Preserve compatibility with `OBFUSCATE_STRING`, `OBFUSCATE_WSTRING`, `STEALTH_API_OBFSTR`, `K8_SYSCALL`, `_main`, and `OBF_METHOD`.
- Do not commit build outputs (`.exe`, `.obj`, `.pdb`, or `build/` directories).

## Build and Verification

Configure and build the single-target CMake project from the repository root:

```powershell
cmake -S Obfusk8 -B build -G Ninja
cmake --build build
```

Run the self-test and static verification suite before opening a pull request:

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File Obfusk8/tests/run_tests.ps1
```

## Pull Request Guidelines

- Keep `Obfusk8/CMakeLists.txt` as the existing single-target build.
- Add regression test cases in `Obfusk8/tests/k8_roundtrip.cpp` for string, key-schedule, or macro fixes.
- Ensure `Obfusk8/tests/verify_hardening.py` passes with zero static signature hits and zero protected plaintext literal leaks.
- Verify any PE post-processing changes against both PE32 and PE32+ binaries.

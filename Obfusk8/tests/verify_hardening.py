#!/usr/bin/env python3
"""Static negation checks for a built Obfusk8 binary.

The verifier answers three questions about a target executable:

  1. Does any protected OBFUSCATE_STRING literal survive in the image?
  2. Do the classic static markers survive (AES tables, FNV seed, decoy names,
     old build markers)?
  3. Does a small attacker simulation recover any known literal with single
     byte XOR/ADD/SUB layers or short repeating XOR keys?

It also contains a self-test that feeds a synthetic marker blob through the
same detector, so a zero score on the target is not a vacuous result.

Usage:
  python verify_hardening.py --target path/to/binary.exe
  python verify_hardening.py --self-test-only
"""

from __future__ import annotations

import argparse
import codecs
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent

SBOX_HEX = (
    "637c777bf26b6fc53001672bfed7ab76"
    "ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d83115"
    "04c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f84"
    "53d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa8"
    "51a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d1973"
    "60814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479"
    "e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a"
    "703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df"
    "8ca1890dbfe6426841992d0fb054bb16"
)

SBOX = bytes.fromhex(SBOX_HEX)
RSBOX = bytes(256)
_inverse = bytearray(256)
for _i, _v in enumerate(SBOX):
    _inverse[_v] = _i
RSBOX = bytes(_inverse)

MARKERS = (b"Oh skibiddi oooh", b"pojkdkddkeif")
FNV_SEED = struct.pack("<I", 0x811C9DC5)
FNV_PRIME = struct.pack("<I", 0x01000193)
BUILD_ID = struct.pack("<I", 0x4B385A17)
BUILD_HASH = struct.pack("<I", 0x4D3C1FAA)
HASH_IV = struct.pack("<I", 0xB72F30B7)
OLD_BUILD_HASH = struct.pack("<I", 0x3D3113C9)
OLD_HASH_IV = struct.pack("<I", 0xF1566363)

RUNTIME_LITERALS = (
    "KERNEL32.DLL",
    "KERNELBASE.DLL",
    "LoadLibraryA",
    "ntdll.dll",
    "NtQueryInformationProcess",
    "NtAllocateVirtualMemory",
)

DECOY_SECTIONS = {
    ".bss",
    ".tls",
    ".CRT",
    ".idata",
    ".edata",
    ".00cfg",
    ".sxdata",
    ".gfids",
    ".giats",
    ".eh_frame",
}

LITERAL_RE = re.compile(r'OBFUSCATE_(?:W)?STRING\("((?:[^"\\]|\\.)*)"\)')


def count(haystack: bytes, needle: bytes) -> int:
    if not needle:
        return 0
    total = 0
    start = 0
    while True:
        index = haystack.find(needle, start)
        if index < 0:
            return total
        total += 1
        start = index + 1


def decode_literal(raw: str) -> str:
    return codecs.decode(raw, "unicode_escape")


def collect_literals() -> list[str]:
    """Return only literals that are consumed through OBFUSCATE_STRING.

    Runtime API and module names are deliberately excluded. Those strings also
    appear in diagnostic printf text and in compiler-emitted RTTI, so treating
    them as obfuscated-literal failures would flag operational text rather than
    a leak of a protected literal. They are reported separately by
    runtime_literal_hits().
    """
    sources = [
        REPO / "_MAIN" / "main.cpp",
        REPO / "EXAMPLES" / "hello_world.cpp",
        REPO / "EXAMPLES" / "fibonacci.cpp",
    ]
    values: set[str] = set()
    for source in sources:
        if not source.exists():
            continue
        text = source.read_text(encoding="utf-8", errors="replace")
        for raw in LITERAL_RE.findall(text):
            try:
                value = decode_literal(raw)
            except UnicodeDecodeError:
                continue
            if len(value) >= 6:
                values.add(value)
    return sorted(values)


def runtime_literal_hits(data: bytes) -> list[tuple[str, int]]:
    """Locate runtime names that are expected to remain as diagnostics/RTTI."""
    hits: list[tuple[str, int]] = []
    for value in RUNTIME_LITERALS:
        found = count(data, value.encode("utf-8"))
        if found:
            hits.append((value, found))
    return hits


def literal_bytes(value: str) -> list[bytes]:
    forms = [value.encode("utf-8", errors="replace")]
    try:
        forms.append(value.encode("utf-16-le"))
    except UnicodeEncodeError:
        pass
    return forms


def pe_sections(data: bytes) -> list[str]:
    if len(data) < 0x40 or data[:2] != b"MZ":
        return []
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset + 0x18 > len(data) or data[pe_offset:pe_offset + 4] != b"PE\0\0":
        return []
    section_count = struct.unpack_from("<H", data, pe_offset + 6)[0]
    optional_size = struct.unpack_from("<H", data, pe_offset + 20)[0]
    table = pe_offset + 24 + optional_size
    names = []
    for index in range(section_count):
        offset = table + index * 40
        if offset + 8 > len(data):
            break
        names.append(data[offset:offset + 8].rstrip(b"\0").decode("latin1"))
    return names


def signature_report(data: bytes) -> tuple[int, dict[str, int]]:
    hits: dict[str, int] = {}
    score = 0

    if RSBOX in data:
        hits["rsbox_full"] = count(data, RSBOX)
        score += 55
    if SBOX[:16] in data:
        hits["sbox_head"] = count(data, SBOX[:16])
        score += 15
    if FNV_SEED in data:
        hits["fnv_seed"] = count(data, FNV_SEED)
        score += 10
    for marker in MARKERS:
        found = count(data, marker)
        if found:
            hits["marker_" + marker.decode("latin1")] = found
            score += 20

    sections = pe_sections(data)
    if len(sections) >= 15:
        hits["section_count"] = len(sections)
        score += 8
    decoys = [name for name in sections if name in DECOY_SECTIONS]
    if decoys:
        hits["decoy_sections"] = len(decoys)
        score += 12

    return score, hits


def brute_force(data: bytes, literals: list[str]) -> list[str]:
    """Try simple byte layers and short repeating XOR keys."""
    findings: list[str] = []
    candidates = [value for value in literals if len(value) >= 10]
    repeating = (
        BUILD_ID,
        FNV_SEED,
        HASH_IV,
        b"Obfu",
        b"k8\0\0",
    )

    for value in candidates:
        needle = value.encode("utf-8")
        for key in range(256):
            patterns = (
                ("xor", bytes(byte ^ key for byte in needle)),
                ("add", bytes((byte + key) & 0xFF for byte in needle)),
                ("sub", bytes((byte - key) & 0xFF for byte in needle)),
            )
            for name, pattern in patterns:
                if pattern in data:
                    findings.append(f"{name} key=0x{key:02X} literal={value!r}")
        for key in repeating:
            if not key:
                continue
            pattern = bytes(
                byte ^ key[index % len(key)] for index, byte in enumerate(needle)
            )
            if pattern in data:
                findings.append(f"repeating-xor key={key.hex()} literal={value!r}")
    return findings


def self_test() -> int:
    synthetic = RSBOX + SBOX[:16] + FNV_SEED + MARKERS[0] + MARKERS[1]
    score, hits = signature_report(synthetic)
    control = bytes(range(256)) * 16
    control_score, control_hits = signature_report(control)

    print("self-test synthetic score", score, hits)
    print("self-test control score", control_score, control_hits)

    if score < 55:
        print("FAIL detector does not flag a marker blob")
        return 1
    if "rsbox_full" not in hits or "marker_" + MARKERS[0].decode("latin1") not in hits:
        print("FAIL detector missed an expected marker")
        return 1
    if control_score >= 55:
        print("FAIL detector flags a benign control")
        return 1

    planted = b"\0" * 32 + b"StealthClient/1.0" + b"\0" * 32
    recovered = brute_force(planted, ["StealthClient/1.0"])
    if not recovered:
        print("FAIL brute force missed a planted literal")
        return 1

    print("self-test ok")
    return 0


def verify_target(path: Path) -> int:
    if not path.is_file():
        print(f"FAIL target not found: {path}")
        return 1

    data = path.read_bytes()
    if len(data) < 64:
        print(f"FAIL target is too small: {path}")
        return 1

    literals = collect_literals()
    failures: list[str] = []

    literal_hits = []
    for value in literals:
        for form in literal_bytes(value):
            found = count(data, form)
            if found:
                literal_hits.append((value, found))
                break
    if literal_hits:
        for value, found in literal_hits:
            failures.append(f"plaintext literal survived: {value!r} x{found}")

    score, markers = signature_report(data)
    sections = pe_sections(data)
    print(f"target {path} bytes={len(data)} sections={len(sections)}")
    print(f"signature score={score} hits={markers}")
    print(
        "build markers"
        f" id={BUILD_ID in data}"
        f" hash={BUILD_HASH in data}"
        f" iv={HASH_IV in data}"
        f" old_hash={OLD_BUILD_HASH in data}"
        f" old_iv={OLD_HASH_IV in data}"
        f" fnv_prime={FNV_PRIME in data}"
    )

    if score >= 55:
        failures.append(f"static signature score is {score}, threshold is 55")
    if markers.get("rsbox_full"):
        failures.append("full inverse S-box is present")
    if markers.get("sbox_head"):
        failures.append("forward S-box head is present")
    if markers.get("fnv_seed"):
        failures.append("FNV seed is present")
    if OLD_BUILD_HASH in data:
        failures.append("old build hash is present")
    if OLD_HASH_IV in data:
        failures.append("old hash iv is present")

    recovered = brute_force(data, literals)
    if recovered:
        for entry in recovered:
            failures.append(f"attacker simulation recovered {entry}")

    runtime_hits = runtime_literal_hits(data)
    print(
        "runtime literals"
        f" names={len(RUNTIME_LITERALS)}"
        f" hits={len(runtime_hits)}"
        f" detail={runtime_hits}"
    )

    print(f"literal corpus={len(literals)} hits={len(literal_hits)}")
    print(f"attacker simulation recovered {len(recovered)} literals")

    if failures:
        for entry in failures:
            print(f"FAIL {entry}")
        return 1

    print("hardening checks ok")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, help="binary to inspect")
    parser.add_argument("--self-test-only", action="store_true")
    args = parser.parse_args()

    status = self_test()
    if status != 0 or args.self_test_only:
        return status
    if not args.target:
        parser.error("--target is required unless --self-test-only is used")
    return verify_target(args.target)


if __name__ == "__main__":
    sys.exit(main())

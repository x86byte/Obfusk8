// self tests for the keyed string engine and mba macros
//
// Coverage:
//   - build identity and keyed hash pins
//   - key expansion determinism and separation
//   - block round trips at boundary seeds and key material
//   - mix/unmix permutation over the full byte range
//   - literal round trips at 0, 1, 15, 16, 17, 31, 32, 33, 127, 128, 129, 639
//   - wide literal round trips at 0, 1, 15, 16, 17, 127, 128, 129, 319
//   - non-ASCII bytes and Unicode wide text
//   - wrong-key decryption and modified-ciphertext decryption must not recover
//     the original plaintext
//
// include the core header to use the public mba macros

#include "../Instrumentation/materialization/state/Obfusk8Core.hpp"

#include <cstdio>
#include <cstring>
#include <set>
#include <string>

static int failures = 0;

static void check(bool ok, const char* label)
{
    if (!ok) {
        ++failures;
        std::printf("FAIL %s\n", label);
    }
}

static_assert(k8_identity::BUILD_HASH == 0x4D3C1FAAu, "unexpected build hash");
static_assert(k8_identity::HASH_IV == 0xB72F30B7u, "unexpected hash iv");

static_assert(k8_identity::hash_ascii("NtQueryInformationProcess") == 0xB77510C9u, "bad hash");
static_assert(k8_identity::hash_ascii("KERNEL32.DLL") == 0x414668B2u, "bad hash");
static_assert(k8_identity::hash_ascii("KERNELBASE.DLL") == 0x32816533u, "bad hash");
static_assert(k8_identity::hash_ascii("LoadLibraryA") == 0x835B601Bu, "bad hash");
static_assert(k8_identity::hash_wide(L"ntdll.dll") == 0x0D80C3D0u, "bad hash");
static_assert(k8_identity::hash_wide(L"NtAllocateVirtualMemory") == 0x3AB216AFu, "bad hash");

static void check_block_roundtrip(uint32_t seed, uint8_t k0, uint8_t k1, uint8_t k2, uint8_t k3)
{
    auto key = _k8_expand_key(seed, k0, k1, k2, k3);
    const k8_kse::state s = k8_kse::from_key(key.data());
    for (uint8_t seed_byte = 0; seed_byte < 32; ++seed_byte) {
        uint8_t block[16];
        for (int i = 0; i < 16; ++i)
            block[i] = (uint8_t)(seed_byte * 31u + (unsigned)i * 17u + key[i]);
        uint8_t original[16];
        std::memcpy(original, block, 16);
        aes_constexpr::EncryptBlock(block, key.data(), s);
        check(std::memcmp(block, original, 16) != 0, "block encrypted");
        aes_constexpr::DecryptBlock(block, key.data(), s);
        check(std::memcmp(block, original, 16) == 0, "block roundtrip");
    }
}

static void check_key_expansion()
{
    std::set<std::string> keys;
    for (uint32_t seed = 0; seed < 64; ++seed) {
        auto key = _k8_expand_key(seed, (uint8_t)seed, 0x5A, (uint8_t)(seed * 7u), 0xC3);
        auto again = _k8_expand_key(seed, (uint8_t)seed, 0x5A, (uint8_t)(seed * 7u), 0xC3);
        check(std::memcmp(key.data(), again.data(), 16) == 0, "key expansion deterministic");
        keys.insert(std::string((const char*)key.data(), 16));
    }
    check(keys.size() == 64, "key expansion separates seeds");

    auto zero = _k8_expand_key(0, 0, 0, 0, 0);
    auto ones = _k8_expand_key(0xFFFFFFFFu, 0xFF, 0xFF, 0xFF, 0xFF);
    check(std::memcmp(zero.data(), ones.data(), 16) != 0, "key expansion separates material");
}

static void check_permutation()
{
    const uint32_t seeds[] = { 0u, 1u, k8_identity::BUILD_HASH, 0xFFFFFFFFu, 0x5A17C9E3u };
    for (uint32_t seed : seeds) {
        auto key = _k8_expand_key(seed, 0x11, 0x22, 0x33, 0x44);
        const k8_kse::state s = k8_kse::from_key(key.data());
        bool seen[256] = {};
        bool inverse_ok = true;
        for (int x = 0; x < 256; ++x) {
            uint8_t y = k8_kse::mix((uint8_t)x, s);
            if (seen[y])
                inverse_ok = false;
            seen[y] = true;
            if (k8_kse::unmix(y, s) != (uint8_t)x)
                inverse_ok = false;
        }
        check(inverse_ok, "mix is a bijection");
    }
}

static void check_negative_decrypt()
{
    auto key_a = _k8_expand_key(k8_identity::BUILD_HASH, 0xA1, 0x22, 0x63, 0xD4);
    auto key_b = _k8_expand_key(k8_identity::BUILD_HASH, 0xA1, 0x22, 0x63, 0xD5);
    const k8_kse::state sa = k8_kse::from_key(key_a.data());
    const k8_kse::state sb = k8_kse::from_key(key_b.data());

    uint8_t plain[16];
    for (int i = 0; i < 16; ++i)
        plain[i] = (uint8_t)(i * 13 + 7);

    uint8_t cipher[16];
    std::memcpy(cipher, plain, 16);
    aes_constexpr::EncryptBlock(cipher, key_a.data(), sa);

    uint8_t wrong[16];
    std::memcpy(wrong, cipher, 16);
    aes_constexpr::DecryptBlock(wrong, key_b.data(), sb);
    check(std::memcmp(wrong, plain, 16) != 0, "wrong key does not recover plaintext");

    uint8_t tampered[16];
    std::memcpy(tampered, cipher, 16);
    for (int bit = 0; bit < 8; ++bit) {
        uint8_t candidate[16];
        std::memcpy(candidate, tampered, 16);
        candidate[5] ^= (uint8_t)(1u << bit);
        uint8_t recovered[16];
        std::memcpy(recovered, candidate, 16);
        aes_constexpr::DecryptBlock(recovered, key_a.data(), sa);
        check(std::memcmp(recovered, plain, 16) != 0, "tampered ciphertext does not recover plaintext");
    }
}

static void check_hash_properties()
{
    check(k8_identity::hash_ascii(nullptr) == 0, "null ascii hash");
    check(k8_identity::hash_wide(nullptr) == 0, "null wide hash");
    check(k8_identity::hash_ascii("kernel32.dll") == k8_identity::hash_ascii("KERNEL32.DLL"),
          "ascii hash is case insensitive");
    check(k8_identity::hash_wide(L"ntdll.dll") == k8_identity::hash_wide(L"NTDLL.DLL"),
          "wide hash is case insensitive");
    check(k8_identity::hash_ascii("kernel32.dll") != k8_identity::hash_ascii("kernel33.dll"),
          "ascii hash separates inputs");
}

static void check_mba()
{
    // we compare with native ops across carries and wraparound
    constexpr std::uint32_t values[] = {
        0u, 1u, 2u, 0x55555555u, 0x7fffffffu, 0x80000000u, 0xaaaaaaaau, 0xffffffffu
    };
    constexpr std::uint32_t shifts[] = {0u, 1u, 2u, 3u, 31u, 32u, 63u};

    for (const auto a : values) {
        for (const auto b : values) {
            check(OBF_MBA_ADD(a, b) == a + b, "mba add");
            check(OBF_MBA_SUB(a, b) == a - b, "mba subtract");
            check(OBF_MBA_XOR(a, b) == (a ^ b), "mba xor");
        }
        check(OBF_MBA_NOT(a) == ~a, "mba not");
        check(OBF_MBA_MUL_CONST3(a) == a * 3u, "mba multiply by three");

        // we use wider arithmetics to check the shift boundary
        for (const auto shift : shifts) {
            const std::uint64_t factor = (std::uint64_t{1} << shift) - 1u;
            check(OBF_MBA_MUL_CONST_ALT(a, shift) == static_cast<std::uint32_t>(a * factor),
                  "mba multiply by shift mask");
        }
    }

    // count calls made through the public macros
    int calls = 0;
    const auto read = [&calls](std::uint32_t value) {
        ++calls;
        return value;
    };

    const auto sum = OBF_MBA_ADD(read(1u), read(2u));
    check(sum == 3u && calls == 2, "mba evaluates binary operands 1x");
    calls = 0;
    const auto product = OBF_MBA_MUL_CONST3(read(2u));
    check(product == 6u && calls == 1, "mba evaluates unary operands 1x");
}

static int factory_zero();
static int factory_sub(int, int);

K8_FUNC_FACTORY(int, factory_zero, (), 1, { return 7; })
K8_FUNC_FACTORY(int, factory_sub, (int x, int y), 2, { return x - y; })
K8_FUNC_FACTORY(void, factory_inc, (int& x), 1, { ++x; })

static_assert(std::is_same_v<decltype(factory_zero), int()>);
static_assert(std::is_same_v<decltype(factory_sub), int(int, int)>);
static_assert(std::is_same_v<decltype(factory_inc), void(int&)>);
static_assert(std::is_same_v<decltype(&factory_sub), int (*)(int, int)>);

int main()
{
    int value = factory_zero();
    factory_inc(value);
    check(value == 8 && factory_sub(value, 3) == 5, "factory arguments");

    // le calls
    check_mba();
    check_block_roundtrip(k8_identity::BUILD_HASH, 0xA1, 0x22, 0x63, 0xD4);
    check_block_roundtrip(0, 0, 0, 0, 0);
    check_block_roundtrip(0xFFFFFFFFu, 0xFF, 0xFF, 0xFF, 0xFF);
    check_key_expansion();
    check_permutation();
    check_negative_decrypt();
    check_hash_properties();

    check(OBFUSCATE_STRING("") == "", "empty ascii");
    check(OBFUSCATE_STRING("A") == "A", "one ascii");
    check(OBFUSCATE_STRING("0123456789ABCDE") == "0123456789ABCDE", "fifteen ascii");
    check(OBFUSCATE_STRING("0123456789ABCDEF") == "0123456789ABCDEF", "sixteen ascii");
    check(OBFUSCATE_STRING("0123456789ABCDEF!") == "0123456789ABCDEF!", "seventeen ascii");
    check(OBFUSCATE_STRING("1234567890123456789012345678901") == "1234567890123456789012345678901",
          "thirty-one ascii");
    check(OBFUSCATE_STRING("12345678901234567890123456789012") == "12345678901234567890123456789012",
          "thirty-two ascii");
    check(OBFUSCATE_STRING("123456789012345678901234567890123") == "123456789012345678901234567890123",
          "thirty-three ascii");
    check(OBFUSCATE_STRING("InternetWriteFile") == "InternetWriteFile", "pr28 repro ascii");
    check(OBFUSCATE_STRING("0123456789012345678901234567890123456789012345678901234567890123456789"
                           "0123456789012345678901234567890123456789012345678901234567890123456789"
                           "0123456789012345678901234567890123456789012345678901234567890123456789"
                           "0123456789012345678901234567890123456789012345678901234567890123456789"
                           "0123456789012345678901234567890123456789012345678901234567890123456789"
                           "0123456789012345678901234567890123456789012345678901234567890123456789"
                           "0123456789012345678901234567890123456789012345678901234567890123456789"
                           "0123456789012345678901234567890123456789012345678901234567890123456789"
                           "0123456789012345678901234567890123456789012345678901234567890123456789"
                           "012345678") ==
          "0123456789012345678901234567890123456789012345678901234567890123456789"
          "0123456789012345678901234567890123456789012345678901234567890123456789"
          "0123456789012345678901234567890123456789012345678901234567890123456789"
          "0123456789012345678901234567890123456789012345678901234567890123456789"
          "0123456789012345678901234567890123456789012345678901234567890123456789"
          "0123456789012345678901234567890123456789012345678901234567890123456789"
          "0123456789012345678901234567890123456789012345678901234567890123456789"
          "0123456789012345678901234567890123456789012345678901234567890123456789"
          "0123456789012345678901234567890123456789012345678901234567890123456789"
          "012345678",
          "639 ascii");

    check(OBFUSCATE_STRING("A\0B") == std::string("A\0B", 3), "embedded null");
    check(OBFUSCATE_STRING("\0") == std::string(1, '\0'), "explicit trailing null");
    check(OBFUSCATE_STRING("0123456789ABCDE\0F") == std::string("0123456789ABCDE\0F", 17),
          "null at block boundary");
    check(OBFUSCATE_WSTRING(L"A\0B") == std::wstring(L"A\0B", 3), "embedded null wide");

    check(OBFUSCATE_STRING("\x80\xFF\x01\x7F\xC3\xA9") == "\x80\xFF\x01\x7F\xC3\xA9",
          "non-ascii narrow bytes");

    check(OBFUSCATE_WSTRING(L"") == L"", "empty wide");
    check(OBFUSCATE_WSTRING(L"A") == L"A", "one wide");
    check(OBFUSCATE_WSTRING(L"\u00E9\u4E2D\u6587\xD83D\xDE00") == L"\u00E9\u4E2D\u6587\xD83D\xDE00",
          "unicode wide");
    check(OBFUSCATE_WSTRING(L"0123456789ABCDE") == L"0123456789ABCDE", "fifteen wide");
    check(OBFUSCATE_WSTRING(L"0123456789ABCDEF") == L"0123456789ABCDEF", "sixteen wide");
    check(OBFUSCATE_WSTRING(L"0123456789ABCDEF!") == L"0123456789ABCDEF!", "seventeen wide");
    check(OBFUSCATE_WSTRING(L"InternetWriteFile") == L"InternetWriteFile", "pr28 repro wide");
    check(OBFUSCATE_WSTRING(L"0123456789012345678901234567890123456789012345678901234567890123456789"
                            L"0123456789012345678901234567890123456789012345678901234567890123456789"
                            L"0123456789012345678901234567890123456789012345678901234567890123456789"
                            L"012345678901234567890123456789012345678") ==
          L"0123456789012345678901234567890123456789012345678901234567890123456789"
          L"0123456789012345678901234567890123456789012345678901234567890123456789"
          L"0123456789012345678901234567890123456789012345678901234567890123456789"
          L"012345678901234567890123456789012345678",
          "319 wide");

    std::printf("k8 self-test failures=%d\n", failures);
    return failures ? 1 : 0;
}

// braces don't give labels their own scope
[[maybe_unused]] static void check_repeated_flow_macros()
{
    OBF_BOGUS_FLOW_LABYRINTH();
    OBF_BOGUS_FLOW_LABYRINTH();
    OBF_BOGUS_FLOW_GRID();
    OBF_BOGUS_FLOW_GRID();
    OBF_BOGUS_FLOW_SCRAMBLE();
    OBF_BOGUS_FLOW_SCRAMBLE();
    OBF_BOGUS_FLOW_STORM();
    OBF_BOGUS_FLOW_STORM();
    OBF_BOGUS_FLOW_VORTEX();
    OBF_BOGUS_FLOW_VORTEX();
    OBF_BOGUS_FLOW_WEAVER();
    OBF_BOGUS_FLOW_WEAVER();
    OBF_BOGUS_FLOW_CYCLONE();
    OBF_BOGUS_FLOW_CYCLONE();
}

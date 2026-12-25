#pragma once

#include "K8_UTILS/k8_utils.hpp"

using namespace std;

NOOPT

        #pragma region K8_OKI
            namespace k8_identity
            {
                #ifndef K8_BUILD_ID
                #define K8_BUILD_ID 0x4B385A17u
                #endif

                constexpr uint32_t MIX_A = 0x7FEB352Du;
                constexpr uint32_t MIX_B = 0x846CA68Bu;

                constexpr uint32_t mix32(uint32_t x) {
                    x ^= x >> 16;
                    x *= MIX_A;
                    x ^= x >> 15;
                    x *= MIX_B;
                    x ^= x >> 16;
                    return x;
                }

                constexpr uint32_t BUILD_HASH = mix32(K8_BUILD_ID ^ 0x9E3779B9u ^ 0xA5A5A5A5u);
                constexpr uint32_t HASH_IV = mix32(BUILD_HASH ^ 0x6C8E9CF5u);

                constexpr uint8_t sub(uint8_t x) {
                    return (uint8_t)(mix32((uint32_t)x ^ HASH_IV ^ 0x3C6EF35Fu) >> 19);
                }

                constexpr uint32_t hash_ascii(const char* str) {
                    uint32_t h = HASH_IV;
                    if (!str) return 0;
                    while (*str) {
                        uint8_t c = (uint8_t)*str++;
                        if (c >= 'a' && c <= 'z') c = (uint8_t)(c - 0x20);
                        uint8_t low_byte = (uint8_t)((h & 0xFF) ^ c);
                        h = (h >> 8) | (h << 24);
                        h ^= (uint32_t)sub(low_byte);
                    }
                    return h;
                }

                constexpr uint32_t hash_wide(const wchar_t* str) {
                    uint32_t h = HASH_IV;
                    if (!str) return 0;
                    while (*str) {
                        wchar_t c = *str++;
                        if (c >= L'a' && c <= L'z') c = (wchar_t)(c - 0x20);
                        uint8_t low_byte = (uint8_t)((h & 0xFF) ^ (uint8_t)c);
                        h = (h >> 8) | (h << 24);
                        h ^= (uint32_t)sub(low_byte);
                    }
                    return h;
                }
            }

            static constexpr uint32_t _obf_build_hash() {
                return k8_identity::BUILD_HASH;
            }
        #pragma endregion K8_OKI

        #pragma region K8_KSE
            namespace k8_kse
            {
                struct state {
                    uint8_t xorv;
                    uint8_t addv;
                    uint8_t mul;
                    uint8_t inv;
                    uint8_t rot;
                };

                constexpr uint8_t rotl8(uint8_t x, uint8_t n) {
                    return n ? (uint8_t)((x << n) | (x >> (8 - n))) : x;
                }

                constexpr uint8_t rotr8(uint8_t x, uint8_t n) {
                    return n ? (uint8_t)((x >> n) | (x << (8 - n))) : x;
                }

                constexpr uint8_t odd_inverse(uint8_t a) {
                    uint8_t x = 1;
                    for (int i = 0; i < 7; ++i)
                        x = (uint8_t)(x * (uint8_t)(2u - (unsigned)(a * x)));
                    return x;
                }

                constexpr state from_key(const uint8_t* key) {
                    uint8_t m = (uint8_t)((key[2] ^ key[7] ^ 0x9Du) | 1u);
                    state s = {
                        (uint8_t)(key[0] ^ key[5] ^ 0x6Bu),
                        (uint8_t)(key[1] ^ key[6] ^ 0xC7u),
                        m,
                        odd_inverse(m),
                        (uint8_t)((key[3] ^ key[4]) & 7u)
                    };
                    return s;
                }

                constexpr state from_u32(uint32_t v) {
                    uint8_t m = (uint8_t)(((uint8_t)(v >> 8) ^ (uint8_t)(v >> 24) ^ 0x9Du) | 1u);
                    state s = {
                        (uint8_t)(v ^ 0x6Bu),
                        (uint8_t)((v >> 16) ^ 0xC7u),
                        m,
                        odd_inverse(m),
                        (uint8_t)(((uint8_t)(v >> 24) ^ (uint8_t)(v >> 16)) & 7u)
                    };
                    return s;
                }

                constexpr uint8_t mix(uint8_t x, const state& s) {
                    uint8_t y = (uint8_t)(((uint8_t)((x ^ s.xorv) * s.mul)) + s.addv);
                    return rotl8(y, s.rot);
                }

                constexpr uint8_t unmix(uint8_t y, const state& s) {
                    uint8_t z = rotr8(y, s.rot);
                    return (uint8_t)(((uint8_t)((uint8_t)(z - s.addv) * s.inv)) ^ s.xorv);
                }
            }

            static constexpr array<uint8_t, 16> _k8_expand_key(uint32_t seed, uint8_t k0, uint8_t k1, uint8_t k2, uint8_t k3) {
                uint8_t ks[4] = { k0, k1, k2, k3 };
                array<uint8_t, 16> key{};
                uint32_t x = seed ^ 0x5A17C9E3u;
                for (int i = 0; i < 16; ++i) {
                    x = k8_identity::mix32(x ^ (uint32_t)ks[i & 3] ^ ((uint32_t)i * 0x9E3779B1u));
                    key[i] = (uint8_t)(x ^ ks[(i * 3 + 1) & 3] ^ (uint8_t)(x >> 11));
                }
                return key;
            }
        #pragma endregion K8_KSE

        #pragma region AES_CONSTEXPR
            namespace aes_constexpr {
                constexpr uint8_t rcon[11] = { 0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36 };

                constexpr void KeyExpansion(const uint8_t* key, uint8_t* w, const k8_kse::state& s) {
                    for (int i = 0; i < 4; i++) {
                        w[4 * i] = key[4 * i];
                        w[4 * i + 1] = key[4 * i + 1];
                        w[4 * i + 2] = key[4 * i + 2];
                        w[4 * i + 3] = key[4 * i + 3];
                    }
                    for (int i = 4; i < 44; i++) {
                        uint8_t temp[4] = { 0 };
                        temp[0] = w[4 * (i - 1)];
                        temp[1] = w[4 * (i - 1) + 1];
                        temp[2] = w[4 * (i - 1) + 2];
                        temp[3] = w[4 * (i - 1) + 3];

                        if (i % 4 == 0) {
                            uint8_t t = temp[0];
                            temp[0] = (uint8_t)(k8_kse::mix(temp[1], s) ^ rcon[i / 4]);
                            temp[1] = k8_kse::mix(temp[2], s);
                            temp[2] = k8_kse::mix(temp[3], s);
                            temp[3] = k8_kse::mix(t, s);
                        }
                        w[4 * i] = w[4 * (i - 4)] ^ temp[0];
                        w[4 * i + 1] = w[4 * (i - 4) + 1] ^ temp[1];
                        w[4 * i + 2] = w[4 * (i - 4) + 2] ^ temp[2];
                        w[4 * i + 3] = w[4 * (i - 4) + 3] ^ temp[3];
                    }
                }

                constexpr void AddRoundKey(uint8_t* state, const uint8_t* roundKey) {
                    for (int i = 0; i < 16; i++) state[i] ^= roundKey[i];
                }

                constexpr void SubBytes(uint8_t* state, const k8_kse::state& s) {
                    for (int i = 0; i < 16; i++) state[i] = k8_kse::mix(state[i], s);
                }

                constexpr void InvSubBytes(uint8_t* state, const k8_kse::state& s) {
                    for (int i = 0; i < 16; i++) state[i] = k8_kse::unmix(state[i], s);
                }

                constexpr void ShiftRows(uint8_t* state) {
                    uint8_t temp[16] = { 0 };
                    for (int i = 0; i < 16; i++) temp[i] = state[i];
                    state[1] = temp[5]; state[5] = temp[9]; state[9] = temp[13]; state[13] = temp[1];
                    state[2] = temp[10]; state[6] = temp[14]; state[10] = temp[2]; state[14] = temp[6];
                    state[3] = temp[15]; state[7] = temp[3]; state[11] = temp[7]; state[15] = temp[11];
                }

                constexpr void InvShiftRows(uint8_t* state) {
                    uint8_t temp[16] = { 0 };
                    for (int i = 0; i < 16; i++) temp[i] = state[i];
                    state[1] = temp[13]; state[5] = temp[1]; state[9] = temp[5]; state[13] = temp[9];
                    state[2] = temp[10]; state[6] = temp[14]; state[10] = temp[2]; state[14] = temp[6];
                    state[3] = temp[7]; state[7] = temp[11]; state[11] = temp[15]; state[15] = temp[3];
                }

                constexpr uint8_t gmul(uint8_t a, uint8_t b) {
                    uint8_t p = 0;
                    for (int i = 0; i < 8; i++) {
                        if ((b & 1) != 0) p ^= a;
                        bool hi_bit_set = (a & 0x80) != 0;
                        a <<= 1;
                        if (hi_bit_set) a ^= 0x1B;
                        b >>= 1;
                    }
                    return p;
                }

                constexpr void MixColumns(uint8_t* state) {
                    uint8_t tmp[16] = { 0 };
                    for (int i = 0; i < 16; i++) tmp[i] = state[i];
                    for (int i = 0; i < 4; i++) {
                        state[4 * i] = gmul(tmp[4 * i], 2) ^ gmul(tmp[4 * i + 1], 3) ^ tmp[4 * i + 2] ^ tmp[4 * i + 3];
                        state[4 * i + 1] = tmp[4 * i] ^ gmul(tmp[4 * i + 1], 2) ^ gmul(tmp[4 * i + 2], 3) ^ tmp[4 * i + 3];
                        state[4 * i + 2] = tmp[4 * i] ^ tmp[4 * i + 1] ^ gmul(tmp[4 * i + 2], 2) ^ gmul(tmp[4 * i + 3], 3);
                        state[4 * i + 3] = gmul(tmp[4 * i], 3) ^ tmp[4 * i + 1] ^ tmp[4 * i + 2] ^ gmul(tmp[4 * i + 3], 2);
                    }
                }

                constexpr void InvMixColumns(uint8_t* state) {
                    uint8_t tmp[16] = { 0 };
                    for (int i = 0; i < 16; i++) tmp[i] = state[i];
                    for (int i = 0; i < 4; i++) {
                        state[4 * i] = gmul(tmp[4 * i], 0x0e) ^ gmul(tmp[4 * i + 1], 0x0b) ^ gmul(tmp[4 * i + 2], 0x0d) ^ gmul(tmp[4 * i + 3], 0x09);
                        state[4 * i + 1] = gmul(tmp[4 * i], 0x09) ^ gmul(tmp[4 * i + 1], 0x0e) ^ gmul(tmp[4 * i + 2], 0x0b) ^ gmul(tmp[4 * i + 3], 0x0d);
                        state[4 * i + 2] = gmul(tmp[4 * i], 0x0d) ^ gmul(tmp[4 * i + 1], 0x09) ^ gmul(tmp[4 * i + 2], 0x0e) ^ gmul(tmp[4 * i + 3], 0x0b);
                        state[4 * i + 3] = gmul(tmp[4 * i], 0x0b) ^ gmul(tmp[4 * i + 1], 0x0d) ^ gmul(tmp[4 * i + 2], 0x09) ^ gmul(tmp[4 * i + 3], 0x0e);
                    }
                }

                constexpr void EncryptBlock(uint8_t* in, const uint8_t* key, const k8_kse::state& s) {
                    uint8_t state[16] = { 0 };
                    uint8_t w[176] = { 0 };
                    for (int i = 0; i < 16; i++) state[i] = in[i];
                    KeyExpansion(key, w, s);
                    AddRoundKey(state, w);
                    for (int round = 1; round < 10; round++) {
                        SubBytes(state, s);
                        ShiftRows(state);
                        MixColumns(state);
                        AddRoundKey(state, w + round * 16);
                    }
                    SubBytes(state, s);
                    ShiftRows(state);
                    AddRoundKey(state, w + 160);
                    for (int i = 0; i < 16; i++) in[i] = state[i];
                }

                constexpr void DecryptBlock(uint8_t* in, const uint8_t* key, const k8_kse::state& s) {
                    uint8_t state[16] = { 0 };
                    uint8_t w[176] = { 0 };
                    for (int i = 0; i < 16; i++) state[i] = in[i];
                    KeyExpansion(key, w, s);
                    AddRoundKey(state, w + 160);
                    for (int round = 9; round > 0; round--) {
                        InvShiftRows(state);
                        InvSubBytes(state, s);
                        AddRoundKey(state, w + round * 16);
                        InvMixColumns(state);
                    }
                    InvShiftRows(state);
                    InvSubBytes(state, s);
                    AddRoundKey(state, w);
                    for (int i = 0; i < 16; i++) in[i] = state[i];
                }
            }
        #pragma endregion AES_CONSTEXPR

        #pragma region Helpers
            #define AES_KEY_MIX(str, line) ((sizeof(str) ^ ((line) * 0x314159)) ^ 0x271828)
            #define AES_K0(str, line) ((uint8_t)(AES_KEY_MIX(str, line) & 0xFF))
            #define AES_K1(str, line) ((uint8_t)((AES_KEY_MIX(str, line) >> 8)  & 0xFF))
            #define AES_K2(str, line) ((uint8_t)((AES_KEY_MIX(str, line) >> 16) & 0xFF))
            #define AES_K3(str, line) ((uint8_t)((AES_KEY_MIX(str, line) >> 24) & 0xFF))

            #define AES_KEY_MIX_W(str, line) ((sizeof(str) ^ ((line) * 0x618033)) ^ 0x1618033)
            #define AES_KW0(str, line) ((uint8_t)(AES_KEY_MIX_W(str, line) & 0xFF))
            #define AES_KW1(str, line) ((uint8_t)((AES_KEY_MIX_W(str, line) >> 8)  & 0xFF))
            #define AES_KW2(str, line) ((uint8_t)((AES_KEY_MIX_W(str, line) >> 16) & 0xFF))
            #define AES_KW3(str, line) ((uint8_t)((AES_KEY_MIX_W(str, line) >> 24) & 0xFF))

            template <size_t N, uint8_t K0, uint8_t K1, uint8_t K2, uint8_t K3, uint32_t H>
            struct _AESObfStrs {
                static constexpr array<uint8_t, 16> key = _k8_expand_key(H, K0, K1, K2, K3);

                static constexpr array<uint32_t, ((N + 15) / 16 * 4)> encrypt(const char(&plain)[N]) {
                    constexpr size_t num_blocks = (N + 15) / 16;
                    array<uint32_t, num_blocks * 4> enc{};
                    const k8_kse::state s = k8_kse::from_key(key.data());
                    for (size_t b = 0; b < num_blocks; ++b) {
                        uint8_t block[16] = { 0 };
                        for (size_t i = 0; i < 16; ++i) {
                            size_t src_idx = b * 16 + i;
                            if (src_idx < N) block[i] = (uint8_t)plain[src_idx];
                        }
                        aes_constexpr::EncryptBlock(block, key.data(), s);
                        for (int i = 0; i < 4; ++i)
                            enc[b * 4 + i] = (uint32_t)block[i * 4 + 0]
                                           | ((uint32_t)block[i * 4 + 1] << 8)
                                           | ((uint32_t)block[i * 4 + 2] << 16)
                                           | ((uint32_t)block[i * 4 + 3] << 24);
                    }
                    return enc;
                }
            };

            template <size_t N, uint8_t K0, uint8_t K1, uint8_t K2, uint8_t K3, uint32_t H>
            struct _AESObfWStrs {
                static constexpr array<uint8_t, 16> key = _k8_expand_key(H, K0, K1, K2, K3);

                static constexpr size_t BYTE_N     = N * 2;
                static constexpr size_t NUM_BLOCKS  = (BYTE_N + 15) / 16;

                static constexpr array<uint32_t, NUM_BLOCKS * 4> encrypt(const wchar_t(&plain)[N]) {
                    array<uint32_t, NUM_BLOCKS * 4> enc{};
                    const k8_kse::state s = k8_kse::from_key(key.data());
                    for (size_t b = 0; b < NUM_BLOCKS; ++b) {
                        uint8_t block[16] = {};
                        for (size_t i = 0; i < 16; ++i) {
                            size_t byte_idx = b * 16 + i;
                            if (byte_idx < BYTE_N) {
                                size_t wc  = byte_idx / 2;
                                size_t bic = byte_idx % 2;
                                block[i] = (uint8_t)((plain[wc] >> (bic * 8)) & 0xFF);
                            }
                        }
                        aes_constexpr::EncryptBlock(block, key.data(), s);
                        for (int i = 0; i < 4; ++i)
                            enc[b * 4 + i] = (uint32_t)block[i * 4 + 0]
                                           | ((uint32_t)block[i * 4 + 1] << 8)
                                           | ((uint32_t)block[i * 4 + 2] << 16)
                                           | ((uint32_t)block[i * 4 + 3] << 24);
                    }
                    return enc;
                }
            };

            #define _L_SUB(a, b) ( \
                ((unsigned int)(a) ^ (unsigned int)(b)) - \
                (2 * ((~(unsigned int)(a)) & (unsigned int)(b))) \
            )

            #define _L_XOR(a, b) ( \
                ((unsigned int)(a) | (unsigned int)(b)) - \
                ((unsigned int)(a) & (unsigned int)(b)) \
            )

            #define _L_OR(a, b) ( \
                ((unsigned int)(a) + (unsigned int)(b)) - \
                ((unsigned int)(a) & (unsigned int)(b)) \
            )

            K8_FORCEINLINE uint32_t _bstrap_hash(const char* str) {
                const k8_kse::state s = k8_kse::from_u32(_BSTRAP_IV);
                uint32_t h = _BSTRAP_IV;
                if (!str) return 0;
                while (*str) {
                    char c = *str++;
                    if (c >= 'a' && c <= 'z')
                        c = (char)_L_SUB((int)c, 0x20);
                    uint8_t low_byte = (uint8_t)_L_XOR((h & 0xFF), (uint32_t)c);
                    uint8_t sub = k8_kse::mix(low_byte, s);
                    h = _L_OR((h >> 8), (h << 24));
                    h = _L_XOR(h, (uint32_t)sub);
                }
                return h;
            }

            K8_FORCEINLINE uint32_t _char_hasher(char c) {
                const k8_kse::state s = k8_kse::from_u32(_BSTRAP_IV);
                uint32_t h = _BSTRAP_IV;
                if (c >= 'a' && c <= 'z')
                   c = (char)_L_SUB((int)c, 0x20);
                uint8_t low_byte = (uint8_t)_L_XOR((h & 0xFF), (uint32_t)c);
                uint8_t sub = k8_kse::mix(low_byte, s);
                h = _L_OR((h >> 8), (h << 24));
                h = _L_XOR(h, (uint32_t)sub);
                return h;
            }
        #pragma endregion Helpers

        #pragma region Sections
            #define PACKER_SECTION_0 ".reloc"
            #define PACKER_SECTION_1 ".reloc"
            #define PACKER_SECTION_2 ".bss"
            #define PACKER_SECTION_3 ".bss"
            #define PACKER_SECTION_4 ".reloc"
            #define PACKER_SECTION_5 ".reloc"
            #define PACKER_SECTION_6 ".tls"
            #define PACKER_SECTION_7 ".tls"
            #define PACKER_SECTION_8 ".CRT"
            #define PACKER_SECTION_9 ".CRT"
            #define PACKER_SECTION_10 ".idata"
            #define PACKER_SECTION_11 ".idata"
            #define PACKER_SECTION_12 ".edata"
            #define PACKER_SECTION_13 ".edata"
            #define PACKER_SECTION_14 ".00cfg"
            #define PACKER_SECTION_15 ".00cfg"
            #define PACKER_SECTION_16 ".sxdata"
            #define PACKER_SECTION_17 ".sxdata"
            #define PACKER_SECTION_18 ".gfids"
            #define PACKER_SECTION_19 ".gfids"
            #define PACKER_SECTION_20 ".giats"
            #define PACKER_SECTION_21 ".giats"
            #define PACKER_SECTION_22 ".eh_frame"
            #define PACKER_SECTION_23 ".eh_frame"
            #define PACKER_SECTION_24 ".giats"
            #define PACKER_SECTION_25 ".giats"
            #define PACKER_SECTION_26 ".giats"
            #define PACKER_SECTION_27 ".giats"
            #define PACKER_SECTION_28 ".reloc"
            #define PACKER_SECTION_29 ".reloc"
            #define PACKER_SECTION_30 ".bss"
            #define PACKER_SECTION_31 ".bss"
            #define PACKER_SECTION_32 ".reloc"
            #define PACKER_SECTION_33 ".reloc"
            #define PACKER_SECTION_34 ".tls"
            #define PACKER_SECTION_35 ".tls"
            #define PACKER_SECTION_36 ".CRT"
            #define PACKER_SECTION_37 ".CRT"
            #define PACKER_SECTION_38 ".idata"
            #define PACKER_SECTION_39 ".idata"

            #define PICK_SECTION(idx) PACKER_SECTION_##idx

            #if defined(_MSC_VER) || defined(__clang__)
                #pragma warning(push)
                #pragma warning(disable:4325)
                #pragma section(".reloc", read, write)
                #pragma section(".bss", read, write)
                #pragma section(".tls", read, write)
                #pragma section(".CRT", read, write)
                #pragma section(".idata", read, write)
                #pragma section(".edata", read, write)
                #pragma section(".00cfg", read, write)
                #pragma section(".sxdata", read, write)
                #pragma section(".gfids", read, write)
                #pragma section(".eh_frame", read, write)
                #pragma section(".giats", read, write)
                #pragma warning(pop)
            #endif

            #if defined(_MSC_VER) || defined(__clang__)
                #define DECLARE_SECTION(secname) __pragma(section(secname, read, write))
                #define SECTION_ATTR_SEC(secname) __declspec(allocate(secname))
            #else
                #define DECLARE_SECTION(secname)
                #define SECTION_ATTR_SEC(secname) 
            #endif

            #define SIG_BASE_UPX     0x21585055
            #define SIG_BASE_VMP     0x504D565B
            #define SIG_BASE_ENIGMA  0x47494E45
            #define SIG_BASE_THEMIDA 0x4944454D
            #define SIG_BASE_FSG     0x21475346
            #define SIG_BASE_ASPACK  0x4B434150
            #define SIG_BASE_NSPACK  0x4B43414E
            #define SIG_BASE_MPRESS  0x53534552

            #define GEN_SIG(base, line) (uint32_t)((base) ^ ((line) * 0x78654) ^ 0x874275372)
        #pragma endregion Sections

        template <typename T, size_t N, uint8_t K0, uint8_t K1, uint8_t K2, uint8_t K3, uint32_t H>
        constexpr auto _obf_get_encrypted(const T(&str)[N]) {
            if constexpr (sizeof(T) > 1)
                return _AESObfWStrs<N, K0, K1, K2, K3, H>::encrypt(str);
            else
                return _AESObfStrs<N, K0, K1, K2, K3, H>::encrypt(str);
        }

        #define CONCAT2(a,b) a##b
        #define CONCAT(a,b) CONCAT2(a,b)

        #define _INTERNAL_OBF(str, char_type) \
                ([]() { \
                    struct _OD { \
                        using _CharT = char_type; \
                        static constexpr size_t _RAW_SIZE() { return sizeof(str); } \
                        static constexpr size_t _NUM_CHUNKS() { return (_RAW_SIZE() + 15) / 16; } \
                        static constexpr size_t _N_CHARS() { return _RAW_SIZE() / sizeof(_CharT); } \
                        static constexpr uint32_t _BUILD_HASH() { return _obf_build_hash(); } \
                        static constexpr uint32_t _KEY_MIX() { return _BUILD_HASH() ^ (__LINE__ * 0x9E3779B9u); } \
                        static constexpr uint8_t _k0() { return (sizeof(_CharT) > 1 ? AES_KW0(str, __LINE__) : AES_K0(str, __LINE__)) ^ ((uint8_t)(_KEY_MIX() & 0xFF)); } \
                        static constexpr uint8_t _k1() { return (sizeof(_CharT) > 1 ? AES_KW1(str, __LINE__) : AES_K1(str, __LINE__)) ^ ((uint8_t)((_KEY_MIX() >> 8) & 0xFF)); } \
                        static constexpr uint8_t _k2() { return (sizeof(_CharT) > 1 ? AES_KW2(str, __LINE__) : AES_K2(str, __LINE__)) ^ ((uint8_t)((_KEY_MIX() >> 16) & 0xFF)); } \
                        static constexpr uint8_t _k3() { return (sizeof(_CharT) > 1 ? AES_KW3(str, __LINE__) : AES_K3(str, __LINE__)) ^ ((uint8_t)((_KEY_MIX() >> 24) & 0xFF)); } \
                        static constexpr auto _enc() { return _obf_get_encrypted<_CharT, _N_CHARS(), _k0(), _k1(), _k2(), _k3(), _BUILD_HASH()>(str); } \
                    }; \
                    static_assert(_OD::_NUM_CHUNKS() <= 40, "[Obfusk8] String exceeds 640-byte limit."); \
                    static constexpr auto _enc_data = _OD::_enc(); \
                    uint32_t _ks[4] = { _OD::_k0(), _OD::_k1(), _OD::_k2(), _OD::_k3() }; \
                    array<uint8_t, 16> _rk = _k8_expand_key(_OD::_BUILD_HASH(), _ks[0], _ks[1], _ks[2], _ks[3]); \
                    uint8_t* runtime_key = _rk.data(); \
                    k8_kse::state _sbox = k8_kse::from_key(runtime_key); \
                    return _obf_decrypt_and_clear<typename _OD::_CharT>( \
                        _enc_data.data(), _OD::_NUM_CHUNKS(), _OD::_RAW_SIZE(), \
                        runtime_key, _sbox, _ks); \
                })()

        #define OBFUSCATE_STRING(str) _INTERNAL_OBF(str, char)
        #define OBFUSCATE_WSTRING(str) _INTERNAL_OBF(str, wchar_t)

        #pragma region SHARED_RUNTIME_DECRYPT
            NOOPT
            template<typename _CharT>
            static conditional_t<(sizeof(_CharT) > 1), wstring, string>
            _obf_decrypt_and_clear(const uint32_t* enc_data, size_t num_chunks, size_t raw_size,
                                   uint8_t* runtime_key, k8_kse::state sbox, uint32_t* _ks) {
                uint8_t out_raw[640];
                for (size_t chunk = 0; chunk < num_chunks; ++chunk) {
                    uint8_t block[16];
                    for (int i = 0; i < 4; ++i) {
                        uint32_t val = enc_data[chunk * 4 + i];
                        block[i*4+0] = (uint8_t)(val & 0xFF);
                        block[i*4+1] = (uint8_t)((val >> 8) & 0xFF);
                        block[i*4+2] = (uint8_t)((val >> 16) & 0xFF);
                        block[i*4+3] = (uint8_t)((val >> 24) & 0xFF);
                    }
                    aes_constexpr::DecryptBlock(block, runtime_key, sbox);
                    for (size_t j = 0; j < 16; ++j)
                        out_raw[chunk * 16 + j] = block[j];
                }
                using result_t = conditional_t<(sizeof(_CharT) > 1), wstring, string>;
                result_t result;
                if constexpr (sizeof(_CharT) > 1) {
                    size_t wlen = raw_size / sizeof(wchar_t);
                    if (wlen > 0) --wlen;
                    result.resize(wlen);
                    for (size_t i = 0; i < wlen; ++i)
                        result[i] = (wchar_t)((uint16_t)out_raw[i*2] | ((uint16_t)out_raw[i*2+1] << 8));
                } else {
                    size_t final_len = raw_size;
                    for (size_t i = 0; i < final_len; ++i)
                        if (out_raw[i] == 0) { final_len = i; break; }
                    result = string((char*)out_raw, final_len);
                }
                memset(&sbox, 0, sizeof(sbox));
                memset(runtime_key, 0, 16);
                memset(out_raw, 0, sizeof(out_raw));
                memset(_ks, 0, 16);
                return result;
            }
            OPT
        #pragma endregion SHARED_RUNTIME_DECRYPT
OPT

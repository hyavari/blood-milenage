/* AES-128 encryption with the CPU's AES instructions (ARMv8 or x86 AES-NI).
 * The round keys come from the caller in FIPS 197 byte order. There is no
 * software fallback: blood_aes_hw_available() says whether to call it. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(__aarch64__)
#include <arm_neon.h>
#if defined(__linux__)
#include <sys/auxv.h>
#endif

int32_t blood_aes_hw_available(void) {
#if defined(__linux__)
    return (getauxval(AT_HWCAP) & (1UL << 3)) != 0; /* HWCAP_AES */
#else
    return 1;
#endif
}

#if defined(__clang__)
__attribute__((target("aes")))
#else
__attribute__((target("+aes")))
#endif
void blood_aes128_hw(const uint8_t *rk, size_t rk_len, uint8_t *blocks, size_t len) {
    if (rk_len < 176) { memset(blocks, 0, len); return; } /* never leave plaintext */
    for (size_t at = 0; at + 16 <= len; at += 16) {
        uint8x16_t s = vld1q_u8(blocks + at);
        for (int r = 0; r < 9; r++) s = vaesmcq_u8(vaeseq_u8(s, vld1q_u8(rk + 16 * r)));
        s = veorq_u8(vaeseq_u8(s, vld1q_u8(rk + 144)), vld1q_u8(rk + 160));
        vst1q_u8(blocks + at, s);
    }
}

#elif defined(__x86_64__)
#include <cpuid.h>
#include <immintrin.h>

int32_t blood_aes_hw_available(void) {
    unsigned a, b, c, d;
    return __get_cpuid(1, &a, &b, &c, &d) && (c & bit_AES);
}

__attribute__((target("aes,sse2")))
void blood_aes128_hw(const uint8_t *rk, size_t rk_len, uint8_t *blocks, size_t len) {
    if (rk_len < 176) { memset(blocks, 0, len); return; } /* never leave plaintext */
    for (size_t at = 0; at + 16 <= len; at += 16) {
        __m128i s = _mm_loadu_si128((const __m128i *)(blocks + at));
        s = _mm_xor_si128(s, _mm_loadu_si128((const __m128i *)rk));
        for (int r = 1; r < 10; r++) s = _mm_aesenc_si128(s, _mm_loadu_si128((const __m128i *)(rk + 16 * r)));
        s = _mm_aesenclast_si128(s, _mm_loadu_si128((const __m128i *)(rk + 160)));
        _mm_storeu_si128((__m128i *)(blocks + at), s);
    }
}

#else
int32_t blood_aes_hw_available(void) { return 0; }
void blood_aes128_hw(const uint8_t *rk, size_t rk_len, uint8_t *blocks, size_t len) {
    (void)rk; (void)rk_len; (void)blocks; (void)len;
}
#endif

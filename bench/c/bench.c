/* C baselines. By default CommonCrypto (hardware AES and SHA-256 on Apple
 * silicon). With -DTUNED (arm64 only) no library is called: AES is the shim in
 * milenage-hw/aes_hw.c and SHA-256 is sha256_arm.h.
 * All blocks of one step go to AES-ECB in a single call, so "four" gets the same
 * batching as the Blood code. */
#ifdef TUNED
#include "sha256_arm.h"
void blood_aes128_hw(const uint8_t *rk, size_t rk_len, uint8_t *blocks, size_t len);
#else
#include <CommonCrypto/CommonCrypto.h>
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t next(uint64_t *s) { *s ^= *s << 13; *s ^= *s >> 7; *s ^= *s << 17; return *s; }
static void fill(uint64_t *s, uint8_t *o, size_t n) { for (size_t i = 0; i < n; i++) o[i] = (uint8_t)(next(s) >> 24); }
static void fold(uint64_t *h, const uint8_t *b, size_t n) { for (size_t i = 0; i < n; i++) *h = (*h ^ b[i]) * 1099511628211ULL; }
static const uint8_t amf[2] = {0x80, 0x00}, snid[3] = {0x13, 0x00, 0x14};

#ifdef TUNED
typedef struct { uint8_t rk[176]; } aes_key;
static void expand(const uint8_t *k, aes_key *c) {
    static uint8_t sbox[256];
    if (!sbox[0]) {
        /* build the S-box once; the key schedule below is not constant time */
        uint8_t p = 1, q = 1;
        do {
            p ^= (uint8_t)(p << 1) ^ (p & 0x80 ? 0x1b : 0);
            q ^= (uint8_t)(q << 1); q ^= (uint8_t)(q << 2); q ^= (uint8_t)(q << 4);
            if (q & 0x80) q ^= 0x09;
            sbox[p] = 0x63 ^ q ^ (uint8_t)(q << 1 | q >> 7) ^ (uint8_t)(q << 2 | q >> 6) ^ (uint8_t)(q << 3 | q >> 5) ^ (uint8_t)(q << 4 | q >> 4);
        } while (p != 1);
        sbox[0] = 0x63;
    }
    memcpy(c->rk, k, 16);
    uint8_t rc = 1;
    for (int i = 16; i < 176; i += 4) {
        uint8_t t[4];
        memcpy(t, c->rk + i - 4, 4);
        if (i % 16 == 0) {
            uint8_t first = t[0];
            t[0] = sbox[t[1]] ^ rc; t[1] = sbox[t[2]]; t[2] = sbox[t[3]]; t[3] = sbox[first];
            rc = (uint8_t)(rc << 1) ^ (rc & 0x80 ? 0x1b : 0);
        }
        for (int j = 0; j < 4; j++) c->rk[i + j] = c->rk[i + j - 16] ^ t[j];
    }
}
static void release(aes_key *c) { (void)c; }
static void enc(aes_key *c, const uint8_t *in, uint8_t *out, size_t n) {
    memcpy(out, in, n);
    blood_aes128_hw(c->rk, 176, out, n);
}
static void sha256(const uint8_t *m, size_t n, uint8_t *out) { sha256_short(m, n, out); }
#else
typedef CCCryptorRef aes_key;
static void expand(const uint8_t *k, aes_key *c) {
    if (CCCryptorCreate(kCCEncrypt, kCCAlgorithmAES, kCCOptionECBMode, k, 16, NULL, c) != kCCSuccess) exit(1);
}
static void release(aes_key *c) { CCCryptorRelease(*c); }
static void enc(aes_key *c, const uint8_t *in, uint8_t *out, size_t n) {
    size_t moved;
    if (CCCryptorUpdate(*c, in, n, out, n, &moved) != kCCSuccess || moved != n) exit(1);
}
static void sha256(const uint8_t *m, size_t n, uint8_t *out) { CC_SHA256(m, (CC_LONG)n, out); }
#endif
/* HMAC-SHA256 over stack buffers, as in the Go code: CCHmac's setup cost would
 * otherwise dominate a 14 byte message. */
static void kasme(const uint8_t *ck, const uint8_t *ik, const uint8_t *sqn_ak, uint8_t *out) {
    uint8_t inner[78] = {0}, outer[96] = {0}, s[14] = {0x10, snid[0], snid[1], snid[2], 0, 3, 0, 0, 0, 0, 0, 0, 0, 6};
    memcpy(s + 6, sqn_ak, 6);
    memcpy(inner, ck, 16); memcpy(inner + 16, ik, 16);
    memcpy(outer, inner, 32);
    for (int i = 0; i < 64; i++) { inner[i] ^= 0x36; outer[i] ^= 0x5c; }
    memcpy(inner + 64, s, 14);
    sha256(inner, sizeof inner, outer + 64);
    sha256(outer, sizeof outer, out);
}
static int aka_only;
static void vectors(aes_key *c, const uint8_t *opc, int per, const uint8_t *rands, const uint8_t *sqns, uint64_t *h) {
    uint8_t x[64], temp[64], in[256], out[256];
    for (int i = 0; i < 16 * per; i++) x[i] = rands[i] ^ opc[i % 16];
    enc(c, x, temp, 16 * per);
    for (int v = 0; v < per; v++) {
        uint8_t in1[16], *t = temp + 16 * v, *b = in + 64 * v;
        const uint8_t *sqn = sqns + 6 * v;
        memcpy(in1, sqn, 6); memcpy(in1 + 6, amf, 2); memcpy(in1 + 8, sqn, 6); memcpy(in1 + 14, amf, 2);
        for (int i = 0; i < 16; i++) {
            int j = (i + 8) % 16;
            b[i] = t[i] ^ in1[j] ^ opc[j];
            b[16 + i] = t[i] ^ opc[i];
            b[32 + i] = t[(i + 4) % 16] ^ opc[(i + 4) % 16];
            b[48 + i] = t[j] ^ opc[j];
        }
        b[31] ^= 1; b[47] ^= 2; b[63] ^= 4;
    }
    enc(c, in, out, 64 * per);
    for (int i = 0; i < 64 * per; i++) out[i] ^= opc[i % 16];
    for (int v = 0; v < per; v++) {
        const uint8_t *o = out + 64 * v;
        uint8_t autn[16], key[32];
        if (aka_only) { fold(h, o + 24, 8); fold(h, o, 8); fold(h, o + 32, 16); continue; }
        for (int i = 0; i < 6; i++) autn[i] = sqns[6 * v + i] ^ o[16 + i];
        memcpy(autn + 6, amf, 2); memcpy(autn + 8, o, 8);
        fold(h, o + 24, 8); fold(h, autn, 16);
        kasme(o + 32, o + 48, autn, key);
        fold(h, key, 32);
    }
}
static void run(int mode, long iters, uint64_t *h) {
    uint64_t seed = 0x9E3779B97F4A7C15ULL;
    uint8_t k[16], opc[16], rands[64], sqns[24], key[32];
    fill(&seed, k, 16); fill(&seed, opc, 16);
    aes_key c;
    expand(k, &c);
    int per = mode == 1 ? 4 : 1;
    aka_only = mode == 4;
    for (long done = 0; done < iters; done += per) {
        fill(&seed, rands, 16 * per); fill(&seed, sqns, 6 * per);
        if (mode == 5) { fold(h, rands, 8); for (int n = 0; n < 3; n++) fold(h, rands, 16); }
        else if (mode == 3) { kasme(rands, rands, sqns, key); fold(h, key, 32); }
        else if (mode == 2) { aes_key cc; expand(k, &cc); vectors(&cc, opc, per, rands, sqns, h); release(&cc); }
        else vectors(&c, opc, per, rands, sqns, h);
    }
    release(&c);
}
static uint64_t now(void) { return clock_gettime_nsec_np(CLOCK_UPTIME_RAW); }
static int cmp(const void *a, const void *b) { uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b; return (x > y) - (x < y); }
int main(int argc, char **argv) {
    uint64_t secs = argc > 1 ? strtoull(argv[1], 0, 10) : 2;
    const char *names[] = {"one ", "four", "cold", "kdf ", "aka ", "harness"};
    for (int m = 0; m < 6; m++) { uint64_t h = 14695981039346656037ULL; run(m, 10000, &h); printf("verify %s %llu\n", names[m], (unsigned long long)h); }
    for (int m = 0; m < 6; m++) {
        uint64_t r[5];
        for (int i = 0; i < 5; i++) {
            uint64_t h = 14695981039346656037ULL, n = 0, t0 = now();
            while (now() - t0 < secs * 1000000000ULL) { run(m, 1000, &h); n += 1000; }
            r[i] = (now() - t0) / n;
            volatile uint64_t sink = h; (void)sink;
        }
        qsort(r, 5, 8, cmp);
        printf("bench %s %llu ns/vector (min %llu, max %llu)\n", names[m], (unsigned long long)r[2], (unsigned long long)r[0], (unsigned long long)r[4]);
    }
}

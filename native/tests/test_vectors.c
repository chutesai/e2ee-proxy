/*
 * Known-answer and failure tests for libe2ee. Built as one compilation unit
 * with libe2ee.c so the derandomized ML-KEM functions are reachable.
 *
 *   make -C native test      (or: make -C native asan)
 *
 * SPDX-License-Identifier: MIT
 */

#include "../libe2ee.c"

#include <stdio.h>
#include <stdlib.h>

#include "vectors.h"

static int failures;
static int checks;

#define CHECK(cond, what)                                              \
    do {                                                               \
        checks++;                                                      \
        if (!(cond)) {                                                 \
            failures++;                                                \
            fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, what); \
        }                                                              \
    } while (0)

static int sha256_is(const uint8_t *data, size_t len, const uint8_t expected[32])
{
    uint8_t digest[32];
    return e2ee_sha256(data, len, digest) == 0 && memcmp(digest, expected, 32) == 0;
}

static int all_zero(const uint8_t *data, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++) {
        if (data[i]) {
            return 0;
        }
    }
    return 1;
}

static void test_mlkem_kat(const uint8_t *keygen_coins, const uint8_t *enc_coins,
                           const uint8_t *ek_sha, const uint8_t *dk_sha,
                           const uint8_t *ct_sha, const uint8_t *ss_expected,
                           const uint8_t *ss_rejected)
{
    uint8_t pk[E2EE_MLKEM_PK_SIZE], sk[E2EE_MLKEM_SK_SIZE];
    uint8_t ct[E2EE_MLKEM_CT_SIZE], ss[32], ss2[32];

    CHECK(e2ee_mlkem768_keypair_derand(pk, sk, keygen_coins) == 0, "keypair_derand");
    CHECK(sha256_is(pk, sizeof(pk), ek_sha), "KAT public key");
    CHECK(sha256_is(sk, sizeof(sk), dk_sha), "KAT secret key");
    CHECK(e2ee_mlkem768_enc_derand(ct, ss, pk, enc_coins) == 0, "enc_derand");
    CHECK(sha256_is(ct, sizeof(ct), ct_sha), "KAT ciphertext");
    CHECK(memcmp(ss, ss_expected, 32) == 0, "KAT shared secret");
    CHECK(e2ee_mlkem_decapsulate(sk, ct, ss2) == 0, "decapsulate KAT ciphertext");
    CHECK(memcmp(ss2, ss_expected, 32) == 0, "decapsulated shared secret");

    /* A changed ciphertext decapsulates to the FIPS 203 implicit-rejection secret. */
    ct[17] ^= 1;
    CHECK(e2ee_mlkem_decapsulate(sk, ct, ss2) == 0, "decapsulate changed ciphertext");
    CHECK(memcmp(ss2, ss_rejected, 32) == 0, "implicit rejection value");
}

static void test_mlkem_api(void)
{
    uint8_t pk[E2EE_MLKEM_PK_SIZE], sk[E2EE_MLKEM_SK_SIZE];
    uint8_t ct[E2EE_MLKEM_CT_SIZE], ss[32], ss2[32];
    uint8_t bad_pk[E2EE_MLKEM_PK_SIZE];

    CHECK(e2ee_mlkem_keygen(pk, sk) == 0, "keygen");
    CHECK(e2ee_mlkem_encapsulate(pk, ct, ss) == 0, "encapsulate");
    CHECK(e2ee_mlkem_decapsulate(sk, ct, ss2) == 0, "decapsulate");
    CHECK(memcmp(ss, ss2, 32) == 0, "round trip");

    /* Coefficients >= q fail the FIPS 203 modulus check. */
    memset(bad_pk, 0xff, sizeof(bad_pk));
    CHECK(e2ee_mlkem_encapsulate(bad_pk, ct, ss) != 0, "modulus check refuses a key");

    /* A secret key whose embedded H(ek) does not match fails the hash check. */
    sk[E2EE_MLKEM_SK_SIZE - 64] ^= 1;
    CHECK(e2ee_mlkem_decapsulate(sk, ct, ss2) != 0, "hash check refuses a secret key");
    CHECK(e2ee_mlkem_keygen(NULL, sk) != 0, "NULL argument");
}

static void test_aead(const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, size_t aad_len,
                      const uint8_t *pt, size_t pt_len, const uint8_t *ct_expected,
                      const uint8_t *tag_expected)
{
    uint8_t ct[256], tag[16], out[256];

    CHECK(pt_len <= sizeof(ct), "vector fits");
    CHECK(e2ee_chacha20poly1305_seal(key, nonce, aad_len ? aad : NULL, aad_len, pt, pt_len,
                                     ct, tag) == 0, "seal");
    CHECK(memcmp(ct, ct_expected, pt_len) == 0, "AEAD ciphertext");
    CHECK(memcmp(tag, tag_expected, 16) == 0, "AEAD tag");
    CHECK(e2ee_chacha20poly1305_open(key, nonce, aad_len ? aad : NULL, aad_len, ct, pt_len, tag,
                                     out) == 0, "open");
    CHECK(memcmp(out, pt, pt_len) == 0, "AEAD round trip");

    tag[0] ^= 1;
    memset(out, 0xaa, sizeof(out));
    CHECK(e2ee_chacha20poly1305_open(key, nonce, aad_len ? aad : NULL, aad_len, ct, pt_len, tag,
                                     out) == E2EE_ERR_AUTH, "changed tag refused");
    CHECK(all_zero(out, pt_len), "output zeroed on failure");
    tag[0] ^= 1;

    if (pt_len) {
        ct[0] ^= 1;
        CHECK(e2ee_chacha20poly1305_open(key, nonce, aad_len ? aad : NULL, aad_len, ct, pt_len,
                                         tag, out) == E2EE_ERR_AUTH, "changed ciphertext refused");
        ct[0] ^= 1;
    }
    /* Other additional data (or none instead of some) does not open. */
    {
        static const uint8_t other[] = "other";
        CHECK(e2ee_chacha20poly1305_open(key, nonce, other, sizeof(other) - 1, ct, pt_len, tag,
                                         out) == E2EE_ERR_AUTH, "other AAD refused");
        if (aad_len) {
            CHECK(e2ee_chacha20poly1305_open(key, nonce, NULL, 0, ct, pt_len, tag, out) ==
                      E2EE_ERR_AUTH, "missing AAD refused");
        }
    }
}

static void test_hkdf(const uint8_t *ikm, size_t ikm_len, const uint8_t *salt, size_t salt_len,
                      const uint8_t *info, size_t info_len, const uint8_t *okm, size_t okm_len)
{
    uint8_t out[64];
    CHECK(okm_len <= sizeof(out), "vector fits");
    CHECK(e2ee_hkdf_sha256(ikm, ikm_len, salt_len ? salt : NULL, salt_len,
                           info_len ? info : NULL, info_len, out, okm_len) == 0, "hkdf");
    CHECK(memcmp(out, okm, okm_len) == 0, "HKDF output");
    CHECK(e2ee_hkdf_sha256(ikm, ikm_len, NULL, 0, NULL, 0, out, 255 * 32 + 1) != 0,
          "HKDF length bound");
}

static void test_sha256(void)
{
    static const uint8_t abc_digest[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
        0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
        0xf2, 0x00, 0x15, 0xad};
    CHECK(sha256_is((const uint8_t *)"abc", 3, abc_digest), "SHA-256 of abc");
}

static void test_gzip(void)
{
    uint8_t in[4096], packed[8192], out[4096], tiny[8];
    long n, m;
    size_t i;

    for (i = 0; i < sizeof(in); i++) {
        in[i] = (uint8_t)(i % 7);
    }
    n = e2ee_gzip_compress(in, sizeof(in), packed, sizeof(packed));
    CHECK(n > 18, "compress");
    CHECK(packed[0] == 0x1f && packed[1] == 0x8b, "gzip magic");
    CHECK(packed[4] == 0 && packed[5] == 0 && packed[6] == 0 && packed[7] == 0, "no mtime");
    CHECK(e2ee_gzip_compress(in, sizeof(in), tiny, sizeof(tiny)) == E2EE_ERR_SPACE,
          "compress into a small buffer");
    m = e2ee_gzip_decompress(packed, (size_t)n, out, sizeof(out));
    CHECK(m == (long)sizeof(in) && memcmp(in, out, sizeof(in)) == 0, "decompress round trip");
    CHECK(e2ee_gzip_decompress(packed, (size_t)n, out, 100) == E2EE_ERR_SPACE,
          "decompress into a small buffer");
    CHECK(e2ee_gzip_decompress(packed, (size_t)n - 3, out, sizeof(out)) == E2EE_ERR_FORMAT,
          "truncated member refused");
    packed[n] = 0;
    CHECK(e2ee_gzip_decompress(packed, (size_t)n + 1, out, sizeof(out)) == E2EE_ERR_FORMAT,
          "trailing bytes refused");
    CHECK(e2ee_gzip_decompress(in, 64, out, sizeof(out)) == E2EE_ERR_FORMAT, "not gzip");
}

int main(void)
{
    CHECK(e2ee_init() == 0, "init");
    CHECK(e2ee_abi_version() == E2EE_ABI_VERSION, "ABI version");

    test_mlkem_kat(kem0_keygen_coins, kem0_enc_coins, kem0_ek_sha256, kem0_dk_sha256,
                   kem0_ct_sha256, kem0_ss, kem0_ss_rejected);
    test_mlkem_kat(kem1_keygen_coins, kem1_enc_coins, kem1_ek_sha256, kem1_dk_sha256,
                   kem1_ct_sha256, kem1_ss, kem1_ss_rejected);
    test_mlkem_kat(kem2_keygen_coins, kem2_enc_coins, kem2_ek_sha256, kem2_dk_sha256,
                   kem2_ct_sha256, kem2_ss, kem2_ss_rejected);
    test_mlkem_api();

    test_aead(aead0_key, aead0_nonce, aead0_aad, aead0_aad_len, aead0_pt, aead0_pt_len,
              aead0_ct, aead0_tag);
    test_aead(aead1_key, aead1_nonce, aead1_aad, aead1_aad_len, aead1_pt, aead1_pt_len,
              aead1_ct, aead1_tag);
    test_aead(aead2_key, aead2_nonce, aead2_aad, aead2_aad_len, aead2_pt, aead2_pt_len,
              aead2_ct, aead2_tag);

    test_hkdf(hkdf0_ikm, hkdf0_ikm_len, hkdf0_salt, hkdf0_salt_len, hkdf0_info, hkdf0_info_len,
              hkdf0_okm, hkdf0_okm_len);
    test_hkdf(hkdf1_ikm, hkdf1_ikm_len, hkdf1_salt, hkdf1_salt_len, hkdf1_info, hkdf1_info_len,
              hkdf1_okm, hkdf1_okm_len);

    test_sha256();
    test_gzip();

    printf("%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}

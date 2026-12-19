/*
 * libe2ee - the cryptographic core of e2ee-proxy.
 *
 * ML-KEM-768 (FIPS 203) from the vendored mlkem-native, HKDF-SHA256,
 * ChaCha20-Poly1305 (RFC 8439) and SHA-256 from OpenSSL's EVP interface,
 * gzip from zlib, and the kernel's getrandom(). Every function returns 0 on
 * success and a negative value on failure; no output is meaningful after a
 * failure (AEAD outputs are zeroed).
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef LIBE2EE_H
#define LIBE2EE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define E2EE_ABI_VERSION 2

#define E2EE_MLKEM_PK_SIZE 1184
#define E2EE_MLKEM_SK_SIZE 2400
#define E2EE_MLKEM_CT_SIZE 1088
#define E2EE_MLKEM_SS_SIZE 32

#define E2EE_AEAD_KEY_SIZE 32
#define E2EE_AEAD_NONCE_SIZE 12
#define E2EE_AEAD_TAG_SIZE 16

/* Error codes. */
#define E2EE_ERR (-1)         /* generic failure (bad argument, library error) */
#define E2EE_ERR_AUTH (-2)    /* AEAD tag mismatch */
#define E2EE_ERR_SPACE (-3)   /* output buffer too small */
#define E2EE_ERR_FORMAT (-4)  /* malformed input (gzip stream, key) */

/* The ABI version this library implements (E2EE_ABI_VERSION). */
int e2ee_abi_version(void);

/* Checks that the random source works. Safe to call more than once. */
int e2ee_init(void);

/* ML-KEM-768. Encapsulation refuses a public key that fails the FIPS 203
 * modulus check; decapsulation refuses a secret key that fails the hash
 * check. */
int e2ee_mlkem_keygen(uint8_t pk[E2EE_MLKEM_PK_SIZE],
                      uint8_t sk[E2EE_MLKEM_SK_SIZE]);
int e2ee_mlkem_encapsulate(const uint8_t pk[E2EE_MLKEM_PK_SIZE],
                           uint8_t ct[E2EE_MLKEM_CT_SIZE],
                           uint8_t ss[E2EE_MLKEM_SS_SIZE]);
int e2ee_mlkem_decapsulate(const uint8_t sk[E2EE_MLKEM_SK_SIZE],
                           const uint8_t ct[E2EE_MLKEM_CT_SIZE],
                           uint8_t ss[E2EE_MLKEM_SS_SIZE]);

/* HKDF-SHA256 (RFC 5869), okm_len <= 255 * 32. */
int e2ee_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                     const uint8_t *salt, size_t salt_len,
                     const uint8_t *info, size_t info_len,
                     uint8_t *okm, size_t okm_len);

/* ChaCha20-Poly1305 (RFC 8439) with additional authenticated data.
 * `aad` may be NULL when aad_len is 0. The ciphertext has the plaintext's
 * length; the tag is separate. On an authentication failure, open returns
 * E2EE_ERR_AUTH and zeroes `pt`. */
int e2ee_chacha20poly1305_seal(const uint8_t key[E2EE_AEAD_KEY_SIZE],
                               const uint8_t nonce[E2EE_AEAD_NONCE_SIZE],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *pt, size_t pt_len,
                               uint8_t *ct, uint8_t tag[E2EE_AEAD_TAG_SIZE]);
int e2ee_chacha20poly1305_open(const uint8_t key[E2EE_AEAD_KEY_SIZE],
                               const uint8_t nonce[E2EE_AEAD_NONCE_SIZE],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *ct, size_t ct_len,
                               const uint8_t tag[E2EE_AEAD_TAG_SIZE],
                               uint8_t *pt);

/* SHA-256. */
int e2ee_sha256(const uint8_t *in, size_t in_len, uint8_t out[32]);

/* gzip. compress returns the compressed length, or a negative error
 * (E2EE_ERR_SPACE when out_max is too small). The output carries no
 * timestamp. decompress accepts exactly one complete gzip member with nothing
 * after it and returns the decompressed length, or E2EE_ERR_SPACE when the
 * output does not fit in out_max, or E2EE_ERR_FORMAT. */
long e2ee_gzip_compress(const uint8_t *in, size_t in_len,
                        uint8_t *out, size_t out_max);
long e2ee_gzip_decompress(const uint8_t *in, size_t in_len,
                          uint8_t *out, size_t out_max);

/* Cryptographically secure random bytes from the kernel. */
int e2ee_random_bytes(uint8_t *out, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* LIBE2EE_H */

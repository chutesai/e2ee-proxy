/*
 * libe2ee - the cryptographic core of e2ee-proxy (see libe2ee.h).
 *
 * Built as one compilation unit with the vendored mlkem-native, so the
 * ML-KEM functions stay internal and only the e2ee_* functions listed in
 * exports.map are exported.
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "libe2ee.h"

#include <errno.h>
#include <limits.h>
#include <string.h>
#include <sys/random.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <zlib.h>

/* Random bytes from the kernel; also mlkem-native's random source. */
static int e2ee_getrandom(uint8_t *out, size_t len)
{
    size_t done = 0;
    if (out == NULL && len != 0) {
        return E2EE_ERR;
    }
    while (done < len) {
        ssize_t n = getrandom(out + done, len - done, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            OPENSSL_cleanse(out, len);
            return E2EE_ERR;
        }
        done += (size_t)n;
    }
    return 0;
}

/* mlkem-native, ML-KEM-768 only, C backend, every function internal. */
#define MLK_CONFIG_CUSTOM_RANDOMBYTES
static inline int mlk_randombytes(uint8_t *out, size_t len)
{
    return e2ee_getrandom(out, len) == 0 ? 0 : -1;
}
#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_NAMESPACE_PREFIX e2ee_mlkem768
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static
#define MLK_CONFIG_EXTERNAL_API_QUALIFIER static
#include "third_party/mlkem-native/mlkem_native.c"
#include "third_party/mlkem-native/mlkem_native.h"

#if MLKEM768_PUBLICKEYBYTES != E2EE_MLKEM_PK_SIZE || \
    MLKEM768_SECRETKEYBYTES != E2EE_MLKEM_SK_SIZE || \
    MLKEM768_CIPHERTEXTBYTES != E2EE_MLKEM_CT_SIZE || \
    MLKEM768_BYTES != E2EE_MLKEM_SS_SIZE
#error "ML-KEM-768 sizes do not match libe2ee.h"
#endif

/* The largest single buffer any function accepts (EVP and zlib take int and
 * uInt lengths). The proxy's bodies are far smaller. */
#define E2EE_MAX_LEN ((size_t)INT_MAX)

/* --- random bytes ------------------------------------------------------ */

int e2ee_random_bytes(uint8_t *out, size_t len)
{
    return e2ee_getrandom(out, len);
}

/* --- library ----------------------------------------------------------- */

int e2ee_abi_version(void)
{
    return E2EE_ABI_VERSION;
}

int e2ee_init(void)
{
    uint8_t probe[16];
    int rc = e2ee_random_bytes(probe, sizeof(probe));
    OPENSSL_cleanse(probe, sizeof(probe));
    return rc;
}

/* --- ML-KEM-768 -------------------------------------------------------- */

int e2ee_mlkem_keygen(uint8_t pk[E2EE_MLKEM_PK_SIZE],
                      uint8_t sk[E2EE_MLKEM_SK_SIZE])
{
    if (pk == NULL || sk == NULL) {
        return E2EE_ERR;
    }
    return e2ee_mlkem768_keypair(pk, sk) == 0 ? 0 : E2EE_ERR;
}

int e2ee_mlkem_encapsulate(const uint8_t pk[E2EE_MLKEM_PK_SIZE],
                           uint8_t ct[E2EE_MLKEM_CT_SIZE],
                           uint8_t ss[E2EE_MLKEM_SS_SIZE])
{
    if (pk == NULL || ct == NULL || ss == NULL) {
        return E2EE_ERR;
    }
    {
        int rc = e2ee_mlkem768_enc(ct, ss, pk);
        if (rc == 0) {
            return 0;
        }
        return rc == MLK_ERR_INVALID_PK ? E2EE_ERR_FORMAT : E2EE_ERR;
    }
}

int e2ee_mlkem_decapsulate(const uint8_t sk[E2EE_MLKEM_SK_SIZE],
                           const uint8_t ct[E2EE_MLKEM_CT_SIZE],
                           uint8_t ss[E2EE_MLKEM_SS_SIZE])
{
    if (sk == NULL || ct == NULL || ss == NULL) {
        return E2EE_ERR;
    }
    {
        int rc = e2ee_mlkem768_dec(ss, ct, sk);
        if (rc == 0) {
            return 0;
        }
        return rc == MLK_ERR_INVALID_SK ? E2EE_ERR_FORMAT : E2EE_ERR;
    }
}

/* --- HKDF-SHA256 ------------------------------------------------------- */

int e2ee_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                     const uint8_t *salt, size_t salt_len,
                     const uint8_t *info, size_t info_len,
                     uint8_t *okm, size_t okm_len)
{
    static const uint8_t empty[1] = {0};
    EVP_PKEY_CTX *pctx;
    size_t out_len = okm_len;
    int ok;

    if (okm == NULL || okm_len == 0 || okm_len > 255 * 32 ||
        (ikm == NULL && ikm_len != 0) || (salt == NULL && salt_len != 0) ||
        (info == NULL && info_len != 0) || ikm_len > E2EE_MAX_LEN ||
        salt_len > E2EE_MAX_LEN || info_len > 1024) {
        return E2EE_ERR;
    }
    pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    if (pctx == NULL) {
        return E2EE_ERR;
    }
    ok = EVP_PKEY_derive_init(pctx) > 0 &&
         EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256()) > 0 &&
         EVP_PKEY_CTX_set1_hkdf_salt(pctx, salt_len ? salt : empty, (int)salt_len) > 0 &&
         EVP_PKEY_CTX_set1_hkdf_key(pctx, ikm_len ? ikm : empty, (int)ikm_len) > 0 &&
         (info_len == 0 || EVP_PKEY_CTX_add1_hkdf_info(pctx, info, (int)info_len) > 0) &&
         EVP_PKEY_derive(pctx, okm, &out_len) > 0 && out_len == okm_len;
    EVP_PKEY_CTX_free(pctx);
    if (!ok) {
        OPENSSL_cleanse(okm, okm_len);
        return E2EE_ERR;
    }
    return 0;
}

/* --- ChaCha20-Poly1305 ------------------------------------------------- */

static int aead_args_ok(const uint8_t *key, const uint8_t *nonce,
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *in, size_t in_len,
                        const uint8_t *out, const uint8_t *tag)
{
    return key != NULL && nonce != NULL && tag != NULL &&
           (aad != NULL || aad_len == 0) && (in != NULL || in_len == 0) &&
           (out != NULL || in_len == 0) && aad_len <= E2EE_MAX_LEN &&
           in_len <= E2EE_MAX_LEN;
}

int e2ee_chacha20poly1305_seal(const uint8_t key[E2EE_AEAD_KEY_SIZE],
                               const uint8_t nonce[E2EE_AEAD_NONCE_SIZE],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *pt, size_t pt_len,
                               uint8_t *ct, uint8_t tag[E2EE_AEAD_TAG_SIZE])
{
    EVP_CIPHER_CTX *ctx;
    uint8_t final_block[16];
    int len = 0;
    int ok;

    if (!aead_args_ok(key, nonce, aad, aad_len, pt, pt_len, ct, tag)) {
        return E2EE_ERR;
    }
    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        return E2EE_ERR;
    }
    ok = EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL, NULL) == 1 &&
         EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, E2EE_AEAD_NONCE_SIZE, NULL) == 1 &&
         EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) == 1 &&
         (aad_len == 0 || EVP_EncryptUpdate(ctx, NULL, &len, aad, (int)aad_len) == 1) &&
         (pt_len == 0 || (EVP_EncryptUpdate(ctx, ct, &len, pt, (int)pt_len) == 1 &&
                          (size_t)len == pt_len)) &&
         EVP_EncryptFinal_ex(ctx, final_block, &len) == 1 && len == 0 &&
         EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, E2EE_AEAD_TAG_SIZE, tag) == 1;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) {
        if (pt_len) {
            OPENSSL_cleanse(ct, pt_len);
        }
        OPENSSL_cleanse(tag, E2EE_AEAD_TAG_SIZE);
        return E2EE_ERR;
    }
    return 0;
}

int e2ee_chacha20poly1305_open(const uint8_t key[E2EE_AEAD_KEY_SIZE],
                               const uint8_t nonce[E2EE_AEAD_NONCE_SIZE],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *ct, size_t ct_len,
                               const uint8_t tag[E2EE_AEAD_TAG_SIZE],
                               uint8_t *pt)
{
    EVP_CIPHER_CTX *ctx;
    uint8_t tag_copy[E2EE_AEAD_TAG_SIZE];
    uint8_t final_block[16];
    int len = 0;
    int setup_ok;
    int final_rc = 0;

    if (!aead_args_ok(key, nonce, aad, aad_len, ct, ct_len, pt, tag)) {
        return E2EE_ERR;
    }
    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        return E2EE_ERR;
    }
    memcpy(tag_copy, tag, sizeof(tag_copy));
    setup_ok = EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL, NULL) == 1 &&
               EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, E2EE_AEAD_NONCE_SIZE, NULL) == 1 &&
               EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) == 1 &&
               (aad_len == 0 || EVP_DecryptUpdate(ctx, NULL, &len, aad, (int)aad_len) == 1) &&
               (ct_len == 0 || (EVP_DecryptUpdate(ctx, pt, &len, ct, (int)ct_len) == 1 &&
                                (size_t)len == ct_len)) &&
               EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, E2EE_AEAD_TAG_SIZE, tag_copy) == 1;
    if (setup_ok) {
        final_rc = EVP_DecryptFinal_ex(ctx, final_block, &len);
    }
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(tag_copy, sizeof(tag_copy));
    if (!setup_ok || final_rc != 1 || len != 0) {
        if (ct_len) {
            OPENSSL_cleanse(pt, ct_len);
        }
        return setup_ok ? E2EE_ERR_AUTH : E2EE_ERR;
    }
    return 0;
}

/* --- SHA-256 ----------------------------------------------------------- */

int e2ee_sha256(const uint8_t *in, size_t in_len, uint8_t out[32])
{
    unsigned int out_len = 0;
    if (out == NULL || (in == NULL && in_len != 0)) {
        return E2EE_ERR;
    }
    if (EVP_Digest(in_len ? in : (const uint8_t *)"", in_len, out, &out_len,
                   EVP_sha256(), NULL) != 1 || out_len != 32) {
        return E2EE_ERR;
    }
    return 0;
}

/* --- gzip -------------------------------------------------------------- */

long e2ee_gzip_compress(const uint8_t *in, size_t in_len,
                        uint8_t *out, size_t out_max)
{
    z_stream strm;
    int rc;
    long produced;

    if ((in == NULL && in_len != 0) || out == NULL || in_len > E2EE_MAX_LEN ||
        out_max > E2EE_MAX_LEN) {
        return E2EE_ERR;
    }
    memset(&strm, 0, sizeof(strm));
    /* windowBits 15 + 16: a gzip wrapper with no file name and mtime 0. */
    if (deflateInit2(&strm, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 15 + 16, 8,
                     Z_DEFAULT_STRATEGY) != Z_OK) {
        return E2EE_ERR;
    }
    strm.next_in = (Bytef *)(uintptr_t)in;
    strm.avail_in = (uInt)in_len;
    strm.next_out = out;
    strm.avail_out = (uInt)out_max;
    rc = deflate(&strm, Z_FINISH);
    produced = (long)strm.total_out;
    deflateEnd(&strm);
    if (rc == Z_STREAM_END) {
        return produced;
    }
    return (rc == Z_OK || rc == Z_BUF_ERROR) ? E2EE_ERR_SPACE : E2EE_ERR;
}

long e2ee_gzip_decompress(const uint8_t *in, size_t in_len,
                          uint8_t *out, size_t out_max)
{
    z_stream strm;
    int rc;
    long produced;

    if ((in == NULL && in_len != 0) || out == NULL || in_len > E2EE_MAX_LEN ||
        out_max > E2EE_MAX_LEN) {
        return E2EE_ERR;
    }
    memset(&strm, 0, sizeof(strm));
    /* windowBits 15 + 16: gzip only. */
    if (inflateInit2(&strm, 15 + 16) != Z_OK) {
        return E2EE_ERR;
    }
    strm.next_in = (Bytef *)(uintptr_t)in;
    strm.avail_in = (uInt)in_len;
    strm.next_out = out;
    strm.avail_out = (uInt)out_max;
    rc = inflate(&strm, Z_FINISH);
    produced = (long)strm.total_out;
    if (rc == Z_BUF_ERROR && strm.avail_out == 0) {
        /* The output is full: either more output is pending (too small) or
         * the input ended early (truncated). One more byte of room tells. */
        uint8_t probe;
        strm.next_out = &probe;
        strm.avail_out = 1;
        rc = inflate(&strm, Z_FINISH);
        if (strm.avail_out == 0) {
            OPENSSL_cleanse(&probe, 1);
            inflateEnd(&strm);
            return E2EE_ERR_SPACE;
        }
        if (rc == Z_BUF_ERROR) {
            rc = Z_DATA_ERROR;
        }
    }
    if (rc == Z_STREAM_END) {
        /* Exactly one member: nothing may follow it. */
        rc = strm.avail_in == 0 ? Z_STREAM_END : Z_DATA_ERROR;
    }
    inflateEnd(&strm);
    if (rc == Z_STREAM_END) {
        return produced;
    }
    if (out_max) {
        OPENSSL_cleanse(out, out_max);
    }
    return E2EE_ERR_FORMAT;
}

#ifndef LIBAWS_CORE_CRYPTO_CRYPTO_H
#define LIBAWS_CORE_CRYPTO_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#define LIBAWS_CRYPTO_SHA256_DIGEST_LEN 32
#define LIBAWS_CRYPTO_SHA256_BLOCK_LEN 64
#define LIBAWS_CRYPTO_SIGV4_AUTH_LEN 512

typedef struct libaws_crypto_sha256_ctx {
    uint32_t state[8];
    uint64_t total_bits;
    uint8_t block[LIBAWS_CRYPTO_SHA256_BLOCK_LEN];
    size_t block_len;
} libaws_crypto_sha256_ctx;

void libaws_crypto_sha256(const void *data, size_t len, uint8_t out[LIBAWS_CRYPTO_SHA256_DIGEST_LEN]);

void libaws_crypto_sha256_init(libaws_crypto_sha256_ctx *ctx);
void libaws_crypto_sha256_update(libaws_crypto_sha256_ctx *ctx, const void *data, size_t len);
void libaws_crypto_sha256_final(libaws_crypto_sha256_ctx *ctx, uint8_t out[LIBAWS_CRYPTO_SHA256_DIGEST_LEN]);

void libaws_crypto_hmac_sha256(const uint8_t *key, size_t keylen,
                        const void *data, size_t len,
                        uint8_t out[LIBAWS_CRYPTO_SHA256_DIGEST_LEN]);

int libaws_sigv4_sign(const char *service, const char *region,
               const char *host, const char *method, const char *canonical_uri,
               const char *canonical_query, const char *payload_hash_or_NULL_for_unsigned,
               const char *amz_date, const char *amz_date_stamp,
               const char *access_key, const char *secret_key, const char *session_token_or_null,
               char out_authorization[LIBAWS_CRYPTO_SIGV4_AUTH_LEN]);

int libaws_sigv4_sign_with_headers(const char *service, const char *region,
                            const char *host, const char *method,
                            const char *canonical_uri, const char *canonical_query,
                            const char *payload_hash_or_NULL_for_unsigned,
                            const char *amz_date, const char *amz_date_stamp,
                            const char *access_key, const char *secret_key,
                            const char *session_token_or_null,
                            const char *const *extra_headers, size_t extra_header_count,
                            char out_authorization[LIBAWS_CRYPTO_SIGV4_AUTH_LEN]);

#endif

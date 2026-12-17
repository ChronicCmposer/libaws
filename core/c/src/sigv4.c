/*
 * sigv4.c — AWS Signature Version 4 request signing.
 *
 * Builds the canonical request, the string-to-sign, derives the signing key
 * (kDate -> kRegion -> kService -> kSigning) and emits the Authorization header
 * value. Hand-rolled and SigV4a-ready in structure, but v1 scope only.
 *
 * sigv4_sign() keeps the historical fixed signed-header set. The additive
 * sigv4_sign_with_headers() (CONTRACT Amendment 5) signs caller-supplied extra
 * `"Name: value"` header lines as well; both share one canonical-request
 * builder so the two paths can never drift.
 */
#include "libaws/crypto.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LIBAWS_SIGV4_ALGORITHM "AWS4-HMAC-SHA256"
#define LIBAWS_SIGV4_TERMINATOR "aws4_request"
#define LIBAWS_SIGV4_UNSIGNED_PAYLOAD "UNSIGNED-PAYLOAD"

/* One parsed/normalised header for the extra-header signer. */
#define LIBAWS_SIGV4_MAX_HEADERS 64
#define LIBAWS_SIGV4_LARGE_TOKEN_BYTES 1024
#define LIBAWS_SIGV4_LARGE_HEADER_BYTES 4096
#define LIBAWS_SIGV4_LARGE_ALLOC_BYTES 8192

typedef struct libaws_sigv4_header {
    char *name;
    char *value;
} libaws_sigv4_header;

/* Private growable string buffer used for header assembly. */
typedef struct sigv4_buf {
    char *data;
    size_t len;
    size_t cap;
} sigv4_buf;

static void sigv4_set_stage(const char **stage_out, const char *stage)
{
    if (stage_out != NULL) {
        *stage_out = stage;
    }
}

static void sigv4_log_diagnostic(const char *event, int rc,
                                 const char *stage, size_t token_len,
                                 size_t allocated_bytes, size_t header_bytes)
{
    fprintf(stderr,
            "libaws: sigv4 signing %s rc=%d stage=%s token_len=%zu "
            "allocated_bytes=%zu header_bytes=%zu\n",
            event, rc, stage != NULL ? stage : "unknown", token_len,
            allocated_bytes, header_bytes);
}

static int sigv4_inputs_unusually_large(size_t token_len,
                                        size_t allocated_bytes,
                                        size_t header_bytes)
{
    return token_len > LIBAWS_SIGV4_LARGE_TOKEN_BYTES ||
           header_bytes > LIBAWS_SIGV4_LARGE_HEADER_BYTES ||
           allocated_bytes > LIBAWS_SIGV4_LARGE_ALLOC_BYTES;
}

static void sigv4_buf_free(sigv4_buf *buf)
{
    free(buf->data);
    buf->data = NULL;
    buf->len = 0;
    buf->cap = 0;
}

static int sigv4_buf_reserve(sigv4_buf *buf, size_t extra)
{
    if (extra > SIZE_MAX - 1 || buf->len > SIZE_MAX - 1 - extra) {
        return -ERANGE;
    }
    size_t need = buf->len + extra + 1;
    if (need <= buf->cap) {
        return 0;
    }
    size_t new_cap = (buf->cap == 0) ? 128 : buf->cap;
    while (new_cap < need) {
        if (new_cap > SIZE_MAX / 2) {
            new_cap = need;
            break;
        }
        new_cap *= 2;
    }
    char *grown = realloc(buf->data, new_cap);
    if (grown == NULL) {
        return -ENOMEM;
    }
    buf->data = grown;
    buf->cap = new_cap;
    return 0;
}

static int sigv4_buf_appendf(sigv4_buf *buf, const char *fmt, ...)
{
    va_list ap;
    va_list ap_copy;
    int needed;
    int written;
    int rc;

    va_start(ap, fmt);
    va_copy(ap_copy, ap);
    needed = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (needed < 0) {
        va_end(ap_copy);
        return -EINVAL;
    }
    rc = sigv4_buf_reserve(buf, (size_t)needed);
    if (rc != 0) {
        va_end(ap_copy);
        return rc;
    }
    written = vsnprintf(buf->data + buf->len, buf->cap - buf->len, fmt, ap_copy);
    va_end(ap_copy);
    if (written < 0 || written != needed) {
        return -EINVAL;
    }
    buf->len += (size_t)written;
    return 0;
}

static void encode_hex(const uint8_t *in, size_t len, char *out)
{
    static const char digits[] = "0123456789abcdef";

    for (size_t i = 0; i < len; i++) {
        out[i * 2] = digits[in[i] >> 4];
        out[i * 2 + 1] = digits[in[i] & 0x0f];
    }
    out[len * 2] = '\0';
}

static char ascii_lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

static int is_http_space(char c)
{
    return c == ' ' || c == '\t';
}

/*
 * Parse one `"Name: value"` line into `out`: lowercase/trim the name, trim the
 * value and collapse internal runs of spaces to one. Rejects a missing ':' and
 * any CR/LF. Returns 0, -EINVAL or -ENOMEM.
 */
static int parse_header_line(const char *line, libaws_sigv4_header *out)
{
    out->name = NULL;
    out->value = NULL;
    if (line == NULL) {
        return -EINVAL;
    }
    for (const char *p = line; *p != '\0'; p++) {
        if (*p == '\r' || *p == '\n') {
            return -EINVAL;
        }
    }

    const char *colon = strchr(line, ':');
    if (colon == NULL) {
        return -EINVAL;
    }

    const char *name_begin = line;
    const char *name_end = colon;
    while (name_begin < name_end && is_http_space(*name_begin)) {
        name_begin++;
    }
    while (name_end > name_begin && is_http_space(name_end[-1])) {
        name_end--;
    }
    size_t name_len = (size_t)(name_end - name_begin);
    if (name_len == 0) {
        return -EINVAL;
    }
    char *name = malloc(name_len + 1);
    if (name == NULL) {
        return -ENOMEM;
    }
    for (size_t i = 0; i < name_len; i++) {
        name[i] = ascii_lower(name_begin[i]);
    }
    name[name_len] = '\0';

    size_t raw_value_len = strlen(colon + 1);
    char *value = malloc(raw_value_len + 1);
    if (value == NULL) {
        free(name);
        return -ENOMEM;
    }
    size_t value_len = 0;
    int pending_space = 0;
    for (const char *p = colon + 1; *p != '\0'; p++) {
        if (is_http_space(*p)) {
            pending_space = 1;
            continue;
        }
        if (pending_space && value_len > 0) {
            value[value_len++] = ' ';
        }
        pending_space = 0;
        value[value_len++] = *p;
    }
    value[value_len] = '\0';

    out->name = name;
    out->value = value;
    return 0;
}

/* Copy a trusted fixed header (already lowercase name) without collapsing. */
static int set_raw_header(libaws_sigv4_header *out, const char *name, const char *value)
{
    out->name = NULL;
    out->value = NULL;
    size_t name_len = strlen(name);
    size_t value_len = strlen(value);
    char *name_copy = malloc(name_len + 1);
    if (name_copy == NULL) {
        return -ENOMEM;
    }
    memcpy(name_copy, name, name_len + 1);
    char *value_copy = malloc(value_len + 1);
    if (value_copy == NULL) {
        free(name_copy);
        return -ENOMEM;
    }
    memcpy(value_copy, value, value_len + 1);
    out->name = name_copy;
    out->value = value_copy;
    return 0;
}

static void free_headers(libaws_sigv4_header *headers, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        free(headers[i].name);
        free(headers[i].value);
        headers[i].name = NULL;
        headers[i].value = NULL;
    }
}

static int compare_headers(const void *lhs, const void *rhs)
{
    const libaws_sigv4_header *a = lhs;
    const libaws_sigv4_header *b = rhs;
    return strcmp(a->name, b->name);
}

/*
 * Compute the Authorization header from already-built canonical headers and
 * SignedHeaders strings. Shared by sigv4_sign() and sigv4_sign_with_headers().
 */
static int libaws_sigv4_finish(const char *service, const char *region,
                        const char *method, const char *canonical_uri,
                        const char *canonical_query,
                        const char *payload_hash_or_NULL_for_unsigned,
                        const char *amz_date, const char *amz_date_stamp,
                        const char *access_key, const char *secret_key,
                        const char *canonical_headers, const char *signed_headers,
                        char out_authorization[LIBAWS_CRYPTO_SIGV4_AUTH_LEN],
                        const char **stage_out, size_t *allocated_bytes_out)
{
    const char *payload_hash;
    sigv4_buf canonical_request = {0};
    sigv4_buf string_to_sign = {0};
    sigv4_buf scope = {0};
    sigv4_buf signing_key_seed = {0};
    char request_hash_hex[LIBAWS_CRYPTO_SHA256_DIGEST_LEN * 2 + 1];
    char signature_hex[LIBAWS_CRYPTO_SHA256_DIGEST_LEN * 2 + 1];
    uint8_t digest[LIBAWS_CRYPTO_SHA256_DIGEST_LEN];
    uint8_t k_date[LIBAWS_CRYPTO_SHA256_DIGEST_LEN];
    uint8_t k_region[LIBAWS_CRYPTO_SHA256_DIGEST_LEN];
    uint8_t k_service[LIBAWS_CRYPTO_SHA256_DIGEST_LEN];
    uint8_t k_signing[LIBAWS_CRYPTO_SHA256_DIGEST_LEN];
    int rc;
    int written;

    payload_hash = (payload_hash_or_NULL_for_unsigned != NULL)
                       ? payload_hash_or_NULL_for_unsigned
                       : LIBAWS_SIGV4_UNSIGNED_PAYLOAD;
    if (allocated_bytes_out != NULL) {
        *allocated_bytes_out = 0;
    }

    sigv4_set_stage(stage_out, "canonical_request");
    rc = sigv4_buf_appendf(&canonical_request, "%s\n%s\n%s\n%s\n%s\n%s",
                           method, canonical_uri, canonical_query, canonical_headers,
                           signed_headers, payload_hash);
    if (rc != 0) {
        goto cleanup;
    }

    libaws_crypto_sha256(canonical_request.data, canonical_request.len, digest);
    encode_hex(digest, sizeof(digest), request_hash_hex);

    sigv4_set_stage(stage_out, "scope");
    rc = sigv4_buf_appendf(&scope, "%s/%s/%s/%s",
                           amz_date_stamp, region, service, LIBAWS_SIGV4_TERMINATOR);
    if (rc != 0) {
        goto cleanup;
    }

    sigv4_set_stage(stage_out, "string_to_sign");
    rc = sigv4_buf_appendf(&string_to_sign, "%s\n%s\n%s\n%s",
                           LIBAWS_SIGV4_ALGORITHM, amz_date, scope.data,
                           request_hash_hex);
    if (rc != 0) {
        goto cleanup;
    }

    sigv4_set_stage(stage_out, "signing_key");
    rc = sigv4_buf_appendf(&signing_key_seed, "AWS4%s", secret_key);
    if (rc != 0) {
        goto cleanup;
    }

    libaws_crypto_hmac_sha256((const uint8_t *)signing_key_seed.data,
                              signing_key_seed.len,
                              amz_date_stamp, strlen(amz_date_stamp), k_date);
    libaws_crypto_hmac_sha256(k_date, sizeof(k_date), region, strlen(region), k_region);
    libaws_crypto_hmac_sha256(k_region, sizeof(k_region), service, strlen(service), k_service);
    libaws_crypto_hmac_sha256(k_service, sizeof(k_service), LIBAWS_SIGV4_TERMINATOR,
                              strlen(LIBAWS_SIGV4_TERMINATOR), k_signing);
    libaws_crypto_hmac_sha256(k_signing, sizeof(k_signing), string_to_sign.data,
                              string_to_sign.len, digest);
    encode_hex(digest, sizeof(digest), signature_hex);

    sigv4_set_stage(stage_out, "authorization");
    written = snprintf(out_authorization, LIBAWS_CRYPTO_SIGV4_AUTH_LEN,
                       "%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
                       LIBAWS_SIGV4_ALGORITHM, access_key, scope.data,
                       signed_headers, signature_hex);
    if (written < 0 || written >= LIBAWS_CRYPTO_SIGV4_AUTH_LEN) {
        out_authorization[0] = '\0';
        rc = -ERANGE;
        goto cleanup;
    }

    sigv4_set_stage(stage_out, "done");
    rc = 0;

cleanup:
    if (allocated_bytes_out != NULL) {
        *allocated_bytes_out = canonical_request.cap + string_to_sign.cap +
                               scope.cap + signing_key_seed.cap;
    }
    sigv4_buf_free(&canonical_request);
    sigv4_buf_free(&string_to_sign);
    sigv4_buf_free(&scope);
    sigv4_buf_free(&signing_key_seed);
    return rc;
}

/* Shared boundary guard for both public signing entry points. */
static int validate_sign_args(const char *service, const char *region,
                              const char *host, const char *method,
                              const char *canonical_uri, const char *canonical_query,
                              const char *amz_date, const char *amz_date_stamp,
                              const char *access_key, const char *secret_key,
                              const char *out_authorization)
{
    if (service == NULL || region == NULL || host == NULL || method == NULL ||
        canonical_uri == NULL || canonical_query == NULL || amz_date == NULL ||
        amz_date_stamp == NULL || access_key == NULL || secret_key == NULL ||
        out_authorization == NULL) {
        return -EINVAL;
    }
    return 0;
}

int libaws_sigv4_sign(const char *service, const char *region,
               const char *host, const char *method, const char *canonical_uri,
               const char *canonical_query, const char *payload_hash_or_NULL_for_unsigned,
               const char *amz_date, const char *amz_date_stamp,
               const char *access_key, const char *secret_key, const char *session_token_or_null,
               char out_authorization[512])
{
    const char *signed_headers;
    sigv4_buf canonical_headers = {0};
    const char *stage = "validate";
    size_t allocated_bytes = 0;
    size_t finish_allocated = 0;
    size_t token_len = session_token_or_null != NULL
                           ? strlen(session_token_or_null)
                           : 0;
    size_t header_bytes = 0;
    int rc;

    rc = validate_sign_args(service, region, host, method, canonical_uri,
                            canonical_query, amz_date, amz_date_stamp, access_key,
                            secret_key, out_authorization);
    if (rc != 0) {
        sigv4_log_diagnostic("failed", rc, stage, token_len, 0, 0);
        return rc;
    }

    signed_headers = (session_token_or_null != NULL)
                         ? "host;x-amz-date;x-amz-security-token"
                         : "host;x-amz-date";

    sigv4_set_stage(&stage, "canonical_headers");
    rc = sigv4_buf_appendf(&canonical_headers, "host:%s\nx-amz-date:%s\n",
                           host, amz_date);
    if (rc != 0) {
        goto cleanup;
    }
    if (session_token_or_null != NULL) {
        rc = sigv4_buf_appendf(&canonical_headers,
                               "x-amz-security-token:%s\n",
                               session_token_or_null);
        if (rc != 0) {
            goto cleanup;
        }
    }

    sigv4_set_stage(&stage, "signing");
    rc = libaws_sigv4_finish(service, region, method, canonical_uri, canonical_query,
                             payload_hash_or_NULL_for_unsigned, amz_date, amz_date_stamp,
                             access_key, secret_key, canonical_headers.data,
                             signed_headers, out_authorization, &stage,
                             &finish_allocated);
    allocated_bytes += finish_allocated;

cleanup:
    header_bytes = canonical_headers.len;
    allocated_bytes += canonical_headers.cap;
    sigv4_buf_free(&canonical_headers);
    if (rc != 0) {
        sigv4_log_diagnostic("failed", rc, stage, token_len, allocated_bytes,
                             header_bytes);
    } else if (sigv4_inputs_unusually_large(token_len, allocated_bytes,
                                            header_bytes)) {
        sigv4_log_diagnostic("large-input", rc, stage, token_len,
                             allocated_bytes, header_bytes);
    }
    return rc;
}

int libaws_sigv4_sign_with_headers(const char *service, const char *region,
                            const char *host, const char *method,
                            const char *canonical_uri, const char *canonical_query,
                            const char *payload_hash_or_NULL_for_unsigned,
                            const char *amz_date, const char *amz_date_stamp,
                            const char *access_key, const char *secret_key,
                            const char *session_token_or_null,
                            const char *const *extra_headers, size_t extra_header_count,
                            char out_authorization[LIBAWS_CRYPTO_SIGV4_AUTH_LEN])
{
    libaws_sigv4_header *headers = NULL;
    sigv4_buf canonical_headers = {0};
    sigv4_buf signed_headers = {0};
    const char *stage = "validate";
    size_t allocated_bytes = 0;
    size_t finish_allocated = 0;
    size_t token_len = session_token_or_null != NULL
                           ? strlen(session_token_or_null)
                           : 0;
    size_t header_bytes = 0;
    size_t count = 0;
    int rc;

    rc = validate_sign_args(service, region, host, method, canonical_uri,
                            canonical_query, amz_date, amz_date_stamp, access_key,
                            secret_key, out_authorization);
    if (rc != 0) {
        sigv4_log_diagnostic("failed", rc, stage, token_len, 0, 0);
        return rc;
    }
    if (extra_header_count > 0 && extra_headers == NULL) {
        sigv4_log_diagnostic("failed", -EINVAL, "extra_headers", token_len, 0,
                             0);
        return -EINVAL;
    }
    if (extra_header_count > LIBAWS_SIGV4_MAX_HEADERS) {
        sigv4_log_diagnostic("failed", -ERANGE, "extra_headers", token_len, 0,
                             0);
        return -ERANGE;
    }

    headers = calloc(LIBAWS_SIGV4_MAX_HEADERS, sizeof(*headers));
    if (headers == NULL) {
        sigv4_log_diagnostic("failed", -ENOMEM, "header_allocation", token_len,
                             0, 0);
        return -ENOMEM;
    }

    /* Fixed signed headers. */
    sigv4_set_stage(&stage, "fixed_headers");
    rc = set_raw_header(&headers[count++], "host", host);
    if (rc == 0) {
        rc = set_raw_header(&headers[count++], "x-amz-date", amz_date);
    }
    if (rc == 0 && session_token_or_null != NULL) {
        rc = set_raw_header(&headers[count++], "x-amz-security-token", session_token_or_null);
    }
    if (rc != 0) {
        goto cleanup;
    }

    /* Caller-supplied extra headers. */
    sigv4_set_stage(&stage, "extra_headers");
    for (size_t i = 0; i < extra_header_count; i++) {
        if (count >= LIBAWS_SIGV4_MAX_HEADERS) {
            rc = -ERANGE;
            goto cleanup;
        }
        rc = parse_header_line(extra_headers[i], &headers[count]);
        if (rc != 0) {
            goto cleanup;
        }
        count++;
    }

    sigv4_set_stage(&stage, "canonical_headers");
    qsort(headers, count, sizeof(headers[0]), compare_headers);
    for (size_t i = 1; i < count; i++) {
        if (strcmp(headers[i - 1].name, headers[i].name) == 0) {
            rc = -EINVAL;
            goto cleanup;
        }
    }

    for (size_t i = 0; i < count; i++) {
        rc = sigv4_buf_appendf(&canonical_headers, "%s:%s\n",
                               headers[i].name, headers[i].value);
        if (rc != 0) {
            goto cleanup;
        }
        rc = sigv4_buf_appendf(&signed_headers, (i == 0) ? "%s" : ";%s",
                               headers[i].name);
        if (rc != 0) {
            goto cleanup;
        }
    }

    sigv4_set_stage(&stage, "signing");
    rc = libaws_sigv4_finish(service, region, method, canonical_uri, canonical_query,
                             payload_hash_or_NULL_for_unsigned, amz_date, amz_date_stamp,
                             access_key, secret_key, canonical_headers.data,
                             signed_headers.data, out_authorization, &stage,
                             &finish_allocated);
    allocated_bytes += finish_allocated;

cleanup:
    header_bytes = canonical_headers.len;
    allocated_bytes += canonical_headers.cap + signed_headers.cap;
    for (size_t i = 0; i < LIBAWS_SIGV4_MAX_HEADERS; i++) {
        if (headers[i].name != NULL) {
            allocated_bytes += strlen(headers[i].name) + 1;
        }
        if (headers[i].value != NULL) {
            allocated_bytes += strlen(headers[i].value) + 1;
        }
    }
    free_headers(headers, LIBAWS_SIGV4_MAX_HEADERS);
    free(headers);
    sigv4_buf_free(&canonical_headers);
    sigv4_buf_free(&signed_headers);
    if (rc != 0) {
        sigv4_log_diagnostic("failed", rc, stage, token_len, allocated_bytes,
                             header_bytes);
    } else if (sigv4_inputs_unusually_large(token_len, allocated_bytes,
                                            header_bytes)) {
        sigv4_log_diagnostic("large-input", rc, stage, token_len,
                             allocated_bytes, header_bytes);
    }
    return rc;
}

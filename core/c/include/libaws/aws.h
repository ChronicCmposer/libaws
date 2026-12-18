#ifndef LIBAWS_AWS_H
#define LIBAWS_AWS_H

#include <stddef.h>

#include "libaws/credentials.h"

#ifdef __cplusplus
extern "C" {
#endif

#define LIBAWS_MAX_ATTEMPTS 6

#define LIBAWS_ERROR_CODE_LEN 128
#define LIBAWS_ERROR_MESSAGE_MAX 512
#define LIBAWS_REQUEST_ID_MAX 128

typedef struct libaws_ctx libaws_ctx;

typedef struct libaws_header {
    char *name;
    char *value;
} libaws_header;

typedef struct libaws_req {
    const char *service;
    const char *region;
    const char *method;
    const char *path;
    const char *query;
    const void *body;
    size_t body_len;
    const char *content_type;
    const char *host;
    int unsigned_payload;
    const char *const *extra_headers;
    size_t extra_header_count;
} libaws_req;

typedef struct libaws_resp {
    long status;
    libaws_header *headers;
    size_t header_count;
    char *body;
    size_t body_len;
    struct yyjson_doc *json;
} libaws_resp;

typedef struct libaws_retry_policy {
    unsigned max_attempts;
    unsigned backoff_base_ms;
    long connect_timeout_sec;
    long total_timeout_sec;
} libaws_retry_policy;

typedef struct libaws_ctx_config {
    libaws_credential_provider provider;
    const char *endpoint_override;
    const char *ca_bundle_path;
    const char *imds_endpoint;
    libaws_retry_policy retry;
} libaws_ctx_config;

int libaws_ctx_create(libaws_ctx **out, const libaws_ctx_config *config);

void libaws_ctx_destroy(libaws_ctx *ctx);

int libaws_request(libaws_ctx *ctx, const libaws_req *req, libaws_resp *resp);

void libaws_resp_free(libaws_resp *resp);

void libaws_string_free(char *string);

const char *libaws_resp_header(const libaws_resp *resp, const char *name);

struct yyjson_doc *libaws_resp_json(libaws_resp *resp);

int libaws_error_code(const libaws_resp *resp, char out[LIBAWS_ERROR_CODE_LEN]);

typedef struct libaws_aws_error {
    long http_status;
    char code[LIBAWS_ERROR_CODE_LEN];
    char message[LIBAWS_ERROR_MESSAGE_MAX];
    char request_id[LIBAWS_REQUEST_ID_MAX];
} libaws_aws_error;

int libaws_resp_error_info(const libaws_resp *resp, libaws_aws_error *out);

int libaws_clock_skew(const libaws_resp *resp, long *delta_sec);

typedef int (*libaws_waiter_fn)(libaws_ctx *ctx, void *ud, int *done);

typedef int (*libaws_abort_fn)(void *user);

int libaws_wait(libaws_ctx *ctx, libaws_waiter_fn fn, void *ud, int attempts,
                int interval_sec, int *timed_out);

int libaws_wait_interruptible(libaws_ctx *ctx, libaws_waiter_fn fn, void *ud,
                              libaws_abort_fn abort_fn, void *abort_ud,
                              int attempts, int interval_sec, int *timed_out);

void libaws_set_abort_hook(libaws_ctx *ctx, libaws_abort_fn abort_fn,
                           void *abort_ud);

#ifdef __cplusplus
}
#endif

#endif

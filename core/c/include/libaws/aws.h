/*
 * aws.h — reusable AWS client layer.
 *
 * One HTTP seam for AWS API calls: SigV4 signing via libaws/crypto.h,
 * connection reuse, bounded retries with exponential backoff, path-style S3
 * addressing, `UNSIGNED-PAYLOAD` support, clock-skew diagnosis and generic
 * bounded waiters.
 *
 * Error model: functions return 0 on success and a non-zero errno-style code
 * otherwise; results travel through out-params. Diagnostics go to stderr only.
 *
 * Credentials are obtained from the caller-injected libaws credential provider
 * (see libaws/credentials.h); libaws never reads environment variables and has
 * no built-in profile/home-directory policy. Contexts are single-threaded and
 * caller-synchronized: do not share one context across threads concurrently.
 */

#ifndef LIBAWS_AWS_H
#define LIBAWS_AWS_H

#include <stddef.h>

#include "libaws/credentials.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Default maximum total HTTP attempts per request (initial try + retries). */
#define LIBAWS_MAX_ATTEMPTS 6

/* Capacity for an AWS error code reported by libaws_error_code(). */
#define LIBAWS_ERROR_CODE_LEN 128
#define LIBAWS_ERROR_MESSAGE_MAX 512
#define LIBAWS_REQUEST_ID_MAX 128

/* Opaque client context: credentials, endpoint override, retry policy, transport. */
typedef struct libaws_ctx libaws_ctx;

/* One response header. Owned by libaws_resp until libaws_resp_free(). */
typedef struct libaws_header {
    char *name;
    char *value;
} libaws_header;

/*
 * One AWS API request.
 *
 *   service          SigV4 service name, e.g. "s3", "ec2", "cloudformation".
 *   region           SigV4 region, e.g. "us-east-1". Required.
 *   method           HTTP method, e.g. "GET", "POST", "PUT", "DELETE".
 *   path             Already percent-encoded canonical URI beginning with '/'.
 *   query            Already percent-encoded canonical query string without the
 *                    leading '?', or NULL for none. Callers sort it (SigV4).
 *   body             Request body bytes, or NULL for none.
 *   body_len         Length of `body` in bytes.
 *   content_type     Optional Content-Type header value, or NULL.
 *   host             Optional explicit host used verbatim as the URL authority
 *                    and Host header. NULL (or zero-init) means synthesize
 *                    `<service>.<region>.amazonaws.com`. A non-NULL value must
 *                    be non-empty. The context endpoint override, when
 *                    configured, takes precedence.
 *   unsigned_payload Non-zero to sign with the literal `UNSIGNED-PAYLOAD`.
 *   extra_headers    Optional array of `extra_header_count` outbound header
 *                    lines, each `"Name: value"`, caller-owned and valid for the
 *                    call. Lines whose name begins with `x-amz-` (case-
 *                    insensitive) are sent AND included in the SigV4 canonical
 *                    headers / SignedHeaders list; other lines are sent but not
 *                    signed, except `content-type`, which the signer signs when
 *                    supplied here. Invalid lines (no ':', empty name, CR/LF)
 *                    make libaws_request() return EINVAL.
 *   extra_header_count Number of entries in `extra_headers`.
 */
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

/*
 * One AWS API response.
 *
 * `status` is the HTTP status of the last attempt (0 when no response was
 * obtained). `headers`/`body` are heap-owned and released by
 * libaws_resp_free(). `json` is lazily populated by libaws_resp_json().
 * Zero-initialise before use; libaws_request() resets it.
 */
typedef struct libaws_resp {
    long status;
    libaws_header *headers;
    size_t header_count;
    char *body;
    size_t body_len;
    struct yyjson_doc *json;
} libaws_resp;

/* Retry/timeout policy. Zero fields select the documented defaults. */
typedef struct libaws_retry_policy {
    unsigned max_attempts;      /* 0 => LIBAWS_MAX_ATTEMPTS (6) */
    unsigned backoff_base_ms;   /* 0 => 200 ms */
    long connect_timeout_sec;   /* 0 => 5 s */
    long total_timeout_sec;     /* 0 => 30 s */
} libaws_retry_policy;

/*
 * Context configuration. Every string pointer is borrowed for the call and
 * copied into the context. Zero-initialise and fill only what is needed.
 *
 *   provider         Optional injected credential provider (vtable + opaque).
 *                    The provider struct is copied; if provider.destroy is
 *                    non-NULL the context owns provider.state and calls
 *                    destroy(state) when the context is destroyed.
 *   endpoint_override Optional base URL override (for tests or emulators).
 *   ca_bundle_path   Optional CA bundle path passed to the HTTP transport.
 *   imds_endpoint    Optional IMDSv2 base URL; default
 *                    "http://169.254.169.254".
 *   retry            Retry/timeout policy (zero fields use defaults).
 */
typedef struct libaws_ctx_config {
    libaws_credential_provider provider;
    const char *endpoint_override;
    const char *ca_bundle_path;
    const char *imds_endpoint;
    libaws_retry_policy retry;
} libaws_ctx_config;

/*
 * Create a client context. `config` may be NULL for defaults (no credentials
 * provider; requests that need signing will fail until one is injected at
 * creation). `*out` receives a heap-allocated context on success.
 *
 * Returns 0, EINVAL (bad args), ENOMEM, or ENAMETOOLONG.
 */
int libaws_ctx_create(libaws_ctx **out, const libaws_ctx_config *config);

/* Release a context from libaws_ctx_create(). Safe on NULL. */
void libaws_ctx_destroy(libaws_ctx *ctx);

/*
 * Perform one signed AWS API call with bounded retries.
 *
 * Retries with exponential backoff on 5xx, 429 and transient transport
 * errors, up to the context policy's max_attempts total attempts. Any HTTP
 * response received (including a final 4xx/5xx) yields return 0 with
 * `resp->status` populated so the caller can parse the AWS error envelope.
 * Transport failure after retries returns an errno-style code with
 * `resp->status == 0`.
 *
 * Before signing, the injected credential provider is called when no cached
 * credential is present or the cached credential is nearing expiry.
 */
int libaws_request(libaws_ctx *ctx, const libaws_req *req, libaws_resp *resp);

/* Release response headers, body and lazily parsed JSON. Safe on zeroed/NULL. */
void libaws_resp_free(libaws_resp *resp);

/* Release a heap-allocated string returned by a libaws operation. Safe on NULL. */
void libaws_string_free(char *string);

/* Case-insensitive header lookup; returns the value or NULL. */
const char *libaws_resp_header(const libaws_resp *resp, const char *name);

/*
 * Parse `resp->body` as JSON on first call and return the document (yyjson
 * type), or NULL when the body is absent or invalid. The document is owned by
 * `resp` and freed by libaws_resp_free().
 */
struct yyjson_doc *libaws_resp_json(libaws_resp *resp);

/*
 * Extract the AWS error code from a JSON (`__type`/`Code`) or XML (`<Code>`)
 * error body into `out` (NUL-terminated). A leading namespace such as
 * `com.amazonaws.s3#NoSuchKey` is reduced to `NoSuchKey`.
 *
 * Returns 1 when a code was found, 0 when none is present, -EINVAL on bad args.
 */
int libaws_error_code(const libaws_resp *resp, char out[LIBAWS_ERROR_CODE_LEN]);

/* Structured AWS error details: HTTP status, code, message and request id. */
typedef struct libaws_aws_error {
    long http_status;
    char code[LIBAWS_ERROR_CODE_LEN];
    char message[LIBAWS_ERROR_MESSAGE_MAX];
    char request_id[LIBAWS_REQUEST_ID_MAX];
} libaws_aws_error;

/*
 * Populate `*out` from an AWS error response (JSON or XML body plus
 * `x-amzn-RequestId` / `x-amz-request-id` response headers). Fields absent
 * from the response are left empty. Returns 0, or -EINVAL on bad arguments.
 */
int libaws_resp_error_info(const libaws_resp *resp, libaws_aws_error *out);

/*
 * Detect a clock-skew-class HTTP 403 and report the local-minus-server `Date`
 * delta in seconds (positive when the local clock is ahead).
 *
 * Returns 1 when a skew-class 403 was detected and `*delta_sec` was set,
 * 0 otherwise, -EINVAL on bad arguments.
 */
int libaws_clock_skew(const libaws_resp *resp, long *delta_sec);

/*
 * Waiter callback: perform one poll. Returns 0 on success and sets `*done` to
 * 1 when the awaited condition holds; returns a non-zero errno-style code to
 * abort polling.
 */
typedef int (*libaws_waiter_fn)(libaws_ctx *ctx, void *ud, int *done);

/*
 * Abort callback polled before each waiter poll. Returns non-zero when the
 * wait should stop (for example because a SIGINT/SIGTERM was recorded).
 */
typedef int (*libaws_abort_fn)(void *user);

/*
 * Generic bounded polling loop.
 *
 * Calls `fn` up to `attempts` times (attempts < 1 is EINVAL), sleeping
 * `interval_sec` seconds between polls. Returns 0 with `*timed_out == 0` when
 * the callback reports done, 0 with `*timed_out == 1` when attempts exhaust,
 * and propagates a non-zero callback return.
 *
 * Before each poll the abort hook installed on `ctx` (see
 * libaws_set_abort_hook()) is consulted; a non-zero return stops the loop with
 * EINTR.
 */
int libaws_wait(libaws_ctx *ctx, libaws_waiter_fn fn, void *ud, int attempts,
                int interval_sec, int *timed_out);

/*
 * As libaws_wait(), but with an explicit abort hook for this wait only. A NULL
 * `abort_fn` disables cancellation (the per-client hook is not consulted).
 */
int libaws_wait_interruptible(libaws_ctx *ctx, libaws_waiter_fn fn, void *ud,
                              libaws_abort_fn abort_fn, void *abort_ud,
                              int attempts, int interval_sec, int *timed_out);

/* Install (or clear, with NULL) the abort hook consulted by libaws_wait(). */
void libaws_set_abort_hook(libaws_ctx *ctx, libaws_abort_fn abort_fn,
                           void *abort_ud);

#ifdef __cplusplus
}
#endif

#endif /* LIBAWS_AWS_H */

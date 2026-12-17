/*
 * aws_internal.h — internal seams for libaws core. Not part of the installed
 * public API surface.
 */

#ifndef LIBAWS_INTERNAL_AWS_INTERNAL_H
#define LIBAWS_INTERNAL_AWS_INTERNAL_H

#include "libaws/aws.h"
#include "libaws/credentials.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Default IMDSv2 endpoint. */
#define LIBAWS_DEFAULT_IMDS_ENDPOINT "http://169.254.169.254"

/* Credentials are refreshed when less than this many seconds remain. */
#define LIBAWS_CREDENTIAL_REFRESH_SKEW_SEC 300

typedef struct libaws_http_attempt libaws_http_attempt;

struct libaws_ctx {
    libaws_credential_provider provider;
    libaws_credential cached_credential;
    int have_cached_credential;
    char *endpoint;      /* endpoint override base, or NULL */
    char *ca_bundle_path;
    char *imds_endpoint;
    unsigned backoff_base_ms;
    unsigned max_attempts;
    long connect_timeout_sec;
    long total_timeout_sec;
    void *curl;          /* persistent CURL* for connection reuse */
    int curl_ready;
    int transport_config_logged;
    int (*abort_fn)(void *user);
    void *abort_ud;
    void (*transport_teardown)(libaws_ctx *ctx);
    /* HTTP transport used for AWS requests and IMDS raw requests. */
    int (*http_transport)(libaws_ctx *ctx, const libaws_http_attempt *attempt,
                          libaws_resp *resp, void *ud);
    void *http_transport_ud;
    /* Test seam: when set, libaws_request delegates to this request-level fake. */
    int (*request_transport)(libaws_ctx *ctx, const libaws_req *req,
                             libaws_resp *resp, void *ud);
    void *request_transport_ud;
};

/* Cached-credential access: refreshes from the provider when needed. */
int libaws_ctx_ensure_credentials(libaws_ctx *ctx);

/* Stable symbolic name for an errno-style code (e.g. EIO); never NULL. */
const char *libaws_errno_name(int code);

/* Read `[profile]` from an AWS credentials INI file (generic helper). */
int libaws_ini_read_profile(const char *path, const char *profile,
                            char **access_out, char **secret_out,
                            char **token_out);

/* True when an HTTP status warrants a retry (5xx or 429). */
int libaws_should_retry(long status);

/* Backoff for retry index `attempt` (0-based): base * 2^attempt + jitter. */
unsigned libaws_backoff_ms(unsigned base_ms, int attempt);

/*
 * Build the absolute request URL and the HTTP Host header value for `req`.
 * Both out-strings are heap-allocated; free with free().
 */
int libaws_build_url(const libaws_ctx *ctx, const libaws_req *req,
                     char **url_out, char **host_out);

/* Override the retry backoff base (milliseconds) for deterministic tests. */
void libaws_test_set_backoff(libaws_ctx *ctx, unsigned base_ms);

/* Test seam: replace the request-level transport for this context. */
void libaws_ctx_set_request_transport(
    libaws_ctx *ctx,
    int (*transport)(libaws_ctx *ctx, const libaws_req *req, libaws_resp *resp,
                     void *ud),
    void *ud);

/* IMDSv2 helper shared by credential provider and identity helpers. */
int libaws_imdsv2_fetch_identity(libaws_ctx *ctx, const char *endpoint,
                                 const char *path, char *out, size_t out_cap);

/* Test seam: replace the HTTP transport for this context. */
void libaws_ctx_set_http_transport(libaws_ctx *ctx,
                                   int (*transport)(libaws_ctx *ctx,
                                                    const libaws_http_attempt *attempt,
                                                    libaws_resp *resp, void *ud),
                                   void *ud);

/* One signed (or unsigned) HTTP attempt handed to a transport adapter. */
struct libaws_http_attempt {
    const char *method;
    const char *url;
    const char *body;
    size_t body_len;
    const char *content_type;
    const char *const *headers; /* NULL-terminated `Name: value` lines */
};

typedef int (*libaws_http_transport_fn)(libaws_ctx *ctx,
                                        const libaws_http_attempt *attempt,
                                        libaws_resp *resp, void *ud);

/* libcurl transport adapter (implemented in http.c). */
int libaws_curl_transport(libaws_ctx *ctx, const libaws_http_attempt *attempt,
                          libaws_resp *resp, void *ud);

/*
 * Build, sign, and execute one AWS request using `transport`, applying the
 * retry/backoff and clock-skew policy.
 */
int libaws_http_execute(libaws_ctx *ctx, const libaws_req *req,
                        libaws_resp *resp, libaws_http_transport_fn transport,
                        void *ud);

/*
 * Raw unsigned HTTP request through the context transport (used by IMDSv2).
 * `headers` is a NULL-terminated array of complete header lines or NULL.
 * Performs bounded retries on transient failures/5xx.
 */
/* Lazily initialize the default libcurl transport on first use. */
int libaws_ensure_transport(libaws_ctx *ctx);

int libaws_http_send_raw(libaws_ctx *ctx, const char *method, const char *url,
                         const char *const *headers, const void *body,
                         size_t body_len, libaws_resp *resp);

#ifdef __cplusplus
}
#endif

#endif /* LIBAWS_INTERNAL_AWS_INTERNAL_H */

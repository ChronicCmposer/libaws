#ifndef LIBAWS_INTERNAL_AWS_INTERNAL_H
#define LIBAWS_INTERNAL_AWS_INTERNAL_H

#include "libaws/aws.h"
#include "libaws/credentials.h"

#ifdef __cplusplus
extern "C" {
#endif

#define LIBAWS_DEFAULT_IMDS_ENDPOINT "http://169.254.169.254"

#define LIBAWS_CREDENTIAL_REFRESH_SKEW_SEC 300

typedef struct libaws_http_attempt libaws_http_attempt;

struct libaws_ctx {
    libaws_credential_provider provider;
    libaws_credential cached_credential;
    int have_cached_credential;
    char *endpoint;
    char *ca_bundle_path;
    char *imds_endpoint;
    unsigned backoff_base_ms;
    unsigned max_attempts;
    long connect_timeout_sec;
    long total_timeout_sec;
    void *curl;
    int curl_ready;
    int transport_config_logged;
    int (*abort_fn)(void *user);
    void *abort_ud;
    void (*transport_teardown)(libaws_ctx *ctx);
    int (*http_transport)(libaws_ctx *ctx, const libaws_http_attempt *attempt,
                          libaws_resp *resp, void *ud);
    void *http_transport_ud;
    int (*request_transport)(libaws_ctx *ctx, const libaws_req *req,
                             libaws_resp *resp, void *ud);
    void *request_transport_ud;
};

int libaws_ctx_ensure_credentials(libaws_ctx *ctx);

const char *libaws_errno_name(int code);

int libaws_ini_read_profile(const char *path, const char *profile,
                            char **access_out, char **secret_out,
                            char **token_out);

int libaws_should_retry(long status);

unsigned libaws_backoff_ms(unsigned base_ms, int attempt);

int libaws_build_url(const libaws_ctx *ctx, const libaws_req *req,
                     char **url_out, char **host_out);

void libaws_test_set_backoff(libaws_ctx *ctx, unsigned base_ms);

void libaws_ctx_set_request_transport(
    libaws_ctx *ctx,
    int (*transport)(libaws_ctx *ctx, const libaws_req *req, libaws_resp *resp,
                     void *ud),
    void *ud);

int libaws_imdsv2_fetch_identity(libaws_ctx *ctx, const char *endpoint,
                                 const char *path, char *out, size_t out_cap);

void libaws_ctx_set_http_transport(libaws_ctx *ctx,
                                   int (*transport)(libaws_ctx *ctx,
                                                    const libaws_http_attempt *attempt,
                                                    libaws_resp *resp, void *ud),
                                   void *ud);

struct libaws_http_attempt {
    const char *method;
    const char *url;
    const char *body;
    size_t body_len;
    const char *content_type;
    const char *const *headers;
};

typedef int (*libaws_http_transport_fn)(libaws_ctx *ctx,
                                        const libaws_http_attempt *attempt,
                                        libaws_resp *resp, void *ud);

int libaws_curl_transport(libaws_ctx *ctx, const libaws_http_attempt *attempt,
                          libaws_resp *resp, void *ud);

int libaws_http_execute(libaws_ctx *ctx, const libaws_req *req,
                        libaws_resp *resp, libaws_http_transport_fn transport,
                        void *ud);

int libaws_ensure_transport(libaws_ctx *ctx);

int libaws_http_send_raw(libaws_ctx *ctx, const char *method, const char *url,
                         const char *const *headers, const void *body,
                         size_t body_len, libaws_resp *resp);

#ifdef __cplusplus
}
#endif

#endif

/*
 * http.c — libcurl adapter for the AWS request seam.
 *
 * This unit owns every libcurl symbol: it initialises/reuses the handle,
 * converts the signed header lines into a curl_slist, buffers the response, and
 * maps transport failures to errno-style codes. All signing/retry policy lives
 * in request.c (aws_http_execute), which is transport-independent.
 */

#include "libaws/internal/aws_internal.h"

#include <curl/curl.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define LIBAWS_CONNECT_TIMEOUT_SEC 5L
#define LIBAWS_TOTAL_TIMEOUT_SEC 30L

static void clear_headers(libaws_resp *resp)
{
    for (size_t i = 0; i < resp->header_count; i++) {
        free(resp->headers[i].name);
        free(resp->headers[i].value);
    }
    free(resp->headers);
    resp->headers = NULL;
    resp->header_count = 0;
}

static int add_header(libaws_resp *resp, const char *name, size_t name_len,
                      const char *value, size_t value_len)
{
    libaws_header *grown = realloc(resp->headers,
                                (resp->header_count + 1) * sizeof(*grown));
    if (grown == NULL) {
        return ENOMEM;
    }
    resp->headers = grown;
    char *name_copy = malloc(name_len + 1);
    char *value_copy = malloc(value_len + 1);
    if (name_copy == NULL || value_copy == NULL) {
        free(name_copy);
        free(value_copy);
        return ENOMEM;
    }
    memcpy(name_copy, name, name_len);
    name_copy[name_len] = '\0';
    memcpy(value_copy, value, value_len);
    value_copy[value_len] = '\0';
    resp->headers[resp->header_count].name = name_copy;
    resp->headers[resp->header_count].value = value_copy;
    resp->header_count++;
    return 0;
}

static size_t write_body(char *data, size_t size, size_t nmemb, void *ud)
{
    libaws_resp *resp = ud;
    size_t len = size * nmemb;
    if (len == 0) {
        return 0;
    }
    char *grown = realloc(resp->body, resp->body_len + len + 1);
    if (grown == NULL) {
        return 0; /* aborts the transfer with CURLE_WRITE_ERROR */
    }
    resp->body = grown;
    memcpy(resp->body + resp->body_len, data, len);
    resp->body_len += len;
    resp->body[resp->body_len] = '\0';
    return len;
}

static size_t write_header(char *data, size_t size, size_t nmemb, void *ud)
{
    libaws_resp *resp = ud;
    size_t len = size * nmemb;
    if (len >= 5 && strncmp(data, "HTTP/", 5) == 0) {
        /* A new status line (redirect/100-continue) starts a fresh header set. */
        clear_headers(resp);
        return len;
    }
    const char *colon = memchr(data, ':', len);
    if (colon == NULL) {
        return len;
    }
    size_t name_len = (size_t)(colon - data);
    const char *value = colon + 1;
    size_t value_len = len - name_len - 1;
    while (value_len > 0 && (value[0] == ' ' || value[0] == '\t')) {
        value++;
        value_len--;
    }
    while (value_len > 0 &&
           (value[value_len - 1] == '\r' || value[value_len - 1] == '\n')) {
        value_len--;
    }
    if (add_header(resp, data, name_len, value, value_len) != 0) {
        return 0;
    }
    return len;
}

static int map_curl_error(CURLcode code)
{
    switch (code) {
    case CURLE_OPERATION_TIMEDOUT:
        return ETIMEDOUT;
    case CURLE_COULDNT_CONNECT:
    case CURLE_COULDNT_RESOLVE_HOST:
    case CURLE_COULDNT_RESOLVE_PROXY:
        return ECONNREFUSED;
    case CURLE_GOT_NOTHING:
    case CURLE_RECV_ERROR:
    case CURLE_SEND_ERROR:
    case CURLE_PARTIAL_FILE:
        return ECONNRESET;
    default:
        return EIO;
    }
}

static long long monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (long long)ts.tv_sec * 1000LL + (long long)(ts.tv_nsec / 1000000L);
}

static void copy_url_host(const char *url, char *out, size_t cap)
{
    if (cap == 0) {
        return;
    }
    const char *scheme = url != NULL ? strstr(url, "://") : NULL;
    const char *authority = scheme != NULL ? scheme + 3 : url;
    if (authority == NULL) {
        snprintf(out, cap, "%s", "(unknown)");
        return;
    }
    size_t len = strcspn(authority, "/?#");
    const char *at = memchr(authority, '@', len);
    if (at != NULL) {
        len -= (size_t)(at - authority) + 1;
        authority = at + 1;
    }
    if (len == 0) {
        snprintf(out, cap, "%s", "(unknown)");
        return;
    }
    if (len >= cap) {
        len = cap - 1;
    }
    memcpy(out, authority, len);
    out[len] = '\0';
}

static void effective_ca_bundle(CURL *handle, const libaws_ctx *ctx,
                                const char **bundle_out)
{
    if (ctx->ca_bundle_path != NULL && ctx->ca_bundle_path[0] != '\0') {
        *bundle_out = ctx->ca_bundle_path;
        return;
    }
#if defined(LIBCURL_VERSION_NUM) && LIBCURL_VERSION_NUM >= 0x075400
    char *ca_info = NULL;
    if (curl_easy_getinfo(handle, CURLINFO_CAINFO, &ca_info) == CURLE_OK &&
        ca_info != NULL) {
        *bundle_out = ca_info;
        return;
    }
#endif
#ifdef CURL_CA_BUNDLE
    *bundle_out = CURL_CA_BUNDLE;
#else
    *bundle_out = "";
#endif
}

static void effective_ca_path(CURL *handle, const char *bundle, char *out,
                              size_t cap)
{
    if (cap == 0) {
        return;
    }
    out[0] = '\0';
#if defined(LIBCURL_VERSION_NUM) && LIBCURL_VERSION_NUM >= 0x075400
    char *ca_path = NULL;
    if (curl_easy_getinfo(handle, CURLINFO_CAPATH, &ca_path) == CURLE_OK &&
        ca_path != NULL && ca_path[0] != '\0') {
        snprintf(out, cap, "%s", ca_path);
        return;
    }
#endif
    if (bundle != NULL && bundle[0] != '\0') {
        const char *slash = strrchr(bundle, '/');
        if (slash != NULL) {
            if (slash == bundle) {
                snprintf(out, cap, "%s", "/");
            } else {
                size_t len = (size_t)(slash - bundle);
                if (len >= cap) {
                    len = cap - 1;
                }
                memcpy(out, bundle, len);
                out[len] = '\0';
            }
            return;
        }
    }
    snprintf(out, cap, "%s", "(none)");
}

static int path_readable(const char *path)
{
    return path != NULL && path[0] != '\0' && access(path, R_OK) == 0;
}

static void transport_teardown(libaws_ctx *ctx)
{
    if (ctx->curl != NULL) {
        curl_easy_cleanup(ctx->curl);
        ctx->curl = NULL;
    }
    /* Pair with curl_global_init(). libcurl reference-counts global state, so
     * one cleanup per context-init keeps other live contexts valid and is
     * idempotent across repeated aws_free paths. */
    if (ctx->curl_ready) {
        curl_global_cleanup();
        ctx->curl_ready = 0;
    }
}

/* Lazily create the reusable handle; http.c owns all libcurl symbols. */
int libaws_ensure_transport(libaws_ctx *ctx)
{
    if (ctx->curl_ready && ctx->curl != NULL) {
        return 0;
    }
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
        return EIO;
    }
    ctx->curl = curl_easy_init();
    if (ctx->curl == NULL) {
        curl_global_cleanup();
        return EIO;
    }
    ctx->curl_ready = 1;
    ctx->transport_teardown = transport_teardown;
    return 0;
}

int libaws_curl_transport(libaws_ctx *ctx, const libaws_http_attempt *attempt,
                          libaws_resp *resp, void *ud)
{
    (void)ud;
    struct curl_slist *headers = NULL;
    for (size_t i = 0;
         attempt->headers != NULL && attempt->headers[i] != NULL; i++) {
        headers = curl_slist_append(headers, attempt->headers[i]);
        if (headers == NULL) {
            return ENOMEM;
        }
    }

    CURL *handle = ctx->curl;
    curl_easy_reset(handle);
    curl_easy_setopt(handle, CURLOPT_URL, attempt->url);
    curl_easy_setopt(handle, CURLOPT_CUSTOMREQUEST, attempt->method);
    /*
     * CUSTOMREQUEST only rewrites the request line; curl still expects a
     * response body. S3 answers HEAD with "Transfer-Encoding: chunked" and
     * no body, so without NOBODY curl blocks on the keep-alive connection
     * until the total timeout. NOBODY makes curl stop after the headers,
     * which is the correct HEAD semantics (same as curl -I).
     */
    if (strcmp(attempt->method, "HEAD") == 0) {
        curl_easy_setopt(handle, CURLOPT_NOBODY, 1L);
    }
    curl_easy_setopt(handle, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(handle, CURLOPT_WRITEFUNCTION, write_body);
    curl_easy_setopt(handle, CURLOPT_WRITEDATA, resp);
    curl_easy_setopt(handle, CURLOPT_HEADERFUNCTION, write_header);
    curl_easy_setopt(handle, CURLOPT_HEADERDATA, resp);
    curl_easy_setopt(handle, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(handle, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(handle, CURLOPT_CONNECTTIMEOUT,
                     ctx->connect_timeout_sec > 0 ? ctx->connect_timeout_sec
                                                  : LIBAWS_CONNECT_TIMEOUT_SEC);
    curl_easy_setopt(handle, CURLOPT_TIMEOUT,
                     ctx->total_timeout_sec > 0 ? ctx->total_timeout_sec
                                                : LIBAWS_TOTAL_TIMEOUT_SEC);
    if (ctx->ca_bundle_path != NULL && ctx->ca_bundle_path[0] != '\0') {
        curl_easy_setopt(handle, CURLOPT_CAINFO, ctx->ca_bundle_path);
    }
    if (attempt->body != NULL && attempt->body_len > 0) {
        curl_easy_setopt(handle, CURLOPT_POSTFIELDS, attempt->body);
        curl_easy_setopt(handle, CURLOPT_POSTFIELDSIZE_LARGE,
                         (curl_off_t)attempt->body_len);
    }

    const char *ca_bundle = "";
    effective_ca_bundle(handle, ctx, &ca_bundle);
    char ca_path[512];
    effective_ca_path(handle, ca_bundle, ca_path, sizeof(ca_path));
    int ca_exists = path_readable(ca_bundle);
    if (!ctx->transport_config_logged) {
        fprintf(stderr,
                "libaws: http config url=%s ca_bundle=%s ca_bundle_exists=%d "
                "ca_path=%s\n",
                attempt->url, ca_bundle[0] != '\0' ? ca_bundle : "(none)",
                ca_exists, ca_path);
        if (!ca_exists) {
            fprintf(stderr,
                    "libaws: WARN CA bundle %s is missing or unreadable; "
                    "HTTPS certificate verification will fail\n",
                    ca_bundle[0] != '\0' ? ca_bundle : "(none)");
        }
        ctx->transport_config_logged = 1;
    }

    long long started_ms = monotonic_ms();
    CURLcode perform = curl_easy_perform(handle);
    long long elapsed_ms = monotonic_ms() - started_ms;
    curl_slist_free_all(headers);

    if (perform != CURLE_OK) {
        int mapped = map_curl_error(perform);
        char host[256];
        copy_url_host(attempt->url, host, sizeof(host));
        fprintf(stderr,
                "libaws: transport error method=%s host=%s curl_code=%d "
                "curl_error=\"%s\" rc=%s(%d) elapsed_ms=%lld ca_bundle=%s "
                "ca_bundle_exists=%d\n",
                attempt->method, host, (int)perform,
                curl_easy_strerror(perform), libaws_errno_name(mapped), mapped,
                elapsed_ms, ca_bundle[0] != '\0' ? ca_bundle : "(none)",
                ca_exists);
        clear_headers(resp);
        return mapped;
    }
    long status = 0;
    curl_easy_getinfo(handle, CURLINFO_RESPONSE_CODE, &status);
    resp->status = status;
    return 0;
}

int libaws_request(libaws_ctx *ctx, const libaws_req *req, libaws_resp *resp)
{
    if (ctx == NULL) {
        return EINVAL;
    }
    if (ctx->request_transport != NULL) {
        return ctx->request_transport(ctx, req, resp,
                                      ctx->request_transport_ud);
    }
    if (ctx->http_transport == libaws_curl_transport) {
        int rc = libaws_ensure_transport(ctx);
        if (rc != 0) {
            return rc;
        }
    }
    return libaws_http_execute(ctx, req, resp, ctx->http_transport,
                               ctx->http_transport_ud);
}

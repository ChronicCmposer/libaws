/*
 * aws.c — client context lifecycle, credential caching, URL construction and
 * retry-policy helpers. No environment variables are read and no credentials
 * are logged.
 */

#include "libaws/internal/aws_internal.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

const char *libaws_errno_name(int code)
{
    switch (code) {
    case EIO: return "EIO";
    case ETIMEDOUT: return "ETIMEDOUT";
    case ECONNREFUSED: return "ECONNREFUSED";
    case ECONNRESET: return "ECONNRESET";
    case ENOMEM: return "ENOMEM";
    case EINVAL: return "EINVAL";
    case EACCES: return "EACCES";
    case ENOENT: return "ENOENT";
    case EBADMSG: return "EBADMSG";
    case EFBIG: return "EFBIG";
    case EOVERFLOW: return "EOVERFLOW";
    case EPIPE: return "EPIPE";
    case ENETDOWN: return "ENETDOWN";
    case ENETUNREACH: return "ENETUNREACH";
    case EHOSTUNREACH: return "EHOSTUNREACH";
    case EAGAIN: return "EAGAIN";
    case EINTR: return "EINTR";
    case ERANGE: return "ERANGE";
    default: return "ERRNO";
    }
}

static int copy_optional(char **dst, const char *src)
{
    if (src == NULL || src[0] == '\0') {
        return 0;
    }
    char *copy = strdup(src);
    if (copy == NULL) {
        return ENOMEM;
    }
    *dst = copy;
    return 0;
}

int libaws_ctx_create(libaws_ctx **out, const libaws_ctx_config *config)
{
    if (out == NULL) {
        return EINVAL;
    }
    *out = NULL;

    libaws_ctx *ctx = calloc(1, sizeof(*ctx));
    if (ctx == NULL) {
        return ENOMEM;
    }
    ctx->backoff_base_ms = 200;
    ctx->max_attempts = LIBAWS_MAX_ATTEMPTS;
    ctx->connect_timeout_sec = 5;
    ctx->total_timeout_sec = 30;
    ctx->http_transport = libaws_curl_transport;

    if (config != NULL) {
        ctx->provider = config->provider;
        if (config->retry.max_attempts > 0) {
            ctx->max_attempts = config->retry.max_attempts;
        }
        if (config->retry.backoff_base_ms > 0) {
            ctx->backoff_base_ms = config->retry.backoff_base_ms;
        }
        if (config->retry.connect_timeout_sec > 0) {
            ctx->connect_timeout_sec = config->retry.connect_timeout_sec;
        }
        if (config->retry.total_timeout_sec > 0) {
            ctx->total_timeout_sec = config->retry.total_timeout_sec;
        }

        int rc = copy_optional(&ctx->endpoint, config->endpoint_override);
        if (rc == 0) {
            rc = copy_optional(&ctx->ca_bundle_path, config->ca_bundle_path);
        }
        if (rc == 0) {
            rc = copy_optional(&ctx->imds_endpoint, config->imds_endpoint);
        }
        if (rc != 0) {
            libaws_ctx_destroy(ctx);
            return rc;
        }
        if (ctx->endpoint != NULL) {
            size_t elen = strlen(ctx->endpoint);
            while (elen > 0 && ctx->endpoint[elen - 1] == '/') {
                ctx->endpoint[--elen] = '\0';
            }
        }
    }
    if (ctx->imds_endpoint == NULL) {
        ctx->imds_endpoint = strdup(LIBAWS_DEFAULT_IMDS_ENDPOINT);
        if (ctx->imds_endpoint == NULL) {
            libaws_ctx_destroy(ctx);
            return ENOMEM;
        }
    }
    if (ctx->provider.get_credentials != NULL && ctx->provider.state == NULL) {
        /* state is optional; a NULL state is valid for stateless providers. */
    }

    *out = ctx;
    return 0;
}

void libaws_ctx_destroy(libaws_ctx *ctx)
{
    if (ctx == NULL) {
        return;
    }
    if (ctx->transport_teardown != NULL) {
        ctx->transport_teardown(ctx);
    }
    if (ctx->provider.destroy != NULL) {
        ctx->provider.destroy(ctx->provider.state);
    }
    libaws_credential_free(&ctx->cached_credential);
    free(ctx->endpoint);
    free(ctx->ca_bundle_path);
    free(ctx->imds_endpoint);
    free(ctx);
}

int libaws_ctx_ensure_credentials(libaws_ctx *ctx)
{
    if (ctx == NULL) {
        return EINVAL;
    }
    int64_t now = (int64_t)time(NULL);
    if (ctx->have_cached_credential) {
        int64_t expiry = ctx->cached_credential.expiration_epoch;
        if (expiry == 0 ||
            now + LIBAWS_CREDENTIAL_REFRESH_SKEW_SEC < expiry) {
            return 0;
        }
    }
    if (ctx->provider.get_credentials == NULL) {
        return EACCES;
    }

    libaws_credential fresh = {0};
    char err[LIBAWS_CREDENTIAL_ERROR_MAX] = {0};
    int rc = ctx->provider.get_credentials(ctx, ctx->provider.state, &fresh,
                                           err, sizeof(err));
    if (rc != 0) {
        libaws_credential_free(&fresh);
        if (err[0] != '\0') {
            fprintf(stderr, "libaws: credential provider failed: %s\n", err);
        }
        return rc;
    }
    if (fresh.access_key == NULL || fresh.secret_key == NULL ||
        fresh.access_key[0] == '\0' || fresh.secret_key[0] == '\0') {
        libaws_credential_free(&fresh);
        return EACCES;
    }
    libaws_credential_free(&ctx->cached_credential);
    ctx->cached_credential = fresh;
    ctx->have_cached_credential = 1;
    return 0;
}

void libaws_ctx_set_request_transport(
    libaws_ctx *ctx,
    int (*transport)(libaws_ctx *ctx, const libaws_req *req, libaws_resp *resp,
                     void *ud),
    void *ud)
{
    if (ctx == NULL) {
        return;
    }
    ctx->request_transport = transport;
    ctx->request_transport_ud = ud;
}

void libaws_ctx_set_http_transport(
    libaws_ctx *ctx,
    int (*transport)(libaws_ctx *ctx,
                     const struct libaws_http_attempt *attempt,
                     libaws_resp *resp, void *ud),
    void *ud)
{
    if (ctx == NULL) {
        return;
    }
    ctx->http_transport = transport != NULL ? transport : libaws_curl_transport;
    ctx->http_transport_ud = ud;
}

int libaws_should_retry(long status)
{
    return (status >= 500 && status <= 599) || status == 429;
}

unsigned libaws_backoff_ms(unsigned base_ms, int attempt)
{
    if (base_ms == 0) {
        return 0;
    }
    int shift = attempt < 0 ? 0 : attempt;
    if (shift > 10) {
        shift = 10;
    }
    unsigned long scaled = (unsigned long)base_ms << shift;
    unsigned long jitter = (unsigned long)(rand() % (int)base_ms);
    unsigned long total = scaled + jitter;
    return total > 0xffffffffUL ? 0xffffffffU : (unsigned)total;
}

/* Locate the authority/host in a URL ("scheme://host[:port][/path]"). */
static const char *url_authority(const char *url, size_t *authority_len)
{
    const char *scheme = strstr(url, "://");
    if (scheme == NULL) {
        return NULL;
    }
    const char *authority = scheme + 3;
    const char *end = authority + strcspn(authority, "/?#");
    *authority_len = (size_t)(end - authority);
    return *authority_len == 0 ? NULL : authority;
}

int libaws_build_url(const libaws_ctx *ctx, const libaws_req *req,
                     char **url_out, char **host_out)
{
    if (ctx == NULL || req == NULL || url_out == NULL || host_out == NULL) {
        return EINVAL;
    }
    if (req->service == NULL || req->region == NULL || req->path == NULL ||
        req->path[0] != '/') {
        return EINVAL;
    }

    const char *scheme = "https";
    char *host = NULL;
    const char *base_path = "";

    if (ctx->endpoint != NULL) {
        scheme = strncmp(ctx->endpoint, "http://", 7) == 0 ? "http" : "https";
        size_t authority_len = 0;
        const char *authority = url_authority(ctx->endpoint, &authority_len);
        if (authority == NULL) {
            return EINVAL;
        }
        host = malloc(authority_len + 1);
        if (host == NULL) {
            return ENOMEM;
        }
        memcpy(host, authority, authority_len);
        host[authority_len] = '\0';
        base_path = authority + authority_len;
    } else if (req->host != NULL) {
        if (req->host[0] == '\0') {
            return EINVAL;
        }
        host = strdup(req->host);
        if (host == NULL) {
            return ENOMEM;
        }
    } else {
        size_t need = strlen(req->service) + strlen(req->region) +
                      sizeof(".amazonaws.com") + 2;
        host = malloc(need);
        if (host == NULL) {
            return ENOMEM;
        }
        snprintf(host, need, "%s.%s.amazonaws.com", req->service, req->region);
    }

    size_t url_len = strlen(scheme) + 3 + strlen(host) + strlen(base_path) +
                     strlen(req->path) +
                     (req->query != NULL ? strlen(req->query) + 1 : 0) + 1;
    char *url = malloc(url_len);
    if (url == NULL) {
        free(host);
        return ENOMEM;
    }
    size_t used = 0;
    int n = snprintf(url, url_len, "%s://%s%s%s", scheme, host, base_path,
                     req->path);
    if (n < 0 || (size_t)n >= url_len) {
        free(host);
        free(url);
        return EOVERFLOW;
    }
    used = (size_t)n;
    if (req->query != NULL && req->query[0] != '\0') {
        n = snprintf(url + used, url_len - used, "?%s", req->query);
        if (n < 0 || (size_t)n >= url_len - used) {
            free(host);
            free(url);
            return EOVERFLOW;
        }
    }

    *url_out = url;
    *host_out = host;
    return 0;
}

void libaws_test_set_backoff(libaws_ctx *ctx, unsigned base_ms)
{
    if (ctx != NULL) {
        ctx->backoff_base_ms = base_ms;
    }
}

/*
 * credentials.c — credential values and built-in credential provider helpers.
 * No secrets are ever written to stderr or logs.
 */

#include "libaws/internal/aws_internal.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "yyjson.h"

void libaws_credential_free(libaws_credential *credential)
{
    if (credential == NULL) {
        return;
    }
    free(credential->access_key);
    free(credential->secret_key);
    free(credential->session_token);
    memset(credential, 0, sizeof(*credential));
}

int libaws_credential_set(libaws_credential *out, const char *access_key,
                          const char *secret_key, const char *session_token,
                          int64_t expiration_epoch)
{
    if (out == NULL || access_key == NULL || secret_key == NULL) {
        return EINVAL;
    }
    libaws_credential fresh = {0};
    fresh.access_key = strdup(access_key);
    fresh.secret_key = strdup(secret_key);
    if (session_token != NULL) {
        fresh.session_token = strdup(session_token);
    }
    if (fresh.access_key == NULL || fresh.secret_key == NULL ||
        (session_token != NULL && fresh.session_token == NULL)) {
        libaws_credential_free(&fresh);
        return ENOMEM;
    }
    fresh.expiration_epoch = expiration_epoch;
    libaws_credential_free(out);
    *out = fresh;
    return 0;
}

int libaws_credential_copy(libaws_credential *dst,
                           const libaws_credential *src)
{
    if (dst == NULL || src == NULL) {
        return EINVAL;
    }
    if (src->access_key == NULL || src->secret_key == NULL) {
        return EINVAL;
    }
    libaws_credential copy = {0};
    copy.access_key = strdup(src->access_key);
    copy.secret_key = strdup(src->secret_key);
    if (src->session_token != NULL) {
        copy.session_token = strdup(src->session_token);
    }
    if (copy.access_key == NULL || copy.secret_key == NULL ||
        (src->session_token != NULL && copy.session_token == NULL)) {
        libaws_credential_free(&copy);
        return ENOMEM;
    }
    copy.expiration_epoch = src->expiration_epoch;
    libaws_credential_free(dst);
    *dst = copy;
    return 0;
}

void libaws_credential_set_error(char *err, size_t err_cap,
                                 const char *message)
{
    if (err == NULL || err_cap == 0) {
        return;
    }
    if (message == NULL) {
        err[0] = '\0';
        return;
    }
    snprintf(err, err_cap, "%s", message);
}

/* --- static provider ----------------------------------------------------- */

typedef struct static_provider_state {
    char *access_key;
    char *secret_key;
    char *session_token;
    int64_t expiration_epoch;
} static_provider_state;

static int static_get_credentials(libaws_ctx *ctx, void *opaque,
                                  libaws_credential *out, char *err,
                                  size_t err_cap)
{
    (void)ctx;
    static_provider_state *state = opaque;
    if (state == NULL) {
        libaws_credential_set_error(err, err_cap, "static provider has no state");
        return EINVAL;
    }
    return libaws_credential_set(out, state->access_key, state->secret_key,
                                 state->session_token,
                                 state->expiration_epoch);
}

static void static_destroy(void *opaque)
{
    static_provider_state *state = opaque;
    if (state == NULL) {
        return;
    }
    free(state->access_key);
    free(state->secret_key);
    free(state->session_token);
    free(state);
}

int libaws_credential_provider_static(libaws_credential_provider *out,
                                      const char *access_key,
                                      const char *secret_key,
                                      const char *session_token,
                                      int64_t expiration_epoch)
{
    if (out == NULL || access_key == NULL || secret_key == NULL) {
        return EINVAL;
    }
    static_provider_state *state = calloc(1, sizeof(*state));
    if (state == NULL) {
        return ENOMEM;
    }
    state->access_key = strdup(access_key);
    state->secret_key = strdup(secret_key);
    if (session_token != NULL) {
        state->session_token = strdup(session_token);
    }
    state->expiration_epoch = expiration_epoch;
    if (state->access_key == NULL || state->secret_key == NULL ||
        (session_token != NULL && state->session_token == NULL)) {
        static_destroy(state);
        return ENOMEM;
    }
    out->state = state;
    out->get_credentials = static_get_credentials;
    out->destroy = static_destroy;
    return 0;
}

/* --- profile provider ---------------------------------------------------- */

typedef struct profile_provider_state {
    char *path;
    char *profile;
} profile_provider_state;

static int profile_get_credentials(libaws_ctx *ctx, void *opaque,
                                   libaws_credential *out, char *err,
                                   size_t err_cap)
{
    (void)ctx;
    profile_provider_state *state = opaque;
    if (state == NULL) {
        libaws_credential_set_error(err, err_cap, "profile provider has no state");
        return EINVAL;
    }
    char *access = NULL;
    char *secret = NULL;
    char *token = NULL;
    int rc = libaws_ini_read_profile(state->path, state->profile, &access,
                                     &secret, &token);
    if (rc != 0) {
        if (rc == ENOENT) {
            libaws_credential_set_error(err, err_cap,
                                        "profile not found or incomplete");
        } else {
            libaws_credential_set_error(err, err_cap,
                                        "could not read credentials profile");
        }
        free(access);
        free(secret);
        free(token);
        return rc;
    }
    rc = libaws_credential_set(out, access, secret, token, 0);
    free(access);
    free(secret);
    free(token);
    if (rc != 0) {
        libaws_credential_set_error(err, err_cap, "out of memory");
    }
    return rc;
}

static void profile_destroy(void *opaque)
{
    profile_provider_state *state = opaque;
    if (state == NULL) {
        return;
    }
    free(state->path);
    free(state->profile);
    free(state);
}

int libaws_credential_provider_profile(libaws_credential_provider *out,
                                       const char *path, const char *profile)
{
    if (out == NULL || path == NULL || profile == NULL || path[0] == '\0' ||
        profile[0] == '\0') {
        return EINVAL;
    }
    profile_provider_state *state = calloc(1, sizeof(*state));
    if (state == NULL) {
        return ENOMEM;
    }
    state->path = strdup(path);
    state->profile = strdup(profile);
    if (state->path == NULL || state->profile == NULL) {
        profile_destroy(state);
        return ENOMEM;
    }
    out->state = state;
    out->get_credentials = profile_get_credentials;
    out->destroy = profile_destroy;
    return 0;
}

/* --- IMDSv2 provider ----------------------------------------------------- */

typedef struct imds_provider_state {
    char *endpoint;
} imds_provider_state;

static const char *imds_base(const libaws_ctx *ctx,
                             const imds_provider_state *state)
{
    if (state != NULL && state->endpoint != NULL) {
        return state->endpoint;
    }
    if (ctx != NULL && ctx->imds_endpoint != NULL) {
        return ctx->imds_endpoint;
    }
    return LIBAWS_DEFAULT_IMDS_ENDPOINT;
}

static int build_imds_url(const char *base, const char *suffix, char **out)
{
    size_t base_len = strlen(base);
    while (base_len > 0 && base[base_len - 1] == '/') {
        base_len--;
    }
    size_t need = base_len + strlen(suffix) + 1;
    char *url = malloc(need);
    if (url == NULL) {
        return ENOMEM;
    }
    memcpy(url, base, base_len);
    snprintf(url + base_len, need - base_len, "%s", suffix);
    *out = url;
    return 0;
}

static void trim_whitespace(char *text)
{
    if (text == NULL) {
        return;
    }
    size_t len = strlen(text);
    while (len > 0 && (text[len - 1] == '\n' || text[len - 1] == '\r' ||
                       text[len - 1] == ' ' || text[len - 1] == '\t')) {
        text[--len] = '\0';
    }
    size_t start = 0;
    while (text[start] == ' ' || text[start] == '\t') {
        start++;
    }
    if (start > 0) {
        memmove(text, text + start, len - start + 1);
    }
}

static int imds_fetch_token(libaws_ctx *ctx, const char *base, char *token,
                            size_t token_cap)
{
    char *url = NULL;
    int rc = build_imds_url(base, "/latest/api/token", &url);
    if (rc != 0) {
        return rc;
    }
    const char *headers[] = {
        "X-aws-ec2-metadata-token-ttl-seconds: 21600",
        NULL,
    };
    libaws_resp resp = {0};
    rc = libaws_http_send_raw(ctx, "PUT", url, headers, NULL, 0, &resp);
    free(url);
    if (rc != 0) {
        return rc;
    }
    if (resp.status < 200 || resp.status >= 300 || resp.body == NULL ||
        resp.body_len == 0 || resp.body_len >= token_cap) {
        libaws_resp_free(&resp);
        return EIO;
    }
    memcpy(token, resp.body, resp.body_len);
    token[resp.body_len] = '\0';
    trim_whitespace(token);
    libaws_resp_free(&resp);
    if (token[0] == '\0') {
        return EBADMSG;
    }
    return 0;
}

/* Fetch one metadata path using the token. Caller frees *body_out. */
static int imds_get(libaws_ctx *ctx, const char *base, const char *token,
                    const char *path, char **body_out, size_t *len_out)
{
    char *url = NULL;
    int rc = build_imds_url(base, path, &url);
    if (rc != 0) {
        return rc;
    }
    char token_header[LIBAWS_CREDENTIAL_ERROR_MAX + 64];
    int need = snprintf(token_header, sizeof(token_header),
                        "X-aws-ec2-metadata-token: %s", token);
    if (need < 0 || (size_t)need >= sizeof(token_header)) {
        free(url);
        return EOVERFLOW;
    }
    const char *headers[] = {token_header, NULL};
    libaws_resp resp = {0};
    rc = libaws_http_send_raw(ctx, "GET", url, headers, NULL, 0, &resp);
    free(url);
    if (rc != 0) {
        return rc;
    }
    if (resp.status < 200 || resp.status >= 300) {
        libaws_resp_free(&resp);
        return EIO;
    }
    *body_out = resp.body;
    *len_out = resp.body_len;
    resp.body = NULL;
    resp.body_len = 0;
    libaws_resp_free(&resp);
    return 0;
}

int libaws_imdsv2_fetch_identity(libaws_ctx *ctx, const char *endpoint,
                                 const char *path, char *out, size_t out_cap)
{
    if (ctx == NULL || path == NULL || out == NULL || out_cap == 0) {
        return EINVAL;
    }
    out[0] = '\0';
    const char *base = endpoint != NULL ? endpoint : ctx->imds_endpoint;
    if (base == NULL) {
        base = LIBAWS_DEFAULT_IMDS_ENDPOINT;
    }
    char token[1024];
    int rc = imds_fetch_token(ctx, base, token, sizeof(token));
    if (rc != 0) {
        return rc;
    }
    char *body = NULL;
    size_t len = 0;
    rc = imds_get(ctx, base, token, path, &body, &len);
    if (rc != 0) {
        return rc;
    }
    if (body == NULL || len == 0) {
        free(body);
        return EBADMSG;
    }
    trim_whitespace(body);
    size_t value_len = strlen(body);
    if (value_len >= out_cap) {
        free(body);
        out[0] = '\0';
        return EFBIG;
    }
    memcpy(out, body, value_len + 1);
    free(body);
    return 0;
}

static int64_t parse_iso8601_utc(const char *text)
{
    if (text == NULL) {
        return 0;
    }
    int year = 0, month = 0, day = 0, hour = 0, minute = 0, second = 0;
    if (sscanf(text, "%d-%d-%dT%d:%d:%d", &year, &month, &day, &hour, &minute,
               &second) < 6) {
        return 0;
    }
    struct tm tm;
    memset(&tm, 0, sizeof(tm));
    tm.tm_year = year - 1900;
    tm.tm_mon = month - 1;
    tm.tm_mday = day;
    tm.tm_hour = hour;
    tm.tm_min = minute;
    tm.tm_sec = second;
    time_t epoch = timegm(&tm);
    return epoch > 0 ? (int64_t)epoch : 0;
}

static void copy_safe_role_name(const char *role, char *out, size_t cap)
{
    if (cap == 0) {
        return;
    }
    if (role == NULL || role[0] == '\0') {
        snprintf(out, cap, "%s", "(none)");
        return;
    }
    for (const char *p = role; *p != '\0'; p++) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x21 || c > 0x7e || c == '"' || c == '\\') {
            snprintf(out, cap, "%s", "(unsafe)");
            return;
        }
    }
    snprintf(out, cap, "%s", role);
}

static void format_access_key_suffix(const char *access_key, char *out,
                                     size_t cap)
{
    if (cap == 0) {
        return;
    }
    size_t len = access_key != NULL ? strlen(access_key) : 0;
    if (len < 8) {
        snprintf(out, cap, "%s", "(hidden)");
        return;
    }
    snprintf(out, cap, "%s", access_key + len - 4);
}

static int imds_get_credentials(libaws_ctx *ctx, void *opaque,
                                libaws_credential *out, char *err,
                                size_t err_cap)
{
    imds_provider_state *state = opaque;
    const char *base = imds_base(ctx, state);
    char token[1024];
    int rc = imds_fetch_token(ctx, base, token, sizeof(token));
    if (rc != 0) {
        libaws_credential_set_error(err, err_cap,
                                    "IMDSv2 token request failed");
        return rc;
    }

    char *role_body = NULL;
    size_t role_len = 0;
    rc = imds_get(ctx, base, token,
                  "/latest/meta-data/iam/security-credentials/", &role_body,
                  &role_len);
    if (rc != 0) {
        libaws_credential_set_error(err, err_cap,
                                    "IMDSv2 role lookup failed");
        return rc;
    }
    if (role_body == NULL || role_len == 0) {
        free(role_body);
        libaws_credential_set_error(err, err_cap, "no IMDSv2 role attached");
        return ENOENT;
    }
    trim_whitespace(role_body);
    char *newline = strchr(role_body, '\n');
    if (newline != NULL) {
        *newline = '\0';
        trim_whitespace(role_body);
    }
    if (role_body[0] == '\0' || strchr(role_body, '/') != NULL) {
        free(role_body);
        libaws_credential_set_error(err, err_cap, "invalid IMDSv2 role name");
        return EBADMSG;
    }

    char role_name[256];
    copy_safe_role_name(role_body, role_name, sizeof(role_name));
    char path[512];
    int need = snprintf(path, sizeof(path),
                        "/latest/meta-data/iam/security-credentials/%s",
                        role_body);
    free(role_body);
    if (need < 0 || (size_t)need >= sizeof(path)) {
        libaws_credential_set_error(err, err_cap, "IMDSv2 role name too long");
        return EFBIG;
    }

    char *docs = NULL;
    size_t docs_len = 0;
    rc = imds_get(ctx, base, token, path, &docs, &docs_len);
    if (rc != 0) {
        libaws_credential_set_error(err, err_cap,
                                    "IMDSv2 credential fetch failed");
        return rc;
    }
    if (docs == NULL || docs_len == 0) {
        free(docs);
        libaws_credential_set_error(err, err_cap, "empty IMDSv2 credentials");
        return EBADMSG;
    }
    yyjson_doc *doc = yyjson_read(docs, docs_len, 0);
    free(docs);
    if (doc == NULL) {
        libaws_credential_set_error(err, err_cap,
                                    "invalid IMDSv2 credentials JSON");
        return EBADMSG;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    const char *access = NULL;
    const char *secret = NULL;
    const char *session = NULL;
    const char *expiration = NULL;
    if (yyjson_is_obj(root)) {
        yyjson_val *v = yyjson_obj_get(root, "AccessKeyId");
        if (v != NULL && yyjson_is_str(v)) {
            access = yyjson_get_str(v);
        }
        v = yyjson_obj_get(root, "SecretAccessKey");
        if (v != NULL && yyjson_is_str(v)) {
            secret = yyjson_get_str(v);
        }
        v = yyjson_obj_get(root, "Token");
        if (v != NULL && yyjson_is_str(v)) {
            session = yyjson_get_str(v);
        }
        v = yyjson_obj_get(root, "Expiration");
        if (v != NULL && yyjson_is_str(v)) {
            expiration = yyjson_get_str(v);
        }
    }
    if (access == NULL || secret == NULL) {
        yyjson_doc_free(doc);
        libaws_credential_set_error(err, err_cap,
                                    "IMDSv2 credentials missing key fields");
        return EBADMSG;
    }
    rc = libaws_credential_set(out, access, secret, session,
                               parse_iso8601_utc(expiration));
    if (rc == 0) {
        char suffix[16];
        format_access_key_suffix(access, suffix, sizeof(suffix));
        fprintf(stderr,
                "libaws: imds credentials loaded role=%s access_key_suffix=%s "
                "session_token_len=%zu expiry=%s\n",
                role_name, suffix,
                session != NULL ? strlen(session) : 0,
                expiration != NULL && expiration[0] != '\0' ? expiration
                                                               : "none");
    }
    yyjson_doc_free(doc);
    if (rc != 0) {
        libaws_credential_set_error(err, err_cap, "out of memory");
    }
    return rc;
}

static void imds_destroy(void *opaque)
{
    imds_provider_state *state = opaque;
    if (state == NULL) {
        return;
    }
    free(state->endpoint);
    free(state);
}

int libaws_credential_provider_imdsv2(libaws_credential_provider *out,
                                      const char *endpoint_override)
{
    if (out == NULL) {
        return EINVAL;
    }
    imds_provider_state *state = calloc(1, sizeof(*state));
    if (state == NULL) {
        return ENOMEM;
    }
    if (endpoint_override != NULL && endpoint_override[0] != '\0') {
        state->endpoint = strdup(endpoint_override);
        if (state->endpoint == NULL) {
            free(state);
            return ENOMEM;
        }
    }
    out->state = state;
    out->get_credentials = imds_get_credentials;
    out->destroy = imds_destroy;
    return 0;
}

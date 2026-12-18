/*
 * cloudfront.c — AWS CloudFront invalidation client over libaws core.
 *
 * Implements CreateInvalidation and GetInvalidation against the global
 * CloudFront REST API (`cloudfront.amazonaws.com`, SigV4 region us-east-1)
 * plus a bounded waiter that polls until the invalidation is Completed. The
 * module owns request XML, response XML parsing and AWS error translation; it
 * never owns credentials, transport or retry policy. No sockets are opened
 * here: every call goes through the client's transport seam.
 */

#include "libaws/internal/cloudfront_internal.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* --- client ------------------------------------------------------------- */

struct libaws_cloudfront_client {
    libaws_ctx *aws; /* not owned */
    libaws_cloudfront_transport_fn transport;
    void *transport_ud;
};

static int cloudfront_transport(libaws_ctx *aws, const libaws_req *req,
                                libaws_resp *resp, void *ud)
{
    (void)ud;
    if (aws == NULL || req == NULL || resp == NULL) {
        return EINVAL;
    }
    return libaws_request(aws, req, resp);
}

int libaws_cloudfront_client_init_with_transport(
    libaws_cloudfront_client **out,
    libaws_ctx *aws,
    libaws_cloudfront_transport_fn transport,
    void *ud)
{
    if (out == NULL || transport == NULL) {
        return EINVAL;
    }
    libaws_cloudfront_client *client = calloc(1, sizeof(*client));
    if (client == NULL) {
        return ENOMEM;
    }
    client->aws = aws;
    client->transport = transport;
    client->transport_ud = ud;
    *out = client;
    return 0;
}

int libaws_cloudfront_client_init(libaws_cloudfront_client **out, libaws_ctx *aws)
{
    if (out == NULL || aws == NULL) {
        return EINVAL;
    }
    return libaws_cloudfront_client_init_with_transport(out, aws,
                                                        cloudfront_transport, NULL);
}

void libaws_cloudfront_client_free(libaws_cloudfront_client *client)
{
    free(client);
}

/* --- error mapping ------------------------------------------------------ */

int libaws_cloudfront_status_to_errno(long status, const char *code)
{
    if (status >= 200 && status < 300) {
        return 0;
    }
    if (code != NULL) {
        if (strcmp(code, "NoSuchDistribution") == 0 ||
            strcmp(code, "NoSuchInvalidation") == 0) {
            return ENOENT;
        }
        if (strcmp(code, "AccessDenied") == 0 ||
            strcmp(code, "AccessDeniedException") == 0 ||
            strcmp(code, "InvalidClientTokenId") == 0 ||
            strcmp(code, "SignatureDoesNotMatch") == 0 ||
            strcmp(code, "UnrecognizedClientException") == 0 ||
            strcmp(code, "AuthFailure") == 0) {
            return EACCES;
        }
    }
    return LIBAWS_CLOUDFRONT_ERR_AWS_API;
}

static int report_api_error(const char *action, libaws_resp *resp)
{
    libaws_aws_error error;
    memset(&error, 0, sizeof(error));
    if (resp != NULL) {
        (void)libaws_resp_error_info(resp, &error);
    }
    if (error.code[0] == '\0') {
        snprintf(error.code, sizeof(error.code), "HTTP%ld",
                 resp != NULL ? resp->status : 0L);
    }
    if (error.message[0] != '\0') {
        fprintf(stderr, "libaws: cloudfront %s failed: %s: %s\n",
                action != NULL ? action : "request", error.code,
                error.message);
    } else {
        fprintf(stderr, "libaws: cloudfront %s failed: %s\n",
                action != NULL ? action : "request", error.code);
    }
    return libaws_cloudfront_status_to_errno(resp != NULL ? resp->status : 0L,
                                             error.code);
}

/* --- XML helpers -------------------------------------------------------- */

typedef struct xml_span {
    const char *begin;
    const char *end;
} xml_span;

typedef struct xml_builder {
    char *data;
    size_t length;
    size_t capacity;
} xml_builder;

static int builder_reserve(xml_builder *builder, size_t extra)
{
    if (builder->length + extra + 1 <= builder->capacity) {
        return 0;
    }
    size_t capacity = builder->capacity == 0 ? 128 : builder->capacity;
    while (capacity < builder->length + extra + 1) {
        capacity *= 2;
    }
    char *grown = realloc(builder->data, capacity);
    if (grown == NULL) {
        return ENOMEM;
    }
    builder->data = grown;
    builder->capacity = capacity;
    return 0;
}

static int builder_append(xml_builder *builder, const char *text, size_t length)
{
    int rc = builder_reserve(builder, length);
    if (rc != 0) {
        return rc;
    }
    memcpy(builder->data + builder->length, text, length);
    builder->length += length;
    builder->data[builder->length] = '\0';
    return 0;
}

static int builder_append_cstr(xml_builder *builder, const char *text)
{
    return builder_append(builder, text, strlen(text));
}

static int builder_append_escaped(xml_builder *builder, const char *text)
{
    for (const char *p = text; *p != '\0'; p++) {
        const char *replacement = NULL;
        switch (*p) {
        case '&': replacement = "&amp;"; break;
        case '<': replacement = "&lt;"; break;
        case '>': replacement = "&gt;"; break;
        case '"': replacement = "&quot;"; break;
        case '\'': replacement = "&apos;"; break;
        default: break;
        }
        int rc;
        if (replacement != NULL) {
            rc = builder_append_cstr(builder, replacement);
        } else {
            rc = builder_append(builder, p, 1);
        }
        if (rc != 0) {
            return rc;
        }
    }
    return 0;
}

static int match_tag(const char *cursor, const char *doc_end, const char *tag,
                     int *is_close, int *is_self, const char **after_gt)
{
    size_t tag_length = strlen(tag);
    const char *p = cursor;

    if (p >= doc_end || *p != '<') {
        return 0;
    }
    p++;
    *is_close = 0;
    if (p < doc_end && *p == '/') {
        *is_close = 1;
        p++;
    }
    if ((size_t)(doc_end - p) < tag_length) {
        return 0;
    }
    if (memcmp(p, tag, tag_length) != 0) {
        return 0;
    }
    p += tag_length;
    if (p >= doc_end) {
        return 0;
    }
    if (*p != '>' && *p != '/' && !isspace((unsigned char)*p)) {
        return 0;
    }
    const char *open_end = p;
    while (p < doc_end && *p != '>') {
        p++;
    }
    if (p >= doc_end) {
        return 0;
    }
    *is_self = (!*is_close && open_end < p && p[-1] == '/');
    *after_gt = p + 1;
    return 1;
}

static int xml_next(const char *cursor, const char *doc_end, const char *tag,
                    xml_span *inner, const char **after)
{
    const char *open_gt = NULL;
    const char *p = cursor;

    for (; p < doc_end; p++) {
        if (*p != '<') {
            continue;
        }
        int is_close = 0;
        int is_self = 0;
        const char *after_gt = NULL;
        if (!match_tag(p, doc_end, tag, &is_close, &is_self, &after_gt)) {
            continue;
        }
        if (is_close) {
            continue;
        }
        if (is_self) {
            inner->begin = after_gt;
            inner->end = after_gt;
            *after = after_gt;
            return 1;
        }
        open_gt = after_gt;
        break;
    }
    if (open_gt == NULL) {
        return 0;
    }

    int depth = 1;
    const char *scan = open_gt;
    while (scan < doc_end) {
        if (*scan != '<') {
            scan++;
            continue;
        }
        int is_close = 0;
        int is_self = 0;
        const char *after_gt = NULL;
        if (!match_tag(scan, doc_end, tag, &is_close, &is_self, &after_gt)) {
            scan++;
            continue;
        }
        if (is_close) {
            depth--;
            if (depth == 0) {
                inner->begin = open_gt;
                inner->end = scan;
                *after = after_gt;
                return 1;
            }
        } else if (!is_self) {
            depth++;
        }
        scan = after_gt;
    }
    return 0;
}

static void xml_decode(const char *text, size_t length, char *out,
                       size_t out_size)
{
    size_t position = 0;
    for (size_t i = 0; i < length && position + 1 < out_size; i++) {
        if (text[i] != '&') {
            out[position++] = text[i];
            continue;
        }
        struct {
            const char *entity;
            char replacement;
        } const entities[] = {
            {"&amp;", '&'},  {"&lt;", '<'},  {"&gt;", '>'},
            {"&quot;", '"'}, {"&apos;", '\''},
        };
        int matched = 0;
        for (size_t e = 0; e < sizeof entities / sizeof entities[0]; e++) {
            size_t entity_length = strlen(entities[e].entity);
            if (i + entity_length <= length &&
                memcmp(text + i, entities[e].entity, entity_length) == 0) {
                out[position++] = entities[e].replacement;
                i += entity_length - 1;
                matched = 1;
                break;
            }
        }
        if (!matched) {
            out[position++] = text[i];
        }
    }
    out[position] = '\0';
}

static int xml_text(const xml_span *container, const char *tag, char *out,
                    size_t out_size)
{
    xml_span inner;
    const char *after = NULL;
    if (!xml_next(container->begin, container->end, tag, &inner, &after)) {
        return 0;
    }
    (void)after;
    xml_decode(inner.begin, (size_t)(inner.end - inner.begin), out, out_size);
    return 1;
}

/* --- request/response plumbing ----------------------------------------- */

static int valid_id(const char *id, size_t capacity)
{
    if (id == NULL || id[0] == '\0') {
        return 0;
    }
    size_t length = strlen(id);
    if (length >= capacity) {
        return 0;
    }
    for (size_t i = 0; i < length; i++) {
        unsigned char c = (unsigned char)id[i];
        if (!(isalnum(c) || c == '-' || c == '_')) {
            return 0;
        }
    }
    return 1;
}

static int parse_invalidation(const libaws_resp *resp,
                              libaws_cloudfront_invalidation *out)
{
    if (resp == NULL || out == NULL) {
        return EINVAL;
    }
    memset(out, 0, sizeof(*out));
    if (resp->body == NULL || resp->body_len == 0) {
        return EBADMSG;
    }
    xml_span document = {resp->body, resp->body + resp->body_len};
    int have_id = xml_text(&document, "Id", out->id, sizeof(out->id));
    int have_status =
        xml_text(&document, "Status", out->status, sizeof(out->status));
    (void)xml_text(&document, "CreateTime", out->create_time,
                   sizeof(out->create_time));
    (void)xml_text(&document, "CallerReference", out->caller_reference,
                   sizeof(out->caller_reference));
    if (!have_id || !have_status) {
        memset(out, 0, sizeof(*out));
        return EBADMSG;
    }
    out->completed = strcmp(out->status, "Completed") == 0;
    return 0;
}

static int cloudfront_call(libaws_cloudfront_client *client, const char *action,
                           const char *method, const char *path,
                           const char *body, size_t body_len,
                           libaws_resp *resp)
{
    memset(resp, 0, sizeof(*resp));
    libaws_req request = {0};
    request.service = "cloudfront";
    request.region = LIBAWS_CLOUDFRONT_GLOBAL_REGION;
    request.method = method;
    request.path = path;
    request.body = body;
    request.body_len = body_len;
    request.host = LIBAWS_CLOUDFRONT_GLOBAL_HOST;
    if (body != NULL) {
        request.content_type = "application/xml";
    }

    int rc = client->transport(client->aws, &request, resp,
                               client->transport_ud);
    if (rc != 0) {
        return rc;
    }
    if (resp->status < 200 || resp->status >= 300) {
        return report_api_error(action, resp);
    }
    return 0;
}

static int build_create_body(const char *caller_reference,
                             const char *const *paths, size_t path_count,
                             char **out_body, size_t *out_len)
{
    xml_builder builder = {0};
    int rc = builder_append_cstr(
        &builder,
        "<InvalidationBatch xmlns=\"http://cloudfront.amazonaws.com/doc/" 
        LIBAWS_CLOUDFRONT_API_VERSION "/\"><Paths><Quantity>");
    if (rc != 0) {
        free(builder.data);
        return rc;
    }
    char quantity[32];
    int written = snprintf(quantity, sizeof(quantity), "%zu", path_count);
    if (written < 0 || (size_t)written >= sizeof(quantity)) {
        free(builder.data);
        return EOVERFLOW;
    }
    rc = builder_append_cstr(&builder, quantity);
    if (rc == 0) {
        rc = builder_append_cstr(&builder, "</Quantity><Items>");
    }
    for (size_t i = 0; rc == 0 && i < path_count; i++) {
        rc = builder_append_cstr(&builder, "<Path>");
        if (rc == 0) {
            rc = builder_append_escaped(&builder, paths[i]);
        }
        if (rc == 0) {
            rc = builder_append_cstr(&builder, "</Path>");
        }
    }
    if (rc == 0) {
        rc = builder_append_cstr(&builder, "</Items></Paths><CallerReference>");
    }
    if (rc == 0) {
        rc = builder_append_escaped(&builder, caller_reference);
    }
    if (rc == 0) {
        rc = builder_append_cstr(&builder, "</CallerReference></InvalidationBatch>");
    }
    if (rc != 0) {
        free(builder.data);
        return rc;
    }
    *out_body = builder.data;
    *out_len = builder.length;
    return 0;
}

int libaws_cloudfront_create_invalidation(
    libaws_cloudfront_client *client,
    const char *distribution_id,
    const char *caller_reference,
    const char *const *paths,
    size_t path_count,
    libaws_cloudfront_invalidation *out)
{
    if (client == NULL || out == NULL || paths == NULL || path_count == 0 ||
        caller_reference == NULL || caller_reference[0] == '\0' ||
        strlen(caller_reference) >= LIBAWS_CLOUDFRONT_CALLER_REFERENCE_MAX ||
        !valid_id(distribution_id, LIBAWS_CLOUDFRONT_INVALIDATION_ID_MAX)) {
        return EINVAL;
    }
    for (size_t i = 0; i < path_count; i++) {
        if (paths[i] == NULL || paths[i][0] != '/') {
            return EINVAL;
        }
    }

    char *body = NULL;
    size_t body_len = 0;
    int rc = build_create_body(caller_reference, paths, path_count, &body,
                               &body_len);
    if (rc != 0) {
        return rc;
    }

    size_t path_cap = sizeof("/2020-05-31/distribution//invalidation") +
                      strlen(distribution_id) + 1;
    char *path = malloc(path_cap);
    if (path == NULL) {
        free(body);
        return ENOMEM;
    }
    snprintf(path, path_cap, "/%s/distribution/%s/invalidation",
             LIBAWS_CLOUDFRONT_API_VERSION, distribution_id);

    libaws_resp response = {0};
    rc = cloudfront_call(client, "CreateInvalidation", "POST", path, body,
                         body_len, &response);
    free(path);
    free(body);
    if (rc != 0) {
        libaws_resp_free(&response);
        return rc;
    }

    libaws_cloudfront_invalidation parsed;
    rc = parse_invalidation(&response, &parsed);
    libaws_resp_free(&response);
    if (rc != 0) {
        fprintf(stderr,
                "libaws: cloudfront CreateInvalidation returned an invalid "
                "response\n");
        return rc;
    }
    *out = parsed;
    return 0;
}

int libaws_cloudfront_get_invalidation(
    libaws_cloudfront_client *client,
    const char *distribution_id,
    const char *invalidation_id,
    libaws_cloudfront_invalidation *out)
{
    if (client == NULL || out == NULL ||
        !valid_id(distribution_id, LIBAWS_CLOUDFRONT_INVALIDATION_ID_MAX) ||
        !valid_id(invalidation_id, LIBAWS_CLOUDFRONT_INVALIDATION_ID_MAX)) {
        return EINVAL;
    }

    size_t path_cap = sizeof("/2020-05-31/distribution//invalidation/") +
                      strlen(distribution_id) + strlen(invalidation_id) + 1;
    char *path = malloc(path_cap);
    if (path == NULL) {
        return ENOMEM;
    }
    snprintf(path, path_cap, "/%s/distribution/%s/invalidation/%s",
             LIBAWS_CLOUDFRONT_API_VERSION, distribution_id, invalidation_id);

    libaws_resp response = {0};
    int rc = cloudfront_call(client, "GetInvalidation", "GET", path, NULL, 0,
                             &response);
    free(path);
    if (rc != 0) {
        libaws_resp_free(&response);
        return rc;
    }

    libaws_cloudfront_invalidation parsed;
    rc = parse_invalidation(&response, &parsed);
    libaws_resp_free(&response);
    if (rc != 0) {
        fprintf(stderr,
                "libaws: cloudfront GetInvalidation returned an invalid "
                "response\n");
        return rc;
    }
    *out = parsed;
    return 0;
}

typedef struct wait_state {
    libaws_cloudfront_client *client;
    const char *distribution_id;
    const char *invalidation_id;
    libaws_cloudfront_invalidation last;
    int have_last;
} wait_state;

static int wait_poll(libaws_ctx *ctx, void *ud, int *done)
{
    (void)ctx;
    wait_state *state = ud;
    libaws_cloudfront_invalidation current;
    int rc = libaws_cloudfront_get_invalidation(
        state->client, state->distribution_id, state->invalidation_id,
        &current);
    if (rc != 0) {
        return rc;
    }
    state->last = current;
    state->have_last = 1;
    *done = current.completed;
    return 0;
}

int libaws_cloudfront_wait_for_invalidation(
    libaws_cloudfront_client *client,
    const char *distribution_id,
    const char *invalidation_id,
    int attempts,
    int interval_sec,
    int *timed_out,
    libaws_cloudfront_invalidation *out)
{
    if (client == NULL || timed_out == NULL || out == NULL ||
        !valid_id(distribution_id, LIBAWS_CLOUDFRONT_INVALIDATION_ID_MAX) ||
        !valid_id(invalidation_id, LIBAWS_CLOUDFRONT_INVALIDATION_ID_MAX)) {
        return EINVAL;
    }
    if (attempts < 1) {
        return EINVAL;
    }

    wait_state state = {0};
    state.client = client;
    state.distribution_id = distribution_id;
    state.invalidation_id = invalidation_id;

    int rc = libaws_wait(client->aws, wait_poll, &state, attempts, interval_sec,
                         timed_out);
    if (rc != 0) {
        return rc;
    }
    if (state.have_last) {
        *out = state.last;
    }
    return 0;
}

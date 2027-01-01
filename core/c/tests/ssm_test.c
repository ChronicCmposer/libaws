/*
 * ssm_test.c — unit tests for core/ssm over a fake transport.
 *
 * Every public function is exercised against the fake: tests assert the exact
 * X-Amz-Target, content type, JSON body and HTTP shape of each request, and the
 * parsed result / mapped error of each response. No socket is ever opened.
 */

#include "libaws/ssm.h"
#include "libaws/internal/ssm_internal.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "yyjson.h"

static int failures;
static int checks;

#define CHECK(cond)                                                            \
    do {                                                                       \
        checks++;                                                              \
        if (!(cond)) {                                                         \
            failures++;                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
        }                                                                      \
    } while (0)

#define CHECK_STR(actual, expected)                                            \
    do {                                                                       \
        checks++;                                                              \
        const char *a_ = (actual);                                             \
        const char *e_ = (expected);                                           \
        if (a_ == NULL || strcmp(a_, e_) != 0) {                               \
            failures++;                                                        \
            fprintf(stderr, "FAIL %s:%d: '%s' != '%s'\n", __FILE__, __LINE__,  \
                    a_ != NULL ? a_ : "(null)", e_);                           \
        }                                                                      \
    } while (0)

#define CHECK_INT(actual, expected)                                            \
    do {                                                                       \
        checks++;                                                              \
        long a_ = (long)(actual);                                              \
        long e_ = (long)(expected);                                            \
        if (a_ != e_) {                                                        \
            failures++;                                                        \
            fprintf(stderr, "FAIL %s:%d: %ld != %ld\n", __FILE__, __LINE__, a_, \
                    e_);                                                       \
        }                                                                      \
    } while (0)

/* --- fake transport ----------------------------------------------------- */

#define SCRIPT_MAX 8

typedef struct scripted_reply {
    long status;
    const char *body;
} scripted_reply;

typedef struct fake_transport {
    int calls;
    int transport_rc;

    char method[16];
    char path[256];
    char service[32];
    char region[LIBAWS_SSM_REGION_MAX];
    char content_type[128];
    char target[128];
    size_t extra_header_count;
    char extra_headers[4][128];
    int has_query;
    int unsigned_payload;
    char *body;
    size_t body_len;

    scripted_reply script[SCRIPT_MAX];
    int script_count;
    int script_index;
} fake_transport;

static void fake_reset(fake_transport *f)
{
    free(f->body);
    memset(f, 0, sizeof(*f));
}

static void fake_queue(fake_transport *f, long status, const char *body)
{
    if (f->script_count >= SCRIPT_MAX) {
        return;
    }
    f->script[f->script_count].status = status;
    f->script[f->script_count].body = body;
    f->script_count++;
}

static void fake_reply(fake_transport *f, long status, const char *body)
{
    f->script_count = 0;
    fake_queue(f, status, body);
}

static int fake_send(libaws_ctx *aws, const libaws_ssm_call *call, libaws_resp *resp,
                     void *ud)
{
    (void)aws;
    fake_transport *f = ud;
    f->calls++;
    snprintf(f->method, sizeof(f->method), "%s", call->req.method);
    snprintf(f->path, sizeof(f->path), "%s", call->req.path);
    snprintf(f->service, sizeof(f->service), "%s", call->req.service);
    snprintf(f->region, sizeof(f->region), "%s", call->req.region);
    if (call->req.content_type != NULL) {
        snprintf(f->content_type, sizeof(f->content_type), "%s",
                 call->req.content_type);
    }
    if (call->target != NULL) {
        snprintf(f->target, sizeof(f->target), "%s", call->target);
    }
    f->extra_header_count = call->req.extra_header_count;
    for (size_t i = 0;
         i < call->req.extra_header_count && i < 4; i++) {
        const char *line = call->req.extra_headers != NULL
                               ? call->req.extra_headers[i]
                               : NULL;
        if (line != NULL) {
            snprintf(f->extra_headers[i], sizeof(f->extra_headers[i]), "%s",
                     line);
        }
    }
    f->has_query = call->req.query != NULL && call->req.query[0] != '\0';
    f->unsigned_payload = call->req.unsigned_payload;

    free(f->body);
    f->body = NULL;
    f->body_len = call->req.body_len;
    if (call->req.body != NULL && call->req.body_len > 0) {
        f->body = malloc(call->req.body_len + 1);
        if (f->body != NULL) {
            memcpy(f->body, call->req.body, call->req.body_len);
            f->body[call->req.body_len] = '\0';
        }
    }

    if (f->transport_rc != 0) {
        return f->transport_rc;
    }

    int idx = f->script_index;
    if (idx >= f->script_count) {
        idx = f->script_count > 0 ? f->script_count - 1 : 0;
    } else {
        f->script_index++;
    }
    long status = f->script_count > 0 ? f->script[idx].status : 200;
    const char *body = f->script_count > 0 ? f->script[idx].body : "{}";

    resp->status = status;
    if (body != NULL) {
        size_t len = strlen(body);
        resp->body = malloc(len + 1);
        if (resp->body != NULL) {
            memcpy(resp->body, body, len + 1);
            resp->body_len = len;
        }
    }
    return 0;
}

static libaws_ssm_client *make_client(fake_transport *f)
{
    libaws_ssm_client *client = NULL;
    int rc = libaws_ssm_client_init_with_transport(&client, NULL, "us-east-1",
                                            fake_send, f);
    CHECK_INT(rc, 0);
    return client;
}

/* --- JSON body helpers -------------------------------------------------- */

static yyjson_doc *parse_body(const fake_transport *f)
{
    if (f->body == NULL) {
        return NULL;
    }
    return yyjson_read(f->body, f->body_len, 0);
}

static const char *body_str(const fake_transport *f, const char *key)
{
    yyjson_doc *doc = parse_body(f);
    if (doc == NULL) {
        return NULL;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    yyjson_val *v = yyjson_obj_get(root, key);
    const char *s = (v != NULL && yyjson_is_str(v)) ? yyjson_get_str(v) : NULL;
    /* Caller must not retain this pointer across yyjson_doc_free; tests only
     * compare immediately, so return a static copy holder. */
    static char copy[LIBAWS_SSM_PARAM_NAME_MAX];
    copy[0] = '\0';
    if (s != NULL) {
        snprintf(copy, sizeof(copy), "%s", s);
    }
    yyjson_doc_free(doc);
    return copy;
}

/* --- assertions for the shared request shape --------------------------- */

static void check_request_shape(const fake_transport *f, const char *target)
{
    CHECK_INT(f->calls, 1);
    CHECK_STR(f->method, "POST");
    CHECK_STR(f->path, "/");
    CHECK_STR(f->service, "ssm");
    CHECK_STR(f->region, "us-east-1");
    CHECK_STR(f->content_type, "");
    CHECK_STR(f->target, target);
    CHECK_INT(f->has_query, 0);
    CHECK_INT(f->unsigned_payload, 0);

    /* Every SSM JSON call carries a signed X-Amz-Target + Content-Type. */
    CHECK_INT(f->extra_header_count, LIBAWS_SSM_EXTRA_HEADER_COUNT);
    char expected_target[LIBAWS_SSM_TARGET_HEADER_MAX];
    snprintf(expected_target, sizeof(expected_target), "X-Amz-Target: %s",
             target);
    CHECK_STR(f->extra_headers[0], expected_target);
    CHECK_STR(f->extra_headers[1],
              "Content-Type: " LIBAWS_SSM_API_CONTENT_TYPE);

    CHECK(f->body != NULL);
}

/* --- Parameter Store ---------------------------------------------------- */

static void test_get_parameter_request_and_parse(void)
{
    fake_transport f;
    memset(&f, 0, sizeof(f));
    fake_reply(&f, 200,
               "{\"Parameter\":{\"Name\":\"/demo/ddns/password\","
               "\"Type\":\"SecureString\",\"Value\":\"s3cret\",\"Version\":7,"
               "\"LastModifiedDate\":\"2026-01-02T03:04:05.678Z\","
               "\"ARN\":\"arn:aws:ssm:us-east-1:123:parameter/demo/ddns/password\","
               "\"DataType\":\"text\"}}");
    libaws_ssm_client *client = make_client(&f);
    libaws_ssm_parameter p;
    memset(&p, 0, sizeof(p));

    int rc = libaws_ssm_get_parameter(client, "/demo/ddns/password", 1, &p);
    CHECK_INT(rc, 0);
    check_request_shape(&f, "AmazonSSM.GetParameter");
    CHECK_STR(body_str(&f, "Name"), "/demo/ddns/password");

    /* WithDecryption must be a JSON true. */
    yyjson_doc *doc = parse_body(&f);
    CHECK(doc != NULL);
    if (doc != NULL) {
        yyjson_val *wd =
            yyjson_obj_get(yyjson_doc_get_root(doc), "WithDecryption");
        CHECK(yyjson_is_true(wd));
        yyjson_doc_free(doc);
    }

    CHECK_STR(p.name, "/demo/ddns/password");
    CHECK_STR(p.type, "SecureString");
    CHECK_STR(p.value, "s3cret");
    CHECK_INT(p.version, 7);
    CHECK_STR(p.last_modified, "2026-01-02T03:04:05.678Z");
    CHECK_STR(p.arn,
              "arn:aws:ssm:us-east-1:123:parameter/demo/ddns/password");
    CHECK_STR(p.data_type, "text");

    libaws_ssm_parameter_free(&p);
    libaws_ssm_client_free(client);
    fake_reset(&f);
}

static void test_get_parameter_without_decryption(void)
{
    fake_transport f;
    memset(&f, 0, sizeof(f));
    fake_reply(&f, 200,
               "{\"Parameter\":{\"Name\":\"/demo/ami\",\"Type\":\"String\","
               "\"Value\":\"ami-123\"}}");
    libaws_ssm_client *client = make_client(&f);
    libaws_ssm_parameter p;
    memset(&p, 0, sizeof(p));

    int rc = libaws_ssm_get_parameter(client, "/demo/ami", 0, &p);
    CHECK_INT(rc, 0);
    CHECK_STR(p.value, "ami-123");
    CHECK_INT(p.version, 0);
    CHECK_STR(p.type, "String");
    CHECK_STR(p.last_modified, "");

    yyjson_doc *doc = parse_body(&f);
    CHECK(doc != NULL);
    if (doc != NULL) {
        yyjson_val *wd =
            yyjson_obj_get(yyjson_doc_get_root(doc), "WithDecryption");
        CHECK(yyjson_is_false(wd));
        yyjson_doc_free(doc);
    }

    libaws_ssm_parameter_free(&p);
    libaws_ssm_client_free(client);
    fake_reset(&f);
}

static void test_get_parameter_not_found(void)
{
    fake_transport f;
    memset(&f, 0, sizeof(f));
    fake_reply(&f, 400,
               "{\"__type\":\"ParameterNotFound\",\"message\":\"not here\"}");
    libaws_ssm_client *client = make_client(&f);
    libaws_ssm_parameter p;
    memset(&p, 0, sizeof(p));

    int rc = libaws_ssm_get_parameter(client, "/demo/missing", 1, &p);
    CHECK_INT(rc, ENOENT);
    CHECK(p.name == NULL);
    CHECK(p.value == NULL);

    libaws_ssm_client_free(client);
    fake_reset(&f);
}

static void test_get_parameter_access_denied(void)
{
    fake_transport f;
    memset(&f, 0, sizeof(f));
    fake_reply(&f, 400, "{\"__type\":\"AccessDeniedException\"}");
    libaws_ssm_client *client = make_client(&f);
    libaws_ssm_parameter p;
    memset(&p, 0, sizeof(p));

    int rc = libaws_ssm_get_parameter(client, "/demo/secret", 1, &p);
    CHECK_INT(rc, EACCES);

    libaws_ssm_client_free(client);
    fake_reset(&f);
}

static void test_get_parameter_invalid_response(void)
{
    fake_transport f;
    memset(&f, 0, sizeof(f));
    fake_reply(&f, 200, "{}");
    libaws_ssm_client *client = make_client(&f);
    libaws_ssm_parameter p;
    memset(&p, 0, sizeof(p));

    int rc = libaws_ssm_get_parameter(client, "/demo/x", 1, &p);
    CHECK_INT(rc, EBADMSG);

    fake_reply(&f, 200, "not json");
    rc = libaws_ssm_get_parameter(client, "/demo/x", 1, &p);
    CHECK_INT(rc, EBADMSG);

    libaws_ssm_client_free(client);
    fake_reset(&f);
}

static void test_get_parameter_invalid_args(void)
{
    fake_transport f;
    memset(&f, 0, sizeof(f));
    libaws_ssm_client *client = make_client(&f);
    libaws_ssm_parameter p;
    memset(&p, 0, sizeof(p));

    CHECK_INT(libaws_ssm_get_parameter(NULL, "/x", 1, &p), EINVAL);
    CHECK_INT(libaws_ssm_get_parameter(client, NULL, 1, &p), EINVAL);
    CHECK_INT(libaws_ssm_get_parameter(client, "", 1, &p), EINVAL);
    CHECK_INT(libaws_ssm_get_parameter(client, "no-slash", 1, &p), EINVAL);
    CHECK_INT(libaws_ssm_get_parameter(client, "/x", 1, NULL), EINVAL);
    CHECK_INT(f.calls, 0);

    libaws_ssm_client_free(client);
    fake_reset(&f);
}

static void test_put_parameter_secure_string(void)
{
    fake_transport f;
    memset(&f, 0, sizeof(f));
    fake_reply(&f, 200, "{\"Version\":3,\"Tier\":\"Standard\"}");
    libaws_ssm_client *client = make_client(&f);
    libaws_ssm_put_parameter_result r;
    memset(&r, 0, sizeof(r));
    const char *secret = "line1\nline2\"quote";

    int rc = libaws_ssm_put_parameter(client, "/strimserver/tls/server-key",
                                      secret, "SecureString", 0, &r);
    CHECK_INT(rc, 0);
    check_request_shape(&f, "AmazonSSM.PutParameter");
    CHECK_STR(body_str(&f, "Name"), "/strimserver/tls/server-key");
    CHECK_STR(body_str(&f, "Value"), secret);
    CHECK_STR(body_str(&f, "Type"), "SecureString");

    yyjson_doc *doc = parse_body(&f);
    CHECK(doc != NULL);
    if (doc != NULL) {
        yyjson_val *overwrite =
            yyjson_obj_get(yyjson_doc_get_root(doc), "Overwrite");
        CHECK(yyjson_is_false(overwrite));
        yyjson_doc_free(doc);
    }
    CHECK_INT(r.version, 3);
    CHECK_STR(r.tier, "Standard");

    libaws_ssm_client_free(client);
    fake_reset(&f);
}

static void test_put_parameter_overwrite(void)
{
    fake_transport f;
    memset(&f, 0, sizeof(f));
    fake_reply(&f, 200, "{\"Version\":4,\"Tier\":\"Advanced\"}");
    libaws_ssm_client *client = make_client(&f);
    libaws_ssm_put_parameter_result r;
    memset(&r, 0, sizeof(r));

    int rc = libaws_ssm_put_parameter(client, "/strimserver/tls/ca-cert",
                                      "cert-body", "String", 1, &r);
    CHECK_INT(rc, 0);
    check_request_shape(&f, "AmazonSSM.PutParameter");
    CHECK_STR(body_str(&f, "Name"), "/strimserver/tls/ca-cert");
    CHECK_STR(body_str(&f, "Value"), "cert-body");
    CHECK_STR(body_str(&f, "Type"), "String");

    yyjson_doc *doc = parse_body(&f);
    CHECK(doc != NULL);
    if (doc != NULL) {
        yyjson_val *overwrite =
            yyjson_obj_get(yyjson_doc_get_root(doc), "Overwrite");
        CHECK(yyjson_is_true(overwrite));
        yyjson_doc_free(doc);
    }
    CHECK_INT(r.version, 4);
    CHECK_STR(r.tier, "Advanced");

    libaws_ssm_client_free(client);
    fake_reset(&f);
}

static void test_put_parameter_errors(void)
{
    fake_transport f;
    memset(&f, 0, sizeof(f));
    libaws_ssm_client *client = make_client(&f);
    libaws_ssm_put_parameter_result r;
    memset(&r, 0, sizeof(r));

    fake_reply(&f, 400,
               "{\"__type\":\"ParameterAlreadyExists\",\"message\":\"exists\"}");
    CHECK_INT(libaws_ssm_put_parameter(client, "/strimserver/tls/server-key",
                                       "secret", "SecureString", 0, &r),
              EEXIST);
    CHECK_INT(r.version, 0);
    CHECK_STR(r.tier, "");

    fake_reply(&f, 400, "{\"__type\":\"AccessDeniedException\"}");
    CHECK_INT(libaws_ssm_put_parameter(client, "/strimserver/tls/server-key",
                                       "secret", "SecureString", 0, &r),
              EACCES);

    fake_reply(&f, 200, "{}");
    CHECK_INT(libaws_ssm_put_parameter(client, "/strimserver/tls/server-key",
                                       "secret", "SecureString", 1, &r),
              EBADMSG);

    fake_reply(&f, 200, "{\"Version\":\"3\"}");
    CHECK_INT(libaws_ssm_put_parameter(client, "/strimserver/tls/server-key",
                                       "secret", "SecureString", 1, &r),
              EBADMSG);

    fake_reply(&f, 200, "not json");
    CHECK_INT(libaws_ssm_put_parameter(client, "/strimserver/tls/server-key",
                                       "secret", "SecureString", 1, &r),
              EBADMSG);

    fake_reply(&f, 200, "{\"Version\":1}");
    CHECK_INT(libaws_ssm_put_parameter(client, "/strimserver/tls/server-key",
                                       "secret", "SecureString", 1, &r),
              0);
    CHECK_INT(r.version, 1);
    CHECK_STR(r.tier, "");

    libaws_ssm_client_free(client);
    fake_reset(&f);
}

static void test_put_parameter_invalid_args(void)
{
    fake_transport f;
    memset(&f, 0, sizeof(f));
    libaws_ssm_client *client = make_client(&f);
    libaws_ssm_put_parameter_result r;
    memset(&r, 0, sizeof(r));
    char long_name[LIBAWS_SSM_PARAM_NAME_MAX + 1];
    memset(long_name, '/', sizeof(long_name) - 1);
    long_name[sizeof(long_name) - 1] = '\0';

    CHECK_INT(libaws_ssm_put_parameter(NULL, "/x", "v", "String", 0, &r),
              EINVAL);
    CHECK_INT(libaws_ssm_put_parameter(client, NULL, "v", "String", 0, &r),
              EINVAL);
    CHECK_INT(libaws_ssm_put_parameter(client, "", "v", "String", 0, &r),
              EINVAL);
    CHECK_INT(libaws_ssm_put_parameter(client, "no-slash", "v", "String", 0,
                                       &r),
              EINVAL);
    CHECK_INT(libaws_ssm_put_parameter(client, long_name, "v", "String", 0,
                                       &r),
              EINVAL);
    CHECK_INT(libaws_ssm_put_parameter(client, "/x", NULL, "String", 0, &r),
              EINVAL);
    CHECK_INT(libaws_ssm_put_parameter(client, "/x", "", "String", 0, &r),
              EINVAL);
    CHECK_INT(libaws_ssm_put_parameter(client, "/x", "v", NULL, 0, &r),
              EINVAL);
    CHECK_INT(libaws_ssm_put_parameter(client, "/x", "v", "Secret", 0, &r),
              EINVAL);
    CHECK_INT(libaws_ssm_put_parameter(client, "/x", "v", "String", 0, NULL),
              EINVAL);
    CHECK_INT(f.calls, 0);

    libaws_ssm_client_free(client);
    fake_reset(&f);
}

static void test_put_parameter_transport_error_propagates(void)
{
    fake_transport f;
    memset(&f, 0, sizeof(f));
    f.transport_rc = ECONNRESET;
    libaws_ssm_client *client = make_client(&f);
    libaws_ssm_put_parameter_result r;
    memset(&r, 0, sizeof(r));

    CHECK_INT(libaws_ssm_put_parameter(client, "/strimserver/tls/server-key",
                                       "secret", "SecureString", 0, &r),
              ECONNRESET);

    libaws_ssm_client_free(client);
    fake_reset(&f);
}

static void test_status_to_errno(void)
{
    CHECK_INT(libaws_ssm_status_to_errno(200, NULL), 0);
    CHECK_INT(libaws_ssm_status_to_errno(204, ""), 0);
    CHECK_INT(libaws_ssm_status_to_errno(400, "ParameterNotFound"), ENOENT);
    CHECK_INT(libaws_ssm_status_to_errno(400, "ParameterVersionNotFound"), ENOENT);
    CHECK_INT(libaws_ssm_status_to_errno(400, "InvocationDoesNotExist"), ENOENT);
    CHECK_INT(libaws_ssm_status_to_errno(400, "AccessDeniedException"), EACCES);
    CHECK_INT(libaws_ssm_status_to_errno(400, "ParameterAlreadyExists"), EEXIST);
    CHECK_INT(libaws_ssm_status_to_errno(500, "InternalServerError"), LIBAWS_SSM_ERR_AWS_API);
    CHECK_INT(libaws_ssm_status_to_errno(400, NULL), LIBAWS_SSM_ERR_AWS_API);
    CHECK_INT(libaws_ssm_status_to_errno(0, NULL), LIBAWS_SSM_ERR_AWS_API);
}

/* --- client / helpers --------------------------------------------------- */

static void test_client_init_and_free(void)
{
    fake_transport f;
    memset(&f, 0, sizeof(f));
    libaws_ssm_client *client = NULL;

    CHECK_INT(libaws_ssm_client_init_with_transport(&client, NULL, NULL, fake_send,
                                             &f),
              EINVAL);
    CHECK(client == NULL);
    CHECK_INT(libaws_ssm_client_init_with_transport(&client, NULL, "", fake_send, &f),
              EINVAL);
    CHECK_INT(libaws_ssm_client_init_with_transport(&client, NULL, "us-east-1", NULL,
                                             &f),
              EINVAL);
    CHECK_INT(libaws_ssm_client_init_with_transport(NULL, NULL, "us-east-1", fake_send,
                                             &f),
              EINVAL);

    CHECK_INT(libaws_ssm_client_init_with_transport(&client, NULL, "us-east-1",
                                             fake_send, &f),
              0);
    CHECK(client != NULL);
    libaws_ssm_client_free(client);
    libaws_ssm_client_free(NULL);

    /* Production constructor requires an initialized aws_ctx. */
    libaws_ssm_client *production = NULL;
    CHECK_INT(libaws_ssm_client_init(&production, NULL, "us-east-1"), EINVAL);
    CHECK(production == NULL);
}

static void test_build_target(void)
{
    char out[64];

    CHECK_INT(libaws_ssm_build_target("GetParameter", out, sizeof(out)), 0);
    CHECK_STR(out, "AmazonSSM.GetParameter");

    CHECK_INT(libaws_ssm_build_target(NULL, out, sizeof(out)), EINVAL);
    CHECK_INT(libaws_ssm_build_target("", out, sizeof(out)), EINVAL);
    CHECK_INT(libaws_ssm_build_target("X", out, 5), EFBIG);
    CHECK_INT(libaws_ssm_build_target("X", NULL, 10), EINVAL);
}

/* Production seam: the two signed extra header lines for an SSM operation. */
static void test_build_headers(void)
{
    char target_header[LIBAWS_SSM_TARGET_HEADER_MAX];
    const char *headers[LIBAWS_SSM_EXTRA_HEADER_COUNT] = {NULL, NULL};

    CHECK_INT(libaws_ssm_build_headers("GetParameter", target_header,
                                sizeof(target_header), headers),
              0);
    CHECK_STR(headers[0], "X-Amz-Target: AmazonSSM.GetParameter");
    CHECK_STR(headers[1], "Content-Type: application/x-amz-json-1.1");
    CHECK(headers[0] == target_header);

    CHECK_INT(libaws_ssm_build_headers("SendCommand", target_header,
                                sizeof(target_header), headers),
              0);
    CHECK_STR(headers[0], "X-Amz-Target: AmazonSSM.SendCommand");

    CHECK_INT(libaws_ssm_build_headers(NULL, target_header, sizeof(target_header),
                                headers),
              EINVAL);
    CHECK_INT(libaws_ssm_build_headers("", target_header, sizeof(target_header),
                                headers),
              EINVAL);
    CHECK_INT(libaws_ssm_build_headers("GetParameter", NULL,
                                sizeof(target_header), headers),
              EINVAL);
    CHECK_INT(libaws_ssm_build_headers("GetParameter", target_header,
                                sizeof(target_header), NULL),
              EINVAL);
    /* "X-Amz-Target: " is 14 bytes plus the 10-char prefix and Operation. */
    CHECK_INT(libaws_ssm_build_headers("GetParameter", target_header, 20, headers),
              EFBIG);
}

static void test_transport_error_propagates(void)
{
    fake_transport f;
    memset(&f, 0, sizeof(f));
    f.transport_rc = ECONNRESET;
    libaws_ssm_client *client = make_client(&f);
    libaws_ssm_parameter p;
    memset(&p, 0, sizeof(p));

    CHECK_INT(libaws_ssm_get_parameter(client, "/demo/x", 1, &p), ECONNRESET);

    libaws_ssm_client_free(client);
    fake_reset(&f);
}

static void test_free_null_safe(void)
{
    libaws_ssm_parameter p;
    memset(&p, 0, sizeof(p));
    libaws_ssm_parameter_free(&p);
    libaws_ssm_parameter_free(NULL);
}

int main(void)
{
    test_get_parameter_request_and_parse();
    test_get_parameter_without_decryption();
    test_get_parameter_not_found();
    test_get_parameter_access_denied();
    test_get_parameter_invalid_response();
    test_get_parameter_invalid_args();
    test_put_parameter_secure_string();
    test_put_parameter_overwrite();
    test_put_parameter_errors();
    test_put_parameter_invalid_args();
    test_put_parameter_transport_error_propagates();
    test_status_to_errno();
    test_client_init_and_free();
    test_build_target();
    test_build_headers();
    test_transport_error_propagates();
    test_free_null_safe();

    if (failures != 0) {
        fprintf(stderr, "%d/%d checks failed\n", failures, checks);
        return 1;
    }
    printf("all %d checks passed\n", checks);
    return 0;
}

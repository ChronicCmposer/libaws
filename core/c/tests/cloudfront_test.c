/*
 * cloudfront_test.c — unit tests for core/cloudfront over a fake transport.
 *
 * Every public function is exercised against the fake: tests assert the exact
 * method, path, host, SigV4 region/service, content type and XML body of the
 * outgoing request, and the parsed invalidation / mapped error of the
 * response. No socket is ever opened.
 */

#include "libaws/cloudfront.h"
#include "libaws/internal/cloudfront_internal.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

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

typedef struct fake_step {
    long status;
    const char *body;
} fake_step;

typedef struct fake_transport {
    fake_step steps[SCRIPT_MAX];
    size_t step_count;
    size_t step_index;
    int fail_with;
    size_t call_count;

    char service[32];
    char region[32];
    char host[128];
    char method[16];
    char path[256];
    char content_type[64];
    char query[64];
    char body[8192];
    size_t body_len;
    int unsigned_payload;
} fake_transport;

static void fake_reset(fake_transport *fake)
{
    memset(fake, 0, sizeof(*fake));
}

static void fake_queue(fake_transport *fake, long status, const char *body)
{
    if (fake->step_count >= SCRIPT_MAX) {
        return;
    }
    fake->steps[fake->step_count].status = status;
    fake->steps[fake->step_count].body = body;
    fake->step_count++;
}

static int fake_send(libaws_ctx *aws, const libaws_req *req, libaws_resp *resp,
                     void *ud)
{
    (void)aws;
    fake_transport *fake = ud;

    fake->call_count++;
    snprintf(fake->service, sizeof fake->service, "%s",
             req->service != NULL ? req->service : "");
    snprintf(fake->region, sizeof fake->region, "%s",
             req->region != NULL ? req->region : "");
    snprintf(fake->host, sizeof fake->host, "%s",
             req->host != NULL ? req->host : "");
    snprintf(fake->method, sizeof fake->method, "%s",
             req->method != NULL ? req->method : "");
    snprintf(fake->path, sizeof fake->path, "%s",
             req->path != NULL ? req->path : "");
    snprintf(fake->content_type, sizeof fake->content_type, "%s",
             req->content_type != NULL ? req->content_type : "");
    snprintf(fake->query, sizeof fake->query, "%s",
             req->query != NULL ? req->query : "");
    fake->unsigned_payload = req->unsigned_payload;
    fake->body_len = req->body_len;
    if (req->body != NULL) {
        size_t length = req->body_len;
        if (length >= sizeof fake->body) {
            length = sizeof fake->body - 1;
        }
        memcpy(fake->body, req->body, length);
        fake->body[length] = '\0';
    } else {
        fake->body[0] = '\0';
    }

    if (fake->fail_with != 0) {
        return fake->fail_with;
    }
    if (fake->step_count == 0) {
        return EIO;
    }
    size_t index = fake->step_index;
    if (index >= fake->step_count) {
        index = fake->step_count - 1;
    }
    fake->step_index++;

    const fake_step *step = &fake->steps[index];
    resp->status = step->status;
    if (step->body != NULL) {
        size_t length = strlen(step->body);
        resp->body = malloc(length + 1);
        if (resp->body == NULL) {
            return ENOMEM;
        }
        memcpy(resp->body, step->body, length + 1);
        resp->body_len = length;
    }
    return 0;
}

static libaws_cloudfront_client *client_for(fake_transport *fake)
{
    libaws_cloudfront_client *client = NULL;
    int rc = libaws_cloudfront_client_init_with_transport(
        &client, NULL, fake_send, fake);
    CHECK_INT(rc, 0);
    CHECK(client != NULL);
    return client;
}

static int body_has(const fake_transport *fake, const char *needle)
{
    return strstr(fake->body, needle) != NULL;
}

/* --- stderr capture ----------------------------------------------------- */

static int saved_stderr = -1;
static FILE *capture_file;

static void capture_begin(void)
{
    fflush(stderr);
    capture_file = tmpfile();
    saved_stderr = dup(fileno(stderr));
    if (capture_file != NULL && saved_stderr >= 0) {
        dup2(fileno(capture_file), fileno(stderr));
    }
}

static void capture_end(char *out, size_t size)
{
    fflush(stderr);
    if (saved_stderr >= 0) {
        dup2(saved_stderr, fileno(stderr));
        close(saved_stderr);
        saved_stderr = -1;
    }
    out[0] = '\0';
    if (capture_file != NULL) {
        rewind(capture_file);
        size_t read = fread(out, 1, size - 1, capture_file);
        out[read] = '\0';
        fclose(capture_file);
        capture_file = NULL;
    }
}

/* --- fixtures ----------------------------------------------------------- */

static const char CREATE_XML[] =
    "<Invalidation xmlns=\"http://cloudfront.amazonaws.com/doc/2020-05-31/\">"
    "<Id>I2J0I21PCUYOIK</Id>"
    "<Status>InProgress</Status>"
    "<CreateTime>2026-12-18T00:00:00.000Z</CreateTime>"
    "<InvalidationBatch>"
    "<Paths><Quantity>2</Quantity>"
    "<Items><Path>/index.html</Path><Path>/old/*</Path></Items></Paths>"
    "<CallerReference>deploy-123</CallerReference>"
    "</InvalidationBatch>"
    "</Invalidation>";

static const char COMPLETED_XML[] =
    "<Invalidation xmlns=\"http://cloudfront.amazonaws.com/doc/2020-05-31/\">"
    "<Id>I2J0I21PCUYOIK</Id>"
    "<Status>Completed</Status>"
    "<CreateTime>2026-12-18T00:00:00.000Z</CreateTime>"
    "<InvalidationBatch>"
    "<Paths><Quantity>1</Quantity>"
    "<Items><Path>/old/*</Path></Items></Paths>"
    "<CallerReference>deploy-123</CallerReference>"
    "</InvalidationBatch>"
    "</Invalidation>";

static const char NO_SUCH_DIST_XML[] =
    "<ErrorResponse xmlns=\"http://cloudfront.amazonaws.com/doc/2020-05-31/\">"
    "<Error><Type>Sender</Type><Code>NoSuchDistribution</Code>"
    "<Message>The specified distribution does not exist.</Message></Error>"
    "<RequestId>req-1</RequestId></ErrorResponse>";

static const char NO_SUCH_INVALIDATION_XML[] =
    "<ErrorResponse><Error><Type>Sender</Type>"
    "<Code>NoSuchInvalidation</Code>"
    "<Message>The specified invalidation does not exist.</Message></Error>"
    "</ErrorResponse>";

static const char ACCESS_DENIED_XML[] =
    "<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code>"
    "<Message>Access denied.</Message></Error></ErrorResponse>";

static const char INTERNAL_ERROR_XML[] =
    "<ErrorResponse><Error><Type>Server</Type><Code>InternalServerError</Code>"
    "<Message>Internal error.</Message></Error></ErrorResponse>";

/* --- tests -------------------------------------------------------------- */

static void test_client_lifecycle(void)
{
    fake_transport fake;
    fake_reset(&fake);

    libaws_cloudfront_client *client = NULL;
    CHECK_INT(libaws_cloudfront_client_init(&client, NULL), EINVAL);
    CHECK_INT(libaws_cloudfront_client_init(NULL, NULL), EINVAL);
    CHECK_INT(libaws_cloudfront_client_init_with_transport(&client, NULL, NULL,
                                                           NULL),
              EINVAL);
    CHECK(client == NULL);

    client = client_for(&fake);
    libaws_cloudfront_client_free(client);
    libaws_cloudfront_client_free(NULL);
    CHECK(1);
}

static void test_create_invalidation_success(void)
{
    fake_transport fake;
    fake_reset(&fake);
    fake_queue(&fake, 201, CREATE_XML);
    libaws_cloudfront_client *client = client_for(&fake);

    const char *paths[] = {"/index.html", "/old/*"};
    libaws_cloudfront_invalidation out;
    int rc = libaws_cloudfront_create_invalidation(
        client, "E2QWRUHAPOMQZL", "deploy-123", paths, 2, &out);

    CHECK_INT(rc, 0);
    CHECK_INT(fake.call_count, 1);
    CHECK_STR(fake.service, "cloudfront");
    CHECK_STR(fake.region, "us-east-1");
    CHECK_STR(fake.host, "cloudfront.amazonaws.com");
    CHECK_STR(fake.method, "POST");
    CHECK_STR(fake.path,
              "/2020-05-31/distribution/E2QWRUHAPOMQZL/invalidation");
    CHECK_STR(fake.content_type, "application/xml");
    CHECK_STR(fake.query, "");
    CHECK_INT(fake.unsigned_payload, 0);
    CHECK(body_has(&fake, "<InvalidationBatch"));
    CHECK(body_has(&fake, "http://cloudfront.amazonaws.com/doc/2020-05-31/"));
    CHECK(body_has(&fake, "<Paths><Quantity>2</Quantity><Items>"));
    CHECK(body_has(&fake, "<Path>/index.html</Path>"));
    CHECK(body_has(&fake, "<Path>/old/*</Path>"));
    CHECK(body_has(&fake, "<CallerReference>deploy-123</CallerReference>"));

    CHECK_STR(out.id, "I2J0I21PCUYOIK");
    CHECK_STR(out.status, "InProgress");
    CHECK_STR(out.create_time, "2026-12-18T00:00:00.000Z");
    CHECK_STR(out.caller_reference, "deploy-123");
    CHECK_INT(out.completed, 0);

    libaws_cloudfront_client_free(client);
}

static void test_create_escapes_xml(void)
{
    fake_transport fake;
    fake_reset(&fake);
    fake_queue(&fake, 201, CREATE_XML);
    libaws_cloudfront_client *client = client_for(&fake);

    const char *paths[] = {"/a&b<c>\"d'"};
    libaws_cloudfront_invalidation out;
    int rc = libaws_cloudfront_create_invalidation(
        client, "EDIST", "ref&1", paths, 1, &out);

    CHECK_INT(rc, 0);
    CHECK(body_has(&fake, "<Path>/a&amp;b&lt;c&gt;&quot;d&apos;</Path>"));
    CHECK(body_has(&fake, "<CallerReference>ref&amp;1</CallerReference>"));

    libaws_cloudfront_client_free(client);
}

static void test_create_error_mapping(void)
{
    fake_transport fake;
    fake_reset(&fake);
    fake_queue(&fake, 404, NO_SUCH_DIST_XML);
    fake_queue(&fake, 403, ACCESS_DENIED_XML);
    fake_queue(&fake, 500, INTERNAL_ERROR_XML);
    libaws_cloudfront_client *client = client_for(&fake);
    const char *paths[] = {"/index.html"};

    libaws_cloudfront_invalidation out;
    memset(&out, 0x5a, sizeof(out));
    libaws_cloudfront_invalidation sentinel = out;
    char logged[4096];

    capture_begin();
    int rc = libaws_cloudfront_create_invalidation(
        client, "EDIST", "ref-1", paths, 1, &out);
    capture_end(logged, sizeof(logged));
    CHECK_INT(rc, ENOENT);
    CHECK(memcmp(&out, &sentinel, sizeof(out)) == 0);
    CHECK(strstr(logged, "NoSuchDistribution") != NULL);
    CHECK(strstr(logged,
                 "The specified distribution does not exist.") != NULL);

    capture_begin();
    rc = libaws_cloudfront_create_invalidation(client, "EDIST", "ref-2", paths,
                                               1, &out);
    capture_end(logged, sizeof(logged));
    CHECK_INT(rc, EACCES);
    CHECK(strstr(logged, "AccessDenied") != NULL);

    capture_begin();
    rc = libaws_cloudfront_create_invalidation(client, "EDIST", "ref-3", paths,
                                               1, &out);
    capture_end(logged, sizeof(logged));
    CHECK_INT(rc, LIBAWS_CLOUDFRONT_ERR_AWS_API);
    CHECK(strstr(logged, "InternalServerError") != NULL);

    libaws_cloudfront_client_free(client);
}

static void test_get_invalidation_success(void)
{
    fake_transport fake;
    fake_reset(&fake);
    fake_queue(&fake, 200, COMPLETED_XML);
    libaws_cloudfront_client *client = client_for(&fake);

    libaws_cloudfront_invalidation out;
    int rc = libaws_cloudfront_get_invalidation(
        client, "E2QWRUHAPOMQZL", "I2J0I21PCUYOIK", &out);

    CHECK_INT(rc, 0);
    CHECK_INT(fake.call_count, 1);
    CHECK_STR(fake.service, "cloudfront");
    CHECK_STR(fake.region, "us-east-1");
    CHECK_STR(fake.host, "cloudfront.amazonaws.com");
    CHECK_STR(fake.method, "GET");
    CHECK_STR(fake.path,
              "/2020-05-31/distribution/E2QWRUHAPOMQZL/invalidation/"
              "I2J0I21PCUYOIK");
    CHECK_STR(fake.content_type, "");
    CHECK_STR(fake.query, "");
    CHECK_INT(fake.body_len, 0);
    CHECK_STR(out.id, "I2J0I21PCUYOIK");
    CHECK_STR(out.status, "Completed");
    CHECK_STR(out.create_time, "2026-12-18T00:00:00.000Z");
    CHECK_STR(out.caller_reference, "deploy-123");
    CHECK_INT(out.completed, 1);

    libaws_cloudfront_client_free(client);
}

static void test_get_errors_and_malformed(void)
{
    fake_transport fake;
    fake_reset(&fake);
    fake_queue(&fake, 404, NO_SUCH_INVALIDATION_XML);
    fake_queue(&fake, 200, "<Invalidation><Id>I1</Id></Invalidation>");
    fake_queue(&fake, 200, "<Invalidation><Status>Completed</Status></Invalidation>");
    fake_queue(&fake, 200, "");
    libaws_cloudfront_client *client = client_for(&fake);

    libaws_cloudfront_invalidation out;
    memset(&out, 0x5a, sizeof(out));
    libaws_cloudfront_invalidation sentinel = out;
    char logged[4096];

    capture_begin();
    int rc = libaws_cloudfront_get_invalidation(client, "EDIST", "IINV", &out);
    capture_end(logged, sizeof(logged));
    CHECK_INT(rc, ENOENT);
    CHECK(memcmp(&out, &sentinel, sizeof(out)) == 0);
    CHECK(strstr(logged, "NoSuchInvalidation") != NULL);

    capture_begin();
    rc = libaws_cloudfront_get_invalidation(client, "EDIST", "IINV", &out);
    capture_end(logged, sizeof(logged));
    CHECK_INT(rc, EBADMSG);
    CHECK(memcmp(&out, &sentinel, sizeof(out)) == 0);

    capture_begin();
    rc = libaws_cloudfront_get_invalidation(client, "EDIST", "IINV", &out);
    capture_end(logged, sizeof(logged));
    CHECK_INT(rc, EBADMSG);
    CHECK(memcmp(&out, &sentinel, sizeof(out)) == 0);

    capture_begin();
    rc = libaws_cloudfront_get_invalidation(client, "EDIST", "IINV", &out);
    capture_end(logged, sizeof(logged));
    CHECK_INT(rc, EBADMSG);

    libaws_cloudfront_client_free(client);
}

static void test_transport_failure_propagates(void)
{
    fake_transport fake;
    fake_reset(&fake);
    fake.fail_with = ETIMEDOUT;
    libaws_cloudfront_client *client = client_for(&fake);
    const char *paths[] = {"/index.html"};

    libaws_cloudfront_invalidation out;
    memset(&out, 0x5a, sizeof(out));
    libaws_cloudfront_invalidation sentinel = out;
    int rc = libaws_cloudfront_create_invalidation(
        client, "EDIST", "ref-1", paths, 1, &out);
    CHECK_INT(rc, ETIMEDOUT);
    CHECK(memcmp(&out, &sentinel, sizeof(out)) == 0);

    rc = libaws_cloudfront_get_invalidation(client, "EDIST", "IINV", &out);
    CHECK_INT(rc, ETIMEDOUT);
    CHECK(memcmp(&out, &sentinel, sizeof(out)) == 0);

    libaws_cloudfront_client_free(client);
}

static int abort_always(void *ud)
{
    (void)ud;
    return 1;
}

static void test_wait_for_invalidation(void)
{
    fake_transport fake;
    fake_reset(&fake);
    fake_queue(&fake, 200, CREATE_XML);
    fake_queue(&fake, 200, COMPLETED_XML);
    libaws_cloudfront_client *client = client_for(&fake);

    int timed_out = 99;
    libaws_cloudfront_invalidation out;
    int rc = libaws_cloudfront_wait_for_invalidation(
        client, "EDIST", "IINV", 3, 0, &timed_out, &out);
    CHECK_INT(rc, 0);
    CHECK_INT(timed_out, 0);
    CHECK_INT(fake.call_count, 2);
    CHECK_STR(out.id, "I2J0I21PCUYOIK");
    CHECK_STR(out.status, "Completed");
    CHECK_INT(out.completed, 1);
    libaws_cloudfront_client_free(client);

    /* Timeout: status never completes. */
    fake_reset(&fake);
    fake_queue(&fake, 200, CREATE_XML);
    client = client_for(&fake);
    timed_out = 0;
    memset(&out, 0, sizeof(out));
    rc = libaws_cloudfront_wait_for_invalidation(
        client, "EDIST", "IINV", 2, 0, &timed_out, &out);
    CHECK_INT(rc, 0);
    CHECK_INT(timed_out, 1);
    CHECK_INT(fake.call_count, 2);
    CHECK_STR(out.status, "InProgress");
    CHECK_INT(out.completed, 0);
    libaws_cloudfront_client_free(client);

    /* Wait error propagates and leaves out untouched. */
    fake_reset(&fake);
    fake_queue(&fake, 404, NO_SUCH_INVALIDATION_XML);
    client = client_for(&fake);
    timed_out = 0;
    memset(&out, 0x5a, sizeof(out));
    libaws_cloudfront_invalidation sentinel = out;
    char logged[4096];
    capture_begin();
    rc = libaws_cloudfront_wait_for_invalidation(
        client, "EDIST", "IINV", 2, 0, &timed_out, &out);
    capture_end(logged, sizeof(logged));
    CHECK_INT(rc, ENOENT);
    CHECK(memcmp(&out, &sentinel, sizeof(out)) == 0);
    CHECK_INT(fake.call_count, 1);
    libaws_cloudfront_client_free(client);

    /* Abort hook cancels before the first poll. */
    libaws_ctx *ctx = NULL;
    CHECK_INT(libaws_ctx_create(&ctx, NULL), 0);
    fake_reset(&fake);
    fake_queue(&fake, 200, CREATE_XML);
    libaws_cloudfront_client *abort_client = NULL;
    CHECK_INT(libaws_cloudfront_client_init_with_transport(
                  &abort_client, ctx, fake_send, &fake),
              0);
    libaws_set_abort_hook(ctx, abort_always, NULL);
    timed_out = 0;
    rc = libaws_cloudfront_wait_for_invalidation(
        abort_client, "EDIST", "IINV", 3, 0, &timed_out, &out);
    CHECK_INT(rc, EINTR);
    CHECK_INT(fake.call_count, 0);
    libaws_cloudfront_client_free(abort_client);
    libaws_ctx_destroy(ctx);
}

static void test_invalid_arguments(void)
{
    fake_transport fake;
    fake_reset(&fake);
    fake_queue(&fake, 200, CREATE_XML);
    libaws_cloudfront_client *client = client_for(&fake);
    const char *paths[] = {"/index.html"};

    libaws_cloudfront_invalidation out;
    int timed_out = 0;

    CHECK_INT(libaws_cloudfront_create_invalidation(
                  NULL, "EDIST", "ref", paths, 1, &out),
              EINVAL);
    CHECK_INT(libaws_cloudfront_create_invalidation(
                  client, NULL, "ref", paths, 1, &out),
              EINVAL);
    CHECK_INT(libaws_cloudfront_create_invalidation(
                  client, "E/1", "ref", paths, 1, &out),
              EINVAL);
    CHECK_INT(libaws_cloudfront_create_invalidation(
                  client, "EDIST", "", paths, 1, &out),
              EINVAL);
    CHECK_INT(libaws_cloudfront_create_invalidation(
                  client, "EDIST", "ref", NULL, 1, &out),
              EINVAL);
    CHECK_INT(libaws_cloudfront_create_invalidation(
                  client, "EDIST", "ref", paths, 0, &out),
              EINVAL);
    CHECK_INT(libaws_cloudfront_create_invalidation(
                  client, "EDIST", "ref", paths, 1, NULL),
              EINVAL);
    const char *bad_path[] = {"no-leading-slash"};
    CHECK_INT(libaws_cloudfront_create_invalidation(
                  client, "EDIST", "ref", bad_path, 1, &out),
              EINVAL);
    const char *null_path[] = {NULL};
    CHECK_INT(libaws_cloudfront_create_invalidation(
                  client, "EDIST", "ref", null_path, 1, &out),
              EINVAL);
    char long_ref[200];
    memset(long_ref, 'x', sizeof(long_ref) - 1);
    long_ref[sizeof(long_ref) - 1] = '\0';
    CHECK_INT(libaws_cloudfront_create_invalidation(
                  client, "EDIST", long_ref, paths, 1, &out),
              EINVAL);

    CHECK_INT(libaws_cloudfront_get_invalidation(
                  NULL, "EDIST", "IINV", &out),
              EINVAL);
    CHECK_INT(libaws_cloudfront_get_invalidation(
                  client, "E/1", "IINV", &out),
              EINVAL);
    CHECK_INT(libaws_cloudfront_get_invalidation(
                  client, "EDIST", "", &out),
              EINVAL);
    CHECK_INT(libaws_cloudfront_get_invalidation(
                  client, "EDIST", "I/1", &out),
              EINVAL);
    CHECK_INT(libaws_cloudfront_get_invalidation(
                  client, "EDIST", "IINV", NULL),
              EINVAL);

    CHECK_INT(libaws_cloudfront_wait_for_invalidation(
                  NULL, "EDIST", "IINV", 1, 0, &timed_out, &out),
              EINVAL);
    CHECK_INT(libaws_cloudfront_wait_for_invalidation(
                  client, "EDIST", "IINV", 1, 0, NULL, &out),
              EINVAL);
    CHECK_INT(libaws_cloudfront_wait_for_invalidation(
                  client, "EDIST", "IINV", 1, 0, &timed_out, NULL),
              EINVAL);
    CHECK_INT(libaws_cloudfront_wait_for_invalidation(
                  client, "EDIST", "IINV", 0, 0, &timed_out, &out),
              EINVAL);
    CHECK_INT(fake.call_count, 0);

    libaws_cloudfront_client_free(client);
}

static void test_status_to_errno(void)
{
    CHECK_INT(libaws_cloudfront_status_to_errno(200, NULL), 0);
    CHECK_INT(libaws_cloudfront_status_to_errno(201, "Anything"), 0);
    CHECK_INT(libaws_cloudfront_status_to_errno(404, "NoSuchDistribution"),
              ENOENT);
    CHECK_INT(libaws_cloudfront_status_to_errno(404, "NoSuchInvalidation"),
              ENOENT);
    CHECK_INT(libaws_cloudfront_status_to_errno(403, "AccessDenied"), EACCES);
    CHECK_INT(libaws_cloudfront_status_to_errno(403, "SignatureDoesNotMatch"),
              EACCES);
    CHECK_INT(libaws_cloudfront_status_to_errno(400, "InvalidArgument"),
              LIBAWS_CLOUDFRONT_ERR_AWS_API);
    CHECK_INT(libaws_cloudfront_status_to_errno(0, NULL),
              LIBAWS_CLOUDFRONT_ERR_AWS_API);
}

int main(void)
{
    test_client_lifecycle();
    test_create_invalidation_success();
    test_create_escapes_xml();
    test_create_error_mapping();
    test_get_invalidation_success();
    test_get_errors_and_malformed();
    test_transport_failure_propagates();
    test_wait_for_invalidation();
    test_invalid_arguments();
    test_status_to_errno();

    if (failures != 0) {
        fprintf(stderr, "%d/%d checks failed\n", failures, checks);
        return 1;
    }
    printf("cloudfront_test: %d checks passed\n", checks);
    return 0;
}

/*
 * aws_test.c — unit tests for the non-network libaws core surface:
 * context/provider lifecycle, credential caching, URL construction, retry
 * policy, waiters, response helpers, structured errors and clock-skew.
 */

#include "libaws/aws.h"
#include "libaws/credentials.h"
#include "libaws/internal/aws_internal.h"
#include "yyjson.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

static int failures;

#define CHECK(cond, label)                                                     \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, label);   \
            failures++;                                                        \
        }                                                                      \
    } while (0)

static void write_profile_file(const char *path, int oversized)
{
    FILE *f = fopen(path, "w");
    if (f == NULL) {
        perror("fopen credentials");
        exit(2);
    }
    fputs("[default]\n"
          "aws_access_key_id = AKIADEFAULT\n"
          "aws_secret_access_key = secret-default\n"
          "\n"
          "[proj]\n"
          "aws_access_key_id = AKIAPROJ\n"
          "aws_secret_access_key = secret-proj\n"
          "aws_session_token = token-proj\n",
          f);
    if (oversized) {
        char filler[4096];
        memset(filler, 'x', sizeof(filler) - 1);
        filler[sizeof(filler) - 1] = '\n';
        for (int i = 0; i < 80; i++) {
            fwrite(filler, 1, sizeof(filler) - 1, f);
        }
    }
    fclose(f);
}

static char *make_temp_path(char *template_path, int oversized)
{
    char *dir = strdup(template_path);
    if (dir == NULL || mkdtemp(dir) == NULL) {
        perror("mkdtemp");
        exit(2);
    }
    char *path = malloc(512);
    if (path == NULL) {
        exit(2);
    }
    snprintf(path, 512, "%s/credentials", dir);
    write_profile_file(path, oversized);
    free(dir);
    return path;
}

/* --- provider helpers --------------------------------------------------- */

typedef struct counting_provider {
    int calls;
    int fail;
    int64_t expiration;
    int destroyed;
    char access[64];
} counting_provider;

static int counting_get(libaws_ctx *ctx, void *opaque, libaws_credential *out,
                        char *err, size_t err_cap)
{
    (void)ctx;
    counting_provider *state = opaque;
    state->calls++;
    if (state->fail) {
        libaws_credential_set_error(err, err_cap, "provider denied");
        return EIO;
    }
    return libaws_credential_set(out, state->access, "secret-value",
                                 "session-value", state->expiration);
}

static void counting_destroy(void *opaque)
{
    counting_provider *state = opaque;
    state->destroyed = 1;
}

static libaws_credential_provider make_counting_provider(counting_provider *state)
{
    libaws_credential_provider provider = {
        .state = state,
        .get_credentials = counting_get,
        .destroy = counting_destroy,
    };
    return provider;
}

static void test_ctx_create_and_validation(void)
{
    libaws_ctx *ctx = NULL;
    CHECK(libaws_ctx_create(&ctx, NULL) == 0, "ctx_create defaults succeeds");
    CHECK(ctx != NULL, "ctx_create returns context");
    libaws_ctx_destroy(ctx);
    libaws_ctx_destroy(NULL);
    CHECK(libaws_ctx_create(NULL, NULL) == EINVAL, "NULL out rejected");
}

static void test_provider_caching_and_refresh(void)
{
    counting_provider state = {0};
    snprintf(state.access, sizeof(state.access), "%s", "AKIACACHED");
    state.expiration = (int64_t)time(NULL) + 3600;
    libaws_ctx_config config = {0};
    config.provider = make_counting_provider(&state);

    libaws_ctx *ctx = NULL;
    CHECK(libaws_ctx_create(&ctx, &config) == 0, "ctx with provider created");
    CHECK(libaws_ctx_ensure_credentials(ctx) == 0, "first credential fetch");
    CHECK(libaws_ctx_ensure_credentials(ctx) == 0, "second cached fetch");
    CHECK(state.calls == 1, "provider cached until expiry");
    CHECK(strcmp(ctx->cached_credential.access_key, "AKIACACHED") == 0,
          "cached access key");
    CHECK(strcmp(ctx->cached_credential.secret_key, "secret-value") == 0,
          "cached secret key");
    CHECK(strcmp(ctx->cached_credential.session_token, "session-value") == 0,
          "cached session token");
    libaws_ctx_destroy(ctx);
    CHECK(state.destroyed == 1, "provider destroy hook called");

    counting_provider refresh = {0};
    snprintf(refresh.access, sizeof(refresh.access), "%s", "AKIAREFRESH");
    int64_t soon = (int64_t)time(NULL) + 1;
    refresh.expiration = soon;
    config.provider = make_counting_provider(&refresh);
    ctx = NULL;
    CHECK(libaws_ctx_create(&ctx, &config) == 0, "refresh ctx created");
    CHECK(libaws_ctx_ensure_credentials(ctx) == 0, "refresh fetch 1");
    CHECK(libaws_ctx_ensure_credentials(ctx) == 0, "refresh fetch 2");
    CHECK(refresh.calls == 2, "near-expiry credential refreshes");
    libaws_ctx_destroy(ctx);

    counting_provider failure = {0};
    failure.fail = 1;
    config.provider = make_counting_provider(&failure);
    ctx = NULL;
    CHECK(libaws_ctx_create(&ctx, &config) == 0, "failure ctx created");
    CHECK(libaws_ctx_ensure_credentials(ctx) == EIO,
          "provider failure propagates");
    CHECK(ctx->have_cached_credential == 0, "failed fetch not cached");
    libaws_ctx_destroy(ctx);

    libaws_ctx *no_provider = NULL;
    CHECK(libaws_ctx_create(&no_provider, NULL) == 0, "no-provider ctx");
    CHECK(libaws_ctx_ensure_credentials(no_provider) == EACCES,
          "missing provider rejected");
    libaws_ctx_destroy(no_provider);
}

static void test_static_provider(void)
{
    libaws_credential_provider provider = {0};
    CHECK(libaws_credential_provider_static(&provider, "AKIASTATIC", "secret",
                                            "token", 0) == 0,
          "static provider created");
    libaws_ctx_config config = {0};
    config.provider = provider;
    libaws_ctx *ctx = NULL;
    CHECK(libaws_ctx_create(&ctx, &config) == 0, "static ctx created");
    CHECK(libaws_ctx_ensure_credentials(ctx) == 0, "static creds fetched");
    CHECK(strcmp(ctx->cached_credential.access_key, "AKIASTATIC") == 0,
          "static access key");
    CHECK(strcmp(ctx->cached_credential.session_token, "token") == 0,
          "static token");
    libaws_ctx_destroy(ctx);
    CHECK(libaws_credential_provider_static(NULL, "a", "b", NULL, 0) == EINVAL,
          "static provider NULL out rejected");
}

static void test_profile_provider(void)
{
    char *path = make_temp_path("/tmp/libaws-aws-test-XXXXXX", 0);
    libaws_credential_provider provider = {0};
    CHECK(libaws_credential_provider_profile(&provider, path, "proj") == 0,
          "profile provider created");
    libaws_ctx_config config = {0};
    config.provider = provider;
    libaws_ctx *ctx = NULL;
    CHECK(libaws_ctx_create(&ctx, &config) == 0, "profile ctx created");
    CHECK(libaws_ctx_ensure_credentials(ctx) == 0, "profile creds fetched");
    CHECK(ctx->cached_credential.access_key != NULL &&
              strcmp(ctx->cached_credential.access_key, "AKIAPROJ") == 0,
          "profile access key");
    CHECK(ctx->cached_credential.secret_key != NULL &&
              strcmp(ctx->cached_credential.secret_key, "secret-proj") == 0,
          "profile secret");
    CHECK(ctx->cached_credential.session_token != NULL &&
              strcmp(ctx->cached_credential.session_token, "token-proj") == 0,
          "profile token");
    libaws_ctx_destroy(ctx);

    provider = (libaws_credential_provider){0};
    CHECK(libaws_credential_provider_profile(&provider, path,
                                             "absent-profile") == 0,
          "missing profile provider created");
    config.provider = provider;
    ctx = NULL;
    CHECK(libaws_ctx_create(&ctx, &config) == 0, "missing profile ctx");
    CHECK(libaws_ctx_ensure_credentials(ctx) == ENOENT,
          "missing profile fails ENOENT");
    libaws_ctx_destroy(ctx);
    free(path);

    char *big_path = make_temp_path("/tmp/libaws-aws-big-XXXXXX", 1);
    provider = (libaws_credential_provider){0};
    CHECK(libaws_credential_provider_profile(&provider, big_path, "proj") == 0,
          "oversized profile provider created");
    config.provider = provider;
    ctx = NULL;
    CHECK(libaws_ctx_create(&ctx, &config) == 0, "oversized profile ctx");
    CHECK(libaws_ctx_ensure_credentials(ctx) == EFBIG,
          "oversized credentials rejected");
    libaws_ctx_destroy(ctx);
    free(big_path);

    libaws_credential_provider bad = {0};
    CHECK(libaws_credential_provider_profile(&bad, NULL, "proj") == EINVAL,
          "profile provider NULL path rejected");
    CHECK(libaws_credential_provider_profile(&bad, "somepath", "") == EINVAL,
          "profile provider empty profile rejected");
}

static void test_environment_is_untouched_and_not_read(void)
{
    setenv("AWS_PROFILE", "ambient", 1);
    setenv("AWS_ACCESS_KEY_ID", "AKIAAMBIENT", 1);
    setenv("STACKCTL_ENDPOINT_URL", "http://127.0.0.1:9", 1);

    libaws_ctx *ctx = NULL;
    CHECK(libaws_ctx_create(&ctx, NULL) == 0, "ctx created with ambient env");
    CHECK(getenv("AWS_PROFILE") != NULL && getenv("AWS_ACCESS_KEY_ID") != NULL,
          "libaws does not strip AWS_* environment variables");
    CHECK(getenv("STACKCTL_ENDPOINT_URL") != NULL,
          "libaws does not modify endpoint env var");

    libaws_req req = {
        .service = "ec2",
        .region = "us-east-1",
        .method = "GET",
        .path = "/",
    };
    char *url = NULL;
    char *host = NULL;
    CHECK(libaws_build_url(ctx, &req, &url, &host) == 0,
          "URL built ignoring env endpoint");
    CHECK(url != NULL &&
              strcmp(url, "https://ec2.us-east-1.amazonaws.com/") == 0,
          "STACKCTL_ENDPOINT_URL is not consulted");
    free(url);
    free(host);
    libaws_ctx_destroy(ctx);

    unsetenv("AWS_PROFILE");
    unsetenv("AWS_ACCESS_KEY_ID");
    unsetenv("STACKCTL_ENDPOINT_URL");
}

static void test_build_url_default_endpoint(void)
{
    libaws_ctx *ctx = NULL;
    CHECK(libaws_ctx_create(&ctx, NULL) == 0, "ctx_create default");

    char *url = NULL;
    char *host = NULL;
    libaws_req req = {
        .service = "ec2",
        .region = "us-east-1",
        .method = "GET",
        .path = "/",
        .query = "Action=DescribeInstances&Version=2016-11-15",
    };
    CHECK(libaws_build_url(ctx, &req, &url, &host) == 0, "build_url ec2");
    CHECK(url != NULL && strcmp(url,
        "https://ec2.us-east-1.amazonaws.com/?Action=DescribeInstances&Version=2016-11-15") == 0,
        "ec2 URL uses regional endpoint and query");
    CHECK(host != NULL && strcmp(host, "ec2.us-east-1.amazonaws.com") == 0,
        "ec2 host header");
    free(url);
    free(host);

    libaws_req s3 = {
        .service = "s3",
        .region = "us-west-2",
        .method = "PUT",
        .path = "/my-bucket/releases/app.tar.gz",
    };
    url = NULL;
    host = NULL;
    CHECK(libaws_build_url(ctx, &s3, &url, &host) == 0, "build_url s3");
    CHECK(url != NULL && strcmp(url,
        "https://s3.us-west-2.amazonaws.com/my-bucket/releases/app.tar.gz") == 0,
        "s3 path-style URL");
    CHECK(host != NULL && strcmp(host, "s3.us-west-2.amazonaws.com") == 0,
        "s3 host header");
    free(url);
    free(host);

    libaws_req bad = {.service = "ec2", .region = NULL, .method = "GET", .path = "/"};
    CHECK(libaws_build_url(ctx, &bad, &url, &host) != 0, "missing region rejected");

    libaws_ctx_destroy(ctx);
}

static void test_build_url_host_and_endpoint_override(void)
{
    libaws_ctx *ctx = NULL;
    CHECK(libaws_ctx_create(&ctx, NULL) == 0, "ctx for host override");

    libaws_req req = {
        .service = "iam",
        .region = "us-east-1",
        .method = "POST",
        .path = "/",
        .host = "iam.amazonaws.com",
    };
    char *url = NULL;
    char *host = NULL;
    CHECK(libaws_build_url(ctx, &req, &url, &host) == 0, "build_url host override");
    CHECK(url != NULL && strcmp(url, "https://iam.amazonaws.com/") == 0,
        "explicit host used verbatim, no region splicing");
    CHECK(host != NULL && strcmp(host, "iam.amazonaws.com") == 0,
        "Host header uses the explicit host");
    free(url);
    free(host);

    libaws_req empty = {
        .service = "iam",
        .region = "us-east-1",
        .method = "POST",
        .path = "/",
        .host = "",
    };
    CHECK(libaws_build_url(ctx, &empty, &url, &host) != 0,
        "empty host override rejected");
    libaws_ctx_destroy(ctx);

    libaws_ctx_config config = {
        .endpoint_override = "http://127.0.0.1:4567/base/",
    };
    ctx = NULL;
    CHECK(libaws_ctx_create(&ctx, &config) == 0, "ctx with endpoint override");
    libaws_req orq = {
        .service = "s3",
        .region = "us-east-1",
        .method = "GET",
        .path = "/b/k",
        .query = "x=1",
    };
    url = NULL;
    host = NULL;
    CHECK(libaws_build_url(ctx, &orq, &url, &host) == 0, "build_url override");
    CHECK(url != NULL && strcmp(url, "http://127.0.0.1:4567/base/b/k?x=1") == 0,
        "override base path, request path and query combine");
    CHECK(host != NULL && strcmp(host, "127.0.0.1:4567") == 0,
        "override host includes non-default port");
    free(url);
    free(host);
    libaws_ctx_destroy(ctx);
}

static void test_retry_policy_and_backoff(void)
{
    CHECK(libaws_should_retry(500), "500 retried");
    CHECK(libaws_should_retry(502), "502 retried");
    CHECK(libaws_should_retry(503), "503 retried");
    CHECK(libaws_should_retry(504), "504 retried");
    CHECK(libaws_should_retry(429), "429 retried");
    CHECK(!libaws_should_retry(200), "200 not retried");
    CHECK(!libaws_should_retry(400), "400 not retried");
    CHECK(!libaws_should_retry(403), "403 not retried");
    CHECK(!libaws_should_retry(404), "404 not retried");

    CHECK(libaws_backoff_ms(0, 0) == 0, "zero base sleeps nothing");
    unsigned b0 = libaws_backoff_ms(200, 0);
    unsigned b1 = libaws_backoff_ms(200, 1);
    unsigned b2 = libaws_backoff_ms(200, 2);
    CHECK(b0 >= 200 && b0 < 400, "first backoff in [base, 2*base)");
    CHECK(b1 >= 400 && b1 < 800, "second backoff doubles");
    CHECK(b2 >= 800 && b2 < 1600, "third backoff quadruples");
}

typedef struct {
    int calls;
    int succeed_at;
} wait_state;

static int wait_cb(libaws_ctx *ctx, void *ud, int *done)
{
    (void)ctx;
    wait_state *st = ud;
    st->calls++;
    if (st->calls >= st->succeed_at) {
        *done = 1;
    }
    return 0;
}

static int wait_fail_cb(libaws_ctx *ctx, void *ud, int *done)
{
    (void)ctx;
    (void)ud;
    (void)done;
    return EIO;
}

typedef struct {
    int calls;
    int stop_at;
} abort_state;

static int abort_cb(void *ud)
{
    abort_state *st = ud;
    st->calls++;
    return st->calls >= st->stop_at;
}

static void test_wait(void)
{
    wait_state st = {0, 3};
    int timed_out = -1;
    CHECK(libaws_wait(NULL, wait_cb, &st, 5, 0, &timed_out) == 0, "waiter succeeds");
    CHECK(st.calls == 3, "waiter polls until done");
    CHECK(timed_out == 0, "waiter not timed out on success");

    wait_state never = {0, 99};
    timed_out = -1;
    CHECK(libaws_wait(NULL, wait_cb, &never, 4, 0, &timed_out) == 0,
          "exhausted waiter returns 0");
    CHECK(never.calls == 4, "waiter polls exactly attempts times");
    CHECK(timed_out == 1, "exhausted waiter sets timed_out");

    timed_out = -1;
    CHECK(libaws_wait(NULL, wait_fail_cb, NULL, 4, 0, &timed_out) == EIO,
          "waiter propagates callback error");

    CHECK(libaws_wait(NULL, wait_cb, &st, 0, 0, &timed_out) == EINVAL,
          "attempts < 1 rejected");

    wait_state blocked = {0, 99};
    abort_state abort = {0, 3};
    timed_out = -1;
    CHECK(libaws_wait_interruptible(NULL, wait_cb, &blocked, abort_cb, &abort, 5,
                                    0, &timed_out) == EINTR,
          "abort hook maps to EINTR");
    CHECK(abort.calls == 3, "abort polled once per iteration until it fires");
    CHECK(blocked.calls == 2, "no poll after the abort fires");
    CHECK(timed_out == 0, "abort is not a timeout");

    wait_state plain = {0, 3};
    timed_out = -1;
    CHECK(libaws_wait_interruptible(NULL, wait_cb, &plain, NULL, NULL, 5, 0,
                                    &timed_out) == 0,
          "NULL abort hook does not abort");
    CHECK(plain.calls == 3, "NULL abort hook keeps polling semantics");
    CHECK(timed_out == 0, "NULL abort hook success not timed out");

    struct libaws_ctx client;
    memset(&client, 0, sizeof(client));
    wait_state inherited = {0, 99};
    abort_state client_abort = {0, 2};
    libaws_set_abort_hook(&client, abort_cb, &client_abort);
    timed_out = -1;
    CHECK(libaws_wait(&client, wait_cb, &inherited, 5, 0, &timed_out) == EINTR,
          "per-client abort hook interrupts wait");
    CHECK(inherited.calls == 1, "per-client abort hook fires mid-wait");
    libaws_set_abort_hook(&client, NULL, NULL);
    wait_state restored = {0, 2};
    timed_out = -1;
    CHECK(libaws_wait(&client, wait_cb, &restored, 5, 0, &timed_out) == 0,
          "clearing the per-client hook restores waiting");
}

static void add_header(libaws_resp *resp, const char *name, const char *value)
{
    libaws_header *grown = realloc(resp->headers,
                                (resp->header_count + 1) * sizeof(*grown));
    if (grown == NULL) {
        exit(2);
    }
    resp->headers = grown;
    resp->headers[resp->header_count].name = strdup(name);
    resp->headers[resp->header_count].value = strdup(value);
    resp->header_count++;
}

static void test_response_helpers_and_error_info(void)
{
    libaws_resp resp = {0};
    resp.status = 412;
    add_header(&resp, "Content-Type", "application/xml");
    add_header(&resp, "x-amzn-RequestId", "abc123");
    resp.body = strdup("<Response><Errors><Error><Code>DryRunOperation</Code>"
                       "<Message>Request would have succeeded</Message>"
                       "</Error></Errors></Response>");
    resp.body_len = strlen(resp.body);

    CHECK(strcmp(libaws_resp_header(&resp, "content-type"), "application/xml") == 0,
          "header lookup is case-insensitive");
    CHECK(strcmp(libaws_resp_header(&resp, "X-AMZN-REQUESTID"), "abc123") == 0,
          "header lookup uppercase");
    CHECK(libaws_resp_header(&resp, "absent") == NULL, "absent header is NULL");

    libaws_aws_error info;
    CHECK(libaws_resp_error_info(&resp, &info) == 0, "error info parsed");
    CHECK(info.http_status == 412, "error info status");
    CHECK(strcmp(info.code, "DryRunOperation") == 0, "error info code");
    CHECK(strcmp(info.message, "Request would have succeeded") == 0,
          "error info XML message");
    CHECK(strcmp(info.request_id, "abc123") == 0, "error info request id");

    libaws_resp json = {0};
    json.status = 404;
    add_header(&json, "x-amz-request-id", "jsonreq");
    json.body = strdup("{\"__type\":\"com.amazonaws.s3#NoSuchKey\","
                       "\"message\":\"missing\"}");
    json.body_len = strlen(json.body);
    CHECK(libaws_error_code(&json, info.code) == 1, "JSON error code found");
    CHECK(strcmp(info.code, "NoSuchKey") == 0, "JSON __type namespace stripped");
    CHECK(libaws_resp_error_info(&json, &info) == 0, "JSON error info parsed");
    CHECK(strcmp(info.code, "NoSuchKey") == 0, "JSON error info code");
    CHECK(strcmp(info.message, "missing") == 0, "JSON error info message");
    CHECK(strcmp(info.request_id, "jsonreq") == 0, "JSON error info request id");
    libaws_resp_free(&json);

    libaws_resp ok = {0};
    ok.status = 200;
    ok.body = strdup("{\"ok\":true}");
    ok.body_len = strlen(ok.body);
    CHECK(libaws_resp_json(&ok) != NULL, "body parsed as JSON");
    CHECK(libaws_resp_json(&ok) == libaws_resp_json(&ok),
          "JSON parse cached on the response");
    CHECK(libaws_error_code(&ok, info.code) == 0, "no error code on success");
    libaws_resp_free(&ok);
    libaws_resp_free(&resp);
    CHECK(resp.headers == NULL && resp.body == NULL, "resp_free clears fields");
    CHECK(libaws_resp_error_info(NULL, &info) == -EINVAL, "NULL resp rejected");
    CHECK(libaws_resp_error_info(&resp, NULL) == -EINVAL, "NULL out rejected");
}

static void http_date_now_minus(long seconds, char out[64])
{
    time_t when = time(NULL) - seconds;
    struct tm tm;
    gmtime_r(&when, &tm);
    strftime(out, 64, "%a, %d %b %Y %H:%M:%S GMT", &tm);
}

static void test_clock_skew(void)
{
    char date[64];
    http_date_now_minus(3600, date);

    libaws_resp skew = {0};
    skew.status = 403;
    add_header(&skew, "Date", date);
    skew.body = strdup("{\"__type\":\"RequestTimeTooSkewed\","
                       "\"message\":\"clock\"}");
    skew.body_len = strlen(skew.body);
    long delta = 0;
    CHECK(libaws_clock_skew(&skew, &delta) == 1, "skew-class 403 detected");
    CHECK(delta > 3590 && delta < 3610, "local-minus-server delta ~3600s");
    libaws_resp_free(&skew);

    libaws_resp denied = {0};
    denied.status = 403;
    add_header(&denied, "Date", date);
    denied.body = strdup("{\"__type\":\"AccessDenied\"}");
    denied.body_len = strlen(denied.body);
    delta = 42;
    CHECK(libaws_clock_skew(&denied, &delta) == 0, "non-skew 403 not flagged");
    libaws_resp_free(&denied);

    libaws_resp bad_sig = {0};
    bad_sig.status = 403;
    add_header(&bad_sig, "Date", date);
    bad_sig.body = strdup("{\"__type\":\"InvalidSignatureException\","
                          "\"message\":\"signature mismatch\"}");
    bad_sig.body_len = strlen(bad_sig.body);
    delta = 42;
    CHECK(libaws_clock_skew(&bad_sig, &delta) == 0,
          "InvalidSignatureException is not clock skew");
    libaws_resp_free(&bad_sig);

    libaws_resp ok = {0};
    ok.status = 200;
    add_header(&ok, "Date", date);
    CHECK(libaws_clock_skew(&ok, &delta) == 0, "200 not flagged");
    libaws_resp_free(&ok);

    CHECK(libaws_clock_skew(NULL, &delta) == -EINVAL, "NULL response rejected");
}

int main(void)
{
    test_ctx_create_and_validation();
    test_provider_caching_and_refresh();
    test_static_provider();
    test_profile_provider();
    test_environment_is_untouched_and_not_read();
    test_build_url_default_endpoint();
    test_build_url_host_and_endpoint_override();
    test_retry_policy_and_backoff();
    test_wait();
    test_response_helpers_and_error_info();
    test_clock_skew();

    if (failures != 0) {
        fprintf(stderr, "%d libaws unit check(s) failed\n", failures);
        return 1;
    }
    printf("aws_test: all checks passed\n");
    return 0;
}

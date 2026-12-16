/*
 * imds_test.c — fake-transport tests for the IMDSv2 credential provider and
 * own-instance identity helpers. No sockets: the context's HTTP transport is
 * replaced by a deterministic in-process fake.
 */

#include "libaws/aws.h"
#include "libaws/credentials.h"
#include "libaws/imds.h"
#include "libaws/internal/aws_internal.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int failures;

#define CHECK(cond, label)                                                     \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, label);   \
            failures++;                                                        \
        }                                                                      \
    } while (0)

typedef struct fake_imds {
    int token_calls;
    int role_calls;
    int cred_calls;
    int instance_id_calls;
    int region_calls;
    int fail_token;
    int last_token_header_ok;
} fake_imds;

static void set_body(libaws_resp *resp, long status, const char *body)
{
    resp->status = status;
    if (body != NULL) {
        resp->body = strdup(body);
        resp->body_len = strlen(body);
    }
}

static int fake_transport(libaws_ctx *ctx, const libaws_http_attempt *attempt,
                          libaws_resp *resp, void *ud)
{
    (void)ctx;
    fake_imds *fake = ud;
    const char *url = attempt->url;
    if (strcmp(attempt->method, "PUT") == 0 &&
        strstr(url, "/latest/api/token") != NULL) {
        fake->token_calls++;
        if (fake->fail_token) {
            set_body(resp, 403, "denied");
            return 0;
        }
        if (attempt->headers == NULL ||
            strstr(attempt->headers[0],
                   "X-aws-ec2-metadata-token-ttl-seconds:") == NULL) {
            set_body(resp, 400, "missing ttl");
            return 0;
        }
        set_body(resp, 200, "FAKETOKEN");
        return 0;
    }
    if (strcmp(attempt->method, "GET") == 0) {
        int has_token = 0;
        for (size_t i = 0; attempt->headers != NULL && attempt->headers[i];
             i++) {
            if (strstr(attempt->headers[i],
                       "X-aws-ec2-metadata-token: FAKETOKEN") != NULL) {
                has_token = 1;
            }
        }
        fake->last_token_header_ok = has_token;
        if (!has_token) {
            set_body(resp, 401, "no token");
            return 0;
        }
        if (strstr(url, "/iam/security-credentials/") != NULL) {
            if (strstr(url, "/iam/security-credentials/myrole") != NULL) {
                fake->cred_calls++;
                char json[512];
                time_t expiry = time(NULL) + 3600;
                struct tm tm;
                gmtime_r(&expiry, &tm);
                char stamp[64];
                strftime(stamp, sizeof(stamp), "%Y-%m-%dT%H:%M:%SZ", &tm);
                snprintf(json, sizeof(json),
                         "{\"AccessKeyId\":\"ASIAIMDS\","
                         "\"SecretAccessKey\":\"imds-secret\","
                         "\"Token\":\"imds-session\","
                         "\"Expiration\":\"%s\"}",
                         stamp);
                set_body(resp, 200, json);
                return 0;
            }
            fake->role_calls++;
            set_body(resp, 200, "myrole\n");
            return 0;
        }
        if (strstr(url, "/meta-data/instance-id") != NULL) {
            fake->instance_id_calls++;
            set_body(resp, 200, "i-0123456789abcdef0");
            return 0;
        }
        if (strstr(url, "/meta-data/placement/region") != NULL) {
            fake->region_calls++;
            set_body(resp, 200, "eu-central-1");
            return 0;
        }
    }
    set_body(resp, 404, "not found");
    return 0;
}

static void test_imdsv2_provider_and_identity(void)
{
    fake_imds fake = {0};
    libaws_credential_provider provider = {0};
    CHECK(libaws_credential_provider_imdsv2(&provider, "http://imds.test") == 0,
          "IMDSv2 provider created");
    libaws_ctx_config config = {0};
    config.provider = provider;
    config.imds_endpoint = "http://imds.test";
    libaws_ctx *ctx = NULL;
    CHECK(libaws_ctx_create(&ctx, &config) == 0, "IMDSv2 ctx created");
    libaws_ctx_set_http_transport(ctx, fake_transport, &fake);

    CHECK(libaws_ctx_ensure_credentials(ctx) == 0,
          "IMDSv2 provider fetches credentials");
    CHECK(fake.token_calls == 1, "token fetched once");
    CHECK(fake.role_calls == 1, "role name fetched");
    CHECK(fake.cred_calls == 1, "role credentials fetched");
    CHECK(fake.last_token_header_ok == 1, "token header sent");
    CHECK(ctx->cached_credential.access_key != NULL &&
              strcmp(ctx->cached_credential.access_key, "ASIAIMDS") == 0,
          "IMDSv2 access key parsed");
    CHECK(ctx->cached_credential.secret_key != NULL &&
              strcmp(ctx->cached_credential.secret_key, "imds-secret") == 0,
          "IMDSv2 secret parsed");
    CHECK(ctx->cached_credential.session_token != NULL &&
              strcmp(ctx->cached_credential.session_token, "imds-session") == 0,
          "IMDSv2 session token parsed");
    CHECK(ctx->cached_credential.expiration_epoch > (int64_t)time(NULL),
          "IMDSv2 expiration parsed");
    CHECK(libaws_ctx_ensure_credentials(ctx) == 0, "cached credential reused");
    CHECK(fake.token_calls == 1, "cached provider not re-fetched");

    char instance_id[128];
    char region[64];
    CHECK(libaws_imdsv2_get_instance_id(ctx, instance_id,
                                        sizeof(instance_id)) == 0,
          "instance id helper succeeds");
    CHECK(strcmp(instance_id, "i-0123456789abcdef0") == 0,
          "instance id value");
    CHECK(libaws_imdsv2_get_region(ctx, region, sizeof(region)) == 0,
          "region helper succeeds");
    CHECK(strcmp(region, "eu-central-1") == 0, "region value");
    CHECK(fake.instance_id_calls == 1 && fake.region_calls == 1,
          "identity endpoints called once each");

    char small[4];
    CHECK(libaws_imdsv2_get_instance_id(ctx, small, sizeof(small)) == EFBIG,
          "small identity buffer rejected");
    libaws_ctx_destroy(ctx);
}

static void test_imdsv2_provider_failure(void)
{
    fake_imds fake = {.fail_token = 1};
    libaws_credential_provider provider = {0};
    CHECK(libaws_credential_provider_imdsv2(&provider, NULL) == 0,
          "default-endpoint provider created");
    libaws_ctx_config config = {0};
    config.provider = provider;
    config.imds_endpoint = "http://imds.test";
    libaws_ctx *ctx = NULL;
    CHECK(libaws_ctx_create(&ctx, &config) == 0, "failure ctx created");
    libaws_ctx_set_http_transport(ctx, fake_transport, &fake);
    CHECK(libaws_ctx_ensure_credentials(ctx) != 0,
          "IMDSv2 token failure propagated");
    CHECK(ctx->have_cached_credential == 0, "failed IMDSv2 fetch not cached");
    CHECK(libaws_credential_provider_imdsv2(NULL, NULL) == EINVAL,
          "NULL provider out rejected");
    libaws_ctx_destroy(ctx);
}

int main(void)
{
    test_imdsv2_provider_and_identity();
    test_imdsv2_provider_failure();
    if (failures != 0) {
        fprintf(stderr, "%d imds test(s) failed\n", failures);
        return 1;
    }
    printf("imds_test: all tests passed\n");
    return 0;
}

/*
 * ec2.c — client lifecycle, the libaws_request transport adapter, AWS error
 * reporting with spec §4 hints, and resource destructors.
 */

#include "libaws/internal/ec2_internal.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Production transport: every EC2 operation funnels into libaws_request(). */
static int libaws_transport(libaws_ctx *aws, const libaws_req *req, libaws_resp *resp,
                         void *ud)
{
    (void)ud;
    return libaws_request(aws, req, resp);
}

int libaws_ec2_client_init(libaws_ec2_client **out, libaws_ctx *aws, const char *region)
{
    if (out == NULL || aws == NULL || region == NULL) {
        return EINVAL;
    }

    size_t region_length = strlen(region);
    if (region_length == 0 || region_length >= LIBAWS_EC2_REGION_MAX) {
        return EINVAL;
    }

    libaws_ec2_client *client = calloc(1, sizeof(*client));
    if (client == NULL) {
        return ENOMEM;
    }
    client->aws = aws;
    memcpy(client->region, region, region_length + 1);
    client->transport = libaws_transport;
    client->transport_ud = NULL;

    *out = client;
    return 0;
}

void libaws_ec2_client_free(libaws_ec2_client *client)
{
    free(client);
}

int libaws_ec2_call_raw(libaws_ec2_client *client, libaws_ec2_params *params,
                        libaws_resp *resp)
{
    if (client == NULL || params == NULL || resp == NULL) {
        return EINVAL;
    }

    const char *body = NULL;
    size_t length = 0;
    int rc = libaws_ec2_params_done(params, &body, &length);
    if (rc != 0) {
        return rc;
    }

    libaws_req request = {
        .service = "ec2",
        .region = client->region,
        .method = "POST",
        .path = "/",
        .query = NULL,
        .body = body,
        .body_len = length,
        .content_type = "application/x-www-form-urlencoded",
        .unsigned_payload = 0,
    };

    return client->transport(client->aws, &request, resp, client->transport_ud);
}

int libaws_ec2_call(libaws_ec2_client *client, const char *action, libaws_ec2_params *params,
             libaws_resp *resp)
{
    if (client == NULL || action == NULL || params == NULL || resp == NULL) {
        return EINVAL;
    }
    int rc = libaws_ec2_call_raw(client, params, resp);
    if (rc != 0) {
        return rc;
    }
    if (resp->status < 200 || resp->status >= 300) {
        return libaws_ec2_report_api_error(action, resp);
    }
    return 0;
}

static int is_capacity_error(const char *code)
{
    static const char *const capacity_codes[] = {
        "InsufficientInstanceCapacity",
        "MaxSpotInstanceCountExceeded",
        "SpotMaxPriceTooLow",
        "InsufficientCapacity",
        "InsufficientCapacityOnHost",
    };

    for (size_t i = 0; i < sizeof(capacity_codes) / sizeof(capacity_codes[0]);
         i++) {
        if (strcmp(code, capacity_codes[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

int libaws_ec2_report_api_error(const char *action, libaws_resp *resp)
{
    char code[LIBAWS_EC2_ERROR_CODE_MAX];
    char message[512];

    code[0] = '\0';
    message[0] = '\0';

    if (libaws_error_code(resp, code) != 1) {
        snprintf(code, sizeof(code), "HTTP%ld",
                 resp != NULL ? resp->status : 0L);
    }
    if (resp != NULL && resp->body != NULL) {
        libaws_ec2_xml_span document = {resp->body, resp->body + resp->body_len};
        (void)libaws_ec2_xml_text(&document, "Message", message, sizeof(message));
    }

    fprintf(stderr, "libaws: ec2 %s failed: %s%s%s\n",
            action != NULL ? action : "request", code, message[0] != '\0' ? ": " : "",
            message);

    if (is_capacity_error(code)) {
        fprintf(stderr,
                "libaws: capacity error; retry with --no-spot or "
                "--instance-type <next allowlisted type>\n");
    } else if (strcmp(code, "UnauthorizedOperation") == 0) {
        fprintf(stderr,
                "libaws: the project identity lacks ec2 permissions; "
                "re-run provision\n");
    }

    return LIBAWS_EC2_ERR_AWS_API;
}

const char *libaws_ec2_instance_tag(const libaws_ec2_instance *instance, const char *key)
{
    if (instance == NULL || key == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < instance->tag_count; i++) {
        if (strcmp(instance->tags[i].key, key) == 0) {
            return instance->tags[i].value;
        }
    }
    return NULL;
}

void libaws_ec2_instance_list_free(libaws_ec2_instance_list *list)
{
    if (list == NULL) {
        return;
    }
    free(list->items);
    list->items = NULL;
    list->count = 0;
}

void libaws_ec2_image_list_free(libaws_ec2_image_list *list)
{
    if (list == NULL) {
        return;
    }
    free(list->items);
    list->items = NULL;
    list->count = 0;
}

void libaws_ec2_terminate_result_free(libaws_ec2_terminate_result *result)
{
    if (result == NULL) {
        return;
    }
    free(result->items);
    result->items = NULL;
    result->count = 0;
    result->dry_run_confirmed = 0;
}

void libaws_ec2_string_free(char *string)
{
    free(string);
}

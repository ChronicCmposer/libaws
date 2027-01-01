#include "libaws/internal/ssm_internal.h"

#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "yyjson.h"

static int libaws_transport(libaws_ctx *aws, const libaws_ssm_call *call, libaws_resp *resp,
                         void *ud)
{
    (void)ud;
    if (aws == NULL || call == NULL || resp == NULL) {
        return EINVAL;
    }

    return libaws_request(aws, &call->req, resp);
}

int libaws_ssm_client_init_with_transport(libaws_ssm_client **out, libaws_ctx *aws,
                                   const char *region,
                                   libaws_ssm_transport_fn transport, void *ud)
{
    if (out == NULL || region == NULL || region[0] == '\0' ||
        transport == NULL) {
        return EINVAL;
    }
    libaws_ssm_client *client = calloc(1, sizeof(*client));
    if (client == NULL) {
        return ENOMEM;
    }
    client->aws = aws;
    snprintf(client->region, sizeof(client->region), "%s", region);
    client->transport = transport;
    client->transport_ud = ud;
    *out = client;
    return 0;
}

int libaws_ssm_client_init(libaws_ssm_client **out, libaws_ctx *aws, const char *region)
{
    if (aws == NULL) {
        return EINVAL;
    }
    return libaws_ssm_client_init_with_transport(out, aws, region, libaws_transport, NULL);
}

void libaws_ssm_client_free(libaws_ssm_client *client)
{
    free(client);
}

int libaws_ssm_build_target(const char *operation, char *out, size_t out_size)
{
    if (operation == NULL || operation[0] == '\0' || out == NULL ||
        out_size == 0) {
        return EINVAL;
    }
    int need = snprintf(out, out_size, "%s%s", LIBAWS_SSM_TARGET_PREFIX, operation);
    if (need < 0) {
        return EINVAL;
    }
    if ((size_t)need >= out_size) {
        out[0] = '\0';
        return EFBIG;
    }
    return 0;
}

int libaws_ssm_build_headers(const char *operation, char *target_header,
                      size_t target_header_size,
                      const char *out[LIBAWS_SSM_EXTRA_HEADER_COUNT])
{
    static const char content_type_header[] =
        "Content-Type: " LIBAWS_SSM_API_CONTENT_TYPE;

    if (target_header == NULL || out == NULL) {
        return EINVAL;
    }
    char target[LIBAWS_SSM_TARGET_HEADER_MAX];
    int rc = libaws_ssm_build_target(operation, target, sizeof(target));
    if (rc != 0) {
        return rc;
    }
    int need = snprintf(target_header, target_header_size, "X-Amz-Target: %s",
                        target);
    if (need < 0) {
        return EINVAL;
    }
    if ((size_t)need >= target_header_size) {
        target_header[0] = '\0';
        return EFBIG;
    }
    out[0] = target_header;
    out[1] = content_type_header;
    return 0;
}

int libaws_ssm_status_to_errno(long status, const char *code)
{
    if (status >= 200 && status < 300) {
        return 0;
    }
    if (code != NULL) {
        if (strcmp(code, "ParameterNotFound") == 0 ||
            strcmp(code, "ParameterVersionNotFound") == 0 ||
            strcmp(code, "InvocationDoesNotExist") == 0) {
            return ENOENT;
        }
        if (strcmp(code, "ParameterAlreadyExists") == 0) {
            return EEXIST;
        }
        if (strcmp(code, "AccessDeniedException") == 0 ||
            strcmp(code, "AccessDenied") == 0) {
            return EACCES;
        }
    }
    return LIBAWS_SSM_ERR_AWS_API;
}

static int json_finish(yyjson_mut_doc *doc, char **json, size_t *json_len)
{
    *json = yyjson_mut_write(doc, 0, json_len);
    yyjson_mut_doc_free(doc);
    return *json == NULL ? ENOMEM : 0;
}

static void report_api_error(const char *operation, long status,
                             const char *code, const char *message)
{
    if (code != NULL && code[0] != '\0' && message != NULL &&
        message[0] != '\0') {
        fprintf(stderr, "libaws: SSM %s failed: %s: %s\n", operation, code,
                message);
    } else if (code != NULL && code[0] != '\0') {
        fprintf(stderr, "libaws: SSM %s failed: %s\n", operation, code);
    } else {
        fprintf(stderr, "libaws: SSM %s failed: HTTP %ld\n", operation,
                status);
    }
}

static int libaws_ssm_call_api(libaws_ssm_client *client, const char *operation,
                        const char *body, size_t body_len, libaws_resp *resp)
{
    memset(resp, 0, sizeof(*resp));
    char target[128];
    int rc = libaws_ssm_build_target(operation, target, sizeof(target));
    if (rc != 0) {
        return rc;
    }

    libaws_ssm_call call;
    memset(&call, 0, sizeof(call));

    char target_header[LIBAWS_SSM_TARGET_HEADER_MAX];
    const char *headers[LIBAWS_SSM_EXTRA_HEADER_COUNT];
    rc = libaws_ssm_build_headers(operation, target_header, sizeof(target_header),
                           headers);
    if (rc != 0) {
        return rc;
    }

    call.req.service = "ssm";
    call.req.region = client->region;
    call.req.method = "POST";
    call.req.path = "/";
    call.req.query = NULL;
    call.req.body = body;
    call.req.body_len = body_len;

    call.req.content_type = NULL;
    call.req.unsigned_payload = 0;
    call.req.extra_headers = headers;
    call.req.extra_header_count = LIBAWS_SSM_EXTRA_HEADER_COUNT;
    call.target = target;

    rc = client->transport(client->aws, &call, resp, client->transport_ud);
    if (rc != 0) {
        return rc;
    }

    if (resp->status >= 200 && resp->status < 300) {
        return 0;
    }

    char code[LIBAWS_SSM_ERROR_CODE_MAX];
    char message[512];
    code[0] = '\0';
    message[0] = '\0';
    libaws_error_code(resp, code);
    yyjson_doc *doc = libaws_resp_json(resp);
    if (doc != NULL) {
        yyjson_val *root = yyjson_doc_get_root(doc);
        yyjson_val *value = yyjson_obj_get(root, "message");
        if (value == NULL) {
            value = yyjson_obj_get(root, "Message");
        }
        if (value != NULL && yyjson_is_str(value)) {
            snprintf(message, sizeof(message), "%s", yyjson_get_str(value));
        }
    }

    int mapped = libaws_ssm_status_to_errno(resp->status, code);
    if (strcmp(code, "InvocationDoesNotExist") != 0) {
        report_api_error(operation, resp->status, code, message);
    }
    return mapped;
}

static int json_dup_string(yyjson_val *obj, const char *key, char **out)
{
    *out = NULL;
    yyjson_val *value = yyjson_obj_get(obj, key);
    if (value == NULL || yyjson_is_null(value)) {
        return 0;
    }
    if (!yyjson_is_str(value)) {
        return EBADMSG;
    }
    char *copy = strdup(yyjson_get_str(value));
    if (copy == NULL) {
        return ENOMEM;
    }
    *out = copy;
    return 0;
}

static void json_copy_string(yyjson_val *obj, const char *key, char *out,
                             size_t out_size)
{
    yyjson_val *value = yyjson_obj_get(obj, key);
    if (value != NULL && yyjson_is_str(value)) {
        snprintf(out, out_size, "%s", yyjson_get_str(value));
    }
}

int libaws_ssm_get_parameter(libaws_ssm_client *client, const char *name, int with_decryption,
                      libaws_ssm_parameter *out)
{
    if (client == NULL || name == NULL || name[0] != '/' || out == NULL) {
        return EINVAL;
    }

    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    if (doc == NULL) {
        return ENOMEM;
    }
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    bool ok = yyjson_mut_obj_add_str(doc, root, "Name", name) &&
              yyjson_mut_obj_add_bool(doc, root, "WithDecryption",
                                      with_decryption != 0);
    if (!ok) {
        yyjson_mut_doc_free(doc);
        return ENOMEM;
    }

    char *body = NULL;
    size_t body_len = 0;
    int rc = json_finish(doc, &body, &body_len);
    if (rc != 0) {
        return rc;
    }

    libaws_resp resp = {0};
    rc = libaws_ssm_call_api(client, "GetParameter", body, body_len, &resp);
    free(body);
    if (rc != 0) {
        libaws_resp_free(&resp);
        return rc;
    }

    yyjson_doc *response = libaws_resp_json(&resp);
    yyjson_val *response_root =
        response != NULL ? yyjson_doc_get_root(response) : NULL;
    yyjson_val *parameter = response_root != NULL
                                ? yyjson_obj_get(response_root, "Parameter")
                                : NULL;
    if (!yyjson_is_obj(parameter)) {
        libaws_resp_free(&resp);
        return EBADMSG;
    }

    libaws_ssm_parameter parsed;
    memset(&parsed, 0, sizeof(parsed));
    rc = json_dup_string(parameter, "Name", &parsed.name);
    if (rc == 0 && parsed.name == NULL) {
        rc = EBADMSG;
    }
    if (rc == 0) {
        rc = json_dup_string(parameter, "Value", &parsed.value);
        if (rc == 0 && parsed.value == NULL) {
            rc = EBADMSG;
        }
    }
    if (rc == 0) {
        rc = json_dup_string(parameter, "Type", &parsed.type);
    }
    if (rc == 0) {
        rc = json_dup_string(parameter, "ARN", &parsed.arn);
    }
    if (rc == 0) {
        rc = json_dup_string(parameter, "DataType", &parsed.data_type);
    }
    if (rc != 0) {
        libaws_ssm_parameter_free(&parsed);
        libaws_resp_free(&resp);
        return rc;
    }

    yyjson_val *version = yyjson_obj_get(parameter, "Version");
    if (version != NULL && yyjson_is_int(version)) {
        parsed.version = (long)yyjson_get_int(version);
    }
    json_copy_string(parameter, "LastModifiedDate", parsed.last_modified,
                     sizeof(parsed.last_modified));

    *out = parsed;
    libaws_resp_free(&resp);
    return 0;
}

void libaws_ssm_parameter_free(libaws_ssm_parameter *parameter)
{
    if (parameter == NULL) {
        return;
    }
    free(parameter->name);
    free(parameter->type);
    free(parameter->value);
    free(parameter->arn);
    free(parameter->data_type);
    memset(parameter, 0, sizeof(*parameter));
}

static int valid_parameter_type(const char *type)
{
    return type != NULL &&
           (strcmp(type, "String") == 0 ||
            strcmp(type, "StringList") == 0 ||
            strcmp(type, "SecureString") == 0);
}

int libaws_ssm_put_parameter(libaws_ssm_client *client, const char *name,
                             const char *value, const char *type,
                             int overwrite,
                             libaws_ssm_put_parameter_result *out)
{
    if (client == NULL || out == NULL || name == NULL || name[0] != '/' ||
        strlen(name) >= LIBAWS_SSM_PARAM_NAME_MAX || value == NULL ||
        value[0] == '\0' || !valid_parameter_type(type)) {
        return EINVAL;
    }

    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    if (doc == NULL) {
        return ENOMEM;
    }
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    bool ok = yyjson_mut_obj_add_str(doc, root, "Name", name) &&
              yyjson_mut_obj_add_str(doc, root, "Value", value) &&
              yyjson_mut_obj_add_str(doc, root, "Type", type) &&
              yyjson_mut_obj_add_bool(doc, root, "Overwrite",
                                      overwrite != 0);
    if (!ok) {
        yyjson_mut_doc_free(doc);
        return ENOMEM;
    }

    char *body = NULL;
    size_t body_len = 0;
    int rc = json_finish(doc, &body, &body_len);
    if (rc != 0) {
        return rc;
    }

    libaws_resp resp = {0};
    rc = libaws_ssm_call_api(client, "PutParameter", body, body_len, &resp);
    free(body);
    if (rc != 0) {
        libaws_resp_free(&resp);
        return rc;
    }

    yyjson_doc *response = libaws_resp_json(&resp);
    yyjson_val *response_root =
        response != NULL ? yyjson_doc_get_root(response) : NULL;
    if (!yyjson_is_obj(response_root)) {
        libaws_resp_free(&resp);
        return EBADMSG;
    }
    yyjson_val *version = yyjson_obj_get(response_root, "Version");
    if (version == NULL || !yyjson_is_int(version)) {
        libaws_resp_free(&resp);
        return EBADMSG;
    }

    libaws_ssm_put_parameter_result parsed;
    memset(&parsed, 0, sizeof(parsed));
    parsed.version = (long)yyjson_get_int(version);
    json_copy_string(response_root, "Tier", parsed.tier, sizeof(parsed.tier));

    *out = parsed;
    libaws_resp_free(&resp);
    return 0;
}

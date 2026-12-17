/*
 * instances.c — RunInstances, DescribeInstances, TerminateInstances and the
 * aws_wait-based waiters (spec §4 launch/terminate).
 *
 * RunInstances always enforces IMDSv2 (spec §9): HttpTokens=required,
 * HttpEndpoint=enabled and HttpPutResponseHopLimit=2 so a dependent service
 * running in a bridged container can read the instance tags via IMDS.
 */

#include "libaws/internal/ec2_internal.h"
#include "libaws/internal/aws_internal.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------------- */
/* Shared response parsing                                                   */
/* ------------------------------------------------------------------------- */

static int parse_instance(const libaws_ec2_xml_span *item, libaws_ec2_instance *out)
{
    memset(out, 0, sizeof(*out));

    if (!libaws_ec2_xml_text(item, "instanceId", out->instance_id,
                      sizeof(out->instance_id))) {
        return 0;
    }
    (void)libaws_ec2_xml_text(item, "imageId", out->image_id, sizeof(out->image_id));
    (void)libaws_ec2_xml_text(item, "instanceType", out->instance_type,
                       sizeof(out->instance_type));
    (void)libaws_ec2_xml_text(item, "privateIpAddress", out->private_ip,
                       sizeof(out->private_ip));
    (void)libaws_ec2_xml_text(item, "ipAddress", out->public_ip,
                       sizeof(out->public_ip));

    libaws_ec2_xml_span state;
    const char *next = NULL;
    if (libaws_ec2_xml_next(item->begin, item->end, "instanceState", &state, &next)) {
        (void)libaws_ec2_xml_text(&state, "name", out->state, sizeof(out->state));
    }

    libaws_ec2_xml_span tag_set;
    if (!libaws_ec2_xml_next(item->begin, item->end, "tagSet", &tag_set, &next)) {
        return 1;
    }

    const char *cursor = tag_set.begin;
    while (out->tag_count < LIBAWS_EC2_MAX_TAGS) {
        libaws_ec2_xml_span tag_item;
        if (!libaws_ec2_xml_next(cursor, tag_set.end, "item", &tag_item, &cursor)) {
            break;
        }
        libaws_ec2_tag *tag = &out->tags[out->tag_count];
        (void)libaws_ec2_xml_text(&tag_item, "key", tag->key, sizeof(tag->key));
        (void)libaws_ec2_xml_text(&tag_item, "value", tag->value, sizeof(tag->value));
        if (tag->key[0] != '\0') {
            out->tag_count++;
        }
    }
    return 1;
}

static int instance_list_append(libaws_ec2_instance_list *list,
                                const libaws_ec2_instance *instance)
{
    libaws_ec2_instance *grown =
        realloc(list->items, (list->count + 1) * sizeof(*grown));
    if (grown == NULL) {
        return ENOMEM;
    }
    list->items = grown;
    list->items[list->count] = *instance;
    list->count++;
    return 0;
}

/* ------------------------------------------------------------------------- */
/* RunInstances                                                              */
/* ------------------------------------------------------------------------- */

static int nonempty(const char *value)
{
    return value != NULL && value[0] != '\0';
}

static int validate_run_spec(const libaws_ec2_run_spec *spec)
{
    if (spec == NULL) {
        return EINVAL;
    }
    if (!nonempty(spec->ami_id) || !nonempty(spec->instance_type) ||
        !nonempty(spec->key_name) || !nonempty(spec->subnet_id) ||
        !nonempty(spec->security_group_id) ||
        !nonempty(spec->instance_profile_name) ||
        !nonempty(spec->client_token) || !nonempty(spec->project) ||
        !nonempty(spec->name) || !nonempty(spec->launch_nonce) ||
        !nonempty(spec->launch_nonce_tag_key) ||
        !nonempty(spec->root_device_name)) {
        return EINVAL;
    }
    size_t token_length = strlen(spec->client_token);
    if (token_length > 64) {
        return EINVAL;
    }
    if (spec->root_volume_size_gb <= 0) {
        return EINVAL;
    }
    return 0;
}

static int build_run_request(const libaws_ec2_run_spec *spec, libaws_ec2_params *params)
{
    const char *volume_type =
        spec->root_volume_type != NULL ? spec->root_volume_type : "gp3";
    int rc = 0;

    rc |= libaws_ec2_params_add(params, "Action", "RunInstances");
    rc |= libaws_ec2_params_add(params, "Version", LIBAWS_EC2_API_VERSION);
    rc |= libaws_ec2_params_add(params, "ImageId", spec->ami_id);
    rc |= libaws_ec2_params_add(params, "InstanceType", spec->instance_type);
    rc |= libaws_ec2_params_add(params, "KeyName", spec->key_name);
    rc |= libaws_ec2_params_add_int(params, "MinCount", 1);
    rc |= libaws_ec2_params_add_int(params, "MaxCount", 1);
    rc |= libaws_ec2_params_add(params, "ClientToken", spec->client_token);
    rc |= libaws_ec2_params_add(params, "SubnetId", spec->subnet_id);
    rc |= libaws_ec2_params_add(params, "SecurityGroupId.1", spec->security_group_id);
    rc |= libaws_ec2_params_add(params, "IamInstanceProfile.Name",
                         spec->instance_profile_name);

    /* IMDSv2 launch invariant (spec §9): required tokens, endpoint enabled,
     * and hop limit 2 so bridged containers can reach IMDS. */
    rc |= libaws_ec2_params_add(params, "MetadataOptions.HttpEndpoint", "enabled");
    rc |= libaws_ec2_params_add(params, "MetadataOptions.HttpTokens", "required");
    rc |= libaws_ec2_params_add_int(params, "MetadataOptions.HttpPutResponseHopLimit", 2);

    rc |= libaws_ec2_params_add(params, "BlockDeviceMapping.1.DeviceName",
                         spec->root_device_name);
    rc |= libaws_ec2_params_add_int(params, "BlockDeviceMapping.1.Ebs.VolumeSize",
                             spec->root_volume_size_gb);
    rc |= libaws_ec2_params_add(params, "BlockDeviceMapping.1.Ebs.VolumeType",
                         volume_type);
    rc |= libaws_ec2_params_add(params, "BlockDeviceMapping.1.Ebs.Encrypted", "true");
    rc |= libaws_ec2_params_add(params, "BlockDeviceMapping.1.Ebs.DeleteOnTermination",
                         "true");

    if (spec->spot) {
        rc |= libaws_ec2_params_add(params, "InstanceMarketOptions.MarketType", "spot");
        rc |= libaws_ec2_params_add(
            params, "InstanceMarketOptions.SpotOptions.InstanceInterruptionBehavior",
            "terminate");
        rc |= libaws_ec2_params_add(
            params, "InstanceMarketOptions.SpotOptions.SpotInstanceType",
            "one-time");
        /* MaxPrice is deliberately omitted: AWS defaults to the on-demand cap. */
    }

    rc |= libaws_ec2_params_add(params, "TagSpecification.1.ResourceType", "instance");
    rc |= libaws_ec2_params_add(params, "TagSpecification.1.Tag.1.Key", "Project");
    rc |= libaws_ec2_params_add(params, "TagSpecification.1.Tag.1.Value", spec->project);
    rc |= libaws_ec2_params_add(params, "TagSpecification.1.Tag.2.Key", "Name");
    rc |= libaws_ec2_params_add(params, "TagSpecification.1.Tag.2.Value", spec->name);
    rc |= libaws_ec2_params_add(params, "TagSpecification.1.Tag.3.Key",
                         spec->launch_nonce_tag_key);
    rc |= libaws_ec2_params_add(params, "TagSpecification.1.Tag.3.Value",
                         spec->launch_nonce);

    return rc != 0 ? ENOMEM : 0;
}

int libaws_ec2_run_instances(libaws_ec2_client *client, const libaws_ec2_run_spec *spec,
                      libaws_ec2_run_result *out)
{
    if (client == NULL || out == NULL) {
        return EINVAL;
    }
    int rc = validate_run_spec(spec);
    if (rc != 0) {
        return rc;
    }

    libaws_ec2_params params;
    libaws_ec2_params_init(&params);
    rc = build_run_request(spec, &params);
    if (rc == 0) {
        libaws_resp response = {0};
        rc = libaws_ec2_call(client, "RunInstances", &params, &response);
        if (rc == 0) {
            libaws_ec2_xml_span document = {response.body,
                                     response.body + response.body_len};
            libaws_ec2_xml_span set;
            const char *next = NULL;
            libaws_ec2_instance instance;
            if (!libaws_ec2_xml_next(document.begin, document.end, "instancesSet", &set,
                              &next) ||
                !libaws_ec2_xml_next(set.begin, set.end, "item", &set, &next) ||
                !parse_instance(&set, &instance)) {
                rc = EBADMSG;
            } else {
                memset(out, 0, sizeof(*out));
                memcpy(out->instance_id, instance.instance_id,
                       sizeof(out->instance_id));
                memcpy(out->state, instance.state, sizeof(out->state));
                memcpy(out->private_ip, instance.private_ip,
                       sizeof(out->private_ip));
                memcpy(out->public_ip, instance.public_ip,
                       sizeof(out->public_ip));
            }
        }
        libaws_resp_free(&response);
    }
    libaws_ec2_params_free(&params);
    return rc;
}

/* ------------------------------------------------------------------------- */
/* DescribeInstances                                                         */
/* ------------------------------------------------------------------------- */

static int validate_filters(const libaws_ec2_filter *filters, size_t filter_count)
{
    if (filter_count > 0 && filters == NULL) {
        return EINVAL;
    }
    for (size_t i = 0; i < filter_count; i++) {
        if (!nonempty(filters[i].name) || filters[i].value_count == 0 ||
            filters[i].values == NULL) {
            return EINVAL;
        }
        for (size_t j = 0; j < filters[i].value_count; j++) {
            if (filters[i].values[j] == NULL) {
                return EINVAL;
            }
        }
    }
    return 0;
}

static int build_describe_request(const libaws_ec2_filter *filters,
                                  size_t filter_count, libaws_ec2_params *params)
{
    int rc = 0;
    char key[64];

    rc |= libaws_ec2_params_add(params, "Action", "DescribeInstances");
    rc |= libaws_ec2_params_add(params, "Version", LIBAWS_EC2_API_VERSION);
    for (size_t i = 0; i < filter_count; i++) {
        snprintf(key, sizeof(key), "Filter.%zu.Name", i + 1);
        rc |= libaws_ec2_params_add(params, key, filters[i].name);
        for (size_t j = 0; j < filters[i].value_count; j++) {
            snprintf(key, sizeof(key), "Filter.%zu.Value.%zu", i + 1, j + 1);
            rc |= libaws_ec2_params_add(params, key, filters[i].values[j]);
        }
    }
    return rc != 0 ? ENOMEM : 0;
}

static int collect_instance_set(const libaws_ec2_xml_span *set,
                                libaws_ec2_instance_list *out)
{
    const char *cursor = set->begin;
    while (cursor < set->end) {
        libaws_ec2_xml_span item;
        if (!libaws_ec2_xml_next(cursor, set->end, "item", &item, &cursor)) {
            break;
        }
        libaws_ec2_instance instance;
        if (!parse_instance(&item, &instance)) {
            continue;
        }
        int rc = instance_list_append(out, &instance);
        if (rc != 0) {
            return rc;
        }
    }
    return 0;
}

static int parse_describe_response(const libaws_resp *response,
                                   libaws_ec2_instance_list *out)
{
    if (response->body == NULL) {
        return EBADMSG;
    }
    libaws_ec2_xml_span document = {response->body, response->body + response->body_len};
    libaws_ec2_xml_span section;
    const char *next = NULL;

    if (libaws_ec2_xml_next(document.begin, document.end, "reservationSet", &section,
                     &next)) {
        const char *reservation = section.begin;
        while (reservation < section.end) {
            libaws_ec2_xml_span item;
            if (!libaws_ec2_xml_next(reservation, section.end, "item", &item,
                              &reservation)) {
                break;
            }
            libaws_ec2_xml_span instances;
            const char *instance_next = NULL;
            if (!libaws_ec2_xml_next(item.begin, item.end, "instancesSet", &instances,
                              &instance_next)) {
                continue;
            }
            int rc = collect_instance_set(&instances, out);
            if (rc != 0) {
                return rc;
            }
        }
        return 0;
    }

    if (libaws_ec2_xml_next(document.begin, document.end, "instancesSet", &section,
                     &next)) {
        return collect_instance_set(&section, out);
    }
    return EBADMSG;
}

int libaws_ec2_describe_instances(libaws_ec2_client *client, const libaws_ec2_filter *filters,
                           size_t filter_count, libaws_ec2_instance_list *out)
{
    if (client == NULL || out == NULL) {
        return EINVAL;
    }
    int rc = validate_filters(filters, filter_count);
    if (rc != 0) {
        return rc;
    }

    libaws_ec2_params params;
    libaws_ec2_params_init(&params);
    rc = build_describe_request(filters, filter_count, &params);
    if (rc == 0) {
        libaws_resp response = {0};
        rc = libaws_ec2_call(client, "DescribeInstances", &params, &response);
        if (rc == 0) {
            libaws_ec2_instance_list parsed = {0};
            rc = parse_describe_response(&response, &parsed);
            if (rc == 0) {
                *out = parsed;
                parsed.items = NULL;
                parsed.count = 0;
            }
            libaws_ec2_instance_list_free(&parsed);
        }
        libaws_resp_free(&response);
    }
    libaws_ec2_params_free(&params);
    return rc;
}

/* ------------------------------------------------------------------------- */
/* TerminateInstances                                                        */
/* ------------------------------------------------------------------------- */

static int build_terminate_request(const char *const *instance_ids,
                                   size_t instance_id_count, int dry_run,
                                   libaws_ec2_params *params)
{
    int rc = 0;
    char key[64];

    rc |= libaws_ec2_params_add(params, "Action", "TerminateInstances");
    rc |= libaws_ec2_params_add(params, "Version", LIBAWS_EC2_API_VERSION);
    for (size_t i = 0; i < instance_id_count; i++) {
        snprintf(key, sizeof(key), "InstanceId.%zu", i + 1);
        rc |= libaws_ec2_params_add(params, key, instance_ids[i]);
    }
    if (dry_run) {
        rc |= libaws_ec2_params_add(params, "DryRun", "true");
    }
    return rc != 0 ? ENOMEM : 0;
}

static int validate_terminate_ids(const char *const *instance_ids,
                                  size_t instance_id_count)
{
    if (instance_ids == NULL || instance_id_count == 0) {
        return EINVAL;
    }
    for (size_t i = 0; i < instance_id_count; i++) {
        if (!nonempty(instance_ids[i])) {
            return EINVAL;
        }
    }
    return 0;
}

static const char *response_request_id_or_none(const libaws_resp *response)
{
    if (response == NULL) {
        return "none";
    }
    const char *id = libaws_resp_header(response, "x-amzn-RequestId");
    if (id == NULL || id[0] == '\0') {
        id = libaws_resp_header(response, "x-amz-request-id");
    }
    return (id != NULL && id[0] != '\0') ? id : "none";
}

static void bounded_body_prefix(const char *body, size_t body_len, char *out,
                                size_t cap)
{
    if (cap == 0) {
        return;
    }
    if (body == NULL || body_len == 0) {
        out[0] = '\0';
        return;
    }
    size_t limit = body_len < cap - 1 ? body_len : cap - 1;
    size_t written = 0;
    for (size_t i = 0; i < limit && written + 1 < cap; i++) {
        unsigned char c = (unsigned char)body[i];
        if (c >= 0x20 && c <= 0x7e && c != '"' && c != '\\') {
            out[written++] = (char)c;
        } else {
            out[written++] = '.';
        }
    }
    out[written] = '\0';
}

static void log_dry_run_failure(int rc, const libaws_resp *response,
                                const libaws_aws_error *info)
{
    char status_buf[32];
    const char *code = "none";
    const char *message = "none";
    const char *request_id = "none";

    if (response != NULL && response->status != 0) {
        snprintf(status_buf, sizeof(status_buf), "%ld", response->status);
    } else if (info != NULL && info->http_status != 0) {
        snprintf(status_buf, sizeof(status_buf), "%ld", info->http_status);
    } else {
        snprintf(status_buf, sizeof(status_buf), "%s", "none");
    }
    if (info != NULL) {
        if (info->code[0] != '\0') {
            code = info->code;
        }
        if (info->message[0] != '\0') {
            message = info->message;
        }
        if (info->request_id[0] != '\0') {
            request_id = info->request_id;
        }
    }
    if (strcmp(request_id, "none") == 0 && response != NULL) {
        request_id = response_request_id_or_none(response);
    }
    fprintf(stderr,
            "libaws: ec2 TerminateInstances dry-run failed: rc=%d (%s) "
            "http_status=%s code=%s message=%s request_id=%s "
            "dry_run_confirmed=0\n",
            rc, libaws_errno_name(rc), status_buf, code, message, request_id);
}

int libaws_ec2_terminate_instances_dry_run(libaws_ec2_client *client,
                                           const char *const *instance_ids,
                                           size_t instance_id_count,
                                           libaws_aws_error *error_out)
{
    if (error_out != NULL) {
        memset(error_out, 0, sizeof(*error_out));
    }
    if (client == NULL) {
        log_dry_run_failure(EINVAL, NULL, NULL);
        return EINVAL;
    }
    int rc = validate_terminate_ids(instance_ids, instance_id_count);
    if (rc != 0) {
        log_dry_run_failure(rc, NULL, NULL);
        return rc;
    }

    libaws_ec2_params params;
    libaws_ec2_params_init(&params);
    rc = build_terminate_request(instance_ids, instance_id_count, 1, &params);
    if (rc != 0) {
        log_dry_run_failure(rc, NULL, NULL);
    } else {
        libaws_resp response = {0};
        libaws_aws_error info = {0};
        int have_info = 0;
        rc = libaws_ec2_call_raw(client, &params, &response);
        if (rc == 0) {
            if (response.status >= 200 && response.status < 300) {
                /* DryRun=true should never succeed with 2xx; treat as an
                 * unexpected response and never as authorization. */
                char prefix[129];
                bounded_body_prefix(response.body, response.body_len, prefix,
                                    sizeof(prefix));
                const char *rid = response_request_id_or_none(&response);
                fprintf(stderr,
                        "libaws: ec2 TerminateInstances dry-run unexpected 2xx: "
                        "http_status=%ld request_id=%s body_prefix=\"%s\"\n",
                        response.status, rid, prefix);
                info.http_status = response.status;
                snprintf(info.request_id, sizeof(info.request_id), "%s", rid);
                have_info = 1;
                rc = EIO;
            } else {
                (void)libaws_resp_error_info(&response, &info);
                have_info = 1;
                if (error_out != NULL) {
                    *error_out = info;
                }
                if (strcmp(info.code, "DryRunOperation") == 0) {
                    rc = 0;
                    fprintf(stderr,
                            "libaws: ec2 TerminateInstances dry-run confirmed: "
                            "http_status=%ld code=%s request_id=%s "
                            "dry_run_confirmed=1\n",
                            info.http_status,
                            info.code[0] != '\0' ? info.code : "DryRunOperation",
                            info.request_id[0] != '\0' ? info.request_id
                                                        : "none");
                } else if (strcmp(info.code, "UnauthorizedOperation") == 0) {
                    rc = EACCES;
                } else {
                    rc = LIBAWS_EC2_ERR_AWS_API;
                }
            }
            if (rc != 0) {
                log_dry_run_failure(rc, &response,
                                    have_info ? &info : NULL);
            }
        } else {
            log_dry_run_failure(rc, NULL, NULL);
        }
        libaws_resp_free(&response);
    }
    libaws_ec2_params_free(&params);
    return rc;
}

int libaws_ec2_terminate_instances(libaws_ec2_client *client,
                                   const char *const *instance_ids,
                                   size_t instance_id_count, int dry_run,
                                   libaws_ec2_terminate_result *out)
{
    if (client == NULL || out == NULL) {
        return EINVAL;
    }
    int rc = validate_terminate_ids(instance_ids, instance_id_count);
    if (rc != 0) {
        return rc;
    }

    if (dry_run) {
        rc = libaws_ec2_terminate_instances_dry_run(client, instance_ids,
                                                    instance_id_count, NULL);
        if (rc != 0) {
            return rc;
        }
        memset(out, 0, sizeof(*out));
        out->dry_run_confirmed = 1;
        return 0;
    }

    libaws_ec2_params params;
    libaws_ec2_params_init(&params);
    rc = build_terminate_request(instance_ids, instance_id_count, 0, &params);
    if (rc == 0) {
        libaws_resp response = {0};
        rc = libaws_ec2_call(client, "TerminateInstances", &params, &response);
        if (rc == 0) {
            rc = EBADMSG;
            if (response.body != NULL) {
                libaws_ec2_xml_span document = {response.body,
                                         response.body + response.body_len};
                libaws_ec2_xml_span set;
                const char *next = NULL;
                if (libaws_ec2_xml_next(document.begin, document.end, "instancesSet",
                                 &set, &next)) {
                    libaws_ec2_terminate_result parsed = {0};
                    rc = 0;
                    const char *cursor = set.begin;
                    while (cursor < set.end) {
                        libaws_ec2_xml_span item;
                        if (!libaws_ec2_xml_next(cursor, set.end, "item", &item,
                                          &cursor)) {
                            break;
                        }
                        libaws_ec2_terminate_entry *grown = realloc(
                            parsed.items,
                            (parsed.count + 1) * sizeof(*grown));
                        if (grown == NULL) {
                            rc = ENOMEM;
                            break;
                        }
                        parsed.items = grown;
                        libaws_ec2_terminate_entry *entry = &parsed.items[parsed.count];
                        memset(entry, 0, sizeof(*entry));
                        (void)libaws_ec2_xml_text(&item, "instanceId",
                                           entry->instance_id,
                                           sizeof(entry->instance_id));
                        libaws_ec2_xml_span state;
                        const char *state_next = NULL;
                        if (libaws_ec2_xml_next(item.begin, item.end, "currentState",
                                         &state, &state_next)) {
                            (void)libaws_ec2_xml_text(&state, "name", entry->state,
                                               sizeof(entry->state));
                        }
                        if (entry->instance_id[0] != '\0') {
                            parsed.count++;
                        }
                    }
                    if (rc == 0) {
                        *out = parsed;
                        parsed.items = NULL;
                        parsed.count = 0;
                    }
                    libaws_ec2_terminate_result_free(&parsed);
                }
            }
        }
        libaws_resp_free(&response);
    }
    libaws_ec2_params_free(&params);
    return rc;
}

/* ------------------------------------------------------------------------- */
/* Waiters                                                                   */
/* ------------------------------------------------------------------------- */

typedef struct running_wait {
    libaws_ec2_client *client;
    const char *instance_id;
    libaws_ec2_instance last;
    int observed;
} running_wait;

static int running_poll(libaws_ctx *aws, void *ud, int *done)
{
    (void)aws;
    running_wait *wait = ud;
    const char *values[] = {wait->instance_id};
    libaws_ec2_filter filter = {.name = "instance-id", .values = values, .value_count = 1};
    libaws_ec2_instance_list list = {0};

    *done = 0;
    int rc = libaws_ec2_describe_instances(wait->client, &filter, 1, &list);
    if (rc != 0) {
        return rc;
    }
    if (list.count > 0) {
        wait->last = list.items[0];
        wait->observed = 1;
        *done = strcmp(wait->last.state, "running") == 0 &&
                wait->last.public_ip[0] != '\0' &&
                strcmp(wait->last.public_ip, "0.0.0.0") != 0;
    }
    libaws_ec2_instance_list_free(&list);
    return 0;
}

int libaws_ec2_wait_running_with_public_ip(libaws_ec2_client *client, const char *instance_id,
                                    int attempts, int interval_sec,
                                    libaws_ec2_instance *out, int *timed_out)
{
    if (client == NULL || !nonempty(instance_id) || out == NULL ||
        timed_out == NULL) {
        return EINVAL;
    }

    running_wait wait = {.client = client, .instance_id = instance_id};
    int rc = libaws_wait(client->aws, running_poll, &wait, attempts, interval_sec,
                      timed_out);
    if (rc != 0) {
        return rc;
    }
    if (wait.observed) {
        *out = wait.last;
    } else {
        memset(out, 0, sizeof(*out));
    }
    return 0;
}

typedef struct terminated_wait {
    libaws_ec2_client *client;
    const char *const *instance_ids;
    size_t instance_id_count;
} terminated_wait;

static int all_terminated(const terminated_wait *wait,
                          const libaws_ec2_instance_list *list)
{
    for (size_t i = 0; i < wait->instance_id_count; i++) {
        int satisfied = 1;
        for (size_t j = 0; j < list->count; j++) {
            if (strcmp(list->items[j].instance_id, wait->instance_ids[i]) != 0) {
                continue;
            }
            satisfied = strcmp(list->items[j].state, "terminated") == 0;
            break;
        }
        if (!satisfied) {
            return 0;
        }
    }
    return 1;
}

static int terminated_poll(libaws_ctx *aws, void *ud, int *done)
{
    (void)aws;
    terminated_wait *wait = ud;
    libaws_ec2_filter filter = {
        .name = "instance-id",
        .values = wait->instance_ids,
        .value_count = wait->instance_id_count,
    };
    libaws_ec2_instance_list list = {0};

    *done = 0;
    int rc = libaws_ec2_describe_instances(wait->client, &filter, 1, &list);
    if (rc != 0) {
        return rc;
    }
    *done = all_terminated(wait, &list);
    libaws_ec2_instance_list_free(&list);
    return 0;
}

int libaws_ec2_wait_terminated(libaws_ec2_client *client, const char *const *instance_ids,
                        size_t instance_id_count, int attempts,
                        int interval_sec, int *timed_out)
{
    if (client == NULL || instance_ids == NULL || instance_id_count == 0 ||
        timed_out == NULL) {
        return EINVAL;
    }
    for (size_t i = 0; i < instance_id_count; i++) {
        if (!nonempty(instance_ids[i])) {
            return EINVAL;
        }
    }

    terminated_wait wait = {
        .client = client,
        .instance_ids = instance_ids,
        .instance_id_count = instance_id_count,
    };
    return libaws_wait(client->aws, terminated_poll, &wait, attempts, interval_sec,
                    timed_out);
}

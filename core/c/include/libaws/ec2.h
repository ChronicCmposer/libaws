#ifndef LIBAWS_CORE_EC2_EC2_H
#define LIBAWS_CORE_EC2_EC2_H

#include <stddef.h>

#include "libaws/aws.h"

#ifdef __cplusplus
extern "C" {
#endif

#define LIBAWS_EC2_INSTANCE_ID_MAX 64
#define LIBAWS_EC2_STATE_NAME_MAX 32
#define LIBAWS_EC2_IP_MAX 64
#define LIBAWS_EC2_TYPE_MAX 64
#define LIBAWS_EC2_IMAGE_ID_MAX 64
#define LIBAWS_EC2_TAG_KEY_MAX 128
#define LIBAWS_EC2_TAG_VALUE_MAX 256
#define LIBAWS_EC2_MAX_TAGS 24
#define LIBAWS_EC2_IMAGE_NAME_MAX 256
#define LIBAWS_EC2_ARCH_MAX 32
#define LIBAWS_EC2_ERROR_CODE_MAX 128

#define LIBAWS_EC2_ERR_AWS_API 121

typedef struct libaws_ec2_tag {
    char key[LIBAWS_EC2_TAG_KEY_MAX];
    char value[LIBAWS_EC2_TAG_VALUE_MAX];
} libaws_ec2_tag;

typedef struct libaws_ec2_instance {
    char instance_id[LIBAWS_EC2_INSTANCE_ID_MAX];
    char state[LIBAWS_EC2_STATE_NAME_MAX];
    char image_id[LIBAWS_EC2_IMAGE_ID_MAX];
    char instance_type[LIBAWS_EC2_TYPE_MAX];
    char public_ip[LIBAWS_EC2_IP_MAX];
    char private_ip[LIBAWS_EC2_IP_MAX];
    libaws_ec2_tag tags[LIBAWS_EC2_MAX_TAGS];
    size_t tag_count;
} libaws_ec2_instance;

typedef struct libaws_ec2_instance_list {
    libaws_ec2_instance *items;
    size_t count;
} libaws_ec2_instance_list;

typedef struct libaws_ec2_filter {
    const char *name;
    const char *const *values;
    size_t value_count;
} libaws_ec2_filter;

typedef struct libaws_ec2_image {
    char image_id[LIBAWS_EC2_IMAGE_ID_MAX];
    char state[LIBAWS_EC2_STATE_NAME_MAX];
    char name[LIBAWS_EC2_IMAGE_NAME_MAX];
    char architecture[LIBAWS_EC2_ARCH_MAX];
    char root_device_name[LIBAWS_EC2_TYPE_MAX];
} libaws_ec2_image;

typedef struct libaws_ec2_image_list {
    libaws_ec2_image *items;
    size_t count;
} libaws_ec2_image_list;

typedef struct libaws_ec2_run_spec {
    const char *ami_id;
    const char *instance_type;
    const char *key_name;
    const char *subnet_id;
    const char *security_group_id;
    const char *instance_profile_name;
    const char *client_token;
    const char *project;
    const char *name;
    const char *launch_nonce;
    const char *launch_nonce_tag_key;
    const char *root_device_name;
    const char *root_volume_type;
    int root_volume_size_gb;
    int spot;
} libaws_ec2_run_spec;

typedef struct libaws_ec2_run_result {
    char instance_id[LIBAWS_EC2_INSTANCE_ID_MAX];
    char state[LIBAWS_EC2_STATE_NAME_MAX];
    char private_ip[LIBAWS_EC2_IP_MAX];
    char public_ip[LIBAWS_EC2_IP_MAX];
} libaws_ec2_run_result;

typedef struct libaws_ec2_terminate_entry {
    char instance_id[LIBAWS_EC2_INSTANCE_ID_MAX];
    char state[LIBAWS_EC2_STATE_NAME_MAX];
} libaws_ec2_terminate_entry;

typedef struct libaws_ec2_terminate_result {
    libaws_ec2_terminate_entry *items;
    size_t count;

    int dry_run_confirmed;
} libaws_ec2_terminate_result;

typedef struct libaws_ec2_client libaws_ec2_client;

int libaws_ec2_client_init(libaws_ec2_client **out, libaws_ctx *aws, const char *region);

void libaws_ec2_client_free(libaws_ec2_client *client);

int libaws_ec2_run_instances(libaws_ec2_client *client, const libaws_ec2_run_spec *spec,
                      libaws_ec2_run_result *out);

int libaws_ec2_describe_instances(libaws_ec2_client *client, const libaws_ec2_filter *filters,
                           size_t filter_count, libaws_ec2_instance_list *out);

int libaws_ec2_describe_images(libaws_ec2_client *client, const char *const *image_ids,
                        size_t image_id_count, libaws_ec2_image_list *out);

int libaws_ec2_terminate_instances(libaws_ec2_client *client,
                                   const char *const *instance_ids,
                                   size_t instance_id_count, int dry_run,
                                   libaws_ec2_terminate_result *out);

int libaws_ec2_terminate_instances_dry_run(libaws_ec2_client *client,
                                           const char *const *instance_ids,
                                           size_t instance_id_count,
                                           libaws_aws_error *error_out);

int libaws_ec2_get_console_output(libaws_ec2_client *client, const char *instance_id,
                           char **output_out);

int libaws_ec2_tag_instances(libaws_ec2_client *client, const char *const *instance_ids,
                      size_t instance_id_count, const libaws_ec2_tag *tags,
                      size_t tag_count);

int libaws_ec2_untag_instances(libaws_ec2_client *client, const char *const *instance_ids,
                        size_t instance_id_count,
                        const char *const *tag_keys, size_t tag_key_count);

int libaws_ec2_wait_running_with_public_ip(libaws_ec2_client *client, const char *instance_id,
                                    int attempts, int interval_sec,
                                    libaws_ec2_instance *out, int *timed_out);

int libaws_ec2_wait_terminated(libaws_ec2_client *client, const char *const *instance_ids,
                        size_t instance_id_count, int attempts,
                        int interval_sec, int *timed_out);

const char *libaws_ec2_instance_tag(const libaws_ec2_instance *instance, const char *key);

void libaws_ec2_instance_list_free(libaws_ec2_instance_list *list);
void libaws_ec2_image_list_free(libaws_ec2_image_list *list);
void libaws_ec2_terminate_result_free(libaws_ec2_terminate_result *result);
void libaws_ec2_string_free(char *string);

#ifdef __cplusplus
}
#endif

#endif

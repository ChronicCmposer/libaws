#ifndef LIBAWS_CORE_SSM_SSM_H
#define LIBAWS_CORE_SSM_SSM_H

#include <stddef.h>

#include "libaws/aws.h"

#ifdef __cplusplus
extern "C" {
#endif

#define LIBAWS_SSM_PARAM_NAME_MAX 2048
#define LIBAWS_SSM_PARAM_TYPE_MAX 32
#define LIBAWS_SSM_PARAM_DATATYPE_MAX 32
#define LIBAWS_SSM_PARAM_ARN_MAX 512
#define LIBAWS_SSM_PARAM_LAST_MODIFIED_MAX 64
#define LIBAWS_SSM_PARAM_TIER_MAX 32
#define LIBAWS_SSM_ERROR_CODE_MAX 128

#define LIBAWS_SSM_ERR_AWS_API 121

typedef struct libaws_ssm_client libaws_ssm_client;

typedef struct libaws_ssm_parameter {
    char *name;
    char *type;
    char *value;
    char *arn;
    char *data_type;
    long version;
    char last_modified[LIBAWS_SSM_PARAM_LAST_MODIFIED_MAX];
} libaws_ssm_parameter;

int libaws_ssm_client_init(libaws_ssm_client **out, libaws_ctx *aws, const char *region);

void libaws_ssm_client_free(libaws_ssm_client *client);

int libaws_ssm_get_parameter(libaws_ssm_client *client, const char *name, int with_decryption,
                      libaws_ssm_parameter *out);

void libaws_ssm_parameter_free(libaws_ssm_parameter *parameter);

typedef struct libaws_ssm_put_parameter_result {
    long version;
    char tier[LIBAWS_SSM_PARAM_TIER_MAX];
} libaws_ssm_put_parameter_result;

int libaws_ssm_put_parameter(libaws_ssm_client *client, const char *name,
                             const char *value, const char *type,
                             int overwrite,
                             libaws_ssm_put_parameter_result *out);

#ifdef __cplusplus
}
#endif

#endif

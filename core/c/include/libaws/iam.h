#ifndef LIBAWS_CORE_IAM_IAM_H
#define LIBAWS_CORE_IAM_IAM_H

#include <stddef.h>

#include "libaws/aws.h"

#ifdef __cplusplus
extern "C" {
#endif

#define LIBAWS_IAM_ERR_AWS_API 121

typedef struct libaws_iam_key {
    char *user_name;
    char *access_key_id;
    char *secret_access_key;
    char *status;
    char *create_date;
} libaws_iam_key;

int libaws_iam_get_caller_identity(libaws_ctx *ctx, char **out_account, char **out_arn,
                            char **out_user_id);

int libaws_iam_list_access_keys(libaws_ctx *ctx, const char *user_name_or_null,
                         libaws_iam_key **out, size_t *out_count);

int libaws_iam_create_access_key(libaws_ctx *ctx, const char *user_name_or_null,
                          libaws_iam_key *out);

int libaws_iam_delete_access_key(libaws_ctx *ctx, const char *user_name_or_null,
                          const char *access_key_id);

void libaws_iam_key_free(libaws_iam_key *key);

void libaws_iam_keys_free(libaws_iam_key *keys, size_t count);

#ifdef __cplusplus
}
#endif

#endif

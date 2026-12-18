#ifndef LIBAWS_CORE_IAM_IAM_INTERNAL_H
#define LIBAWS_CORE_IAM_IAM_INTERNAL_H

#include <stddef.h>

#include "libaws/iam.h"

#ifdef __cplusplus
extern "C" {
#endif

#define LIBAWS_IAM_STS_API_VERSION "2011-06-15"
#define LIBAWS_IAM_API_VERSION "2010-05-08"
#define LIBAWS_IAM_SIGNING_REGION "us-east-1"

#define LIBAWS_IAM_GLOBAL_ENDPOINT "iam.amazonaws.com"
#define LIBAWS_IAM_ERROR_CODE_MAX 128
#define LIBAWS_IAM_ERROR_MESSAGE_MAX 512

#define LIBAWS_IAM_MAX_PAGES 64

typedef int (*libaws_iam_transport_fn)(libaws_ctx *aws, const libaws_req *req,
                                libaws_resp *resp, void *ud);

int libaws_iam_build_body(const char *action, const char *version,
                   const char *user_name, const char *access_key_id,
                   const char *marker, char **out_body, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif

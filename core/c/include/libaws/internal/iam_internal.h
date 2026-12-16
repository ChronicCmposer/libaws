/*
 * iam_internal.h — unit-test seams and shared constants for core/iam.
 *
 * NOT part of the frozen public surface (iam.h). Tests include this header to
 * install a fake transport and to assert the exact request shape.
 */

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
/* IAM is a global service: its Query endpoint is iam.amazonaws.com, signed for
 * us-east-1. The regional host (iam.us-east-1.amazonaws.com) rejects Query
 * POSTs with HTTP 415. STS, by contrast, keeps its regional host. */
#define LIBAWS_IAM_GLOBAL_ENDPOINT "iam.amazonaws.com"
#define LIBAWS_IAM_ERROR_CODE_MAX 128
#define LIBAWS_IAM_ERROR_MESSAGE_MAX 512

/* Upper bound on ListAccessKeys pages; IAM pages hold up to 100 keys and the
 * two-key limit is far below this, so the cap only guards against a malformed
 * or looping response. */
#define LIBAWS_IAM_MAX_PAGES 64

/*
 * Transport seam: performs one signed request. The production adapter forwards
 * to aws_request(); tests replace it with a canned-response fake. Returning a
 * non-zero code aborts the operation with that code; an HTTP response
 * (whatever its status) returns 0 with `resp` populated and owned by the
 * caller (aws_resp_free()).
 */
typedef int (*libaws_iam_transport_fn)(libaws_ctx *aws, const libaws_req *req,
                                libaws_resp *resp, void *ud);

/*
 * Build the form-encoded Query body for one IAM/STS operation. `user_name`
 * and `access_key_id` are optional (NULL = omit) and are percent-encoded.
 * Returns a heap-allocated NUL-terminated body (free(3)) and its length, or
 * NULL/0 with a positive errno-style code on failure.
 */
int libaws_iam_build_body(const char *action, const char *version,
                   const char *user_name, const char *access_key_id,
                   const char *marker, char **out_body, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* LIBAWS_CORE_IAM_IAM_INTERNAL_H */

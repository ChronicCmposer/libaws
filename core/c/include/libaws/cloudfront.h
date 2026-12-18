/*
 * cloudfront.h — AWS CloudFront invalidation client (global REST API).
 *
 * Minimal client over libaws core: SigV4-signed `CreateInvalidation`
 * (`POST /2020-05-31/distribution/<id>/invalidation`) and `GetInvalidation`
 * (`GET /2020-05-31/distribution/<id>/invalidation/<id>`), plus a bounded
 * waiter polling until the invalidation status is `Completed`.
 *
 * CloudFront's control plane is global: requests are sent to
 * `cloudfront.amazonaws.com` and signed for `us-east-1`.
 *
 * Error model: functions return 0 on success and a non-zero errno-style code
 * otherwise; out-params are untouched on failure. AWS error documents are
 * reported on stderr as `<Code>: <Message>` and translated:
 *   NoSuchDistribution / NoSuchInvalidation -> ENOENT
 *   AccessDenied / auth-class codes          -> EACCES
 *   any other AWS API error                  -> LIBAWS_CLOUDFRONT_ERR_AWS_API
 * Transport-level codes from libaws_request() propagate unchanged.
 */

#ifndef LIBAWS_CORE_CLOUDFRONT_CLOUDFRONT_H
#define LIBAWS_CORE_CLOUDFRONT_CLOUDFRONT_H

#include <stddef.h>

#include "libaws/aws.h"

#ifdef __cplusplus
extern "C" {
#endif

#define LIBAWS_CLOUDFRONT_API_VERSION "2020-05-31"
#define LIBAWS_CLOUDFRONT_GLOBAL_REGION "us-east-1"
#define LIBAWS_CLOUDFRONT_GLOBAL_HOST "cloudfront.amazonaws.com"

#define LIBAWS_CLOUDFRONT_INVALIDATION_ID_MAX 129
#define LIBAWS_CLOUDFRONT_STATUS_MAX 32
#define LIBAWS_CLOUDFRONT_CREATE_TIME_MAX 64
#define LIBAWS_CLOUDFRONT_CALLER_REFERENCE_MAX 129

/* Returned when AWS answered with an error document, matching the other
 * service modules so the CLI maps it to its AWS-API exit code. */
#define LIBAWS_CLOUDFRONT_ERR_AWS_API 121

/* Opaque client: an aws_ctx plus the invalidation transport seam. */
typedef struct libaws_cloudfront_client libaws_cloudfront_client;

/* One invalidation as returned by CreateInvalidation / GetInvalidation. */
typedef struct libaws_cloudfront_invalidation {
    char id[LIBAWS_CLOUDFRONT_INVALIDATION_ID_MAX];
    char status[LIBAWS_CLOUDFRONT_STATUS_MAX]; /* "InProgress" | "Completed" */
    char create_time[LIBAWS_CLOUDFRONT_CREATE_TIME_MAX];
    char caller_reference[LIBAWS_CLOUDFRONT_CALLER_REFERENCE_MAX];
    int completed; /* non-zero iff status == "Completed" */
} libaws_cloudfront_invalidation;

/*
 * Create a client bound to an initialized aws_ctx. The client does not own
 * `aws`. Requests always use the global CloudFront endpoint and SigV4 region
 * `us-east-1`. Returns 0, EINVAL or ENOMEM.
 */
int libaws_cloudfront_client_init(libaws_cloudfront_client **out, libaws_ctx *aws);

/* Release a client from client_init(). Safe on NULL. */
void libaws_cloudfront_client_free(libaws_cloudfront_client *client);

/*
 * CreateInvalidation for `distribution_id` with `path_count` paths (each must
 * begin with '/') and a caller-chosen `caller_reference` (idempotency token).
 * On success `*out` receives the created invalidation (status is normally
 * "InProgress"). Returns 0 or an errno-style code.
 */
int libaws_cloudfront_create_invalidation(
    libaws_cloudfront_client *client,
    const char *distribution_id,
    const char *caller_reference,
    const char *const *paths,
    size_t path_count,
    libaws_cloudfront_invalidation *out);

/*
 * GetInvalidation for one invalidation. On success `*out` receives its current
 * status and completed flag. Returns 0 or an errno-style code.
 */
int libaws_cloudfront_get_invalidation(
    libaws_cloudfront_client *client,
    const char *distribution_id,
    const char *invalidation_id,
    libaws_cloudfront_invalidation *out);

/*
 * Poll GetInvalidation through libaws_wait() until status is "Completed".
 * Returns 0 with `*timed_out == 0` when completed, 0 with `*timed_out == 1`
 * when attempts are exhausted without completion, EINTR when the context abort
 * hook cancels the wait, or a transport/API error. On a 0 return `*out` carries
 * the last observed invalidation; it is untouched on error.
 */
int libaws_cloudfront_wait_for_invalidation(
    libaws_cloudfront_client *client,
    const char *distribution_id,
    const char *invalidation_id,
    int attempts,
    int interval_sec,
    int *timed_out,
    libaws_cloudfront_invalidation *out);

#ifdef __cplusplus
}
#endif

#endif /* LIBAWS_CORE_CLOUDFRONT_CLOUDFRONT_H */

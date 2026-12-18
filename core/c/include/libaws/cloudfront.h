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

#define LIBAWS_CLOUDFRONT_ERR_AWS_API 121

typedef struct libaws_cloudfront_client libaws_cloudfront_client;

typedef struct libaws_cloudfront_invalidation {
    char id[LIBAWS_CLOUDFRONT_INVALIDATION_ID_MAX];
    char status[LIBAWS_CLOUDFRONT_STATUS_MAX];
    char create_time[LIBAWS_CLOUDFRONT_CREATE_TIME_MAX];
    char caller_reference[LIBAWS_CLOUDFRONT_CALLER_REFERENCE_MAX];
    int completed;
} libaws_cloudfront_invalidation;

int libaws_cloudfront_client_init(libaws_cloudfront_client **out, libaws_ctx *aws);

void libaws_cloudfront_client_free(libaws_cloudfront_client *client);

int libaws_cloudfront_create_invalidation(
    libaws_cloudfront_client *client,
    const char *distribution_id,
    const char *caller_reference,
    const char *const *paths,
    size_t path_count,
    libaws_cloudfront_invalidation *out);

int libaws_cloudfront_get_invalidation(
    libaws_cloudfront_client *client,
    const char *distribution_id,
    const char *invalidation_id,
    libaws_cloudfront_invalidation *out);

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

#endif

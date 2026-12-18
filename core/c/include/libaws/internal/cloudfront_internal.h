/*
 * cloudfront_internal.h — unit-test seams for core/cloudfront.
 *
 * NOT part of the frozen public surface (cloudfront.h). Tests include this
 * header to inject a fake transport and to exercise the error mapping.
 */

#ifndef LIBAWS_CORE_CLOUDFRONT_CLOUDFRONT_INTERNAL_H
#define LIBAWS_CORE_CLOUDFRONT_CLOUDFRONT_INTERNAL_H

#include <stddef.h>

#include "libaws/cloudfront.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Transport seam: performs one signed request. The production adapter forwards
 * to libaws_request(); tests replace it with a canned-response fake. Returning a
 * non-zero code aborts the operation with that code; an HTTP response (whatever
 * its status) returns 0 with `resp` populated.
 */
typedef int (*libaws_cloudfront_transport_fn)(libaws_ctx *aws, const libaws_req *req,
                                              libaws_resp *resp, void *ud);

/*
 * Test/alternate constructor: same contract as cloudfront_client_init() plus an
 * injectable transport. `aws` may be NULL for fake-transport tests.
 */
int libaws_cloudfront_client_init_with_transport(
    libaws_cloudfront_client **out,
    libaws_ctx *aws,
    libaws_cloudfront_transport_fn transport,
    void *ud);

/*
 * Map an HTTP status plus optional CloudFront error code to an errno-style
 * value. 2xx -> 0, NoSuchDistribution/NoSuchInvalidation -> ENOENT,
 * AccessDenied/auth codes -> EACCES, other non-2xx -> ERR_AWS_API.
 */
int libaws_cloudfront_status_to_errno(long status, const char *code);

#ifdef __cplusplus
}
#endif

#endif /* LIBAWS_CORE_CLOUDFRONT_CLOUDFRONT_INTERNAL_H */

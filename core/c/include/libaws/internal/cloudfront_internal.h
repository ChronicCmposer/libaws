#ifndef LIBAWS_CORE_CLOUDFRONT_CLOUDFRONT_INTERNAL_H
#define LIBAWS_CORE_CLOUDFRONT_CLOUDFRONT_INTERNAL_H

#include <stddef.h>

#include "libaws/cloudfront.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef int (*libaws_cloudfront_transport_fn)(libaws_ctx *aws, const libaws_req *req,
                                              libaws_resp *resp, void *ud);

int libaws_cloudfront_client_init_with_transport(
    libaws_cloudfront_client **out,
    libaws_ctx *aws,
    libaws_cloudfront_transport_fn transport,
    void *ud);

int libaws_cloudfront_status_to_errno(long status, const char *code);

#ifdef __cplusplus
}
#endif

#endif

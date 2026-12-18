#ifndef LIBAWS_CORE_S3_S3_INTERNAL_H
#define LIBAWS_CORE_S3_S3_INTERNAL_H

#include "libaws/s3.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef int (*libaws_s3_transport_fn)(void *ud, const libaws_req *req, libaws_resp *resp);

int libaws_s3_client_init_with_transport(libaws_s3_client **out, const char *region,
                                  libaws_s3_transport_fn transport, void *ud);

int libaws_s3_status_to_errno(long status, const char *code);

#ifdef __cplusplus
}
#endif

#endif

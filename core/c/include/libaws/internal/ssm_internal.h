#ifndef LIBAWS_CORE_SSM_SSM_INTERNAL_H
#define LIBAWS_CORE_SSM_SSM_INTERNAL_H

#include <stddef.h>

#include "libaws/ssm.h"

#ifdef __cplusplus
extern "C" {
#endif

#define LIBAWS_SSM_API_CONTENT_TYPE "application/x-amz-json-1.1"
#define LIBAWS_SSM_TARGET_PREFIX "AmazonSSM."
#define LIBAWS_SSM_REGION_MAX 64

#define LIBAWS_SSM_EXTRA_HEADER_COUNT 2

#define LIBAWS_SSM_TARGET_HEADER_MAX 160

typedef struct libaws_ssm_call {
    libaws_req req;
    const char *target;
} libaws_ssm_call;

typedef int (*libaws_ssm_transport_fn)(libaws_ctx *aws, const libaws_ssm_call *call,
                                libaws_resp *resp, void *ud);

struct libaws_ssm_client {
    libaws_ctx *aws;
    char region[LIBAWS_SSM_REGION_MAX];
    libaws_ssm_transport_fn transport;
    void *transport_ud;
};

int libaws_ssm_client_init_with_transport(libaws_ssm_client **out, libaws_ctx *aws,
                                   const char *region,
                                   libaws_ssm_transport_fn transport, void *ud);

int libaws_ssm_status_to_errno(long status, const char *code);

int libaws_ssm_build_target(const char *operation, char *out, size_t out_size);

int libaws_ssm_build_headers(const char *operation, char *target_header,
                      size_t target_header_size,
                      const char *out[LIBAWS_SSM_EXTRA_HEADER_COUNT]);

#ifdef __cplusplus
}
#endif

#endif

#ifndef LIBAWS_CORE_CFN_CFN_INTERNAL_H
#define LIBAWS_CORE_CFN_CFN_INTERNAL_H

#include "libaws/cfn.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef int (*libaws_cfn_transport_fn)(libaws_ctx *ctx, const libaws_req *req,
                                libaws_resp *resp, void *ud);

int libaws_cfn_client_create_with_transport(libaws_cfn_client **out, libaws_ctx *aws,
                                     libaws_cfn_transport_fn send, void *ud);

#ifdef __cplusplus
}
#endif

#endif

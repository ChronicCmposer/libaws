/*
 * cfn_internal.h — unit-test seam for core/cfn. Not part of the public API.
 *
 * The public client sends through libaws_request(); tests substitute a fake
 * transport to assert exact request bodies and serve fixture responses without
 * any network or credentials.
 */

#ifndef LIBAWS_CORE_CFN_CFN_INTERNAL_H
#define LIBAWS_CORE_CFN_CFN_INTERNAL_H

#include "libaws/cfn.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef int (*libaws_cfn_transport_fn)(libaws_ctx *ctx, const libaws_req *req,
                                libaws_resp *resp, void *ud);

/* Build a client whose requests are handled by `send(ctx, req, resp, ud)`.
 * `aws` may be NULL for a fake-only client (waiters still call `send`). */
int libaws_cfn_client_create_with_transport(libaws_cfn_client **out, libaws_ctx *aws,
                                     libaws_cfn_transport_fn send, void *ud);

#ifdef __cplusplus
}
#endif

#endif /* LIBAWS_CORE_CFN_CFN_INTERNAL_H */

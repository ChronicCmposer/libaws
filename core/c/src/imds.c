/*
 * imds.c — own-instance identity helpers over IMDSv2.
 */

#include "libaws/imds.h"
#include "libaws/internal/aws_internal.h"

int libaws_imdsv2_get_instance_id(libaws_ctx *ctx, char *out, size_t out_cap)
{
    return libaws_imdsv2_fetch_identity(ctx, NULL,
                                        "/latest/meta-data/instance-id", out,
                                        out_cap);
}

int libaws_imdsv2_get_region(libaws_ctx *ctx, char *out, size_t out_cap)
{
    return libaws_imdsv2_fetch_identity(ctx, NULL,
                                        "/latest/meta-data/placement/region",
                                        out, out_cap);
}

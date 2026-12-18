#ifndef LIBAWS_IMDS_H
#define LIBAWS_IMDS_H

#include <stddef.h>

#include "libaws/aws.h"

#ifdef __cplusplus
extern "C" {
#endif

int libaws_imdsv2_get_instance_id(libaws_ctx *ctx, char *out, size_t out_cap);

int libaws_imdsv2_get_region(libaws_ctx *ctx, char *out, size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif

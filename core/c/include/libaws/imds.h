/*
 * imds.h — IMDSv2 own-instance identity helpers (instance-id and region).
 */

#ifndef LIBAWS_IMDS_H
#define LIBAWS_IMDS_H

#include <stddef.h>

#include "libaws/aws.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Fetch this instance's EC2 instance-id via IMDSv2 into `out`. */
int libaws_imdsv2_get_instance_id(libaws_ctx *ctx, char *out, size_t out_cap);

/* Fetch this instance's EC2 region via IMDSv2 into `out`. */
int libaws_imdsv2_get_region(libaws_ctx *ctx, char *out, size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif /* LIBAWS_IMDS_H */

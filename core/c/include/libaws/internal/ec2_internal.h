#ifndef LIBAWS_CORE_EC2_EC2_INTERNAL_H
#define LIBAWS_CORE_EC2_EC2_INTERNAL_H

#include <stddef.h>

#include "libaws/ec2.h"

#ifdef __cplusplus
extern "C" {
#endif

#define LIBAWS_EC2_API_VERSION "2016-11-15"

#define LIBAWS_EC2_REGION_MAX 64

typedef int (*libaws_ec2_transport_fn)(libaws_ctx *aws, const libaws_req *req,
                                libaws_resp *resp, void *ud);

struct libaws_ec2_client {
    libaws_ctx *aws;
    char region[LIBAWS_EC2_REGION_MAX];
    libaws_ec2_transport_fn transport;
    void *transport_ud;
};

typedef struct libaws_ec2_params {
    char *body;
    size_t length;
    size_t capacity;
    int oom;
} libaws_ec2_params;

void libaws_ec2_params_init(libaws_ec2_params *params);
void libaws_ec2_params_free(libaws_ec2_params *params);

int libaws_ec2_params_add(libaws_ec2_params *params, const char *name, const char *value);

int libaws_ec2_params_add_int(libaws_ec2_params *params, const char *name, long value);

int libaws_ec2_params_done(libaws_ec2_params *params, const char **body, size_t *length);

int libaws_ec2_percent_encode(const char *value, char **out);

typedef struct libaws_ec2_xml_span {
    const char *begin;
    const char *end;
} libaws_ec2_xml_span;

int libaws_ec2_xml_next(const char *cursor, const char *doc_end, const char *tag,
                 libaws_ec2_xml_span *inner, const char **next_cursor);

int libaws_ec2_xml_text(const libaws_ec2_xml_span *span, const char *tag, char *out,
                 size_t out_size);

void libaws_ec2_xml_decode(const char *text, size_t length, char *out,
                    size_t out_size);

int libaws_ec2_base64_decode(const char *input, size_t input_length, char **out);

int libaws_ec2_call(libaws_ec2_client *client, const char *action, libaws_ec2_params *params,
             libaws_resp *resp);

int libaws_ec2_call_raw(libaws_ec2_client *client, libaws_ec2_params *params,
                        libaws_resp *resp);

int libaws_ec2_report_api_error(const char *action, libaws_resp *resp);

#ifdef __cplusplus
}
#endif

#endif

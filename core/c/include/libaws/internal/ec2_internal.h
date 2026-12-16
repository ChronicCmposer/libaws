/*
 * ec2_internal.h — unit-test seams and shared helpers for core/ec2.
 *
 * NOT part of the frozen public surface (ec2.h). Tests include this header to
 * inject a fake transport and to exercise the XML/encoding helpers directly.
 */

#ifndef LIBAWS_CORE_EC2_EC2_INTERNAL_H
#define LIBAWS_CORE_EC2_EC2_INTERNAL_H

#include <stddef.h>

#include "libaws/ec2.h"

#ifdef __cplusplus
extern "C" {
#endif

/* EC2 Query API version carried by every request. */
#define LIBAWS_EC2_API_VERSION "2016-11-15"

/* Capacity of the client region field. */
#define LIBAWS_EC2_REGION_MAX 64

/*
 * Transport seam: performs one signed request. The production adapter forwards
 * to libaws_request(); tests replace it with a canned-response fake. Returning a
 * non-zero code aborts the operation with that code; an HTTP response (whatever
 * its status) returns 0 with `resp` populated.
 */
typedef int (*libaws_ec2_transport_fn)(libaws_ctx *aws, const libaws_req *req,
                                libaws_resp *resp, void *ud);

struct libaws_ec2_client {
    libaws_ctx *aws;
    char region[LIBAWS_EC2_REGION_MAX];
    libaws_ec2_transport_fn transport;
    void *transport_ud;
};

/* Growable form body: "Action=...&Version=..." plus appended parameters. */
typedef struct libaws_ec2_params {
    char *body;
    size_t length;
    size_t capacity;
    int oom;
} libaws_ec2_params;

void libaws_ec2_params_init(libaws_ec2_params *params);
void libaws_ec2_params_free(libaws_ec2_params *params);

/*
 * Append one `&<name>=<percent-encoded value>` pair. Returns 0, or ENOMEM
 * (subsequent calls become no-ops and ec2_params_done() reports the error).
 */
int libaws_ec2_params_add(libaws_ec2_params *params, const char *name, const char *value);

/*
 * Append an unencoded integer parameter (no percent-encoding needed).
 */
int libaws_ec2_params_add_int(libaws_ec2_params *params, const char *name, long value);

/*
 * Finish the body: NUL-terminate it and return the buffer/length. Ownership
 * stays with `params` until ec2_params_free(). Returns non-zero on OOM.
 */
int libaws_ec2_params_done(libaws_ec2_params *params, const char **body, size_t *length);

/* Percent-encode `value` per RFC 3986 (unreserved: A-Z a-z 0-9 - _ . ~). */
int libaws_ec2_percent_encode(const char *value, char **out);

/* A substring span inside a response document. */
typedef struct libaws_ec2_xml_span {
    const char *begin;
    const char *end;
} libaws_ec2_xml_span;

/*
 * Find the next `<tag ...> ... </tag>` block after `cursor` inside [cursor,
 * doc_end), honouring nesting of same-named tags. On success writes the inner
 * content span and the position just past the closing tag to `next_cursor`.
 * Returns 1 when found, 0 when not.
 */
int libaws_ec2_xml_next(const char *cursor, const char *doc_end, const char *tag,
                 libaws_ec2_xml_span *inner, const char **next_cursor);

/*
 * Copy the text of the first `<tag>` element inside `span` into `out`,
 * entity-decoding it. Returns 1 when found, 0 when absent. Truncates safely.
 */
int libaws_ec2_xml_text(const libaws_ec2_xml_span *span, const char *tag, char *out,
                 size_t out_size);

/* Entity-decode `length` bytes at `text` into `out` (NUL-terminated). */
void libaws_ec2_xml_decode(const char *text, size_t length, char *out,
                    size_t out_size);

/*
 * Decode standard base64 into a heap-allocated NUL-terminated string. White
 * space is ignored; invalid input yields EINVAL. Returns 0 or an errno code.
 */
int libaws_ec2_base64_decode(const char *input, size_t input_length, char **out);

/*
 * Issue `action` with `params` (which already contains Action/Version). On an
 * HTTP error response this reports the AWS error to stderr and returns
 * EC2_ERR_AWS_API. On success `resp` is populated and owned by the caller.
 */
int libaws_ec2_call(libaws_ec2_client *client, const char *action, libaws_ec2_params *params,
             libaws_resp *resp);

/* Send the request without translating non-2xx into an API error. */
int libaws_ec2_call_raw(libaws_ec2_client *client, libaws_ec2_params *params,
                        libaws_resp *resp);

/*
 * Report an AWS error document for `action` on stderr with the spec §4 hints
 * (capacity rejections, UnauthorizedOperation) and return EC2_ERR_AWS_API.
 */
int libaws_ec2_report_api_error(const char *action, libaws_resp *resp);

#ifdef __cplusplus
}
#endif

#endif /* LIBAWS_CORE_EC2_EC2_INTERNAL_H */

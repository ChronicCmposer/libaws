#ifndef LIBAWS_CORE_S3_S3_H
#define LIBAWS_CORE_S3_S3_H

#include <stddef.h>

#include "libaws/aws.h"

#ifdef __cplusplus
extern "C" {
#endif

#define LIBAWS_S3_ETAG_MAX 128
#define LIBAWS_S3_SHA256_HEX_LEN 65
#define LIBAWS_S3_DATE_MAX 64

typedef struct libaws_s3_client libaws_s3_client;

typedef struct libaws_s3_object_info {
    char *key;
    char etag[LIBAWS_S3_ETAG_MAX];
    unsigned long long size;
    char last_modified[LIBAWS_S3_DATE_MAX];
} libaws_s3_object_info;

typedef struct libaws_s3_object_list {
    libaws_s3_object_info *items;
    size_t count;
    int truncated;
    char *next_token;
} libaws_s3_object_list;

typedef struct libaws_s3_public_access_block {
    int block_public_acls;
    int ignore_public_acls;
    int block_public_policy;
    int restrict_public_buckets;
} libaws_s3_public_access_block;

int libaws_s3_client_init(libaws_s3_client **out, libaws_ctx *aws, const char *region);

void libaws_s3_client_free(libaws_s3_client *client);

int libaws_s3_put_object(libaws_s3_client *client, const char *bucket, const char *key,
                  const void *data, size_t len, const char *content_type,
                  char etag_out[LIBAWS_S3_ETAG_MAX]);

int libaws_s3_get_object(libaws_s3_client *client, const char *bucket, const char *key,
                  char **data_out, size_t *len_out);

int libaws_s3_head_object(libaws_s3_client *client, const char *bucket, const char *key,
                   unsigned long long *size_out, char etag_out[LIBAWS_S3_ETAG_MAX]);

int libaws_s3_delete_object(libaws_s3_client *client, const char *bucket, const char *key);

int libaws_s3_list_objects_v2(libaws_s3_client *client, const char *bucket, const char *prefix,
                       libaws_s3_object_list *out);

void libaws_s3_object_list_free(libaws_s3_object_list *list);

int libaws_s3_sha256_hex(const void *data, size_t len, char out[LIBAWS_S3_SHA256_HEX_LEN]);

int libaws_s3_sha256_verify(const void *data, size_t len, const char *expected_hex);

int libaws_s3_get_object_sha256(libaws_s3_client *client, const char *bucket, const char *key,
                         const char *expected_hex, char **data_out,
                         size_t *len_out);

int libaws_s3_create_bucket(libaws_s3_client *client, const char *bucket);

int libaws_s3_delete_bucket(libaws_s3_client *client, const char *bucket);

int libaws_s3_head_bucket(libaws_s3_client *client, const char *bucket);

int libaws_s3_get_bucket_location(libaws_s3_client *client, const char *bucket,
                           char *region_out, size_t region_cap);

int libaws_s3_set_versioning(libaws_s3_client *client, const char *bucket, int enabled);

int libaws_s3_get_versioning(libaws_s3_client *client, const char *bucket, int *enabled);

int libaws_s3_set_public_access_block(libaws_s3_client *client, const char *bucket,
                               const libaws_s3_public_access_block *block);

int libaws_s3_get_public_access_block(libaws_s3_client *client, const char *bucket,
                               libaws_s3_public_access_block *out);

int libaws_s3_set_encryption(libaws_s3_client *client, const char *bucket,
                      const char *algorithm, const char *kms_key_id);

int libaws_s3_get_encryption(libaws_s3_client *client, const char *bucket,
                      char *algorithm_out, size_t algorithm_cap);

int libaws_s3_put_lifecycle(libaws_s3_client *client, const char *bucket, const char *xml);

int libaws_s3_get_lifecycle(libaws_s3_client *client, const char *bucket, char **xml_out);

int libaws_s3_delete_lifecycle(libaws_s3_client *client, const char *bucket);

#ifdef __cplusplus
}
#endif

#endif

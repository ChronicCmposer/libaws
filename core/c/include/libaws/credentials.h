#ifndef LIBAWS_CREDENTIALS_H
#define LIBAWS_CREDENTIALS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct libaws_ctx libaws_ctx;

#define LIBAWS_CREDENTIAL_ERROR_MAX 256

typedef struct libaws_credential {
    char *access_key;
    char *secret_key;
    char *session_token;
    int64_t expiration_epoch;
} libaws_credential;

void libaws_credential_free(libaws_credential *credential);

int libaws_credential_copy(libaws_credential *dst,
                           const libaws_credential *src);

int libaws_credential_set(libaws_credential *out, const char *access_key,
                          const char *secret_key,
                          const char *session_token,
                          int64_t expiration_epoch);

typedef struct libaws_credential_provider {
    void *state;
    int (*get_credentials)(libaws_ctx *ctx, void *provider_opaque,
                           libaws_credential *out, char *err, size_t err_cap);
    void (*destroy)(void *provider_opaque);
} libaws_credential_provider;

void libaws_credential_set_error(char *err, size_t err_cap,
                                 const char *message);

int libaws_credential_provider_static(libaws_credential_provider *out,
                                      const char *access_key,
                                      const char *secret_key,
                                      const char *session_token,
                                      int64_t expiration_epoch);

int libaws_credential_provider_profile(libaws_credential_provider *out,
                                       const char *path, const char *profile);

int libaws_credential_provider_imdsv2(libaws_credential_provider *out,
                                      const char *endpoint_override);

#ifdef __cplusplus
}
#endif

#endif

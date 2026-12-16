/*
 * credentials.h — credential data and provider vtable.
 *
 * The context calls the provider before signing and caches the returned
 * credential until it nears `expiration_epoch`. Provider errors are reported
 * through the caller-supplied error buffer; providers must never include
 * secret material in error text.
 */

#ifndef LIBAWS_CREDENTIALS_H
#define LIBAWS_CREDENTIALS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct libaws_ctx libaws_ctx;

#define LIBAWS_CREDENTIAL_ERROR_MAX 256

/* Opaque credential value. Heap fields are released by libaws_credential_free(). */
typedef struct libaws_credential {
    char *access_key;
    char *secret_key;
    char *session_token;      /* optional, may be NULL */
    int64_t expiration_epoch; /* Unix epoch seconds; 0 means no expiration */
} libaws_credential;

/* Release heap fields and zero the struct. Safe on NULL. */
void libaws_credential_free(libaws_credential *credential);

/* Deep-copy `src` into `dst` (zero-initialise `dst` first). Returns 0 or
 * ENOMEM/EINVAL. */
int libaws_credential_copy(libaws_credential *dst,
                           const libaws_credential *src);

/*
 * Populate `out` with heap copies of the supplied fields. `out` must be
 * zero-initialised (any previous contents are released); `session_token` may
 * be NULL; `expiration_epoch` 0 means no expiration. May be called by custom
 * providers. Returns 0 or ENOMEM/EINVAL.
 */
int libaws_credential_set(libaws_credential *out, const char *access_key,
                          const char *secret_key,
                          const char *session_token,
                          int64_t expiration_epoch);

/*
 * Credential provider vtable.
 *
 *   get_credentials(ctx, provider_opaque, out, err, err_cap)
 *       Fill `out` (usually via libaws_credential_set) and return 0, or a
 *       non-zero errno-style code and optionally an error message in `err`.
 *   destroy(provider_opaque)
 *       Optional lifecycle hook called by libaws_ctx_destroy().
 *
 * `provider_opaque` is the `state` pointer below.
 */
typedef struct libaws_credential_provider {
    void *state;
    int (*get_credentials)(libaws_ctx *ctx, void *provider_opaque,
                           libaws_credential *out, char *err, size_t err_cap);
    void (*destroy)(void *provider_opaque);
} libaws_credential_provider;

/* Write a NUL-terminated error message into err/err_cap. Safe on NULL/0. */
void libaws_credential_set_error(char *err, size_t err_cap,
                                 const char *message);

/*
 * Built-in provider helpers (all optional; consumers may inject any provider
 * implementing the vtable above).
 */
int libaws_credential_provider_static(libaws_credential_provider *out,
                                      const char *access_key,
                                      const char *secret_key,
                                      const char *session_token,
                                      int64_t expiration_epoch);

/* Reads only `[profile]` from the caller-supplied INI path; no HOME policy. */
int libaws_credential_provider_profile(libaws_credential_provider *out,
                                       const char *path, const char *profile);

/*
 * IMDSv2 provider. `endpoint_override` may be NULL to use the context's
 * imds_endpoint (or the standard metadata address). The provider performs
 * token, role-name and role-credential fetches through the context transport.
 */
int libaws_credential_provider_imdsv2(libaws_credential_provider *out,
                                      const char *endpoint_override);

#ifdef __cplusplus
}
#endif

#endif /* LIBAWS_CREDENTIALS_H */

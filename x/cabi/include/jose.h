#ifndef PICATZ_JOSE_H
#define PICATZ_JOSE_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Experimental v1. Inputs are borrowed for one call. Lengths count bytes.
 * Supply valid, disjoint buffers and keep inputs immutable during a call.
 * No pointer crosses the boundary after return. No string needs a terminator. */
typedef const uint8_t *jose_v1_input;
typedef int64_t jose_v1_handle;

enum {
    JOSE_V1_OK = 0,
    JOSE_V1_ARGUMENT = -1,
    JOSE_V1_HANDLE = -2,
    JOSE_V1_REJECTED = -3,
    JOSE_V1_SHORT = -4,
    JOSE_V1_INTERNAL = -5,
    JOSE_V1_MAX_BYTES = 16384,
    JOSE_V1_MAX_JWKS = 65536
};

/* Positive handle or negative error. Copies a raw 32-byte Ed25519 public
 * key and two nonempty UTF-8 strings. Configure all three independently
 * of the token. Release each successful result with jose_v1_close. */
jose_v1_handle jose_v1_new(jose_v1_input key, size_t key_len,
                           jose_v1_input issuer, size_t issuer_len,
                           jose_v1_input audience, size_t audience_len);

/* Pin one signature algorithm and copy a trusted public JWK Set.
 * Each key needs a unique nonempty kid. Any alg must match algorithm.
 * Accepts 1 to 8 verification keys in at most JOSE_V1_MAX_JWKS bytes. */
jose_v1_handle jose_v1_new_jwks(jose_v1_input algorithm, size_t alg_len,
                                jose_v1_input jwks, size_t jwks_len,
                                jose_v1_input issuer, size_t issuer_len,
                                jose_v1_input audience, size_t audience_len);

/* Positive UTF-8 subject length or negative error. No trailing NUL.
 * On failure output is untouched. JOSE_V1_MAX_BYTES always suffices.
 * A NULL output is allowed only with zero capacity. */
int32_t jose_v1_subject(jose_v1_handle handle, jose_v1_input token,
                        size_t token_len, uint8_t *out, size_t capacity);

/* Thread safe. Calls that already obtained the verifier can finish.
 * Repeated close and subsequent lookups return JOSE_V1_HANDLE. */
int32_t jose_v1_close(jose_v1_handle handle);

#ifdef __cplusplus
}
#endif
#endif

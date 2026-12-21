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
    JOSE_V1_UNAVAILABLE = -6,
    JOSE_V1_STALE = -7,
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

/* A dynamic verifier starts unavailable. Publish authenticated snapshots
 * with increasing positive revisions and an exclusive Unix seconds deadline.
 * An explicit empty keys array withdraws all keys. */
jose_v1_handle jose_v1_new_source(jose_v1_input algorithm, size_t alg_len,
                                  jose_v1_input issuer, size_t issuer_len,
                                  jose_v1_input audience, size_t audience_len);
int32_t jose_v1_publish(jose_v1_handle handle, uint64_t revision, int64_t until,
                        jose_v1_input jwks, size_t jwks_len);

/* Permanently block the base64url SHA-256 JWK thumbprint on this dynamic
 * handle, including all aliases and future snapshots. Trusted input only. */
int32_t jose_v1_revoke_key(jose_v1_handle handle, jose_v1_input id, size_t id_len);

/* Return the signed JSON claims after bearer verification. This does not
 * require a subject. Applications must check their own required claims.
 * JOSE_V1_MAX_BYTES always suffices. No trailing NUL or partial writes. */
int32_t jose_v1_claims(jose_v1_handle handle, jose_v1_input token,
                       size_t token_len, uint8_t *out, size_t capacity);

/* Positive UTF-8 subject length or negative error. No trailing NUL.
 * On failure output is untouched. JOSE_V1_MAX_BYTES always suffices.
 * A NULL output is allowed only with zero capacity. */
int32_t jose_v1_subject(jose_v1_handle handle, jose_v1_input token,
                        size_t token_len, uint8_t *out, size_t capacity);

/* Binary JOSE operations return a byte count (including zero for an
 * authenticated empty payload) or a negative error. No partial writes.
 * Use trusted asymmetric JWKs with an explicit alg for JWS. */
enum {
    JOSE_V1_COMPACT = 1,
    JOSE_V1_JSON = 2,
    JOSE_V1_MAX_PAYLOAD = 1048576,
    JOSE_V1_MAX_WIRE = 2097152
};

int32_t jose_v1_jwk_thumbprint(jose_v1_input public_jwk, size_t key_len,
                               uint8_t *out, size_t capacity);
int32_t jose_v1_jwk_public(jose_v1_input private_jwk, size_t key_len,
                           uint8_t *out, size_t capacity);
int32_t jose_v1_jws_sign(jose_v1_input private_jwk, size_t key_len, int32_t format,
                         jose_v1_input payload, size_t len, uint8_t *out, size_t capacity);
/* Verifies JWS integrity only. Use the JWT verifier for token acceptance. */
int32_t jose_v1_jws_verify(jose_v1_input public_jwk, size_t key_len, int32_t format,
                           jose_v1_input wire, size_t len, uint8_t *out, size_t capacity);

/* Single-recipient A256GCM with a trusted JWK pinning the key algorithm.
 * Pass NULL, 0 for absent AAD. JSON also accepts explicit empty AAD.
 * Decryption requires the expected AAD and does not identify the sender. */
int32_t jose_v1_jwe_encrypt(jose_v1_input public_jwk, size_t key_len, int32_t format,
                            jose_v1_input payload, size_t len, jose_v1_input aad,
                            size_t aad_len, uint8_t *out, size_t capacity);
int32_t jose_v1_jwe_decrypt(jose_v1_input private_jwk, size_t key_len, int32_t format,
                            jose_v1_input wire, size_t len, jose_v1_input expected_aad,
                            size_t aad_len, uint8_t *out, size_t capacity);

/* Thread safe. Calls that already obtained the verifier can finish.
 * Repeated close and subsequent lookups return JOSE_V1_HANDLE. */
int32_t jose_v1_close(jose_v1_handle handle);

#ifdef __cplusplus
}
#endif
#endif

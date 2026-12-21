package main

/*
#include "include/jose.h"
*/
import "C"

import (
	"errors"
	"unsafe"

	"github.com/picatz/jose/pkg/jwa"
)

//export jose_v1_new_source
func jose_v1_new_source(algorithm C.jose_v1_input, algLen C.size_t, issuer C.jose_v1_input, issuerLen C.size_t, audience C.jose_v1_input, audienceLen C.size_t) (result C.jose_v1_handle) {
	defer func() {
		if recover() != nil {
			result = C.JOSE_V1_INTERNAL
		}
	}()
	alg := jwa.Algorithm(text(algorithm, algLen))
	iss, aud := text(issuer, issuerLen), text(audience, audienceLen)
	if !jwa.IsAsymmetricSignature(alg) || alg == jwa.EdDSA || !validText(iss) || !validText(aud) {
		return C.JOSE_V1_ARGUMENT
	}
	return C.jose_v1_handle(add(dynamic(alg, iss, aud)))
}

//export jose_v1_publish
func jose_v1_publish(handle C.jose_v1_handle, revision C.uint64_t, until C.int64_t, data C.jose_v1_input, size C.size_t) (result C.int32_t) {
	defer func() {
		if recover() != nil {
			result = C.JOSE_V1_INTERNAL
		}
	}()
	e := lookup(int64(handle))
	if e == nil {
		return C.JOSE_V1_HANDLE
	}
	if e.source == nil || data == nil || size == 0 || size > C.JOSE_V1_MAX_JWKS {
		return C.JOSE_V1_ARGUMENT
	}
	err := e.publish(uint64(revision), int64(until), C.GoBytes(unsafe.Pointer(data), C.int(size)))
	if errors.Is(err, errStale) {
		return C.JOSE_V1_STALE
	}
	if err != nil {
		return C.JOSE_V1_ARGUMENT
	}
	return C.JOSE_V1_OK
}

//export jose_v1_revoke_key
func jose_v1_revoke_key(handle C.jose_v1_handle, id C.jose_v1_input, size C.size_t) (result C.int32_t) {
	defer func() {
		if recover() != nil {
			result = C.JOSE_V1_INTERNAL
		}
	}()
	e := lookup(int64(handle))
	if e == nil {
		return C.JOSE_V1_HANDLE
	}
	if e.source == nil || size != 43 || e.revoke(text(id, size)) != nil {
		return C.JOSE_V1_ARGUMENT
	}
	return C.JOSE_V1_OK
}

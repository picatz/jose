package main

/*
#include "include/jose.h"
*/
import "C"

import (
	"encoding/json/v2"
	"unsafe"

	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwk"
	"github.com/picatz/jose/pkg/jwk/thumbprint"
)

// No foreign memory is retained. Only form a slice of the actual result.
func output(out *C.uint8_t, capacity C.size_t, data []byte) C.int32_t {
	if out == nil && capacity != 0 {
		return C.JOSE_V1_ARGUMENT
	}
	if C.size_t(len(data)) > capacity {
		return C.JOSE_V1_SHORT
	}
	if len(data) > 0 {
		copy(unsafe.Slice((*byte)(unsafe.Pointer(out)), len(data)), data)
	}
	return C.int32_t(len(data))
}

func readKey(p C.jose_v1_input, n C.size_t) (jwk.Key, error) {
	if p == nil || n == 0 || n > C.JOSE_V1_MAX_JWKS {
		return nil, errKeys
	}
	raw := C.GoBytes(unsafe.Pointer(p), C.int(n))
	defer clear(raw)
	var key jwk.Key
	if err := json.Unmarshal(raw, &key); err != nil || key == nil {
		return nil, errKeys
	}
	return key, nil
}

// Require the configured JWK to authorize this operation. This profile
// accepts a single purpose and never looks up keys from message headers.
func permitted(k jwk.Key, use, op string) bool {
	if u, ok := k[jwk.PublicKeyUse]; ok && u != use {
		return false
	}
	if raw, ok := k[jwk.KeyOperations]; ok {
		ops, ok := raw.([]any)
		if !ok || len(ops) != 1 || ops[0] != op {
			return false
		}
	}
	return true
}

func algorithm(k jwk.Key) jwa.Algorithm {
	alg, _ := k[jwk.Algorithm].(string)
	return jwa.Algorithm(alg)
}

//export jose_v1_jwk_thumbprint
func jose_v1_jwk_thumbprint(p C.jose_v1_input, n C.size_t, out *C.uint8_t, capacity C.size_t) (result C.int32_t) {
	defer func() {
		if recover() != nil {
			result = C.JOSE_V1_INTERNAL
		}
	}()
	k, err := readKey(p, n)
	if err != nil || jwk.IsPrivate(k) {
		return C.JOSE_V1_ARGUMENT
	}
	pub, err := jwk.PublicKey(k)
	if err != nil {
		return C.JOSE_V1_ARGUMENT
	}
	id, err := thumbprint.FromPublicKey(pub)
	if err != nil {
		return C.JOSE_V1_ARGUMENT
	}
	return output(out, capacity, []byte(id))
}

//export jose_v1_jwk_public
func jose_v1_jwk_public(p C.jose_v1_input, n C.size_t, out *C.uint8_t, capacity C.size_t) (result C.int32_t) {
	defer func() {
		if recover() != nil {
			result = C.JOSE_V1_INTERNAL
		}
	}()
	k, err := readKey(p, n)
	if err != nil {
		return C.JOSE_V1_ARGUMENT
	}
	private, err := jwk.PrivateKey(k)
	if err != nil {
		return C.JOSE_V1_ARGUMENT
	}
	public, err := jwk.PublicValue(private)
	if err != nil {
		return C.JOSE_V1_ARGUMENT
	}
	data, err := json.Marshal(public)
	if err != nil {
		return C.JOSE_V1_INTERNAL
	}
	return output(out, capacity, data)
}

package main

/*
#include "include/jose.h"
*/
import "C"

import (
	"crypto"
	"unsafe"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwk"
	"github.com/picatz/jose/pkg/jws"
)

//export jose_v1_jws_sign
func jose_v1_jws_sign(p C.jose_v1_input, n C.size_t, format C.int32_t, data C.jose_v1_input, size C.size_t, out *C.uint8_t, capacity C.size_t) (result C.int32_t) {
	defer func() {
		if recover() != nil {
			result = C.JOSE_V1_INTERNAL
		}
	}()
	if size > C.JOSE_V1_MAX_PAYLOAD || data == nil && size != 0 {
		return C.JOSE_V1_ARGUMENT
	}
	k, err := readKey(p, n)
	if err != nil || !permitted(k, "sig", "sign") {
		return C.JOSE_V1_ARGUMENT
	}
	private, err := jwk.PrivateKey(k)
	signer, ok := private.(crypto.Signer)
	alg := algorithm(k)
	if err != nil || !ok || !matches(signer.Public(), alg) {
		return C.JOSE_V1_ARGUMENT
	}
	protected := header.Parameters{header.Algorithm: alg}
	payload := C.GoBytes(unsafe.Pointer(data), C.int(size))
	defer clear(payload)
	var wire []byte
	switch format {
	case C.JOSE_V1_COMPACT:
		s, err := jws.New(protected, payload, signer)
		if err != nil {
			return C.JOSE_V1_INTERNAL
		}
		wire = []byte(s.String())
	case C.JOSE_V1_JSON:
		s, err := jws.SignJSON(payload, jws.JSONSigner{Protected: protected, Key: signer})
		if err != nil {
			return C.JOSE_V1_INTERNAL
		}
		wire, err = s.Flattened()
		if err != nil {
			return C.JOSE_V1_INTERNAL
		}
	default:
		return C.JOSE_V1_ARGUMENT
	}
	return output(out, capacity, wire)
}

//export jose_v1_jws_verify
func jose_v1_jws_verify(p C.jose_v1_input, n C.size_t, format C.int32_t, data C.jose_v1_input, size C.size_t, out *C.uint8_t, capacity C.size_t) (result C.int32_t) {
	defer func() {
		if recover() != nil {
			result = C.JOSE_V1_INTERNAL
		}
	}()
	if data == nil || size > C.JOSE_V1_MAX_WIRE {
		return C.JOSE_V1_ARGUMENT
	}
	k, err := readKey(p, n)
	if err != nil || jwk.IsPrivate(k) || !permitted(k, "sig", "verify") {
		return C.JOSE_V1_ARGUMENT
	}
	key, err := jwk.PublicKey(k)
	alg := algorithm(k)
	if err != nil || !matches(key, alg) {
		return C.JOSE_V1_ARGUMENT
	}
	var payload []byte
	switch format {
	case C.JOSE_V1_COMPACT:
		s, err := jws.Parse(C.GoStringN((*C.char)(unsafe.Pointer(data)), C.int(size)))
		if err != nil {
			return C.JOSE_V1_REJECTED
		}
		got, err := s.Header.Algorithm()
		if err != nil || got != alg || s.Verify(key) != nil {
			return C.JOSE_V1_REJECTED
		}
		payload = s.Payload
	case C.JOSE_V1_JSON:
		s, err := jws.ParseJSON(C.GoBytes(unsafe.Pointer(data), C.int(size)))
		if err != nil {
			return C.JOSE_V1_REJECTED
		}
		i, err := s.Verify(key, alg)
		if err != nil {
			return C.JOSE_V1_REJECTED
		}
		got, err := s.Signatures[i].Protected.Algorithm()
		if err != nil || got != alg {
			return C.JOSE_V1_REJECTED
		}
		payload = s.Payload
	default:
		return C.JOSE_V1_ARGUMENT
	}
	if len(payload) > C.JOSE_V1_MAX_PAYLOAD {
		return C.JOSE_V1_REJECTED
	}
	return output(out, capacity, payload)
}

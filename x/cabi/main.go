// Command cabi builds the experimental native JWT verifier as a shared library.
package main

/*
#include "include/jose.h"
*/
import "C"

import (
	"context"
	"crypto/ed25519"
	"encoding/json/jsontext"
	"math"
	"strings"
	"sync"
	"unicode/utf8"
	"unsafe"

	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwt"
)

func main() {}

type identity struct {
	Subject string `json:"sub"`
}

type verifier = jwt.TypedVerifier[identity]

// Never recycle an ID. A stale handle must never select another issuer.
var handles = struct {
	sync.RWMutex
	last int64
	live map[int64]*entry
}{live: make(map[int64]*entry)}

func register(v *verifier) int64 { return add(&entry{verifier: v}) }

func add(v *entry) int64 {
	handles.Lock()
	defer handles.Unlock()
	if handles.last == math.MaxInt64 {
		return C.JOSE_V1_INTERNAL
	}
	handles.last++
	handles.live[handles.last] = v
	return handles.last
}

func lookup(id int64) *entry {
	handles.RLock()
	defer handles.RUnlock()
	return handles.live[id]
}

func validText(s string) bool {
	return s != "" && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

func text(p C.jose_v1_input, n C.size_t) string {
	if p == nil || n == 0 || n > C.JOSE_V1_MAX_BYTES {
		return ""
	}
	return C.GoStringN((*C.char)(unsafe.Pointer(p)), C.int(n))
}

//export jose_v1_new
func jose_v1_new(key C.jose_v1_input, keyLen C.size_t, issuer C.jose_v1_input, issuerLen C.size_t, audience C.jose_v1_input, audienceLen C.size_t) (result C.jose_v1_handle) {
	defer func() {
		if recover() != nil {
			result = C.JOSE_V1_INTERNAL
		}
	}()
	if key == nil || keyLen != ed25519.PublicKeySize {
		return C.JOSE_V1_ARGUMENT
	}
	iss, aud := text(issuer, issuerLen), text(audience, audienceLen)
	if !validText(iss) || !validText(aud) {
		return C.JOSE_V1_ARGUMENT
	}
	public := ed25519.PublicKey(C.GoBytes(unsafe.Pointer(key), ed25519.PublicKeySize))
	keys := jwt.Keys{{Algorithm: jwa.Ed25519, Public: public}}
	return C.jose_v1_handle(register(policy(jwa.Ed25519, keys, iss, aud)))
}

//export jose_v1_new_jwks
func jose_v1_new_jwks(algorithm C.jose_v1_input, algLen C.size_t, data C.jose_v1_input, size C.size_t, issuer C.jose_v1_input, issuerLen C.size_t, audience C.jose_v1_input, audienceLen C.size_t) (result C.jose_v1_handle) {
	defer func() {
		if recover() != nil {
			result = C.JOSE_V1_INTERNAL
		}
	}()
	alg := jwa.Algorithm(text(algorithm, algLen))
	iss, aud := text(issuer, issuerLen), text(audience, audienceLen)
	if !jwa.IsAsymmetricSignature(alg) || alg == jwa.EdDSA || !validText(iss) || !validText(aud) || data == nil || size == 0 || size > C.JOSE_V1_MAX_JWKS {
		return C.JOSE_V1_ARGUMENT
	}
	keys, err := parseKeys(C.GoBytes(unsafe.Pointer(data), C.int(size)), alg)
	if err != nil {
		return C.JOSE_V1_ARGUMENT
	}
	return C.jose_v1_handle(register(policy(alg, keys, iss, aud)))
}

//export jose_v1_subject
func jose_v1_subject(handle C.jose_v1_handle, token C.jose_v1_input, tokenLen C.size_t, out *C.uint8_t, capacity C.size_t) (result C.int32_t) {
	return verifyBearer(handle, token, tokenLen, out, capacity, false)
}

//export jose_v1_claims
func jose_v1_claims(handle C.jose_v1_handle, token C.jose_v1_input, tokenLen C.size_t, out *C.uint8_t, capacity C.size_t) (result C.int32_t) {
	return verifyBearer(handle, token, tokenLen, out, capacity, true)
}

func verifyBearer(handle C.jose_v1_handle, token C.jose_v1_input, tokenLen C.size_t, out *C.uint8_t, capacity C.size_t, all bool) (result C.int32_t) {
	defer func() {
		if recover() != nil {
			result = C.JOSE_V1_INTERNAL
		}
	}()
	if token == nil || out == nil && capacity != 0 {
		return C.JOSE_V1_ARGUMENT
	}
	v := lookup(int64(handle))
	if v == nil {
		return C.JOSE_V1_HANDLE
	}
	if tokenLen == 0 || tokenLen > C.JOSE_V1_MAX_BYTES {
		return C.JOSE_V1_REJECTED
	}
	if s := v.source; s != nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		if !s.available() {
			return C.JOSE_V1_UNAVAILABLE
		}
	}
	raw := text(token, tokenLen)
	if all {
		verifier := jwt.TypedVerifier[jsontext.Value]{Verifier: v.Verifier}
		payload, err := verifier.VerifyBearer(context.Background(), raw)
		if err != nil {
			return C.JOSE_V1_REJECTED
		}
		if C.size_t(len(payload)) > capacity {
			return C.JOSE_V1_SHORT
		}
		copy(unsafe.Slice((*byte)(unsafe.Pointer(out)), len(payload)), payload)
		return C.int32_t(len(payload))
	}
	claims, err := v.VerifyBearer(context.Background(), raw)
	if err != nil || !validText(claims.Subject) {
		return C.JOSE_V1_REJECTED
	}
	n := len(claims.Subject)
	if C.size_t(n) > capacity {
		return C.JOSE_V1_SHORT
	}
	// Slice only the verified length, never a caller-supplied capacity.
	copy(unsafe.Slice((*byte)(unsafe.Pointer(out)), n), claims.Subject)
	return C.int32_t(n)
}

//export jose_v1_close
func jose_v1_close(handle C.jose_v1_handle) C.int32_t {
	handles.Lock()
	defer handles.Unlock()
	id := int64(handle)
	if handles.live[id] == nil {
		return C.JOSE_V1_HANDLE
	}
	delete(handles.live, id)
	return C.JOSE_V1_OK
}

package main

/*
#include "include/jose.h"
*/
import "C"

import (
	"unsafe"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwe"
	"github.com/picatz/jose/pkg/jwk"
)

//export jose_v1_jwe_encrypt
func jose_v1_jwe_encrypt(p C.jose_v1_input, n C.size_t, format C.int32_t, data C.jose_v1_input, size C.size_t, aad C.jose_v1_input, alen C.size_t, out *C.uint8_t, capacity C.size_t) C.int32_t {
	return processJWE(true, p, n, format, data, size, aad, alen, out, capacity)
}

//export jose_v1_jwe_decrypt
func jose_v1_jwe_decrypt(p C.jose_v1_input, n C.size_t, format C.int32_t, data C.jose_v1_input, size C.size_t, aad C.jose_v1_input, alen C.size_t, out *C.uint8_t, capacity C.size_t) C.int32_t {
	return processJWE(false, p, n, format, data, size, aad, alen, out, capacity)
}

func encryptionKey(k jwk.Key, encrypt bool) (any, error) {
	op := "deriveKey"
	switch algorithm(k) {
	case jwa.RSAOAEP256:
		if k[jwk.KeyType] != jwk.KeyTypeRSA {
			return nil, errKeys
		}
		op = "unwrapKey"
		if encrypt {
			op = "wrapKey"
		}
	case jwa.ECDHES, jwa.ECDHESA128KW, jwa.ECDHESA192KW, jwa.ECDHESA256KW:
		if k[jwk.KeyType] != jwk.KeyTypeEC && !(k[jwk.KeyType] == jwk.KeyTypeOKP && k[jwk.Curve] == jwk.CurveX25519) {
			return nil, errKeys
		}
	default:
		return nil, errKeys
	}
	if !permitted(k, "enc", op) {
		return nil, errKeys
	}
	if encrypt {
		if jwk.IsPrivate(k) {
			return nil, errKeys
		}
		return jwk.PublicKey(k)
	}
	return jwk.PrivateKey(k)
}

func processJWE(encrypt bool, p C.jose_v1_input, n C.size_t, format C.int32_t, data C.jose_v1_input, size C.size_t, aad C.jose_v1_input, alen C.size_t, out *C.uint8_t, capacity C.size_t) (result C.int32_t) {
	defer func() {
		if recover() != nil {
			result = C.JOSE_V1_INTERNAL
		}
	}()
	if (data == nil && size != 0) || (out == nil && capacity != 0) || (aad == nil && alen != 0) || alen > C.JOSE_V1_MAX_BYTES ||
		size > C.JOSE_V1_MAX_WIRE || (encrypt && size > C.JOSE_V1_MAX_PAYLOAD) ||
		(format != C.JOSE_V1_JSON && (format != C.JOSE_V1_COMPACT || aad != nil)) {
		return C.JOSE_V1_ARGUMENT
	}
	k, err := readKey(p, n)
	if err != nil {
		return C.JOSE_V1_ARGUMENT
	}
	key, err := encryptionKey(k, encrypt)
	if err != nil {
		return C.JOSE_V1_ARGUMENT
	}
	input := C.GoBytes(unsafe.Pointer(data), C.int(size))
	defer clear(input)
	var extra []byte
	if aad != nil {
		extra = C.GoBytes(unsafe.Pointer(aad), C.int(alen))
	}
	alg := algorithm(k)
	if encrypt {
		h := header.Parameters{header.Algorithm: alg, header.EncryptionAlgorithm: jwa.A256GCM}
		var wire []byte
		if format == C.JOSE_V1_COMPACT {
			var compact string
			compact, err = jwe.Encrypt(h, input, key)
			wire = []byte(compact)
		} else {
			var m *jwe.JSON
			m, err = jwe.EncryptJSON(h, nil, input, extra, jwe.RecipientKey{Key: key})
			if err == nil {
				wire, err = m.Flattened()
			}
		}
		if err != nil {
			return C.JOSE_V1_ARGUMENT
		}
		return output(out, capacity, wire)
	}
	d := jwe.Decrypter{Key: key, Algorithms: []jwa.Algorithm{alg}, Encryptions: []jwa.ContentEncryption{jwa.A256GCM}}
	var plain []byte
	if format == C.JOSE_V1_COMPACT {
		plain, _, err = d.Decrypt(string(input))
	} else {
		m, parseErr := jwe.ParseJSON(input)
		if parseErr != nil || len(m.Recipients) != 1 || !m.Protected.Has(header.Algorithm) || !m.Protected.Has(header.EncryptionAlgorithm) {
			return C.JOSE_V1_REJECTED
		}
		plain, _, err = d.DecryptJSONWithAAD(m, extra)
	}
	defer clear(plain)
	if err != nil || len(plain) > C.JOSE_V1_MAX_PAYLOAD {
		return C.JOSE_V1_REJECTED
	}
	return output(out, capacity, plain)
}

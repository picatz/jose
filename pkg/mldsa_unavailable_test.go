//go:build !go1.27 || fips140v1.0

package jose_test

import (
	"errors"
	"testing"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jws"
)

func TestMLDSAUnavailable(t *testing.T) {
	for _, alg := range []jwa.Algorithm{jwa.MLDSA44, jwa.MLDSA65, jwa.MLDSA87} {
		if jwa.IsAsymmetricSignature(alg) {
			t.Errorf("%s reported available", alg)
		}
		h := header.Parameters{header.Algorithm: alg}
		if _, err := jws.New(h, nil, "unused"); !errors.Is(err, jws.ErrAlgorithm) {
			t.Errorf("sign %s: %v", alg, err)
		}
		sig := jws.Signature{Header: h}
		if err := sig.Verify("unused"); !errors.Is(err, jws.ErrAlgorithm) {
			t.Errorf("verify %s: %v", alg, err)
		}
	}
}

package akp

import "errors"

// ErrKey marks an unavailable algorithm or an unsuitable key.
var ErrKey = errors.New("expected a matching ML-DSA key")

const (
	MLDSA44 = "ML-DSA-44"
	MLDSA65 = "ML-DSA-65"
	MLDSA87 = "ML-DSA-87"
)

// Unknown reports whether an AKP names an unsupported algorithm. A missing
// or malformed alg on a supported key type must reach validation.
func Unknown(value any) bool {
	alg, ok := value.(string)
	return !Available || (ok && alg != "" && PublicKeySize(alg) == 0)
}

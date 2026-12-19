//go:build go1.27

package akp

import "crypto/mldsa"

// InvalidPrivate guards calls to Public, which panics on a typed nil
// or when built with the v1.0.0 FIPS module's stub implementation.
func InvalidPrivate(key any) bool {
	k, ok := key.(*mldsa.PrivateKey)
	return ok && (!Available || k == nil)
}

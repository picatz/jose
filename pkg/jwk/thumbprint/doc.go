// Package thumbprint computes JSON Web Key (JWK) Thumbprints as defined in
// RFC 7638, including OKP keys from RFC 8037 and AKP keys from RFC 9964.
//
// A thumbprint is a stable identifier for a public key. It is commonly used
// as a "kid" value and as the DPoP "jkt" confirmation (RFC 9449 §6.1).
package thumbprint

package jws

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha256" // SHA-256 for HS256, RS256, PS256 and ES256
	_ "crypto/sha512" // SHA-384 and SHA-512 for the 384 and 512 variants
	"encoding/asn1"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"unicode/utf8"

	"github.com/picatz/jose/internal/akp"
	"github.com/picatz/jose/internal/base64url"
	"github.com/picatz/jose/internal/strictjson"
	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
)

// Header is a JSON object containing the parameters describing
// the cryptographic operations and parameters employed.
//
// The JOSE (JSON Object Signing and Encryption) Header is comprised
// of a set of Header Parameters.
type Header = header.Parameters

// Signature represents a JSON Web Signature (JWS) object.
// A JWS represents content secured with digital signatures or
// Message Authentication Codes (MACs) using JSON-based data structures.
//
// JWS provides integrity protection for an arbitrary sequence of octets.
// This structure can be used directly for JWS use cases or as a foundation
// for JWT tokens.
//
// Reference: https://datatracker.ietf.org/doc/html/rfc7515
type Signature struct {
	// Header contains the parameters describing the cryptographic
	// operations and parameters employed.
	Header Header

	// Payload is the sequence of octets to be secured.
	// Unlike JWT which typically contains claims, JWS payload
	// can contain any arbitrary sequence of octets.
	Payload []byte

	// Signature is the digital signature or MAC over the
	// JWS Protected Header and the JWS Payload.
	Signature []byte

	// raw is the original string representation of the JWS if parsed,
	// or the computed string representation if constructed.
	raw string

	// encodedHeader is the protected header exactly as signed or received by
	// [ParseDetached] for an unencoded payload, which has no raw form.
	encodedHeader string

	// unencoded is set when the payload is signed as is ("b64": false,
	// RFC 7797) rather than base64url-encoded.
	unencoded bool
}

// New creates a new JWS token with the given header, payload, and signs it
// with the provided key.
func New(params Header, payload []byte, key any) (*Signature, error) {
	token := &Signature{
		Header:  params,
		Payload: payload,
	}

	_, err := token.Sign(key)
	if err != nil {
		return nil, context(err, "sign")
	}

	return token, nil
}

// Parse parses a JWS string in compact serialization format.
// The input should be in the format: base64url(header).base64url(payload).base64url(signature)
//
// This function implements the validation steps from RFC 7515 Section 5.2:
// 1. Parse JWS representation
// 2. Base64url decode and validate header with strict UTF-8 validation
// 3. Verify unique header parameters and strict JSON compliance
// 4. Process critical header parameters
// 5. Decode payload and signature
func Parse(input string) (*Signature, error) {
	return parse(input, nil)
}

// ParseCritical is [Parse] for a JWS whose "crit" header lists extension
// parameters the caller implements (RFC 7515 §4.1.11). It accepts a "crit"
// that names only understood parameters, all present in the header, and
// refuses any other. ParseCritical checks only that they are present:
// enforcing what they mean is the caller's job, which is why [Parse]
// refuses them.
//
// https://www.rfc-editor.org/rfc/rfc7515.html#section-4.1.11
func ParseCritical(input string, understood ...string) (*Signature, error) {
	return parse(input, understood)
}

func parse(input string, understood []string) (*Signature, error) {
	if len(input) == 0 {
		return nil, fail(ErrFormat, "empty JWS string")
	}

	if dotCount := strings.Count(input, "."); dotCount != 2 {
		return nil, fail(ErrFormat, "invalid JWS format: expected 2 dots, got %d", dotCount)
	}

	parts := strings.SplitN(input, ".", 3)
	if len(parts) != 3 {
		return nil, fail(ErrFormat, "invalid JWS format: expected 3 parts, got %d", len(parts))
	}

	// Decode header with strict validation
	headerBytes, err := base64url.Decode(parts[0])
	if err != nil {
		return nil, fail(ErrFormat, "failed to decode header: %w", err)
	}

	// Ensure header is valid UTF-8
	if !utf8.Valid(headerBytes) {
		return nil, fail(ErrFormat, "header is not valid UTF-8")
	}

	// Parse header with strict JSON validation (includes UTF-8 validation)
	h, err := parseHeaderStrict(headerBytes)
	if err != nil {
		return nil, fail(ErrFormat, "failed to parse header: %w", err)
	}

	// Validate required algorithm parameter
	alg, err := h.Algorithm()
	if err != nil {
		return nil, fail(ErrAlgorithm, "missing or invalid algorithm parameter: %w", err)
	}

	// An unencoded payload ("b64": false) is accepted only by ParseDetached,
	// so a caller has to opt in to RFC 7797.
	if unencoded, err := unencodedPayload(h); err != nil {
		return nil, err
	} else if unencoded {
		return nil, fail(ErrFormat, "unencoded payload (%q false) needs ParseDetached", "b64")
	}

	// Process critical header parameters per RFC 7515 Section 4.1.11
	if err := processCriticalHeaders(h, understood...); err != nil {
		return nil, fail(ErrFormat, "critical header validation failed: %w", err)
	}

	// Decode payload (can be empty)
	var payload []byte
	if parts[1] == "" {
		payload = []byte{}
	} else {
		payload, err = base64url.Decode(parts[1])
		if err != nil {
			return nil, fail(ErrFormat, "failed to decode payload: %w", err)
		}
	}

	// Decode signature (can be empty for "none" algorithm)
	var signature []byte
	if parts[2] != "" {
		signature, err = base64url.Decode(parts[2])
		if err != nil {
			return nil, fail(ErrFormat, "failed to decode signature: %w", err)
		}
	}

	// RFC 7515: Validate signature length constraints for "none" algorithm
	if alg == jwa.None && len(signature) != 0 {
		return nil, fail(ErrFormat, "signature must be empty for algorithm %q", alg)
	}

	token := &Signature{
		Header:    h,
		Payload:   payload,
		Signature: signature,
		raw:       input,
	}

	return token, nil
}

// String returns the compact serialization representation of the JWS token.
// After signing or parsing, String preserves the original bytes. Call
// [Signature.Sign] again to include changes to Header or Payload.
//
// A JWS with an unencoded payload ("b64": false) has no attached form here,
// so String returns its detached form, "header..signature".
func (t *Signature) String() string {
	str, err := t.compact()
	if err != nil {
		// This should not happen in normal circumstances
		return ""
	}

	return str
}

// compact returns the compact serialization, computing it if needed.
func (t *Signature) compact() (string, error) {
	if t.raw != "" {
		return t.raw, nil
	}
	if t.unencoded {
		encodedHeader, err := t.protectedSegment()
		if err != nil {
			return "", err
		}
		signatureB64 := base64url.Encode(t.Signature)
		return encodedHeader + ".." + signatureB64, nil
	}
	return t.computeString()
}

// protectedSegment returns the encoded protected header: as received when
// parsed or signed, otherwise freshly marshaled.
func (t *Signature) protectedSegment() (string, error) {
	if t.encodedHeader != "" {
		return t.encodedHeader, nil
	}
	headerBytes, err := json.Marshal(t.Header)
	if err != nil {
		return "", fmt.Errorf("failed to marshal header: %w", err)
	}
	headerB64 := base64url.Encode(headerBytes)
	return headerB64, nil
}

// computeString computes the string representation of the JWS token.
func (t *Signature) computeString() (string, error) {
	headerBytes, err := json.Marshal(t.Header)
	if err != nil {
		return "", fmt.Errorf("failed to marshal header: %w", err)
	}

	headerB64 := base64url.Encode(headerBytes)

	// Handle empty payload - base64url encoding of empty octets is empty string
	var payloadB64 string
	if len(t.Payload) == 0 {
		payloadB64 = ""
	} else {
		payloadB64 = base64url.Encode(t.Payload)
	}

	signatureB64 := ""
	if len(t.Signature) > 0 {
		signatureB64 = base64url.Encode(t.Signature)
	}

	result := headerB64 + "." + payloadB64 + "." + signatureB64
	t.raw = result
	return result, nil
}

// signingInput returns the JWS Signing Input as defined in RFC 7515.
// Format: ASCII(BASE64URL(UTF8(JWS Protected Header)) || '.' || BASE64URL(JWS Payload))
//
// A parsed JWS keeps the exact encoded segments it arrived with, because
// another implementation may order or space its header members differently;
// re-serializing them would change the signing input. See
// https://www.rfc-editor.org/rfc/rfc7515.html#section-5.2 (steps 1-8 operate
// on the received encoded values).
//
// With an unencoded payload ("b64": false) the payload octets follow the
// '.' as they are (https://www.rfc-editor.org/rfc/rfc7797#section-3).
func (t *Signature) signingInput() (string, error) {
	if t.unencoded {
		encodedHeader, err := t.protectedSegment()
		if err != nil {
			return "", err
		}
		return encodedHeader + "." + string(t.Payload), nil
	}
	if t.raw != "" {
		// Keep the received header segment, but always encode Payload as
		// it is now, so changing Payload after Parse cannot leave a stale
		// signature verifying (decoding is canonical, so an unchanged
		// Payload re-encodes to the received segment).
		if i := strings.IndexByte(t.raw, '.'); i >= 0 {
			return t.raw[:i] + "." + base64url.Encode(t.Payload), nil
		}
	}

	headerBytes, err := json.Marshal(t.Header)
	if err != nil {
		return "", fmt.Errorf("failed to marshal header: %w", err)
	}

	headerB64 := base64url.Encode(headerBytes)

	// Handle empty payload - base64url encoding of empty octets is empty string
	var payloadB64 string
	if len(t.Payload) == 0 {
		payloadB64 = ""
	} else {
		payloadB64 = base64url.Encode(t.Payload)
	}

	return headerB64 + "." + payloadB64, nil
}

// Sign computes and sets the signature for the JWS token using the given key.
// The algorithm is determined by the "alg" header parameter.
//
// Sign always signs the current Header and Payload. It discards the cached
// serialization a parsed token arrived with (and the received protected
// header of a detached one), so [Signature.String] afterwards reflects the
// re-signed token, not the original input.
//
// Asymmetric algorithms accept any [crypto.Signer] whose public key matches
// the algorithm, so hardware-backed keys (PIV, TPM, Secure Enclave, KMS) sign
// exactly like in-memory keys:
//
//   - RS256, RS384, RS512, PS256, PS384, PS512: a signer with an
//     *[rsa.PublicKey] of at least 2048 bits.
//   - ES256, ES384, ES512: a signer with an *[ecdsa.PublicKey] on P-256,
//     P-384 or P-521 respectively, returning ASN.1 DER signatures as
//     [crypto.Signer] requires for ECDSA.
//   - ML-DSA: a signer with a matching *mldsa.PublicKey (Go 1.27+).
//   - Ed25519 and EdDSA: a signer with an [ed25519.PublicKey].
//
// HMAC algorithms take a []byte or string secret.
func (t *Signature) Sign(key any) ([]byte, error) {
	alg, err := t.Header.Algorithm()
	if err != nil {
		return nil, fail(ErrAlgorithm, "missing or invalid algorithm in header: %w", err)
	}

	unencoded, err := unencodedPayload(t.Header)
	if err != nil {
		return nil, err
	}
	if unencoded && alg == jwa.None {
		return nil, fail(ErrAlgorithm, "alg %q cannot sign an unencoded payload", alg)
	}

	// Build a fresh encoding even when re-signing a parsed message.
	next := Signature{Header: t.Header, Payload: t.Payload, unencoded: unencoded}
	signingInput, err := next.signingInput()
	if err != nil {
		return nil, fmt.Errorf("failed to compute signing input: %w", err)
	}

	signature, err := t.signInput(alg, key, signingInput)
	if err != nil {
		return nil, err
	}

	// A custom JSON marshaler need not produce the same bytes twice.
	next.Signature = signature
	if unencoded {
		segment, _, _ := strings.Cut(signingInput, ".")
		next.encodedHeader = strings.Clone(segment) // Don't retain the detached payload.
	} else {
		next.raw = signingInput + "." + base64url.Encode(signature)
	}
	*t = next

	return signature, nil
}

// signInput signs signingInput with key under alg.
func (t *Signature) signInput(alg jwa.Algorithm, key any, signingInput string) ([]byte, error) {
	var (
		signature []byte
		err       error
	)
	switch alg {
	case jwa.HS256:
		signature, err = t.hmacSign(crypto.SHA256, key, signingInput)
	case jwa.HS384:
		signature, err = t.hmacSign(crypto.SHA384, key, signingInput)
	case jwa.HS512:
		signature, err = t.hmacSign(crypto.SHA512, key, signingInput)
	case jwa.RS256:
		signature, err = t.rsaSign(crypto.SHA256, key, signingInput)
	case jwa.RS384:
		signature, err = t.rsaSign(crypto.SHA384, key, signingInput)
	case jwa.RS512:
		signature, err = t.rsaSign(crypto.SHA512, key, signingInput)
	case jwa.PS256:
		signature, err = t.rsaPSSSign(crypto.SHA256, key, signingInput)
	case jwa.PS384:
		signature, err = t.rsaPSSSign(crypto.SHA384, key, signingInput)
	case jwa.PS512:
		signature, err = t.rsaPSSSign(crypto.SHA512, key, signingInput)
	case jwa.ES256:
		signature, err = t.ecdsaSign(crypto.SHA256, key, signingInput)
	case jwa.ES384:
		signature, err = t.ecdsaSign(crypto.SHA384, key, signingInput)
	case jwa.ES512:
		signature, err = t.ecdsaSign(crypto.SHA512, key, signingInput)
	case jwa.MLDSA44, jwa.MLDSA65, jwa.MLDSA87:
		signature, err = akp.Sign(string(alg), key, []byte(signingInput))
		if err == akp.ErrKey {
			return nil, fail(ErrAlgorithm, "%s requires a matching ML-DSA signer", alg)
		}
	case jwa.Ed25519, jwa.EdDSA:
		signature, err = t.eddsaSign(alg, key, signingInput)
	case jwa.None:
		// No signature for "none" algorithm
		signature = nil
	default:
		return nil, fail(ErrAlgorithm, "unsupported algorithm: %s", alg)
	}

	if err != nil {
		return nil, fmt.Errorf("failed to sign with %s: %w", alg, err)
	}
	return signature, nil
}

// Verify verifies the JWS signature using the given key.
// Returns nil if the signature is valid, error otherwise.
//
// For a parsed JWS the signature covers the protected header exactly as
// received and Payload as it is now: changing Payload after [Parse]
// makes Verify fail, while edits to Header are not authenticated.
// Leave Header unchanged and read it only after Verify succeeds.
//
// An unsecured JWS ("alg" "none") never verifies: it carries no signature,
// so accepting it would let anyone forge content
// (https://www.rfc-editor.org/rfc/rfc8725.html#section-3.1). Callers that
// deliberately accept unsecured content can check the header themselves.
func (t *Signature) Verify(key any) error {
	alg, err := t.Header.Algorithm()
	if err != nil {
		return fail(ErrAlgorithm, "missing or invalid algorithm in header: %w", err)
	}

	if alg == jwa.None {
		return fail(ErrAlgorithm, "unsecured JWS (alg %q) has no signature to verify", alg)
	}

	if key == nil {
		return fail(ErrAlgorithm, "key is required for algorithm %q", alg)
	}

	signingInput, err := t.signingInput()
	if err != nil {
		return fmt.Errorf("failed to compute signing input: %w", err)
	}

	switch alg {
	case jwa.HS256:
		return t.hmacVerify(crypto.SHA256, key, signingInput)
	case jwa.HS384:
		return t.hmacVerify(crypto.SHA384, key, signingInput)
	case jwa.HS512:
		return t.hmacVerify(crypto.SHA512, key, signingInput)
	case jwa.RS256:
		return t.rsaVerify(crypto.SHA256, key, signingInput)
	case jwa.RS384:
		return t.rsaVerify(crypto.SHA384, key, signingInput)
	case jwa.RS512:
		return t.rsaVerify(crypto.SHA512, key, signingInput)
	case jwa.PS256:
		return t.rsaPSSVerify(crypto.SHA256, key, signingInput)
	case jwa.PS384:
		return t.rsaPSSVerify(crypto.SHA384, key, signingInput)
	case jwa.PS512:
		return t.rsaPSSVerify(crypto.SHA512, key, signingInput)
	case jwa.ES256:
		return t.ecdsaVerify(crypto.SHA256, key, signingInput)
	case jwa.ES384:
		return t.ecdsaVerify(crypto.SHA384, key, signingInput)
	case jwa.ES512:
		return t.ecdsaVerify(crypto.SHA512, key, signingInput)
	case jwa.MLDSA44, jwa.MLDSA65, jwa.MLDSA87:
		switch akp.Verify(string(alg), key, []byte(signingInput), t.Signature) {
		case nil:
			return nil
		case akp.ErrKey:
			return fail(ErrAlgorithm, "%s requires a matching ML-DSA public key", alg)
		default:
			return fail(ErrSignature, "%s signature verification failed", alg)
		}
	case jwa.Ed25519, jwa.EdDSA:
		return t.eddsaVerify(alg, key, signingInput)
	default:
		return fail(ErrAlgorithm, "unsupported algorithm: %s", alg)
	}
}

// parseHeaderStrict parses a JOSE Header, refusing duplicate parameter
// names (RFC 7515 §4) so every verifier reads the same "alg".
func parseHeaderStrict(data []byte) (Header, error) {
	if err := strictjson.CheckDuplicates(data); err != nil {
		return nil, fail(ErrFormat, "invalid JSON: %w", err)
	}
	var h Header
	if err := json.Unmarshal(data, &h); err != nil {
		return nil, fail(ErrFormat, "invalid JSON: %w", err)
	}
	normalizeHeader(h)

	return h, nil
}

// processCriticalHeaders implements RFC 7515 Section 4.1.11 critical header processing
//
// "b64" (RFC 7797) is always understood: unencodedPayload enforces it.
// understood adds extensions the caller enforces (see [ParseCritical]).
func processCriticalHeaders(h Header, understood ...string) error {
	return h.ValidateCriticalHeaders(append([]string{header.Base64URLEncodePayload}, understood...))
}

// HMAC signing and verification
func (t *Signature) hmacSign(hash crypto.Hash, key any, signingInput string) ([]byte, error) {
	var secretKey []byte

	// Convert key to byte slice
	switch keyTyped := key.(type) {
	case []byte:
		secretKey = keyTyped
	case string:
		secretKey = []byte(keyTyped)
	default:
		return nil, fail(ErrAlgorithm, "HMAC signing requires []byte or string key, got %T", key)
	}

	// Ensure the secret key is not empty
	if len(secretKey) == 0 {
		return nil, fail(ErrAlgorithm, "HMAC secret key cannot be empty")
	}

	// Validate HMAC key size per RFC 7518
	if err := validateHMACKeySize(hash, secretKey); err != nil {
		return nil, fail(ErrAlgorithm, "HMAC key validation failed: %w", err)
	}

	if !hash.Available() {
		return nil, fmt.Errorf("hash function %v not available", hash)
	}

	h := hmac.New(hash.New, secretKey)
	h.Write([]byte(signingInput))
	return h.Sum(nil), nil
}

func (t *Signature) hmacVerify(hash crypto.Hash, key any, signingInput string) error {
	expectedSig, err := t.hmacSign(hash, key, signingInput)
	if err != nil {
		return err
	}

	if !hmac.Equal(t.Signature, expectedSig) {
		return fail(ErrSignature, "HMAC signature verification failed")
	}
	return nil
}

// signerFor returns key as a [crypto.Signer] whose public key has type P.
func signerFor[P crypto.PublicKey](key any, name string) (crypto.Signer, P, error) {
	var zero P
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, zero, fail(ErrAlgorithm, "%s signing requires a crypto.Signer, got %T", name, key)
	}
	public, ok := signer.Public().(P)
	if !ok {
		return nil, zero, fail(ErrAlgorithm, "%s signing requires a %T public key, got %T", name, zero, signer.Public())
	}
	return signer, public, nil
}

func digest(hash crypto.Hash, signingInput string) ([]byte, error) {
	if !hash.Available() {
		return nil, fmt.Errorf("hash function %v not available", hash)
	}
	h := hash.New()
	h.Write([]byte(signingInput))
	return h.Sum(nil), nil
}

// RSA PKCS1v15 signing and verification
//
// https://www.rfc-editor.org/rfc/rfc7518.html#section-3.3
func (t *Signature) rsaSign(hash crypto.Hash, key any, signingInput string) ([]byte, error) {
	signer, publicKey, err := signerFor[*rsa.PublicKey](key, "RSA")
	if err != nil {
		return nil, err
	}

	// Validate RSA key size per RFC 7518
	if err := validateRSAKeySize(publicKey); err != nil {
		return nil, fail(ErrAlgorithm, "RSA key validation failed: %w", err)
	}

	sum, err := digest(hash, signingInput)
	if err != nil {
		return nil, err
	}
	return signer.Sign(rand.Reader, sum, hash)
}

func (t *Signature) rsaVerify(hash crypto.Hash, key any, signingInput string) error {
	publicKey, ok := key.(*rsa.PublicKey)
	if !ok {
		return fail(ErrAlgorithm, "RSA verification requires *rsa.PublicKey, got %T", key)
	}

	// Validate RSA key size per RFC 7518
	if err := validateRSAKeySize(publicKey); err != nil {
		return fail(ErrAlgorithm, "RSA key validation failed: %w", err)
	}

	sum, err := digest(hash, signingInput)
	if err != nil {
		return err
	}
	if err := rsa.VerifyPKCS1v15(publicKey, hash, sum, t.Signature); err != nil {
		return fail(ErrSignature, "RSA signature verification failed")
	}
	return nil
}

// RSA-PSS signing and verification
//
// The salt is exactly as long as the hash output, as
// https://www.rfc-editor.org/rfc/rfc7518.html#section-3.5 requires, both when
// signing and when verifying.
func (t *Signature) rsaPSSSign(hash crypto.Hash, key any, signingInput string) ([]byte, error) {
	signer, publicKey, err := signerFor[*rsa.PublicKey](key, "RSA-PSS")
	if err != nil {
		return nil, err
	}

	// Validate RSA key size per RFC 7518
	if err := validateRSAKeySize(publicKey); err != nil {
		return nil, fail(ErrAlgorithm, "RSA key validation failed: %w", err)
	}

	sum, err := digest(hash, signingInput)
	if err != nil {
		return nil, err
	}
	return signer.Sign(rand.Reader, sum, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: hash})
}

func (t *Signature) rsaPSSVerify(hash crypto.Hash, key any, signingInput string) error {
	publicKey, ok := key.(*rsa.PublicKey)
	if !ok {
		return fail(ErrAlgorithm, "RSA-PSS verification requires *rsa.PublicKey, got %T", key)
	}

	// Validate RSA key size per RFC 7518
	if err := validateRSAKeySize(publicKey); err != nil {
		return fail(ErrAlgorithm, "RSA key validation failed: %w", err)
	}

	sum, err := digest(hash, signingInput)
	if err != nil {
		return err
	}
	if err := rsa.VerifyPSS(publicKey, hash, sum, t.Signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}); err != nil {
		return fail(ErrSignature, "RSA-PSS signature verification failed")
	}
	return nil
}

// ecdsaCurve returns the only curve each ECDSA algorithm may use.
//
// https://www.rfc-editor.org/rfc/rfc7518.html#section-3.4
func ecdsaCurve(hash crypto.Hash) (elliptic.Curve, error) {
	switch hash {
	case crypto.SHA256:
		return elliptic.P256(), nil
	case crypto.SHA384:
		return elliptic.P384(), nil
	case crypto.SHA512:
		return elliptic.P521(), nil
	default:
		return nil, fail(ErrAlgorithm, "unsupported ECDSA hash %v", hash)
	}
}

func checkECDSACurve(hash crypto.Hash, publicKey *ecdsa.PublicKey) error {
	want, err := ecdsaCurve(hash)
	if err != nil {
		return err
	}
	if publicKey.Curve != want {
		return fail(ErrAlgorithm, "ECDSA with %v requires curve %s, got %s", hash, want.Params().Name, curveName(publicKey.Curve))
	}
	return nil
}

func curveName(curve elliptic.Curve) string {
	if curve == nil || curve.Params() == nil {
		return "unknown"
	}
	return curve.Params().Name
}

// ECDSA signing and verification
//
// https://www.rfc-editor.org/rfc/rfc7518.html#section-3.4
func (t *Signature) ecdsaSign(hash crypto.Hash, key any, signingInput string) ([]byte, error) {
	signer, publicKey, err := signerFor[*ecdsa.PublicKey](key, "ECDSA")
	if err != nil {
		return nil, err
	}
	if err := checkECDSACurve(hash, publicKey); err != nil {
		return nil, err
	}

	sum, err := digest(hash, signingInput)
	if err != nil {
		return nil, err
	}

	der, err := signer.Sign(rand.Reader, sum, hash)
	if err != nil {
		return nil, fmt.Errorf("ECDSA signing failed: %w", err)
	}

	// crypto.Signer returns ASN.1 DER for ECDSA; JWS uses the fixed-width
	// big-endian R || S concatenation instead.
	var parsed struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(der, &parsed)
	if err != nil || len(rest) != 0 || parsed.R == nil || parsed.S == nil || parsed.R.Sign() <= 0 || parsed.S.Sign() <= 0 {
		return nil, fmt.Errorf("ECDSA signer returned a malformed ASN.1 signature")
	}

	keyBytes := (publicKey.Curve.Params().BitSize + 7) / 8
	if parsed.R.BitLen() > keyBytes*8 || parsed.S.BitLen() > keyBytes*8 {
		return nil, fmt.Errorf("ECDSA signer returned an out-of-range signature")
	}

	signature := make([]byte, 2*keyBytes)
	parsed.R.FillBytes(signature[:keyBytes])
	parsed.S.FillBytes(signature[keyBytes:])
	return signature, nil
}

func (t *Signature) ecdsaVerify(hash crypto.Hash, key any, signingInput string) error {
	publicKey, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return fail(ErrAlgorithm, "ECDSA verification requires *ecdsa.PublicKey, got %T", key)
	}
	if err := checkECDSACurve(hash, publicKey); err != nil {
		return err
	}

	// Determine expected signature length
	keyBytes := (publicKey.Curve.Params().BitSize + 7) / 8
	if len(t.Signature) != 2*keyBytes {
		return fail(ErrSignature, "invalid ECDSA signature length: expected %d, got %d", 2*keyBytes, len(t.Signature))
	}

	// Split signature into r and s
	r := big.NewInt(0).SetBytes(t.Signature[:keyBytes])
	s := big.NewInt(0).SetBytes(t.Signature[keyBytes:])

	sum, err := digest(hash, signingInput)
	if err != nil {
		return err
	}

	if !ecdsa.Verify(publicKey, sum, r, s) {
		return fail(ErrSignature, "ECDSA signature verification failed")
	}
	return nil
}

// EdDSA signing and verification
//
// https://www.rfc-editor.org/rfc/rfc8037.html#section-3.1
func (t *Signature) eddsaSign(alg jwa.Algorithm, key any, signingInput string) ([]byte, error) {
	if privateKey, ok := key.(ed25519.PrivateKey); ok && len(privateKey) != ed25519.PrivateKeySize {
		return nil, fail(ErrAlgorithm, "invalid Ed25519 private key size: expected %d bytes, got %d bytes", ed25519.PrivateKeySize, len(privateKey))
	}

	signer, publicKey, err := signerFor[ed25519.PublicKey](key, string(alg))
	if err != nil {
		return nil, err
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return nil, fail(ErrAlgorithm, "invalid Ed25519 public key size: expected %d bytes, got %d bytes", ed25519.PublicKeySize, len(publicKey))
	}

	// Ed25519 signs the message itself; crypto.Hash(0) selects pure Ed25519.
	signature, err := signer.Sign(rand.Reader, []byte(signingInput), crypto.Hash(0))
	if err != nil {
		return nil, fmt.Errorf("%s signing failed: %w", alg, err)
	}
	if len(signature) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%s signer returned %d bytes, want %d", alg, len(signature), ed25519.SignatureSize)
	}
	return signature, nil
}

func (t *Signature) eddsaVerify(alg jwa.Algorithm, key any, signingInput string) error {
	publicKey, ok := key.(ed25519.PublicKey)
	if !ok {
		return fail(ErrAlgorithm, "%s verification requires ed25519.PublicKey, got %T", alg, key)
	}

	// Both identifiers use the same primitive. A caller editing Header
	// after parsing must not be able to relabel a valid signature.
	if t.raw != "" || t.encodedHeader != "" {
		segment, _, _ := strings.Cut(signingInput, ".")
		data, err := base64url.Decode(segment)
		var protected Header
		if err != nil || json.Unmarshal(data, &protected) != nil {
			return fail(ErrFormat, "invalid protected header")
		}
		if signed, err := protected.Algorithm(); err != nil || signed != alg {
			return fail(ErrAlgorithm, "algorithm differs from protected header")
		}
	}

	if len(publicKey) != ed25519.PublicKeySize {
		return fail(ErrAlgorithm, "invalid Ed25519 public key size: expected %d bytes, got %d bytes", ed25519.PublicKeySize, len(publicKey))
	}

	if !ed25519.Verify(publicKey, []byte(signingInput), t.Signature) {
		return fail(ErrSignature, "%s signature verification failed", alg)
	}
	return nil
}

// validateRSAKeySize validates that the RSA key meets the minimum size requirement per RFC 7518.
// RSA keys must be at least 2048 bits (256 bytes) for RSA-based JWT algorithms.
func validateRSAKeySize(key any) error {
	const (
		minKeySize      = 2048           // bits
		minKeySizeBytes = minKeySize / 8 // 256 bytes
	)

	var keySize int
	switch rsaKey := key.(type) {
	case *rsa.PublicKey:
		keySize = rsaKey.Size()
	case *rsa.PrivateKey:
		keySize = rsaKey.Size()
	default:
		return fail(ErrAlgorithm, "invalid RSA key type: %T", key)
	}

	if keySize < minKeySizeBytes {
		return fail(ErrAlgorithm, "RSA key size %d bytes (%d bits) is below minimum required %d bytes (%d bits) per RFC 7518",
			keySize, keySize*8, minKeySizeBytes, minKeySize)
	}

	return nil
}

// validateHMACKeySize validates that the HMAC key meets the minimum size requirement per RFC 7518.
// HMAC keys should be at least as long as the hash output for optimal security.
func validateHMACKeySize(hash crypto.Hash, key []byte) error {
	var minSize int
	switch hash {
	case crypto.SHA256:
		minSize = 32 // 256 bits
	case crypto.SHA384:
		minSize = 48 // 384 bits
	case crypto.SHA512:
		minSize = 64 // 512 bits
	default:
		return fail(ErrAlgorithm, "unsupported hash algorithm for HMAC key validation: %v", hash)
	}

	if len(key) < minSize {
		return fail(ErrAlgorithm, "HMAC key must be at least %d bytes for %v algorithm, got %d bytes", minSize, hash, len(key))
	}

	return nil
}

// normalizeHeader gives a decoded header the same Go types a caller
// building one by hand uses, so the two compare equal with
// [reflect.DeepEqual]: "alg" becomes a [jwa.Algorithm] rather than the
// string encoding/json produces. Other parameters keep the types
// encoding/json gives them (numbers are float64, "crit" is []any).
func normalizeHeader(h Header) {
	if alg, ok := h[header.Algorithm].(string); ok {
		h[header.Algorithm] = jwa.Algorithm(alg)
	}
}

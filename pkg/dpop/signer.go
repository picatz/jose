package dpop

import (
	"crypto"
	"crypto/rand"
	"fmt"
	"strings"
	"time"

	"github.com/picatz/jose/internal/base64url"
	"github.com/picatz/jose/internal/strictjson"
	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwk"
	"github.com/picatz/jose/pkg/jwk/thumbprint"
	"github.com/picatz/jose/pkg/jws"
)

// Signer mints DPoP proofs with one key. It is safe for concurrent use if
// the underlying [crypto.Signer] is.
type Signer struct {
	key        crypto.Signer
	alg        jwa.Algorithm
	jwk        jwk.Key
	protected  jws.Header
	thumbprint string
	now        func() time.Time
}

// SignerOption configures a [Signer].
type SignerOption func(*Signer) error

// WithAlgorithm sets the JWS algorithm instead of the one [jwa.ForKey]
// picks, for example RS256 for an RSA key when a server does not accept
// PS256. It must be an asymmetric algorithm that matches the key.
func WithAlgorithm(alg jwa.Algorithm) SignerOption {
	return func(s *Signer) error {
		if !jwa.IsAsymmetricSignature(alg) {
			return fmt.Errorf("dpop: %q is not an asymmetric signature algorithm", alg)
		}
		s.alg = alg
		if s.protected != nil {
			// A copied Signer may still share the old header.
			s.protected = cloneMap(s.protected)
			s.protected[header.Algorithm] = alg
		}
		return nil
	}
}

// WithClock sets the clock used for "iat"; the default is [time.Now].
func WithClock(now func() time.Time) SignerOption {
	return func(s *Signer) error {
		if now == nil {
			return fmt.Errorf("dpop: nil clock")
		}
		s.now = now
		return nil
	}
}

// NewSigner returns a Signer for key. The key's public half is embedded in
// every proof as the "jwk" header, so it must be an ECDSA (P-256, P-384,
// P-521), Ed25519, RSA (2048 bits or more) or ML-DSA (Go 1.27+) key.
// Larger ML-DSA proofs can exceed [DefaultMaxSize]. NewSigner does not
// call key.Sign.
func NewSigner(key crypto.Signer, opts ...SignerOption) (*Signer, error) {
	if key == nil {
		return nil, fmt.Errorf("dpop: nil key")
	}
	s := &Signer{key: key, now: time.Now}
	for _, opt := range opts {
		if err := opt(s); err != nil {
			return nil, err
		}
	}
	if s.alg == "" {
		alg, err := jwa.ForKey(key)
		if err != nil {
			return nil, fmt.Errorf("dpop: %w", err)
		}
		s.alg = alg
	}
	value, err := jwk.PublicValue(key)
	if err != nil {
		return nil, fmt.Errorf("dpop: %w", err)
	}
	if value[jwk.KeyType] == jwk.KeyTypeOKP && value[jwk.Curve] != jwk.CurveEd25519 {
		return nil, fmt.Errorf("dpop: %s keys cannot sign", value[jwk.Curve])
	}
	tp, err := thumbprint.GenerateString(value, crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("dpop: %w", err)
	}
	s.jwk, s.thumbprint = value, tp
	// Every proof uses the same protected header. Keep both maps private
	// and read-only so concurrent requests can share them.
	s.protected = jws.Header{
		header.Type:       Type,
		header.Algorithm:  s.alg,
		header.JSONWebKey: map[string]any(value),
	}
	return s, nil
}

// Algorithm returns the JWS algorithm of every proof.
func (s *Signer) Algorithm() jwa.Algorithm { return s.alg }

// Thumbprint returns the base64url SHA-256 JWK Thumbprint of the proof
// key: the "jkt" a server binds tokens to, and the "dpop_jkt"
// authorization request parameter (RFC 9449 §10).
func (s *Signer) Thumbprint() string { return s.thumbprint }

// JWK returns a copy of the public JWK embedded in every proof.
func (s *Signer) JWK() jwk.Key { return cloneMap(s.jwk) }

// ProofOptions are the optional parts of a proof.
type ProofOptions struct {
	// AccessToken, when set, adds its hash as "ath". Set it whenever the
	// request carries a DPoP-bound access token (RFC 9449 §7).
	AccessToken string
	// Nonce is the latest DPoP-Nonce the server supplied, if any.
	Nonce string
}

// Proof returns a compact proof for an HTTP request with the given method
// and target URI. The query and fragment of uri are dropped and the rest is
// normalized with [TargetURI].
//
// Each proof gets a fresh 128-bit "jti" and the current "iat". Proofs are
// single-use: send a new one with every request.
//
// https://www.rfc-editor.org/rfc/rfc9449.html#section-4.2
func (s *Signer) Proof(method, uri string, opts ProofOptions) (string, error) {
	if method == "" || strings.ContainsAny(method, " \t\r\n") {
		return "", fmt.Errorf("dpop: invalid HTTP method %q", method)
	}
	htu, err := TargetURI(uri)
	if err != nil {
		return "", err
	}
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", fmt.Errorf("dpop: jti: %w", err)
	}
	jtiString := base64url.Encode(jti)

	// Keep the same lexicographic wire order as the original claims map.
	claims := struct {
		TokenHash string `json:"ath,omitempty"`
		Method    string `json:"htm"`
		URI       string `json:"htu"`
		IssuedAt  int64  `json:"iat"`
		ID        string `json:"jti"`
		Nonce     string `json:"nonce,omitempty"`
	}{
		Method: method, URI: htu, IssuedAt: s.now().Unix(),
		ID: jtiString, Nonce: opts.Nonce,
	}
	if opts.AccessToken != "" {
		claims.TokenHash = AccessTokenHash(opts.AccessToken)
	}
	payload, err := strictjson.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("dpop: encode claims: %w", err)
	}
	signed := jws.Signature{Header: s.protected, Payload: payload}
	if _, err := signed.Sign(s.key); err != nil {
		return "", fmt.Errorf("dpop: sign proof: %w", err)
	}
	return signed.String(), nil
}

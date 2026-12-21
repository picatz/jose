package jwt

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/picatz/jose/internal/akp"
	"github.com/picatz/jose/internal/strictjson"
	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwk"
	"github.com/picatz/jose/pkg/jws"
)

// Defaults a zero [Verifier] uses.
const (
	// DefaultMaxSize bounds a token's length in bytes.
	DefaultMaxSize = 16 << 10
	// DefaultLeeway is the clock skew tolerated for "exp", "nbf" and "iat".
	DefaultLeeway = 30 * time.Second
	// MaxCandidateKeys bounds the signature checks spent on one token, so
	// a key source that returns many keys cannot be used to make a
	// verifier do unbounded work.
	MaxCandidateKeys = 8
)

// DefaultAlgorithms are the algorithms accepted when [Verifier.Algorithms]
// is nil. List [jwa.Ed25519] and ML-DSA algorithms explicitly.
// HMAC also requires explicit opt-in. "none" is never accepted.
var DefaultAlgorithms = []jwa.Algorithm{
	jwa.ES256, jwa.ES384, jwa.ES512,
	jwa.EdDSA,
	jwa.PS256, jwa.PS384, jwa.PS512,
	jwa.RS256, jwa.RS384, jwa.RS512,
}

// Errors returned by [Verifier.Verify]. Each refusal also wraps
// [ErrInvalidToken], so callers that only need to know a token was refused
// can test for that; [ErrKeysUnavailable] does not, since it is not a
// refusal.
var (
	// ErrFormat reports a token that is not a well-formed compact JWS JWT,
	// or whose type, algorithm or headers are not accepted.
	ErrFormat = errors.New("jwt: malformed token")
	// ErrSignature reports a token that no candidate key verifies.
	ErrSignature = errors.New("jwt: signature verification failed")
	// ErrKeysUnavailable reports that the key source failed. It says
	// nothing about the token and does not wrap [ErrInvalidToken], so a
	// server can answer it with a retryable error instead of a 401.
	ErrKeysUnavailable = errors.New("jwt: verification keys unavailable")
	// ErrExpired reports a token past its "exp".
	ErrExpired = errors.New("jwt: token expired")
	// ErrNotYetValid reports a token before its "nbf", or issued in the
	// future.
	ErrNotYetValid = errors.New("jwt: token not yet valid")
	// ErrClaims reports a malformed claim or a claim that fails verification.
	// For a missing value, [Get] and [ClaimsSet.Audiences] return an error
	// wrapping [ErrClaimNotFound] instead.
	ErrClaims = errors.New("jwt: claims not accepted")
)

// Key is a candidate verification key.
type Key struct {
	// ID is the key's "kid". When both the key and the token name one,
	// they must match.
	ID string
	// Algorithm, when set, is the only algorithm this key verifies.
	Algorithm jwa.Algorithm
	// Public is the verification key: a public key accepted by [jws.Signature.Verify]
	// or a []byte HMAC secret.
	Public any
}

// KeySource supplies the candidate keys for a token. kid is the token's
// "kid" header, or empty when it has none. A source may return keys that
// do not match; the [Verifier] filters them.
//
// kid comes from the token, so it is attacker-controlled until the
// signature verifies: never use it unescaped in a path, query or URL.
//
// A source that fetches keys over the network belongs to the caller: this
// package never fetches keys, and never follows "jku" or "x5u".
type KeySource interface {
	Keys(ctx context.Context, kid string) ([]Key, error)
}

// KeySourceFunc adapts a lookup function to [KeySource]. Treat kid as
// untrusted input and use a fixed issuer configuration for each source.
type KeySourceFunc func(ctx context.Context, kid string) ([]Key, error)

// Keys calls f. A nil function returns an error.
func (f KeySourceFunc) Keys(ctx context.Context, kid string) ([]Key, error) {
	if f == nil {
		return nil, errors.New("jwt: nil key source function")
	}
	return f(ctx, kid)
}

// Keys is a fixed [KeySource].
type Keys []Key

// Keys returns the keys whose ID matches kid, or every key when kid is
// empty. A key without an ID matches any kid.
func (k Keys) Keys(_ context.Context, kid string) ([]Key, error) {
	var out []Key
	for _, key := range k {
		if kid == "" || key.ID == "" || key.ID == kid {
			out = append(out, key)
		}
	}
	return out, nil
}

// KeysFromSet returns the signature verification keys in set: those whose
// "use" is "sig" or absent and whose "key_ops", if present, include
// "verify". Both []string and JSON-decoded []any are accepted. Each
// key's "kid" and "alg" carry over. A set that holds a
// private or symmetric key is refused, since a published set never should.
// Following RFC 7517 §5, KeysFromSet skips unsupported key types, curves
// and AKP algorithms. Other keys must be well formed. If all key types,
// curves or AKP algorithms are unsupported, it returns [jwk.ErrFormat].
//
// https://www.rfc-editor.org/rfc/rfc7517.html#section-4.2
func KeysFromSet(set *jwk.Set) (Keys, error) {
	if set == nil {
		return nil, errors.New("jwt: nil key set")
	}
	var out Keys
	unknown := 0
	for i, v := range set.Keys {
		if jwk.IsPrivate(v) || v[jwk.KeyType] == "oct" {
			return nil, fmt.Errorf("jwt: key set entry %d is a private or symmetric key", i)
		}
		if unrecognizedKey(v) {
			unknown++
			continue
		}
		if use, ok := v[jwk.PublicKeyUse]; ok && use != "sig" {
			continue
		}
		if ops, ok := v[jwk.KeyOperations]; ok {
			verify, valid := verificationOps(ops)
			if !valid {
				return nil, fmt.Errorf("jwt: %w: key set entry %d has invalid key_ops", jwk.ErrFormat, i)
			}
			if !verify {
				continue
			}
		}
		public, err := jwk.PublicKey(v)
		if err != nil {
			return nil, fmt.Errorf("jwt: key set entry %d: %w", i, err)
		}
		var kid string
		if id, present := v[jwk.KeyID]; present {
			var ok bool
			if kid, ok = id.(string); !ok {
				return nil, fmt.Errorf("jwt: %w: key set entry %d has invalid kid", jwk.ErrFormat, i)
			}
		}
		var alg jwa.Algorithm
		if value, present := v[jwk.Algorithm]; present {
			switch a := value.(type) {
			case string:
				alg = jwa.Algorithm(a)
			case jwa.Algorithm:
				alg = a
			}
			if alg == "" {
				return nil, fmt.Errorf("jwt: %w: key set entry %d has invalid alg", jwk.ErrFormat, i)
			}
		}
		out = append(out, Key{ID: kid, Algorithm: alg, Public: public})
	}
	if unknown > 0 && len(out) == 0 {
		return nil, fmt.Errorf("jwt: %w: no key set entry has a supported \"kty\" and \"crv\"", jwk.ErrFormat)
	}
	return out, nil
}

// RFC 7517 §4.3 requires an array of distinct operation names. Accept
// both a Go slice of strings and the representation from encoding/json.
func verificationOps(value any) (verify, valid bool) {
	switch ops := value.(type) {
	case []string:
		return checkOps(ops)
	case []any:
		return checkOps(ops)
	default:
		return false, false
	}
}

func checkOps[T any](ops []T) (verify, valid bool) {
	if ops == nil {
		return false, false
	}
	seen := make(map[string]bool, len(ops))
	for _, item := range ops {
		op, ok := any(item).(string)
		if !ok || seen[op] {
			return false, false
		}
		seen[op] = true
	}
	return seen["verify"], true
}

// unrecognizedKey reports whether a set member names a "kty", or for "EC"
// and "OKP" keys a "crv", that is a string no signature here can use.
// X25519 is a key-agreement curve, so it is unrecognized for verifying.
func unrecognizedKey(key jwk.Key) bool {
	kty, ok := key[jwk.KeyType].(string)
	if !ok {
		return false
	}
	crv, named := key[jwk.Curve].(string)
	switch kty {
	case jwk.KeyTypeAKP:
		return akp.Unknown(key[jwk.Algorithm])
	case jwk.KeyTypeRSA:
		return false
	case jwk.KeyTypeEC:
		return named && crv != jwk.CurveP256 && crv != jwk.CurveP384 && crv != jwk.CurveP521
	case jwk.KeyTypeOKP:
		return named && crv != jwk.CurveEd25519
	}
	return true
}

// Verifier checks JWTs: their JOSE layer (size, encoding, type,
// algorithm, critical headers and signature) and their registered claims
// ("iss", "aud", "exp", "nbf", "iat"). Keys is required, and so are
// Issuer and Audience unless AnyIssuer and AnyAudience are set; every
// other field has a safe default. A Verifier is safe for concurrent use
// once configured.
//
// It follows the JWT Best Current Practices: algorithms come from an
// allowlist and never from the token alone, "typ" is checked (explicit
// typing), and the issuer and audience are always checked unless the
// caller opts out by name.
//
// https://www.rfc-editor.org/rfc/rfc8725.html#section-3
type Verifier struct {
	// Keys supplies the verification keys. Use [Keys] for fixed keys and
	// [KeysFromSet] for a JWK Set.
	Keys KeySource

	// Algorithms lists the accepted "alg" values; nil means
	// [DefaultAlgorithms]. "none" is never accepted.
	Algorithms []jwa.Algorithm

	// Types lists the accepted "typ" header values, such as "at+jwt"
	// (RFC 9068) or "JWT". They compare without regard to case and with
	// an optional "application/" prefix. The empty string accepts a token
	// with no "typ". Nil means "JWT" or no "typ"; set it to the type your
	// tokens carry, so a token minted for another purpose is refused.
	//
	// https://www.rfc-editor.org/rfc/rfc7515.html#section-4.1.9
	Types []string

	// Issuer is the required "iss". AnyIssuer skips the check.
	Issuer    string
	AnyIssuer bool

	// Audience is this verifier's identifier; the token's "aud" must name
	// it. AnyAudience skips the check.
	//
	// https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.3
	Audience    string
	AnyAudience bool

	// AllowNoExpiry accepts a token without "exp". By default one is
	// required, because a token that never expires cannot be contained
	// once it leaks.
	AllowNoExpiry bool

	// Critical lists the "crit" header parameters the caller understands
	// and checks itself. A token whose "crit" names anything else is
	// refused (RFC 7515 §4.1.11).
	Critical []string

	// Leeway is the clock skew tolerated for "exp", "nbf" and "iat"; zero
	// means [DefaultLeeway]. For effectively none, use [time.Nanosecond].
	Leeway time.Duration
	// MaxSize bounds the token length in bytes; zero means
	// [DefaultMaxSize].
	MaxSize int
	// Now is the clock; nil means [time.Now].
	Now func() time.Time

	// MaxLifetime limits the interval from "iat" to "exp" without leeway.
	// A positive limit requires both claims and an expiry after issuance.
	// Leave AllowNoExpiry false when setting a limit. Zero disables it.
	MaxLifetime time.Duration

	// RequireAccessToken enforces the signed JWT access token profile
	// (RFC 9068). Leave Types nil. Set Issuer and Audience explicitly.
	// In addition to "at+jwt", require "iat" and nonempty "sub", "jti"
	// and "client_id". Validate optional scope syntax. The application
	// still authorizes the request and enforces any proof of possession.
	RequireAccessToken bool
}

// Verify checks token and returns it decoded. A refused token gives an
// error wrapping [ErrInvalidToken] and one of [ErrFormat], [ErrSignature],
// [ErrExpired], [ErrNotYetValid] or [ErrClaims]; a failed key source gives
// [ErrKeysUnavailable].
//
// The returned token's "exp", "nbf" and "iat" are int64 seconds, an "aud"
// array is a []string, and other numbers are float64, as [Parse] gives
// them.
func (v *Verifier) Verify(ctx context.Context, token string) (*Token, error) {
	signature, claims, err := v.verify(ctx, token)
	if err != nil {
		return nil, err
	}
	return &Token{Header: signature.Header, Claims: claims, Signature: signature.Signature, raw: token}, nil
}

// verify keeps the original authenticated payload available for VerifyAs.
func (v *Verifier) verify(ctx context.Context, token string) (*jws.Signature, ClaimsSet, error) {
	if err := v.check(); err != nil {
		return nil, nil, err
	}
	if limit := cmp.Or(v.MaxSize, DefaultMaxSize); len(token) > limit {
		return nil, nil, refuse(ErrFormat, "token exceeds %d bytes", limit)
	}
	// ParseCritical already enforces canonical unpadded base64url.
	signature, err := jws.ParseCritical(token, v.Critical...)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w: %w", ErrInvalidToken, ErrFormat, err)
	}
	if len(signature.Payload) == 0 || len(signature.Signature) == 0 {
		return nil, nil, refuse(ErrFormat, "JWT requires a payload and signature")
	}
	// A JWT payload is always base64url-encoded (RFC 7519 §7.2), so "b64"
	// is refused here although the JWS layer understands it, and so is
	// any "crit" entry the caller did not list.
	if _, ok := signature.Header["b64"]; ok && !slices.Contains(v.Critical, "b64") {
		return nil, nil, refuse(ErrFormat, "the b64 header parameter is not allowed in a JWT")
	}
	if names, ok := signature.Header[header.Critical].([]any); ok {
		for _, name := range names {
			if s, _ := name.(string); !slices.Contains(v.Critical, s) {
				return nil, nil, refuse(ErrFormat, "critical header %q is not understood", s)
			}
		}
	}
	alg, err := signature.Header.Algorithm()
	if err != nil || alg == jwa.None || !slices.Contains(v.algorithms(), alg) {
		return nil, nil, refuse(ErrFormat, "algorithm %q is not accepted", alg)
	}
	typ, present := signature.Header[header.Type]
	typeName, _ := typ.(string)
	if present && typeName == "" {
		return nil, nil, refuse(ErrFormat, "typ is not a non-empty string")
	}
	if !typeAccepted(typeName, v.types()) {
		return nil, nil, refuse(ErrFormat, "token type %q is not accepted", typeName)
	}
	var kid string
	if value, ok := signature.Header[header.KeyID]; ok {
		if kid, ok = value.(string); !ok || kid == "" {
			return nil, nil, refuse(ErrFormat, "kid is not a non-empty string")
		}
	}

	// Decode and bound the claims before spending any signature checks.
	claims, claimErr := strictjson.Object(signature.Payload)
	if claimErr != nil {
		// A number outside float64 range may still be valid JSON. Verify
		// the entire object before key lookup and defer the range error
		// until the signature has been checked.
		var obj map[string]any
		if !errors.Is(claimErr, strconv.ErrRange) || strictjson.Unmarshal(signature.Payload, &obj, strictjson.PreserveNumbers) != nil {
			return nil, nil, refuse(ErrFormat, "claims are not a JSON object")
		}
	}

	// The loop below already checks kid. Scan fixed keys directly so a
	// token without a kid need not copy the entire set before the first try.
	keys, fixed := v.Keys.(Keys)
	if !fixed {
		keys, err = v.Keys.Keys(ctx, kid)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %w", ErrKeysUnavailable, err)
		}
	}
	verified, tried := false, 0
	for _, key := range keys {
		if key.Public == nil || key.Algorithm != "" && key.Algorithm != alg || kid != "" && key.ID != "" && key.ID != kid {
			continue
		}
		if tried++; tried > MaxCandidateKeys {
			break
		}
		if signature.Verify(key.Public) == nil {
			verified = true
			break
		}
	}
	if !verified {
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidToken, ErrSignature)
	}

	if claimErr != nil {
		return nil, nil, refuse(ErrClaims, "claim number is out of range")
	}
	if err := v.checkClaims(claims); err != nil {
		return nil, nil, err
	}
	// The time claims are judged only now, once the signature has verified,
	// so a forged token learns nothing from them; the clock is read after
	// the key source, which may have taken a while.
	if err := v.checkTimes(claims); err != nil {
		return nil, nil, err
	}
	return signature, claims, nil
}

func (v *Verifier) check() error {
	switch {
	case v == nil:
		return errors.New("jwt: nil Verifier")
	case v.RequireAccessToken && (v.AnyIssuer || v.AnyAudience || v.AllowNoExpiry || v.Types != nil):
		return errors.New("jwt: RequireAccessToken requires issuer, audience, expiry and nil Types")
	case v.MaxLifetime < 0:
		return errors.New("jwt: Verifier.MaxLifetime must be non-negative")
	case v.MaxLifetime > 0 && v.AllowNoExpiry:
		return errors.New("jwt: Verifier.MaxLifetime requires expiry")
	case v.Keys == nil:
		return errors.New("jwt: Verifier.Keys is required")
	case v.Issuer == "" && !v.AnyIssuer:
		return errors.New("jwt: Verifier.Issuer is required unless AnyIssuer is set")
	case v.Audience == "" && !v.AnyAudience:
		return errors.New("jwt: Verifier.Audience is required unless AnyAudience is set")
	}
	return nil
}

func (v *Verifier) algorithms() []jwa.Algorithm {
	if v.Algorithms == nil {
		return DefaultAlgorithms
	}
	return v.Algorithms
}

func (v *Verifier) types() []string {
	if v.RequireAccessToken {
		return []string{"at+jwt"}
	}
	if v.Types == nil {
		return []string{"", string(Type)}
	}
	return v.Types
}

func (v *Verifier) now() time.Time {
	if v.Now == nil {
		return time.Now()
	}
	return v.Now()
}

// checkTimes checks "exp", "nbf" and "iat". It runs after the signature
// check.
func (v *Verifier) checkTimes(claims map[string]any) error {
	now, leeway := v.now(), cmp.Or(v.Leeway, DefaultLeeway)
	expiry, hasExpiry, err := normalizeDate(claims, ExpirationTime)
	if err != nil {
		return err
	}
	if !hasExpiry && !v.AllowNoExpiry {
		return refuse(ErrClaims, "missing %q claim", ExpirationTime)
	}
	if hasExpiry && !now.Before(expiry.Add(leeway)) {
		return fmt.Errorf("%w: %w: expired at %s", ErrInvalidToken, ErrExpired, expiry.UTC().Format(time.RFC3339))
	}
	if notBefore, ok, err := normalizeDate(claims, NotBefore); err != nil {
		return err
	} else if ok && now.Add(leeway).Before(notBefore) {
		return fmt.Errorf("%w: %w: valid from %s", ErrInvalidToken, ErrNotYetValid, notBefore.UTC().Format(time.RFC3339))
	}
	issuedAt, hasIssuedAt, err := normalizeDate(claims, IssuedAt)
	if err != nil {
		return err
	}
	if hasIssuedAt && now.Add(leeway).Before(issuedAt) {
		return fmt.Errorf("%w: %w: issued in the future at %s", ErrInvalidToken, ErrNotYetValid, issuedAt.UTC().Format(time.RFC3339))
	}
	if !hasIssuedAt && (v.RequireAccessToken || v.MaxLifetime > 0) {
		return refuse(ErrClaims, "missing %q claim", IssuedAt)
	}
	if v.MaxLifetime > 0 {
		if !expiry.After(issuedAt) || expiry.After(issuedAt.Add(v.MaxLifetime)) {
			return refuse(ErrClaims, "invalid token lifetime")
		}
	}
	return nil
}

func (v *Verifier) checkClaims(claims map[string]any) error {
	for _, name := range []string{Issuer, Subject, ID} {
		if value, present := claims[name]; present {
			if _, ok := value.(string); !ok {
				return refuse(ErrClaims, "%q claim is not a string", name)
			}
		}
	}
	if v.RequireAccessToken {
		for _, name := range []string{Subject, ID, ClientID} {
			if value, _ := claims[name].(string); value == "" {
				return refuse(ErrClaims, "missing or invalid %q claim", name)
			}
		}
		if value, ok := claims[Scope]; ok {
			if scope, _ := value.(string); !validScope(scope) {
				return refuse(ErrClaims, "invalid scope claim")
			}
		}
	}
	if !v.AnyIssuer {
		if issuer, _ := claims[Issuer].(string); issuer != v.Issuer {
			return refuse(ErrClaims, "%q claim does not name the expected issuer", Issuer)
		}
	}
	aud, present := claims[Audience]
	single, isString := aud.(string)
	matched := isString && single == v.Audience
	if present && !isString {
		audiences, err := ClaimsSet(claims).Audiences()
		if err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidToken, err)
		}
		claims[Audience] = audiences
		matched = slices.Contains(audiences, v.Audience)
	}
	if !v.AnyAudience && !matched {
		return refuse(ErrClaims, "%q claim does not name this audience", Audience)
	}
	return nil
}

func refuse(kind error, format string, args ...any) error {
	return fmt.Errorf("%w: %w: %s", ErrInvalidToken, kind, fmt.Sprintf(format, args...))
}

// normalizeDate retains the fraction for time checks (RFC 7519 §2) and
// stores whole seconds for callers. The claims belong to this verification.
func normalizeDate(claims map[string]any, name string) (time.Time, bool, error) {
	value, ok := claims[name]
	if !ok {
		return time.Time{}, false, nil
	}
	seconds, ok := value.(float64)
	if !ok {
		return time.Time{}, false, refuse(ErrClaims, "%q claim is not a number", name)
	}
	if !validNumericDate(seconds) {
		return time.Time{}, false, refuse(ErrClaims, "%q claim is out of range", name)
	}
	whole, fraction := math.Modf(seconds)
	claims[name] = int64(whole)
	return time.Unix(int64(whole), int64(fraction*1e9)), true, nil
}

func typeAccepted(typ string, accepted []string) bool {
	// Most issuers use the configured spelling. Avoid allocating lowercase
	// copies on every verification.
	if slices.Contains(accepted, typ) {
		return true
	}
	normalize := func(s string) string {
		s = strings.ToLower(s)
		return strings.TrimPrefix(s, "application/")
	}
	typ = normalize(typ)
	for _, a := range accepted {
		if normalize(a) == typ {
			return true
		}
	}
	return false
}

// RFC 6749 §3.3 defines scope as ASCII tokens separated by a single space.
func validScope(scope string) bool {
	space := true
	for i := 0; i < len(scope); i++ {
		c := scope[i]
		if c < ' ' || c > '~' || c == '"' || c == '\\' || c == ' ' && space {
			return false
		}
		space = c == ' '
	}
	return !space
}

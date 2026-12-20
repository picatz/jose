package benchmarks_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	gj "github.com/go-jose/go-jose/v4/jwt"
	golang "github.com/golang-jwt/jwt/v5"
	xalg "github.com/lestrrat-go/jwx/v3/jwa"
	jwx "github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwt"
)

const (
	issuer   = "https://issuer.example"
	audience = "https://api.example"
	subject  = "alice"
)

var algorithms = []jwa.Algorithm{jwa.HS256, jwa.ES256, jwa.RS256, jwa.EdDSA, jwa.Ed25519, jwa.MLDSA44, jwa.MLDSA65, jwa.MLDSA87}

type implementation struct {
	name   string
	sign   func() (string, error)
	verify func(string) error
}

func implementations(t testing.TB, alg jwa.Algorithm) []implementation {
	t.Helper()
	var priv, pub any
	switch alg {
	case jwa.EdDSA, jwa.Ed25519:
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		priv, pub = private, public
	case jwa.MLDSA44, jwa.MLDSA65, jwa.MLDSA87:
		params := map[jwa.Algorithm]mldsa.Parameters{jwa.MLDSA44: mldsa.MLDSA44(), jwa.MLDSA65: mldsa.MLDSA65(), jwa.MLDSA87: mldsa.MLDSA87()}
		key, err := mldsa.GenerateKey(params[alg])
		if err != nil {
			t.Fatal(err)
		}
		priv, pub = key, key.Public()
	case jwa.HS256:
		key := make([]byte, 32)
		rand.Read(key)
		priv, pub = key, key
	case jwa.ES256:
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		priv, pub = key, key.Public()
	case jwa.RS256:
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		priv, pub = key, key.Public()
	default:
		t.Fatalf("unknown algorithm %q", alg)
	}
	return adapters(t, alg, priv, pub)
}

func adapters(t testing.TB, alg jwa.Algorithm, priv, pub any) []implementation {
	t.Helper()
	exp := time.Now().Add(time.Hour).Truncate(time.Second)
	aud := []string{audience, "https://other.example"}
	claims := jwt.ClaimsSet{jwt.Subject: subject, jwt.Issuer: issuer, jwt.Audience: aud, jwt.ExpirationTime: exp}
	h := header.Parameters{header.Algorithm: alg, header.Type: "JWT"}
	ctx := context.Background()
	v := jwt.Verifier{Issuer: issuer, Audience: audience, Algorithms: []jwa.Algorithm{alg}, Keys: jwt.Keys{{Public: pub, Algorithm: alg}}}

	local := implementation{"picatz", func() (string, error) {
		token, err := jwt.New(h, claims, priv)
		if err != nil {
			return "", err
		}
		return token.String(), nil
	}, func(raw string) error { _, err := v.Verify(ctx, raw); return err }}
	// Only compare implementations that use the same wire identifier.
	if alg == jwa.Ed25519 {
		return []implementation{local}
	}
	name := string(alg)
	ja := jose.SignatureAlgorithm(name)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: ja, Key: priv}, new(jose.SignerOptions).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	expected := gj.Expected{Issuer: issuer, AnyAudience: gj.Audience{audience}}
	jClaims := gj.Claims{Subject: subject, Issuer: issuer, Audience: aud, Expiry: gj.NewNumericDate(exp)}

	goJose := implementation{"go-jose", func() (string, error) { return gj.Signed(signer).Claims(jClaims).Serialize() }, func(raw string) error {
		token, err := gj.ParseSigned(raw, []jose.SignatureAlgorithm{ja})
		if err != nil {
			return err
		}
		var c gj.Claims
		if err := token.Claims(pub, &c); err != nil {
			return err
		}
		if c.Expiry == nil {
			return errors.New("missing exp")
		}
		return c.ValidateWithLeeway(expected, jwt.DefaultLeeway)
	}}
	switch alg {
	case jwa.MLDSA44, jwa.MLDSA65, jwa.MLDSA87:
		return []implementation{local, goJose}
	}

	method := golang.GetSigningMethod(name)
	parser := golang.NewParser(
		golang.WithValidMethods([]string{name}),
		golang.WithIssuer(issuer),
		golang.WithAudience(audience),
		golang.WithExpirationRequired(),
		golang.WithLeeway(jwt.DefaultLeeway),
	)
	keyFunc := func(*golang.Token) (any, error) { return pub, nil }
	gClaims := golang.RegisteredClaims{Subject: subject, Issuer: issuer, Audience: aud, ExpiresAt: golang.NewNumericDate(exp)}

	xa, ok := xalg.LookupSignatureAlgorithm(name)
	if !ok {
		t.Fatalf("unknown algorithm %s", name)
	}
	opts := []jwx.ParseOption{
		jwx.WithKey(xa, pub),
		jwx.WithValidate(true),
		jwx.WithIssuer(issuer),
		jwx.WithAudience(audience),
		jwx.WithRequiredClaim("exp"),
		jwx.WithAcceptableSkew(jwt.DefaultLeeway),
	}
	xClaims, err := jwx.NewBuilder().Subject(subject).Issuer(issuer).Audience(aud).Expiration(exp).Build()
	if err != nil {
		t.Fatal(err)
	}

	return []implementation{
		local,
		{"golang-jwt", func() (string, error) { return golang.NewWithClaims(method, gClaims).SignedString(priv) }, func(raw string) error {
			_, err := parser.ParseWithClaims(raw, new(golang.RegisteredClaims), keyFunc)
			return err
		}},
		goJose,
		{"jwx", func() (string, error) {
			signed, err := jwx.Sign(xClaims, jwx.WithKey(xa, priv))
			return string(signed), err
		}, func(raw string) error { _, err := jwx.ParseString(raw, opts...); return err }},
	}
}

func TestJWTInterop(t *testing.T) {
	for _, alg := range algorithms {
		impls := implementations(t, alg)
		for _, src := range impls {
			raw, err := src.sign()
			if err != nil {
				t.Fatal(err)
			}
			for _, dst := range impls {
				t.Run(string(alg)+"/"+src.name+"/"+dst.name, func(t *testing.T) {
					if err := dst.verify(raw); err != nil {
						t.Fatal(err)
					}
				})
			}
		}
	}
}

func BenchmarkJWT(b *testing.B) {
	for _, alg := range algorithms {
		b.Run("alg="+string(alg), func(b *testing.B) {
			impls := implementations(b, alg)
			raw, err := impls[0].sign()
			if err != nil {
				b.Fatal(err)
			}
			for _, impl := range impls {
				b.Run("lib="+impl.name, func(b *testing.B) {
					b.Run("Sign", func(b *testing.B) {
						b.ReportAllocs()
						for b.Loop() {
							if _, err := impl.sign(); err != nil {
								b.Fatal(err)
							}
						}
					})
					b.Run("Verify", func(b *testing.B) {
						b.ReportAllocs()
						for b.Loop() {
							if err := impl.verify(raw); err != nil {
								b.Fatal(err)
							}
						}
					})
					b.Run("Parallel", func(b *testing.B) {
						b.ReportAllocs()
						b.RunParallel(func(pb *testing.PB) {
							for pb.Next() {
								if err := impl.verify(raw); err != nil {
									b.Error(err)
									return
								}
							}
						})
					})
				})
			}
		})
	}
}

// Check the common acceptance policy independently of the timed inputs.
func TestVerificationPolicy(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	impls := adapters(t, jwa.HS256, key, key)
	for _, tc := range []struct {
		name   string
		change func(*golang.RegisteredClaims)
	}{
		{"issuer", func(c *golang.RegisteredClaims) { c.Issuer = "https://other.example" }},
		{"audience", func(c *golang.RegisteredClaims) { c.Audience = []string{"other"} }},
		{"missing-exp", func(c *golang.RegisteredClaims) { c.ExpiresAt = nil }},
		{"expired", func(c *golang.RegisteredClaims) { c.ExpiresAt = golang.NewNumericDate(time.Now().Add(-time.Hour)) }},
	} {
		c := golang.RegisteredClaims{Subject: subject, Issuer: issuer, Audience: []string{audience}, ExpiresAt: golang.NewNumericDate(time.Now().Add(time.Hour))}
		tc.change(&c)
		raw, err := golang.NewWithClaims(golang.SigningMethodHS256, c).SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		for _, impl := range impls {
			t.Run(impl.name+"/"+tc.name, func(t *testing.T) {
				if impl.verify(raw) == nil {
					t.Fatal("accepted token outside policy")
				}
			})
		}
	}
}

package interop

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jws"
	"github.com/picatz/jose/pkg/jwt"
	"github.com/picatz/jose/pkg/jwt/jwthttp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	pb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"
)

// Use the standard health RPC to avoid requiring a protobuf compiler.
func healthHandler(v jwt.TypedVerifier[claims]) http.Handler {
	check := connect.NewUnaryHandler(pb.Health_Check_FullMethodName, func(ctx context.Context, r *connect.Request[pb.HealthCheckRequest]) (*connect.Response[pb.HealthCheckResponse], error) {
		c, ok := ctx.Value(identityKey{}).(claims)
		if !ok || c.Subject != "operator" {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("operator required"))
		}
		return connect.NewResponse(&pb.HealthCheckResponse{Status: pb.HealthCheckResponse_SERVING}), nil
	})
	mux := http.NewServeMux()
	mux.Handle(pb.Health_Check_FullMethodName, authenticate(v, check))
	return mux
}

func verifier(pub ed25519.PublicKey) jwt.TypedVerifier[claims] {
	return jwt.TypedVerifier[claims]{
		Verifier: &jwt.Verifier{
			Algorithms: []jwa.Algorithm{jwa.Ed25519}, Types: []string{"health+jwt"},
			Keys:   jwt.Keys{{Public: pub, Algorithm: jwa.Ed25519}},
			Issuer: "https://issuer.example", Audience: "health",
		},
		Checks: []jwt.ClaimCheck[claims]{func(_ context.Context, c claims) error {
			if c.Subject == "" {
				return errors.New("missing subject")
			}
			return nil
		}},
	}
}

// The example issuer and the client share a process only in these tests.
func issue(key ed25519.PrivateKey, subject string) *jwthttp.TokenCache {
	return &jwthttp.TokenCache{Refresh: func(context.Context) (string, time.Time, error) {
		expiry := time.Now().Add(time.Hour)
		payload, err := json.Marshal(jwt.ClaimsSet{jwt.Issuer: "https://issuer.example", jwt.Audience: "health", jwt.ExpirationTime: expiry.Unix(), jwt.Subject: subject})
		if err != nil {
			return "", time.Time{}, err
		}
		s, err := jws.New(jws.Header{header.Algorithm: jwa.Ed25519, header.Type: "health+jwt"}, payload, key)
		if err != nil {
			return "", time.Time{}, err
		}
		return s.String(), expiry, nil
	}}
}

func Example() {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(err)
	}
	server := httptest.NewTLSServer(healthHandler(verifier(pub)))
	defer server.Close()
	cache := issue(key, "operator")
	client := &http.Client{Transport: cache.Transport(server.Listener.Addr().String(), server.Client().Transport)}
	check := connect.NewClient[pb.HealthCheckRequest, pb.HealthCheckResponse](client, server.URL+pb.Health_Check_FullMethodName)
	resp, err := check.CallUnary(context.Background(), connect.NewRequest(&pb.HealthCheckRequest{}))
	if err != nil {
		panic(err)
	}
	fmt.Println(resp.Msg.Status)
	// Output: SERVING
}

func TestProtocols(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, subject string
		connectCode   connect.Code
		grpcCode      codes.Code
	}{
		{"ok", "operator", 0, codes.OK},
		{"missing subject", "", connect.CodeUnauthenticated, codes.Unauthenticated},
		{"denied", "visitor", connect.CodePermissionDenied, codes.PermissionDenied},
		{"offline", "operator", connect.CodeUnavailable, codes.Unavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := verifier(pub)
			if tc.name == "offline" {
				v.Checks = append(v.Checks, func(context.Context, claims) error { return jwt.ErrCheckUnavailable })
			}

			for _, h2 := range []bool{false, true} {
				t.Run(fmt.Sprintf("http2=%t", h2), func(t *testing.T) {
					handler := healthHandler(v)
					server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.TLS == nil || (r.ProtoMajor == 2) != h2 {
							t.Errorf("unexpected protocol %s", r.Proto)
						}
						handler.ServeHTTP(w, r)
					}))
					server.EnableHTTP2 = h2
					server.StartTLS()
					defer server.Close()
					host := server.Listener.Addr().String()
					issued := issue(key, tc.subject)
					exchanges := 0
					cache := &jwthttp.TokenCache{Refresh: func(ctx context.Context) (string, time.Time, error) {
						exchanges++
						return issued.Refresh(ctx)
					}}
					client := &http.Client{Transport: cache.Transport(host, server.Client().Transport)}
					check := connect.NewClient[pb.HealthCheckRequest, pb.HealthCheckResponse](client, server.URL+pb.Health_Check_FullMethodName)
					resp, err := check.CallUnary(t.Context(), connect.NewRequest(&pb.HealthCheckRequest{}))
					if tc.connectCode == 0 {
						if err != nil || resp.Msg.Status != pb.HealthCheckResponse_SERVING {
							t.Fatalf("Connect: %v %v", resp, err)
						}
					} else if connect.CodeOf(err) != tc.connectCode {
						t.Fatalf("Connect: %v", err)
					}
					if _, err := cache.Token(t.Context()); err != nil {
						t.Fatal(err)
					}
					want := 1
					if tc.connectCode == connect.CodeUnauthenticated {
						want = 2
					}
					if exchanges != want {
						t.Fatalf("token exchanges after Connect = %d, want %d", exchanges, want)
					}
					if !h2 {
						return
					}
					roots := x509.NewCertPool()
					roots.AddCert(server.Certificate())
					conn, err := grpc.NewClient("passthrough:///"+host,
						grpc.WithDisableRetry(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: roots})),
						grpc.WithPerRPCCredentials(rpcCredentials{service: server.URL + "/grpc.health.v1.Health", cache: cache}))
					if err != nil {
						t.Fatal(err)
					}
					defer conn.Close()
					reply, err := pb.NewHealthClient(conn).Check(t.Context(), &pb.HealthCheckRequest{})
					if status.Code(err) != tc.grpcCode || err == nil && reply.Status != pb.HealthCheckResponse_SERVING {
						t.Fatalf("gRPC: %v %v", reply, err)
					}
				})
			}
		})
	}
}

func TestRPCCredentials(t *testing.T) {
	const service = "https://api.example/grpc.health.v1.Health"
	calls := 0
	creds := rpcCredentials{service: service, cache: &jwthttp.TokenCache{
		Refresh: func(context.Context) (string, time.Time, error) {
			calls++
			return "", time.Time{}, errors.New("private credential provider error")
		},
	}}
	if !creds.RequireTransportSecurity() {
		t.Fatal("TLS required")
	}
	for _, uris := range [][]string{nil, {service, service}, {"https://other.example/grpc.health.v1.Health"}, {service + "Other"}} {
		md, err := creds.GetRequestMetadata(t.Context(), uris...)
		if md != nil || status.Code(err) != codes.Unauthenticated || calls != 0 {
			t.Fatal("unexpected credential lookup")
		}
	}
	md, err := creds.GetRequestMetadata(t.Context(), service)
	if md != nil || calls != 1 || status.Code(err) != codes.Unavailable || status.Convert(err).Message() != "access token unavailable" {
		t.Fatal("unexpected provider error")
	}
}

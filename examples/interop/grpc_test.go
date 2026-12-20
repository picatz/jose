package interop

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"net/http/httptest"
	"testing"

	"github.com/picatz/jose/pkg/jwt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	pb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type healthService struct {
	pb.UnimplementedHealthServer
}

func (healthService) Check(ctx context.Context, _ *pb.HealthCheckRequest) (*pb.HealthCheckResponse, error) {
	c, ok := ctx.Value(identityKey{}).(claims)
	if !ok || c.Subject != "operator" {
		return nil, status.Error(codes.PermissionDenied, "operator required")
	}
	return &pb.HealthCheckResponse{Status: pb.HealthCheckResponse_SERVING}, nil
}

func TestUnaryBearer(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	v := verifier(pub)
	v.Checks = append(v.Checks, func(_ context.Context, c claims) error {
		if c.Subject == "offline" {
			return jwt.ErrCheckUnavailable
		}
		return nil
	})
	server := grpc.NewServer(grpc.ChainUnaryInterceptor(unaryBearer(v)))
	defer server.Stop()
	pb.RegisterHealthServer(server, healthService{})
	ts := httptest.NewUnstartedServer(server)
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	conn, err := grpc.NewClient("passthrough:///"+ts.Listener.Addr().String(), grpc.WithDisableRetry(),
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: roots})))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := pb.NewHealthClient(conn)
	for _, tc := range []struct {
		name, subject string
		metadata      []string
		want          codes.Code
	}{
		{"operator", "operator", nil, codes.OK},
		{"absent", "", nil, codes.Unauthenticated},
		{"malformed", "", []string{"authorization", "Bearer invalid"}, codes.Unauthenticated},
		{"duplicate", "operator", []string{"authorization", "Bearer extra"}, codes.Unauthenticated},
		{"denied", "visitor", nil, codes.PermissionDenied},
		{"unavailable", "offline", nil, codes.Unavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := metadata.AppendToOutgoingContext(t.Context(), tc.metadata...)
			var opts []grpc.CallOption
			if tc.subject != "" {
				opts = append(opts, grpc.PerRPCCredentials(rpcCredentials{
					service: ts.URL + "/grpc.health.v1.Health", cache: issue(key, tc.subject),
				}))
			}
			resp, err := client.Check(ctx, &pb.HealthCheckRequest{}, opts...)
			if status.Code(err) != tc.want || err == nil && resp.Status != pb.HealthCheckResponse_SERVING {
				t.Fatalf("Check: %v %v, want %v", resp, err, tc.want)
			}
		})
	}
}

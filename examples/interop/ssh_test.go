package interop

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/picatz/jose/pkg/jwt/jwthttp"
	"golang.org/x/crypto/ssh"
	pb "google.golang.org/grpc/health/grpc_health_v1"
)

// Use an already authenticated SSH connection with a verified host key.
// The HTTP client still verifies the API certificate against the URL host.
// Close idle HTTP connections before closing the SSH client.
func privateClient(tunnel *ssh.Client, host string, cache *jwthttp.TokenCache) (*http.Client, func()) {
	return tunneledClient(tunnel.DialContext, host, cache, nil)
}

func tunneledClient(dial func(context.Context, string, string) (net.Conn, error), host string, cache *jwthttp.TokenCache, roots *x509.CertPool) (*http.Client, func()) {
	base := &http.Transport{
		DialContext:         dial,
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     90 * time.Second,
		TLSClientConfig:     &tls.Config{RootCAs: roots},
	}
	return &http.Client{Transport: cache.Transport(host, base), Timeout: 30 * time.Second}, base.CloseIdleConnections
}

// Substitute a loopback dialer at the SSH boundary. The test still uses
// real TLS and HTTP/2 and checks the endpoint independently of the tunnel.
func TestPrivateClient(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	handler := healthHandler(verifier(pub))
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Error("expected HTTP/2")
		}
		handler.ServeHTTP(w, r)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	host := server.Listener.Addr().String()
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != host {
			t.Errorf("unexpected destination %s", address)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	}
	for _, trust := range []bool{true, false} {
		pool := roots
		if !trust {
			pool = x509.NewCertPool()
		}
		client, closeIdle := tunneledClient(dial, host, issue(key, "operator"), pool)
		check := connect.NewClient[pb.HealthCheckRequest, pb.HealthCheckResponse](client, server.URL+pb.Health_Check_FullMethodName)
		resp, err := check.CallUnary(t.Context(), connect.NewRequest(&pb.HealthCheckRequest{}))
		closeIdle()
		if trust && (err != nil || resp.Msg.Status != pb.HealthCheckResponse_SERVING) {
			t.Fatal(err)
		}
		var unknown x509.UnknownAuthorityError
		if !trust && !errors.As(err, &unknown) {
			t.Fatalf("want an untrusted certificate error, got %v", err)
		}
	}
}

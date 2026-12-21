// Package interop demonstrates JWT authentication with optional transports.
// Applications can copy the relevant adapters into their own packages.
package interop

import (
	"context"
	"errors"
	"net/http"

	"connectrpc.com/connect"
	"github.com/picatz/jose/pkg/jwt"
	"github.com/picatz/jose/pkg/jwt/jwthttp"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type claims struct {
	Subject string `json:"sub"`
	Expiry  int64  `json:"exp"`
}

type identityKey struct{}

// authenticate verifies once at admission. A long-lived stream needs its
// own lifetime policy. Use this example for unary procedures.
func authenticate(v jwt.TypedVerifier[claims], next http.Handler) http.Handler {
	writer := connect.NewErrorWriter()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := jwthttp.VerifyAuthorization(r.Context(), v, r.Header.Values("Authorization"))
		if err == jwthttp.ErrNoBearerToken {
			w.Header().Set("WWW-Authenticate", "Bearer")
			_ = writer.Write(w, r, connect.NewError(connect.CodeUnauthenticated, errors.New("bearer token required")))
			return
		}
		if err != nil {
			e := authError(err)
			if e.Code() == connect.CodeUnauthenticated {
				w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			}
			_ = writer.Write(w, r, e)
			return
		}
		ctx := context.WithValue(r.Context(), identityKey{}, c)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// Keep validation details and provider errors off the wire. Connect uses
// HTTP 401 for unauthenticated calls. Native gRPC carries a status instead.
func authError(err error) *connect.Error {
	switch {
	case errors.Is(err, jwt.ErrKeysUnavailable), errors.Is(err, jwt.ErrCheckUnavailable):
		return connect.NewError(connect.CodeUnavailable, errors.New("verification unavailable"))
	case errors.Is(err, jwt.ErrInvalidToken):
		return connect.NewError(connect.CodeUnauthenticated, errors.New("invalid token"))
	case errors.Is(err, context.Canceled):
		return connect.NewError(connect.CodeCanceled, context.Canceled)
	case errors.Is(err, context.DeadlineExceeded):
		return connect.NewError(connect.CodeDeadlineExceeded, context.DeadlineExceeded)
	default:
		return connect.NewError(connect.CodeInternal, errors.New("verification failed"))
	}
}

// rpcCredentials implements credentials.PerRPCCredentials for one trusted
// gRPC service. grpc-go omits the default HTTPS port in the service URI.
type rpcCredentials struct {
	service string
	cache   *jwthttp.TokenCache
}

func (rpcCredentials) RequireTransportSecurity() bool { return true }

func (c rpcCredentials) GetRequestMetadata(ctx context.Context, uri ...string) (map[string]string, error) {
	if len(uri) != 1 || c.service == "" || uri[0] != c.service {
		return nil, status.Error(codes.Unauthenticated, "unexpected service")
	}
	token, err := c.cache.Token(ctx)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "access token unavailable")
	}
	return map[string]string{"authorization": "Bearer " + token}, nil
}

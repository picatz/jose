package interop

import (
	"context"

	"github.com/picatz/jose/pkg/jwt"
	"github.com/picatz/jose/pkg/jwt/jwthttp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// unaryBearer authenticates calls to a TLS-protected grpc.Server. Register
// it before interceptors that need the identity. Streaming calls need a
// separate stream interceptor and a policy for expiry during a stream.
func unaryBearer(v jwt.TypedVerifier[claims]) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		values := metadata.ValueFromIncomingContext(ctx, "authorization")
		c, err := jwthttp.VerifyAuthorization(ctx, v, values)
		if err == jwthttp.ErrNoBearerToken {
			return nil, status.Error(codes.Unauthenticated, "bearer token required")
		}
		if err != nil {
			// Connect and gRPC share the same numeric status codes.
			e := authError(err)
			return nil, status.Error(codes.Code(e.Code()), e.Message())
		}
		return next(context.WithValue(ctx, identityKey{}, c), req)
	}
}

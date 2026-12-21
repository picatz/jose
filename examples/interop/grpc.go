package interop

import (
	"context"
	"time"

	"github.com/picatz/jose/pkg/jwt"
	"github.com/picatz/jose/pkg/jwt/jwthttp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// rpcIdentity authenticates a TLS-protected call before dispatch.
func rpcIdentity(ctx context.Context, v jwt.TypedVerifier[claims]) (claims, error) {
	values := metadata.ValueFromIncomingContext(ctx, "authorization")
	c, err := jwthttp.VerifyAuthorization(ctx, v, values)
	if err == jwthttp.ErrNoBearerToken {
		return claims{}, status.Error(codes.Unauthenticated, "bearer token required")
	}
	if err != nil {
		// Connect and gRPC share the same numeric status codes.
		e := authError(err)
		return claims{}, status.Error(codes.Code(e.Code()), e.Message())
	}
	return c, nil
}

func unaryBearer(v jwt.TypedVerifier[claims]) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		c, err := rpcIdentity(ctx, v)
		if err != nil {
			return nil, err
		}
		return next(context.WithValue(ctx, identityKey{}, c), req)
	}
}

// streamBearer admits server streams until the token's integer exp, with
// no grace period. Handlers must observe Context and return on cancellation.
func streamBearer(v jwt.TypedVerifier[claims]) grpc.StreamServerInterceptor {
	return func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, next grpc.StreamHandler) error {
		if info.IsClientStream {
			return status.Error(codes.Unimplemented, "client streaming disabled")
		}
		ctx := stream.Context()
		c, err := rpcIdentity(ctx, v)
		if err != nil {
			return err
		}
		expiry := time.Unix(c.Expiry, 0)
		ctx, cancel := context.WithDeadline(context.WithValue(ctx, identityKey{}, c), expiry)
		defer cancel()
		s := &authenticatedStream{ServerStream: stream, ctx: ctx, expiry: expiry}
		if err := s.check(); err != nil {
			return err
		}
		err = next(srv, s)
		if ended := s.check(); ended != nil {
			return ended
		}
		return err
	}
}

type authenticatedStream struct {
	grpc.ServerStream
	ctx    context.Context
	expiry time.Time
}

func (s *authenticatedStream) Context() context.Context { return s.ctx }

func (s *authenticatedStream) check() error {
	if !time.Now().Before(s.expiry) {
		return status.Error(codes.Unauthenticated, "access token expired")
	}
	return status.FromContextError(s.ctx.Err()).Err()
}

func (s *authenticatedStream) SendMsg(m any) error {
	if err := s.check(); err != nil {
		return err
	}
	return s.ServerStream.SendMsg(m)
}

func (s *authenticatedStream) RecvMsg(m any) error {
	if err := s.ServerStream.RecvMsg(m); err != nil {
		return err
	}
	return s.check()
}

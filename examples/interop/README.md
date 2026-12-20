# Authenticated RPCs

Run `go test -race -v ./...` from this directory with Go 1.27 or newer.
The module uses the local JOSE checkout. All test traffic stays on loopback.

[The server](rpc.go) checks one bearer token before dispatching a unary
RPC. Connect's error writer preserves the wire protocol for each client.
The verified subject reaches the handler through a private context key.
The handler makes the resource permission decision.

[The tests](rpc_test.go) run the same health procedure with Connect over
HTTP/1.1 and HTTP/2 and with grpc-go over HTTP/2. They use a test issuer
and trust the test server's certificate. In production, configure the
issuer, keys, audience, token type and TLS trust independently of requests.

| Decision | RPC status |
| --- | --- |
| Missing or rejected credentials | Unauthenticated |
| Verified caller lacks permission | PermissionDenied |
| Key or session lookup unavailable | Unavailable |

For Connect, use a dedicated HTTP client with `cache.Transport(host, base)`.
An explicit HTTP 401 Bearer `invalid_token` challenge evicts the entry for
the next call. Native gRPC uses `PerRPCCredentials` with TLS and a fixed
service URI. Its status is carried in trailers, so HTTP challenge handling
does not apply. The example never retries an RPC on an authentication error.

Use one cache per identity, audience and scope. Refresh credentials stay
with the token provider. For long-lived streams, define when a verified
identity expires and how the client reconnects before using this pattern.

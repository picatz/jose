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

## Private APIs over SSH

[The private client](ssh_test.go) uses an existing authenticated
`*ssh.Client` for TCP dialing. Verify the SSH host key against a trusted
pin or known_hosts file before constructing the client. Use the API's
HTTPS hostname for both the URL and the bearer transport. TLS checks
the API's certificate independently of the SSH host key.

Keep the token provider on a separate client. Bearer and refresh tokens
stay out of SSH commands, environment variables and SSH authentication.
Close idle HTTP connections before closing the SSH client. The test
substitutes loopback for SSH dialing and checks both trusted and untrusted
API certificates over TLS.

## Native grpc-go servers

Register the [bearer interceptors](grpc.go) before interceptors that need
the verified identity. The [test](grpc_test.go)
uses a real grpc-go server and per-call credentials over HTTP/2.

```go
server := grpc.NewServer(
    grpc.Creds(serverTLS),
    grpc.ChainUnaryInterceptor(unaryBearer(verifier)),
    grpc.ChainStreamInterceptor(streamBearer(verifier)),
)
```

Both adapters pass **all** Authorization values to
`jwthttp.VerifyAuthorization`. A duplicate is refused even when one value
would verify. Use `jwthttp.RequireBearer` for ordinary HTTP endpoints and
a protocol-specific error writer for RPCs.

The health service issues tokens with integer Unix expiry times.
For server streams, the handler context ends at the earlier of the caller's
deadline and the token's expiry. Watch that context while waiting for work.
The wrapper checks expiry after receiving the request and before each
response. A context wrapper cannot interrupt transport I/O already in
progress. Set client deadlines and server connection limits as well.

Open a new stream with fresh per-RPC credentials to continue after expiry.
Resume from an application checkpoint if the operation supports it.
Checks run once per stream, so bound the token lifetime to limit how long
a revoked identity can remain active. This example disables client and
bidirectional streaming.

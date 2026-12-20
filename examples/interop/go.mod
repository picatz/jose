module github.com/picatz/jose/examples/interop

go 1.27.0

require (
	connectrpc.com/connect v1.21.1
	github.com/picatz/jose v0.0.0
	golang.org/x/crypto v0.62.0
	google.golang.org/grpc v1.86.0
)

require (
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260921155816-b14227669459 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)

replace github.com/picatz/jose => ../..

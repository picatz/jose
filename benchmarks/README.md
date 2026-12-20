# Comparing JWT implementations

Run from this directory with Go 1.27 or later. The local replacement tests
the parent checkout. Dependencies and the benchstat tool stay in this module.

```sh
go test -race ./...
go test -run '^$' -bench '^BenchmarkJWT$' -benchmem -count 10 -cpu 1,4 > results.out
go tool benchstat -row .fullname -col /lib results.out
```

Each algorithm uses one key and the same issuer, subject, two audiences and
expiration. Setup, key generation and signer configuration are outside the
timers. Sign includes compact serialization. Verify and Parallel use the same
compact token for every library. Parallel reports amortized time per operation
under concurrent load. It does not measure individual request latency.

All adapters pin the algorithm, check the issuer and audience, require expiry
and allow 30 seconds of clock skew. Tests exercise both acceptance and refusal.
Native APIs differ in claim representation, header handling, strict JSON
parsing and size limits. Results describe this workload only. Record the Go
version, CPU, commit and module versions with any published results.

The interop tests exchange tokens between every pair of implementations and
check compact direct A256GCM encryption in both directions with go-jose.

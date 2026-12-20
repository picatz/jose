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

## Comparing two revisions

Run `bash benchmarks/compare.sh origin/main` from the repository root.
The script builds the same benchmark driver against the named revision
and your checkout. It alternates their execution order for ten samples
each. The daily and manual Test workflows compare HEAD with its first
parent and publish benchstat results in the run summary. Shared runner
timings are advisory. Confirm changes on a quiet machine.

## Additional workloads

- Ed25519 keys use the shared EdDSA identifier for four-library interop.
  ML-DSA-44, -65 and -87 run with picatz/jose and go-jose, including
  bidirectional interop. Fully specified Ed25519 runs with picatz/jose.
  Compare only matching wire algorithms.
- BenchmarkJWE compares compact direct A256GCM with go-jose for 256-byte
  and 4 KiB messages. Both decrypt the same input, including parsing.
- [BenchmarkPostQuantum](../x/jwehpke/pq_test.go) measures compact HPKE
  encryption and decryption at 256 bytes and 16 KiB. The five pure and hybrid
  ML-KEM suites run in both integrated and key encryption modes. Each suite
  uses its own key. Key generation is outside the timer.
- BenchmarkCachedJWKS compares parallel ES256 verification with jwx over
  eight rotating key IDs. Each HTTP cache is warmed before timing. Any
  fetch during the measurement fails the benchmark.

Run the HS256 scaling check separately to compare aggregate throughput
as the number of logical CPUs changes.

```sh
go test -run '^$' -bench 'BenchmarkJWT/alg=HS256/./Parallel' -benchmem -cpu 1,2,4 -count 6
go test -run '^$' -bench 'Benchmark(JWE|CachedJWKS)$' -benchmem -cpu 4 -count 6
```

Run `bash benchmarks/report.sh` from the repository root for six samples
of each workload. Manually running the Test workflow publishes the same
report on native Linux amd64 and arm64 runners. Compare libraries within
each runner. Hosted CPU availability varies. The parallel numbers are
aggregate time per operation, so lower is better even at higher CPU counts.

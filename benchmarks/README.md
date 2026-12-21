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
check compact direct A256GCM and flattened A256KW/A256GCM encryption
in both directions with go-jose, including external authenticated data
in JSON. Go-jose can decrypt both recipients of our general JSON messages.
In the reverse direction, go-jose v4.1.9 includes a top-level `encrypted_key`
alongside `recipients`. Our parser rejects this mixed serialization.
Use flattened JSON for single-recipient exchanges between these versions.

## Comparing two revisions

Run `bash benchmarks/compare.sh origin/main` from the repository root.
The script builds the same benchmark driver against the named revision
and your checkout. It alternates their execution order for ten samples
each for JWT signing and verification, direct JWE encryption and decryption,
and concurrent verification with cached JWKS. It also compares stripped
browser and WASI application sizes with the trusted JWK loader. Both builds
omit VCS metadata and use the same driver, including when the base predates
that driver. The daily and manual Test workflows compare HEAD with its first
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

## WebAssembly

See the [Chromium and WASI measurements](wasm/RESULTS.md) for a snapshot
of timings, Go allocations and application sizes.

Run from this directory with Go 1.27+, Python 3.11+, Node 24 and Chromium.
Set `CHROME` to the browser executable if needed. No browser profile, credentials
or external service are required. Use an empty directory for the binaries.

```sh
out=$(mktemp -d)
bash wasm/build.sh "$out"
python3 wasm/run.py "$out" --samples 9 > "$out/samples.txt"
go tool benchstat -row .fullname -col /lib "$out/samples.txt"
```

For a browser deployment measurement, run
`python3 wasm/run.py "$out" --target js --brotli`. The driver uses Node's
built-in Brotli encoder at quality 9 before generating fixtures. Chromium
streams the compressed modules with `Content-Type: application/wasm` and
`Content-Encoding: br`. The `br-B` metric is the response body size,
excluding HTTP headers. Compression affects delivery only. Production
servers should negotiate `Accept-Encoding` and send `Vary: Accept-Encoding`.

Use `--target wasip1` or `--target js` to run one host. Repeat with
`--reverse` to check for ordering effects. A native process
generates ephemeral keys and a common set of signed fixtures at run time.
The valid JWTs have five minutes remaining. Run on a quiet host and keep
the run shorter than this. An unexpected verification result stops the run.

- The cross-library comparison links one verifier, a PKIX DER loader
  and the measurement driver. Size reports include those components and
  the Go runtime, excluding fixtures, the issuer and JavaScript glue.
  Gzip uses level 9. These are stripped application sizes, not library sizes.
- `picatz-jwk` builds the same picatz verifier with a trusted public JWK
  supplied by the host instead of PKIX DER. Both encodings come from the
  same key. Compare this variant with `picatz` to isolate loader size.
- Each program runs in a new Chromium worker on loopback or a new Node
  WASI preview 1 process. Warm measurements exclude startup, compilation,
  key loading, request construction and host crossings for input or output.
  Each batch targets at least 40 ms during calibration. Allocations come
  from Go runtime counters, excluding browser and Node memory.
- Adapters pin the algorithm and check signature, issuer, audience and
  required expiration with 30 seconds of leeway. Before timing they reject
  signed fixtures with a wrong issuer or audience, expired or missing
  expiration, and a separate invalid signature. Timings cover valid and
  expired tokens. Claims include two audiences, subject, ID, issuance time,
  client ID, roles and scope. Native decoding and policy defaults still vary.
- `bearer` is a separate picatz workload. It sets the header, runs
  RequireBearer with typed claims and checks a role using a reused request
  and response writer. It includes no sockets, TLS or Fetch requests.

Host scheduling, V8 tiering and garbage collection affect these measurements.
Repeat whole runs before treating small timing differences as meaningful.

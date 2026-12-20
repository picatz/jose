#!/usr/bin/env bash
# Compare libraries on the same host, separately from revision comparisons.
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
go version
git rev-parse HEAD
go list -m github.com/go-jose/go-jose/v4 github.com/golang-jwt/jwt/v5 github.com/lestrrat-go/jwx/v3
go test -c -o "$tmp/suite"
run() {
  "$tmp/suite" -test.run '^$' -test.bench "$1" -test.cpu "$2" \
    -test.benchmem -test.benchtime 150ms -test.count 6 > "$tmp/samples" || {
    cat "$tmp/samples"
    return 1
  }
  go tool benchstat -row .fullname -col /lib "$tmp/samples"
}
run '^BenchmarkJWT$/alg=(HS256|RS256|ES256|EdDSA)$' 4
run '^BenchmarkJWT$/alg=(Ed25519|ML-DSA-.*)$' 4
run '^BenchmarkJWE$' 4
run '^BenchmarkCachedJWKS$' 4
run '^BenchmarkJWT$/alg=HS256$/./Parallel' 1,2,4

# The experimental HPKE package lives in the parent module.
go -C .. test -run '^$' -bench '^BenchmarkPostQuantum$' -cpu 4 -benchmem \
  -benchtime 150ms -count 6 ./x/jwehpke > "$tmp/hpke" || {
    cat "$tmp/hpke"
    exit 1
  }
go tool benchstat "$tmp/hpke"

#!/usr/bin/env bash
# Compare the working tree with a Git revision using one benchmark driver.
set -euo pipefail
cd "$(dirname "$0")"
base=$(git rev-parse --verify --end-of-options "${1:-HEAD^}^{commit}")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/base"
git -C .. archive "$base" -- . ':(exclude)benchmarks' | tar -x -C "$tmp/base"
# Keep the relative module replacement identical. Go embeds its spelling
# in WASM build info even with -trimpath.
driver="$tmp/base/benchmarks"
mkdir "$driver"
cp -R go.mod go.sum ./*.go wasm "$driver/"
go -C "$driver" test -c -o "$tmp/before"
go test -c -o "$tmp/after"
go version
printf 'Base %s\nCheckout %s\n' "$base" "$(git rev-parse HEAD)"
# Use the same application and toolchain, without checkout paths or VCS stamps.
size() {
  local target=$1 output=$2 dir=$3
  GOOS="$target" GOARCH=wasm go -C "$dir" build -trimpath -buildvcs=false -ldflags='-s -w' \
    -tags=jwkfixture -o "$output" ./wasm/picatz || return 1
  wc -c < "$output"
}
printf 'WASM bytes (trusted JWK)  base  checkout  delta\n'
for target in js wasip1; do
  before=$(size "$target" "$tmp/old.wasm" "$driver")
  after=$(size "$target" "$tmp/new.wasm" .)
  printf '%s %d %d %+d\n' "$target" "$before" "$after" "$((after-before))"
done

cd "$tmp"
bench='^Benchmark(JWT|JWE)$/./lib=picatz$|^BenchmarkCachedJWKS$/lib=picatz$'
for round in {1..5}; do
  for version in before after after before; do
    "./$version" -test.run '^$' -test.bench "$bench" \
      -test.cpu 4 -test.benchtime 100ms -test.benchmem >> "$version.txt"
  done
done
cd - >/dev/null
go tool benchstat "$tmp/before.txt" "$tmp/after.txt"

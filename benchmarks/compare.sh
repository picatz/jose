#!/usr/bin/env bash
# Compare the working tree with a Git revision using one benchmark driver.
set -euo pipefail
cd "$(dirname "$0")"
base=$(git rev-parse --verify --end-of-options "${1:-HEAD^}^{commit}")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/base"
git -C .. archive "$base" | tar -x -C "$tmp/base"
cp go.mod "$tmp/base.mod"
cp go.sum "$tmp/base.sum"
go mod edit -modfile="$tmp/base.mod" -replace="github.com/picatz/jose=$tmp/base"
go test -modfile="$tmp/base.mod" -c -o "$tmp/before"
go test -c -o "$tmp/after"
go version
printf 'Base %s\nCheckout %s\n' "$base" "$(git rev-parse HEAD)"
cd "$tmp"
for round in {1..5}; do
  for version in before after after before; do
    "./$version" -test.run '^$' -test.bench '^BenchmarkJWT$/./lib=picatz$' \
      -test.cpu 4 -test.benchtime 100ms -test.benchmem >> "$version.txt"
  done
done
cd - >/dev/null
go tool benchstat "$tmp/before.txt" "$tmp/after.txt"

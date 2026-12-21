#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
out=${1:?supply an absolute output directory}
mkdir -p "$out"
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" "$out/"
for target in js wasip1; do
  for lib in picatz golang-jwt go-jose jwx bearer; do
    GOOS=$target GOARCH=wasm go build -ldflags='-s -w' -o "$out/$target-$lib.wasm" "./$lib"
  done
  GOOS=$target GOARCH=wasm go build -tags=jwkfixture -ldflags='-s -w' -o "$out/$target-picatz-jwk.wasm" ./picatz
done
go build -o "$out/fixture" ./fixture

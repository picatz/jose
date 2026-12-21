#!/usr/bin/env bash
# Run from x/cabi in Bash (Git Bash on Windows).
set -euo pipefail
flags=(-std=c17 -O2 -Wall -Wextra -Werror -Iinclude)
ext=
python=python3
case "$(go env GOOS)" in
    darwin) lib=build/libjose.dylib ;;
    linux)  lib=build/libjose.so ;;
    windows)
        lib=build/jose.dll
        ext=.exe
        python=python
        ;;
    *) echo 'Unsupported native host' >&2; exit 1 ;;
esac

mkdir -p build
export CGO_ENABLED=1
cc=$(go env CC)
go build -buildmode=c-shared -o "$lib" .
node tests/vectors.mjs
for app in verify bench; do
    "$cc" "${flags[@]}" "tests/$app.c" tests/algorithms.c "$lib" -o "build/$app$ext"
done
"./build/verify$ext"
"$python" clients/python_example.py
GOMAXPROCS=4 "./build/bench$ext"

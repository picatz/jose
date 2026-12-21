# Run from this directory. Each target regenerates short-lived test inputs.
CFLAGS ?= -O2
STRICT = -std=c17 -Wall -Wextra -Werror -pedantic -pthread -Iinclude
LINK = -Lbuild -ljose -Wl,-rpath,'$$ORIGIN'
.PHONY: test lib vectors race sanitize

test: build/test vectors
	build/test

lib:
	mkdir -p build
	go build $(GOFLAGS_NATIVE) -buildmode=c-shared -o build/libjose.so .

vectors:
	mkdir -p build
	node tests/vectors.mjs

build/test: tests/verify.c lib
	$(CC) $(STRICT) $(CFLAGS) $< $(LINK) -o $@

race:
	$(MAKE) test GOFLAGS_NATIVE=-race

sanitize:
	$(MAKE) test GOFLAGS_NATIVE=-asan CFLAGS='-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -no-pie'

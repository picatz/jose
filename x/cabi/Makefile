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
	$(CC) $(STRICT) $(CFLAGS) $< tests/algorithms.c $(LINK) -o $@

.PHONY: bench
bench: lib vectors
	$(CC) $(STRICT) $(CFLAGS) tests/bench.c tests/algorithms.c $(LINK) -o build/bench
	GOMAXPROCS=4 build/bench
	go test -run '^$$' -bench '^Benchmark(Go|Publish)$$' -benchmem -cpu=4 .

# Keep the race runtime at a predictable address for its shadow memory.
race: vectors
	go build -race -buildmode=c-archive -o build/race.a .
	$(CC) $(STRICT) -O2 -no-pie tests/verify.c tests/algorithms.c build/race.a -ldl -lm -o build/test-race
	build/test-race

sanitize:
	$(MAKE) test GOFLAGS_NATIVE=-asan CFLAGS='-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -no-pie'

include clients.mk

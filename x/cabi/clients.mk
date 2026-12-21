# Node installations outside the standard prefix can set NODE_INCLUDE.
NODE_INCLUDE ?= $(shell node -p "require('node:path').resolve(process.execPath, '../../include/node')")
.PHONY: clients python node rust swift

clients: python node rust swift

python: lib vectors
	python3 clients/python_example.py
	python3 tests/signatures.py
	python3 tests/encryption.py

node: lib vectors
	$(CC) $(STRICT) $(CFLAGS) -isystem "$(NODE_INCLUDE)" -shared -fPIC clients/addon.c $(LINK) -o build/jose.node
	tsc --strict --module nodenext --outDir build clients/verify.mts
	node clients/verify.mjs

rust: lib vectors
	rustc --edition 2024 -D warnings -L native=build clients/verify.rs -o build/rust
	LD_LIBRARY_PATH="$(CURDIR)/build" build/rust

swift: lib vectors
	swiftc -swift-version 6 -warnings-as-errors -module-cache-path build/modules -Iinclude -Lbuild -ljose clients/verify.swift -o build/swift
	LD_LIBRARY_PATH="$(CURDIR)/build" build/swift

# WebAssembly verification measurements

See [browser delivery sizes](#browser-delivery-sizes) for a later Brotli comparison.

Snapshot of [00c0ae9](https://github.com/picatz/jose/commit/00c0ae903ddf20a5d22626d7d87e00495e0a7173) on a shared Linux amd64 Intel Xeon Platinum 8573C host with Go 1.27.5.
Each verifier ran in a fresh headless Chromium 156 worker or Node 24.22.3
WASI preview 1 process. Both hosts use V8. See the [reproduction
instructions](../README.md#webassembly) and [pinned dependencies](../go.mod).

Two runs per host used opposite library orders and seven timed batches per
case per run. The reverse browser run was repeated after a temporary profile
cleanup error. Each run shared its own short-lived signed fixtures across
libraries. Each table reports the median of 14 per-batch averages. The last
two columns show the individual run medians for valid tokens. Scheduling
and JIT warmup affected timing enough to change some rankings.

For ML-DSA-65, picatz used 56 allocations and 6,320 bytes per successful
verification on both hosts. Go-jose used 131 allocations and about 12,300
bytes, and produced the smallest application binary. Golang-jwt allocated
less than picatz on ES256, RS256 and EdDSA. These results cover the pinned
versions and workloads only. Only picatz and go-jose provided the three
ML-DSA algorithms in the tested configurations.

The bearer rows include request header setup, typed decoding and a role
check with picatz/jose. Compare them with the picatz rows to estimate the
extra application work. There is no network I/O in a timed batch.

## Application sizes

Stripped application bytes including Go, the common public key loader and
measurement code. Gzip uses level 9. These sizes exclude JavaScript glue,
fixtures and signing code.

| Program | Browser | Browser gzip | WASI | WASI gzip |
| --- | ---: | ---: | ---: | ---: |
| picatz | 6,812,265 | 1,873,900 | 6,789,149 | 1,869,954 |
| go-jose | 6,067,493 | 1,680,172 | 6,040,757 | 1,674,085 |
| golang-jwt | 6,802,689 | 1,870,846 | 6,774,166 | 1,866,422 |
| jwx | 10,640,347 | 2,738,359 | 10,611,502 | 2,731,947 |
| bearer | 7,582,916 | 2,075,293 | 7,552,981 | 2,071,280 |

## Chromium

Times are milliseconds per verification. Go heap bytes and allocation
counts are per valid verification, rounded to the nearest integer.

| Algorithm | Program | Valid | Expired | Bytes | Allocs | Forward | Reverse |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ES256 | picatz | 4.87 | 4.39 | 4,272 | 78 | 5.74 | 4.41 |
| ES256 | golang-jwt | 5.69 | 4.22 | 4,008 | 70 | 6.33 | 5.25 |
| ES256 | go-jose | 6.53 | 3.09 | 10,191 | 153 | 7.41 | 4.46 |
| ES256 | jwx | 7.84 | 4.65 | 8,410 | 162 | 10.86 | 7.29 |
| ES256 | bearer | 7.08 | 6.03 | 4,896 | 82 | 6.78 | 7.38 |
| RS256 | picatz | 1.26 | 1.56 | 4,656 | 67 | 1.23 | 1.40 |
| RS256 | golang-jwt | 1.45 | 1.21 | 4,392 | 59 | 1.27 | 1.53 |
| RS256 | go-jose | 2.63 | 1.47 | 10,574 | 142 | 2.92 | 2.12 |
| RS256 | jwx | 2.50 | 1.70 | 9,049 | 151 | 2.77 | 2.40 |
| RS256 | bearer | 1.36 | 1.59 | 5,600 | 71 | 1.40 | 1.32 |
| EdDSA | picatz | 1.18 | 1.36 | 3,464 | 66 | 1.17 | 1.18 |
| EdDSA | golang-jwt | 1.38 | 1.38 | 2,216 | 47 | 1.18 | 3.04 |
| EdDSA | go-jose | 1.69 | 1.41 | 8,862 | 131 | 1.75 | 1.32 |
| EdDSA | jwx | 2.19 | 3.38 | 7,200 | 144 | 2.36 | 2.00 |
| EdDSA | bearer | 1.36 | 1.24 | 4,088 | 70 | 1.50 | 1.21 |
| ML-DSA-44 | picatz | 1.46 | 1.38 | 5,568 | 58 | 1.97 | 1.17 |
| ML-DSA-44 | go-jose | 1.57 | 1.57 | 11,529 | 131 | 1.58 | 1.56 |
| ML-DSA-44 | bearer | 1.47 | 1.43 | 9,712 | 62 | 1.68 | 1.44 |
| ML-DSA-65 | picatz | 1.72 | 2.00 | 6,320 | 56 | 1.82 | 1.53 |
| ML-DSA-65 | go-jose | 1.98 | 2.07 | 12,297 | 131 | 2.00 | 1.77 |
| ML-DSA-65 | bearer | 2.01 | 1.86 | 11,232 | 60 | 2.56 | 1.67 |
| ML-DSA-87 | picatz | 2.54 | 2.47 | 7,728 | 56 | 2.49 | 2.59 |
| ML-DSA-87 | go-jose | 2.54 | 2.57 | 13,705 | 131 | 2.71 | 2.50 |
| ML-DSA-87 | bearer | 2.77 | 2.56 | 14,560 | 60 | 2.85 | 2.69 |

## WASI

Times are milliseconds per verification. Go heap bytes and allocation
counts are per valid verification, rounded to the nearest integer.

| Algorithm | Program | Valid | Expired | Bytes | Allocs | Forward | Reverse |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ES256 | picatz | 4.30 | 3.28 | 4,272 | 78 | 5.18 | 3.78 |
| ES256 | golang-jwt | 4.41 | 3.21 | 4,008 | 70 | 4.38 | 4.57 |
| ES256 | go-jose | 6.41 | 6.65 | 10,191 | 153 | 6.16 | 7.38 |
| ES256 | jwx | 7.97 | 5.38 | 8,410 | 162 | 8.44 | 7.33 |
| ES256 | bearer | 6.03 | 4.78 | 4,896 | 82 | 6.06 | 6.00 |
| RS256 | picatz | 1.44 | 1.33 | 4,656 | 67 | 1.94 | 1.03 |
| RS256 | golang-jwt | 1.48 | 1.47 | 4,392 | 59 | 1.15 | 2.37 |
| RS256 | go-jose | 2.20 | 1.84 | 10,574 | 142 | 2.35 | 1.92 |
| RS256 | jwx | 2.51 | 1.99 | 9,050 | 151 | 3.23 | 1.56 |
| RS256 | bearer | 1.48 | 1.98 | 5,600 | 71 | 2.93 | 1.09 |
| EdDSA | picatz | 1.19 | 1.24 | 3,464 | 66 | 1.21 | 1.18 |
| EdDSA | golang-jwt | 1.53 | 1.54 | 2,216 | 47 | 2.03 | 1.08 |
| EdDSA | go-jose | 1.60 | 1.68 | 8,863 | 131 | 1.88 | 1.43 |
| EdDSA | jwx | 1.98 | 2.23 | 7,201 | 144 | 2.76 | 1.59 |
| EdDSA | bearer | 1.54 | 1.96 | 4,088 | 70 | 2.00 | 1.20 |
| ML-DSA-44 | picatz | 2.07 | 1.43 | 5,568 | 58 | 5.49 | 1.38 |
| ML-DSA-44 | go-jose | 1.97 | 1.33 | 11,529 | 131 | 2.29 | 1.56 |
| ML-DSA-44 | bearer | 1.92 | 1.95 | 9,712 | 62 | 2.33 | 1.39 |
| ML-DSA-65 | picatz | 1.84 | 2.15 | 6,320 | 56 | 2.50 | 1.39 |
| ML-DSA-65 | go-jose | 2.20 | 2.25 | 12,297 | 131 | 2.46 | 1.77 |
| ML-DSA-65 | bearer | 2.46 | 2.09 | 11,232 | 60 | 3.62 | 1.74 |
| ML-DSA-87 | picatz | 2.75 | 3.44 | 7,728 | 56 | 3.40 | 2.32 |
| ML-DSA-87 | go-jose | 3.39 | 3.29 | 13,705 | 131 | 3.54 | 2.91 |
| ML-DSA-87 | bearer | 3.78 | 3.61 | 14,560 | 60 | 3.90 | 3.07 |

## Browser delivery sizes

This separate run used the source tree of [7115527](https://github.com/picatz/jose/commit/7115527ce872cc604e1c3f91d06484195f31c1ec)
with Go 1.27.5 and Node 24.22.3. Chromium 156 loaded each Brotli response
through `WebAssembly.instantiateStreaming` and ran the verification fixtures.
Reproduce with the [browser instructions](../README.md#webassembly) and
`--target js --brotli`.

| App | Stripped WASM bytes | Gzip 9 bytes | Brotli 9 bytes |
| --- | ---: | ---: | ---: |
| picatz | 6,801,964 | 1,872,248 | 1,578,063 |
| golang-jwt | 6,802,689 | 1,870,849 | 1,575,247 |
| go-jose | 6,067,493 | 1,680,175 | 1,425,489 |
| jwx | 10,640,347 | 2,738,355 | 2,206,266 |
| picatz typed bearer | 7,572,637 | 2,073,689 | 1,742,122 |

Brotli saved 294,185 bytes over gzip for the picatz verifier. Both
encodings expand to the same module. The table excludes HTTP headers,
JavaScript glue and fixtures. It does not measure startup time or runtime
memory use.

## Trusted key format

Using the same verifier and fixture keys with Go 1.27.5, switching the
host input from PKIX DER to a public JWK saved 60,927 bytes over Brotli
in Chromium. This measures the linked application, including its key
loader. The cross-library comparison continues to use DER.

| Host | Loader | WASM bytes | Gzip bytes | Brotli bytes |
| --- | --- | ---: | ---: | ---: |
| Chromium | PKIX DER | 6,802,646 | 1,872,431 | 1,578,417 |
| Chromium | JWK | 6,514,959 | 1,797,614 | 1,517,490 |
| WASI | PKIX DER | 6,779,824 | 1,868,369 | — |
| WASI | JWK | 6,496,089 | 1,792,615 | — |

Follow the [build instructions](../README.md#webassembly) and compare
the `picatz` and `picatz-jwk` size rows with `--target js --brotli` and
`--target wasip1`. Both variants passed the same acceptance and rejection
checks for all six algorithms. Key loading happens before timing.

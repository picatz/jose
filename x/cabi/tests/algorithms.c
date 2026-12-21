#include "jose.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#ifdef NDEBUG
#error "ABI tests require assertions"
#endif

static jose_v1_handle create(const char *alg, const char *set, size_t size) {
    const uint8_t issuer[] = "https://issuer.example", audience[] = "orders";
    return jose_v1_new_jwks((const uint8_t *)alg, strlen(alg),
                            (const uint8_t *)set, size, issuer, sizeof issuer - 1,
                            audience, sizeof audience - 1);
}

static void check(char *alg, char *set, char *token, int iterations) {
    size_t size = strlen(set), len = strlen(token);
    assert(create(alg, set, SIZE_MAX) == JOSE_V1_ARGUMENT);
    assert(create("none", set, size) == JOSE_V1_ARGUMENT);
    assert(create("HS256", set, size) == JOSE_V1_ARGUMENT);
    assert(create(strcmp(alg, "PS256") ? "PS256" : "RS256", set, size) == JOSE_V1_ARGUMENT);
    jose_v1_handle h = create(alg, set, size);
    assert(h > 0);
    memset(set, 0, size);
    uint8_t out[4];
    const uint8_t *raw = (const uint8_t *)token;
    assert(jose_v1_subject(h, raw, len, out, sizeof out) == 4);
    assert(!memcmp(out, "Zo\xc3\xab", 4));
    if (iterations) {
        clock_t start = clock();
        for (int i = 0; i < iterations; i++)
            assert(jose_v1_subject(h, raw, len, out, sizeof out) == 4);
        double ns = (double)(clock() - start) * 1e9 / CLOCKS_PER_SEC / iterations;
        printf("%-10s %5zu bytes %9.0f clock ns/op\n", alg, len, ns);
    }
    char *sig = strrchr(token, '.');
    assert(sig && sig[1]);
    sig[1] = sig[1] == 'A' ? 'B' : 'A';
    assert(jose_v1_subject(h, raw, len, out, sizeof out) == JOSE_V1_REJECTED);
    assert(!memcmp(out, "Zo\xc3\xab", 4));
    assert(jose_v1_close(h) == JOSE_V1_OK);
}

void algorithms(int iterations) {
    FILE *f = fopen("build/algorithms", "r");
    assert(f);
    char line[JOSE_V1_MAX_BYTES * 2];
    int count = 0;
    while (fgets(line, sizeof line, f)) {
        char *alg = strtok(line, "\t");
        char *set = strtok(NULL, "\t");
        char *token = strtok(NULL, "\r\n");
        assert(alg && set && token);
        check(alg, set, token, iterations);
        count++;
    }
    assert(feof(f) && count == 13);
    fclose(f);
}

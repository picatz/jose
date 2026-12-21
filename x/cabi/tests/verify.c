#define _POSIX_C_SOURCE 200809L
#include "jose.h"
#include <assert.h>
#include "threads.h"
#include <stdio.h>
#include <string.h>
#include <time.h>

static const uint8_t issuer[] = "https://issuer.example";
static const uint8_t audience[] = "orders";
static const uint8_t subject[] = "Zo\xc3\xab";
static uint8_t key[32], token[JOSE_V1_MAX_BYTES];
static size_t length;

static jose_v1_handle create(void) {
    return jose_v1_new(key, sizeof key, issuer, sizeof issuer - 1,
                       audience, sizeof audience - 1);
}

static int32_t verify(jose_v1_handle h) {
    uint8_t out[sizeof subject - 1];
    int32_t n = jose_v1_subject(h, token, length, out, sizeof out);
    if (n > 0) {
        assert(n == sizeof out);
        assert(memcmp(out, subject, sizeof out) == 0);
    }
    return n;
}

static size_t read_token(FILE *f, uint8_t *buf) {
    if (!fgets((char *)buf, JOSE_V1_MAX_BYTES, f)) {
        assert(feof(f));
        return 0;
    }
    size_t n = strlen((char *)buf);
    assert(n > 1 && buf[n - 1] == '\n');
    return n - 1;
}

static void claims(void) {
    FILE *f = fopen("build/claims", "r");
    assert(f);
    uint8_t expected[JOSE_V1_MAX_BYTES], signed_token[JOSE_V1_MAX_BYTES];
    uint8_t out[JOSE_V1_MAX_BYTES] = {0};
    size_t size = read_token(f, expected), len = read_token(f, signed_token);
    fclose(f);
    jose_v1_handle h = create();
    assert(h > 0 && size && len);
    assert(jose_v1_subject(h, signed_token, len, out, sizeof out) == JOSE_V1_REJECTED);
    assert(jose_v1_claims(h, signed_token, len, out, size - 1) == JOSE_V1_SHORT);
    assert(out[0] == 0);
    assert(jose_v1_claims(h, signed_token, len, out, size) == (int32_t)size);
    assert(memcmp(out, expected, size) == 0);
    assert(jose_v1_close(h) == JOSE_V1_OK);
}

static void boundaries(FILE *f) {
    assert(jose_v1_new(NULL, 32, issuer, 1, audience, 1) == JOSE_V1_ARGUMENT);
    assert(jose_v1_new(key, SIZE_MAX, issuer, 1, audience, 1) == JOSE_V1_ARGUMENT);
    assert(jose_v1_new(key, 32, issuer, SIZE_MAX, audience, 1) == JOSE_V1_ARGUMENT);
    assert(jose_v1_new(key, 32, issuer, sizeof issuer, audience, 1) == JOSE_V1_ARGUMENT);
    assert(jose_v1_new(key, 32, issuer, 1, (const uint8_t *)"\xff", 1) == JOSE_V1_ARGUMENT);
    jose_v1_handle h = create();
    assert(h > 0);
    key[0] ^= 1;
    assert(verify(h) > 0); // Constructor copied the key.
    key[0] ^= 1;
    uint8_t buf[6] = {1, 2, 3, 4, 5, 6};
    assert(jose_v1_subject(h, NULL, 1, buf, 6) == JOSE_V1_ARGUMENT);
    assert(jose_v1_subject(h, token, SIZE_MAX, buf, 6) == JOSE_V1_REJECTED);
    assert(jose_v1_subject(h, token, length, NULL, 1) == JOSE_V1_ARGUMENT);
    assert(jose_v1_subject(h, token, length, NULL, 0) == JOSE_V1_SHORT);
    assert(jose_v1_subject(h, token, length, buf, 3) == JOSE_V1_SHORT);
    uint8_t bad[JOSE_V1_MAX_BYTES];
    size_t n;
    while ((n = read_token(f, bad))) {
        assert(jose_v1_subject(h, bad, n, buf, sizeof buf) == JOSE_V1_REJECTED);
    }
    assert(memcmp(buf, (uint8_t[]){1, 2, 3, 4, 5, 6}, sizeof buf) == 0);
    assert(jose_v1_subject(h, token, length, buf + 1, 4) == 4);
    assert(buf[0] == 1 && buf[5] == 6);
    assert(jose_v1_close(h) == JOSE_V1_OK);
    assert(jose_v1_close(h) == JOSE_V1_HANDLE);
    jose_v1_handle next = create();
    assert(next > 0 && next != h && verify(h) == JOSE_V1_HANDLE);
    assert(verify(0) == JOSE_V1_HANDLE && verify(-1) == JOSE_V1_HANDLE);
    assert(jose_v1_close(next) == JOSE_V1_OK);
}

static atomic_int started;
WORKER(worker) {
    jose_v1_handle h = *(jose_v1_handle *)arg;
    assert(verify(h) > 0);
    atomic_fetch_add(&started, 1);
    int32_t n;
    do {
        n = verify(h);
    } while (n > 0);
    assert(n == JOSE_V1_HANDLE);
    return 0;
}

static void concurrent_close(void) {
    jose_v1_handle h = create();
    thread threads[4];
    for (int i = 0; i < 4; i++)
        start_thread(&threads[i], worker, &h);
    while (atomic_load(&started) != 4)
        yield_thread();
    assert(jose_v1_close(h) == JOSE_V1_OK);
    for (int i = 0; i < 4; i++)
        join_thread(threads[i]);
}

static void rotation(void) {
    uint8_t rows[8][1024], out[4];
    size_t sizes[8];
    FILE *f = fopen("build/rotation", "r");
    assert(f);
    for (size_t i = 0; i < 8; i++) {
        assert(fgets((char *)rows[i], sizeof rows[i], f));
        sizes[i] = strcspn((char *)rows[i], "\r\n");
    }
    fclose(f);
    const uint8_t alg[] = "Ed25519";
    jose_v1_handle h = jose_v1_new_source(alg, sizeof alg - 1, issuer, sizeof issuer - 1,
                                         audience, sizeof audience - 1);
    assert(h > 0);
    int64_t until = (int64_t)time(NULL) + 600;
#define PUBLISH(rev, i) jose_v1_publish(h, rev, until, rows[i], sizes[i])
#define SUBJECT(i) jose_v1_subject(h, rows[i], sizes[i], out, sizeof out)
    assert(SUBJECT(4) == JOSE_V1_UNAVAILABLE);
    assert(jose_v1_claims(h, rows[4], sizes[4], out, sizeof out) == JOSE_V1_UNAVAILABLE);
    assert(PUBLISH(1, 0) == JOSE_V1_OK);
    assert(SUBJECT(4) == 4 && SUBJECT(5) == JOSE_V1_REJECTED);
    assert(PUBLISH(2, 1) == JOSE_V1_OK);
    assert(SUBJECT(4) == 4 && SUBJECT(5) == 4);
    assert(PUBLISH(3, 2) == JOSE_V1_OK);
    assert(PUBLISH(2, 1) == JOSE_V1_STALE);
    assert(PUBLISH(4, 4) == JOSE_V1_ARGUMENT);
    assert(jose_v1_publish(h, 4, 1, rows[0], sizes[0]) == JOSE_V1_STALE);
    assert(SUBJECT(4) == JOSE_V1_REJECTED && SUBJECT(5) == 4);
    assert(PUBLISH(4, 1) == JOSE_V1_OK);
    assert(jose_v1_revoke_key(h, rows[7], sizes[7]) == JOSE_V1_OK);
    assert(SUBJECT(4) == JOSE_V1_REJECTED && SUBJECT(5) == 4);
    assert(jose_v1_claims(h, rows[4], sizes[4], out, sizeof out) == JOSE_V1_REJECTED);
    assert(PUBLISH(5, 3) == JOSE_V1_OK);
    assert(SUBJECT(6) == JOSE_V1_REJECTED && SUBJECT(5) == 4);
    const uint8_t empty[] = "{\"keys\":[]}";
    assert(jose_v1_publish(h, 6, until, empty, sizeof empty - 1) == JOSE_V1_OK);
    assert(SUBJECT(5) == JOSE_V1_REJECTED);
    assert(jose_v1_close(h) == JOSE_V1_OK);
    assert(PUBLISH(7, 1) == JOSE_V1_HANDLE);
#undef SUBJECT
#undef PUBLISH
}

void algorithms(int iterations);

int main(void) {
    algorithms(0);
    rotation();
    FILE *f = fopen("build/key", "rb");
    assert(f && fread(key, 1, sizeof key, f) == sizeof key);
    fclose(f);
    f = fopen("build/tokens", "r");
    assert(f);
    length = read_token(f, token);
    claims();
    boundaries(f);
    fclose(f);
    concurrent_close();
    puts("C verification passed");
}

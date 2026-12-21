#define _POSIX_C_SOURCE 200809L
#include "jose.h"
#ifdef NDEBUG
#error "Benchmark checks require assertions"
#endif
#include <assert.h>
#include <inttypes.h>
#include "threads.h"
#include <stdio.h>
#include <string.h>
#include <time.h>

enum { operations = 10000, max_threads = 4 };
static const uint8_t issuer[] = "https://issuer.example";
static const uint8_t audience[] = "orders";
static uint8_t key[32], raw[JOSE_V1_MAX_BYTES];
static size_t length;
static jose_v1_handle verifier;
static atomic_int ready, start;

static jose_v1_handle create(void) {
    return jose_v1_new(key, sizeof key, issuer, sizeof issuer - 1,
                       audience, sizeof audience - 1);
}

static int64_t now(void) {
#ifdef _WIN32
    LARGE_INTEGER ticks, frequency;
    assert(QueryPerformanceFrequency(&frequency) && QueryPerformanceCounter(&ticks));
    return (int64_t)((double)ticks.QuadPart * 1e9 / frequency.QuadPart);
#else
    struct timespec t;
    assert(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return (int64_t)t.tv_sec * INT64_C(1000000000) + t.tv_nsec;
#endif
}

struct job {
    int count;
    int32_t expected;
};

WORKER(worker) {
    const struct job *job = arg;
    uint8_t out[JOSE_V1_MAX_BYTES];
    atomic_fetch_add(&ready, 1);
    while (!atomic_load(&start)) yield_thread();
    for (int i = 0; i < job->count; i++) {
        int32_t n = jose_v1_subject(verifier, raw, length, out, sizeof out);
        assert(n == job->expected);
    }
    return 0;
}

static void measure(const char *label, int threads, int32_t expected) {
    thread ids[max_threads];
    struct job job = {operations / threads, expected};
    atomic_store(&ready, 0);
    atomic_store(&start, 0);
    for (int i = 0; i < threads; i++)
        start_thread(&ids[i], worker, &job);
    while (atomic_load(&ready) != threads) yield_thread();
    int64_t before = now();
    atomic_store(&start, 1);
    for (int i = 0; i < threads; i++)
        join_thread(ids[i]);
    double elapsed = (double)(now() - before);
    printf("%-14s threads=%d %8.0f ns/op %10.0f ops/s\n",
           label, threads, elapsed / operations, 1e9 * operations / elapsed);
}

void algorithms(int iterations);

int main(void) {
    algorithms(500);
    FILE *f = fopen("build/key", "rb");
    assert(f && fread(key, 1, sizeof key, f) == sizeof key);
    fclose(f);
    f = fopen("build/tokens", "r");
    assert(f && fgets((char *)raw, sizeof raw, f));
    length = strcspn((char *)raw, "\n");
    fclose(f);
    verifier = create();
    assert(verifier > 0);
    int64_t before = now();
    for (int i = 0; i < operations; i++) {
        jose_v1_handle h = create();
        assert(h > 0 && jose_v1_close(h) == JOSE_V1_OK);
    }
    printf("new + close    threads=1 %8.0f ns/op\n", (double)(now() - before) / operations);
    measure("valid", 1, 4);
    measure("valid", 4, 4);
    // Change the first signature character, keeping the input well formed.
    uint8_t *sig = (uint8_t *)strrchr((char *)raw, '.');
    assert(sig != NULL);
    sig[1] = sig[1] == 'A' ? 'B' : 'A';
    measure("bad signature", 1, JOSE_V1_REJECTED);
    measure("bad signature", 4, JOSE_V1_REJECTED);
    assert(jose_v1_close(verifier) == JOSE_V1_OK);
}

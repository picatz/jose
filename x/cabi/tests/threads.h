// The native harness calls into Go from threads owned by the host.
#ifndef JOSE_TEST_THREADS_H
#define JOSE_TEST_THREADS_H
#include <assert.h>
#include <stdatomic.h>
#include <stdint.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <process.h>

typedef HANDLE thread;
#define WORKER(name) static unsigned __stdcall name(void *arg)
static void start_thread(thread *id, unsigned (__stdcall *fn)(void *), void *arg) {
    *id = (HANDLE)_beginthreadex(NULL, 0, fn, arg, 0, NULL);
    assert(*id != NULL);
}
static void join_thread(thread id) {
    assert(WaitForSingleObject(id, INFINITE) == WAIT_OBJECT_0);
    assert(CloseHandle(id));
}
static void yield_thread(void) { SwitchToThread(); }
#else
#include <pthread.h>
#include <sched.h>

typedef pthread_t thread;
#define WORKER(name) static void *name(void *arg)
static void start_thread(thread *id, void *(*fn)(void *), void *arg) {
    assert(pthread_create(id, NULL, fn, arg) == 0);
}
static void join_thread(thread id) { assert(pthread_join(id, NULL) == 0); }
static void yield_thread(void) { sched_yield(); }
#endif
#endif

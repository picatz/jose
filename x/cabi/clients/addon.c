// Node-API adapter. The ES module supplies private Buffer copies.
#include <node_api.h>
#include "jose.h"

static napi_value fail(napi_env env) {
    napi_throw_error(env, NULL, "native verifier error");
    return NULL;
}

static bool bytes(napi_env env, napi_value value, void **p, size_t *n) {
    bool buffer;
    return napi_is_buffer(env, value, &buffer) == napi_ok && buffer &&
           napi_get_buffer_info(env, value, p, n) == napi_ok && *p != NULL;
}

static bool handle(napi_env env, napi_value value, jose_v1_handle *h) {
    bool exact;
    return napi_get_value_bigint_int64(env, value, h, &exact) == napi_ok &&
           exact && *h > 0;
}

static napi_value create(napi_env env, napi_callback_info info) {
    napi_value args[3], result;
    size_t count = 3, n[3];
    void *p[3];
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 3)
        return fail(env);
    for (size_t i = 0; i < count; i++)
        if (!bytes(env, args[i], &p[i], &n[i])) return fail(env);
    jose_v1_handle h = jose_v1_new(p[0], n[0], p[1], n[1], p[2], n[2]);
    if (h <= 0) return fail(env);
    if (napi_create_bigint_int64(env, h, &result) != napi_ok) {
        jose_v1_close(h);
        return fail(env);
    }
    return result;
}

static napi_value subject(napi_env env, napi_callback_info info) {
    napi_value args[2], result;
    size_t count = 2, len;
    void *token;
    jose_v1_handle h;
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok ||
        count != 2 || !handle(env, args[0], &h) || !bytes(env, args[1], &token, &len))
        return fail(env);
    uint8_t out[JOSE_V1_MAX_BYTES];
    int32_t n = jose_v1_subject(h, token, len, out, sizeof out);
    if (n == JOSE_V1_REJECTED) {
        if (napi_get_null(env, &result) != napi_ok) return fail(env);
    } else if (n <= 0 || (size_t)n > sizeof out ||
               napi_create_string_utf8(env, (char *)out, (size_t)n, &result) != napi_ok) {
        return fail(env);
    }
    return result;
}

static napi_value release(napi_env env, napi_callback_info info) {
    napi_value arg, result;
    size_t count = 1;
    jose_v1_handle h;
    if (napi_get_cb_info(env, info, &count, &arg, NULL, NULL) != napi_ok ||
        count != 1 || !handle(env, arg, &h) || jose_v1_close(h) != JOSE_V1_OK ||
        napi_get_undefined(env, &result) != napi_ok)
        return fail(env);
    return result;
}

NAPI_MODULE_INIT() {
    const napi_property_descriptor props[] = {
        {.utf8name = "create", .method = create},
        {.utf8name = "subject", .method = subject},
        {.utf8name = "close", .method = release},
    };
    if (napi_define_properties(env, exports, 3, props) != napi_ok) return fail(env);
    return exports;
}

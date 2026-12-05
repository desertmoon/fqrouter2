/*
 * NAPI bindings for the REALITY client core.
 *
 * ArkTS has no TLS stack it can drive by hand, so the whole REALITY handshake and
 * the record layer live in C. Every call that can block (connect, read, write) runs
 * on a libuv worker thread and resolves a JS promise, because blocking the JS thread
 * would freeze the UI and stall the TUN relay.
 *
 * The socket is opened and handed back to ArkTS before it is connected, so the VPN
 * can protect() the fd first; otherwise the proxy's own traffic is captured by the
 * TUN and the tunnel loops on itself.
 */
#include <node_api.h>
#include <hilog/log.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "reality_core.h"

#undef LOG_DOMAIN
#undef LOG_TAG
#define LOG_DOMAIN 0xF000
#define LOG_TAG "fqrouter2-reality"
#define MAX_CLIENTS 32

static reality_client_t *g_clients[MAX_CLIENTS];
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

/* ------------------------------------------------------------------ helpers */

static int alloc_handle(reality_client_t *client)
{
    pthread_mutex_lock(&g_lock);
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        if (g_clients[i] == NULL) {
            g_clients[i] = client;
            pthread_mutex_unlock(&g_lock);
            return i;
        }
    }
    pthread_mutex_unlock(&g_lock);
    return -1;
}

static reality_client_t *lookup_handle(int32_t handle)
{
    if (handle < 0 || handle >= MAX_CLIENTS)
        return NULL;
    pthread_mutex_lock(&g_lock);
    reality_client_t *client = g_clients[handle];
    pthread_mutex_unlock(&g_lock);
    return client;
}

static reality_client_t *take_handle(int32_t handle)
{
    if (handle < 0 || handle >= MAX_CLIENTS)
        return NULL;
    pthread_mutex_lock(&g_lock);
    reality_client_t *client = g_clients[handle];
    g_clients[handle] = NULL;
    pthread_mutex_unlock(&g_lock);
    return client;
}

static void throw_last_error(napi_env env, const char *fallback)
{
    const napi_extended_error_info *info = NULL;
    napi_get_last_error_info(env, &info);
    const char *message = (info != NULL && info->error_message != NULL) ? info->error_message : fallback;
    napi_throw_error(env, NULL, message);
}

static char *get_string(napi_env env, napi_value value)
{
    size_t length = 0;
    if (napi_get_value_string_utf8(env, value, NULL, 0, &length) != napi_ok)
        return NULL;
    char *text = (char *)malloc(length + 1);
    if (text == NULL)
        return NULL;
    if (napi_get_value_string_utf8(env, value, text, length + 1, &length) != napi_ok) {
        free(text);
        return NULL;
    }
    return text;
}

static napi_value make_string(napi_env env, const char *text)
{
    napi_value out = NULL;
    napi_create_string_utf8(env, text, NAPI_AUTO_LENGTH, &out);
    return out;
}

/* --------------------------------------------------------------- job runner */

typedef enum {
    JOB_OPEN_SOCKET,
    JOB_HANDSHAKE,
    JOB_READ,
    JOB_WRITE,
    JOB_BEGIN_VISION,
    JOB_CLOSE,
} job_kind_t;

typedef struct {
    napi_async_work work;
    napi_deferred deferred;
    job_kind_t kind;
    int32_t handle;
    reality_client_t *client;
    /* inputs */
    uint8_t *in_data;
    size_t in_len;
    size_t capacity;
    int timeout_ms;
    /* outputs */
    int result;
    char error[512];
    uint8_t *out_data;
} reality_job_t;

static void job_execute(napi_env env, void *data)
{
    (void)env;
    reality_job_t *job = (reality_job_t *)data;
    job->result = -1;
    switch (job->kind) {
    case JOB_OPEN_SOCKET:
        job->result = reality_client_open_socket(job->client, job->error, sizeof(job->error));
        break;
    case JOB_HANDSHAKE:
        job->result = reality_client_handshake(job->client, job->timeout_ms, job->error, sizeof(job->error));
        break;
    case JOB_READ:
        job->out_data = (uint8_t *)malloc(job->capacity > 0 ? job->capacity : 1);
        if (job->out_data == NULL) {
            snprintf(job->error, sizeof(job->error), "out of memory");
            break;
        }
        job->result = reality_client_read(job->client, job->out_data, job->capacity, job->timeout_ms, job->error,
                                          sizeof(job->error));
        break;
    case JOB_WRITE:
        job->result = reality_client_write(job->client, job->in_data, job->in_len, job->error, sizeof(job->error));
        break;
    case JOB_BEGIN_VISION:
        job->result = reality_client_begin_vision(job->client, job->error, sizeof(job->error));
        break;
    case JOB_CLOSE:
        job->result = 0;
        break;
    }
}

static void job_complete(napi_env env, napi_status status, void *data)
{
    reality_job_t *job = (reality_job_t *)data;
    napi_value result = NULL;

    if (job->kind == JOB_CLOSE && job->client != NULL) {
        reality_client_free(job->client);
        job->client = NULL;
    }

    if (status != napi_ok) {
        napi_value message = make_string(env, "native job cancelled");
        napi_reject_deferred(env, job->deferred, message);
        goto Exit;
    }

    if (job->result < 0) {
        napi_value message = make_string(env, job->error[0] != '\0' ? job->error : "native call failed");
        napi_reject_deferred(env, job->deferred, message);
        goto Exit;
    }

    switch (job->kind) {
    case JOB_READ: {
        /* a 0-byte read is a clean EOF; ArkTS sees an empty buffer */
        void *raw = NULL;
        napi_create_arraybuffer(env, (size_t)job->result, &raw, &result);
        if (job->result > 0)
            memcpy(raw, job->out_data, (size_t)job->result);
        break;
    }
    case JOB_WRITE:
        napi_create_int32(env, job->result, &result);
        break;
    default:
        napi_get_undefined(env, &result);
        break;
    }
    napi_resolve_deferred(env, job->deferred, result);

Exit:
    if (job->out_data != NULL) {
        free(job->out_data);
        job->out_data = NULL;
    }
    if (job->in_data != NULL) {
        free(job->in_data);
        job->in_data = NULL;
    }
    napi_delete_async_work(env, job->work);
    free(job);
}

/* Queue a job and return its promise. Takes ownership of `job`. */
static napi_value run_job(napi_env env, reality_job_t *job, const char *name)
{
    napi_value promise = NULL;
    napi_value resource_name = make_string(env, name);
    if (napi_create_promise(env, &job->deferred, &promise) != napi_ok) {
        free(job);
        throw_last_error(env, "create promise failed");
        return NULL;
    }
    if (napi_create_async_work(env, NULL, resource_name, job_execute, job_complete, job, &job->work) != napi_ok ||
        napi_queue_async_work(env, job->work) != napi_ok) {
        napi_value message = make_string(env, "queue async work failed");
        napi_reject_deferred(env, job->deferred, message);
        free(job);
    }
    return promise;
}

static reality_job_t *new_job(job_kind_t kind, int32_t handle, reality_client_t *client)
{
    reality_job_t *job = (reality_job_t *)calloc(1, sizeof(reality_job_t));
    if (job == NULL)
        return NULL;
    job->kind = kind;
    job->handle = handle;
    job->client = client;
    return job;
}

/* ------------------------------------------------------------- JS functions */

/* realityCreate(host, port, serverName, publicKey, shortId, flow?, uuid?) -> handle
 * `flow` selects XTLS Vision ("xtls-rprx-vision"); `uuid` is the VLESS user id,
 * which Vision needs to frame its first block. Both may be omitted/empty. */
static napi_value js_create(napi_env env, napi_callback_info info)
{
    size_t argc = 7;
    napi_value args[7];
    if (napi_get_cb_info(env, info, &argc, args, NULL, NULL) != napi_ok || argc < 5) {
        napi_throw_type_error(env, NULL, "realityCreate needs at least 5 arguments");
        return NULL;
    }
    char *host = get_string(env, args[0]);
    char *server_name = get_string(env, args[2]);
    char *public_key = get_string(env, args[3]);
    char *short_id = get_string(env, args[4]);
    char *flow = argc > 5 ? get_string(env, args[5]) : NULL;
    char *uuid = argc > 6 ? get_string(env, args[6]) : NULL;
    int32_t port = 0;
    napi_get_value_int32(env, args[1], &port);

    napi_value out = NULL;
    if (host == NULL || server_name == NULL || public_key == NULL || short_id == NULL) {
        napi_throw_type_error(env, NULL, "realityCreate arguments must be strings");
        goto Exit;
    }

    reality_config_t config = {
        .host = host,
        .port = port,
        .server_name = server_name,
        .public_key = public_key,
        .short_id = short_id,
        .flow = flow,
        .uuid = uuid,
    };
    char error[512] = {0};
    reality_client_t *client = reality_client_new(&config, error, sizeof(error));
    if (client == NULL) {
        napi_throw_error(env, NULL, error[0] != '\0' ? error : "reality_client_new failed");
        goto Exit;
    }
    int handle = alloc_handle(client);
    if (handle < 0) {
        reality_client_free(client);
        napi_throw_error(env, NULL, "too many REALITY connections");
        goto Exit;
    }
    /* the client keeps its own copies of the config strings */
    napi_create_int32(env, handle, &out);

Exit:
    free(host);
    free(server_name);
    free(public_key);
    free(short_id);
    free(flow);
    free(uuid);
    return out;
}

/* realityOpenSocket(handle) -> fd (promise) */
static napi_value js_open_socket(napi_env env, napi_callback_info info)
{
    size_t argc = 1;
    napi_value args[1];
    int32_t handle = -1;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    napi_get_value_int32(env, args[0], &handle);
    reality_client_t *client = lookup_handle(handle);
    if (client == NULL) {
        napi_throw_error(env, NULL, "invalid REALITY handle");
        return NULL;
    }
    /* open_socket is fast (getaddrinfo + socket), but it does resolve DNS, so keep
     * it on the worker thread like everything else */
    reality_job_t *job = new_job(JOB_OPEN_SOCKET, handle, client);
    if (job == NULL) {
        napi_throw_error(env, NULL, "out of memory");
        return NULL;
    }
    return run_job(env, job, "realityOpenSocket");
}

/* realityHandshake(handle, timeoutMs) -> promise<void> */
static napi_value js_handshake(napi_env env, napi_callback_info info)
{
    size_t argc = 2;
    napi_value args[2];
    int32_t handle = -1, timeout_ms = 15000;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    napi_get_value_int32(env, args[0], &handle);
    if (argc >= 2)
        napi_get_value_int32(env, args[1], &timeout_ms);
    reality_client_t *client = lookup_handle(handle);
    if (client == NULL) {
        napi_throw_error(env, NULL, "invalid REALITY handle");
        return NULL;
    }
    reality_job_t *job = new_job(JOB_HANDSHAKE, handle, client);
    if (job == NULL) {
        napi_throw_error(env, NULL, "out of memory");
        return NULL;
    }
    job->timeout_ms = timeout_ms;
    return run_job(env, job, "realityHandshake");
}

/* realityBeginVision(handle) -> promise<void>
 * Switches the tunnel to XTLS Vision framing. Must run after the VLESS request
 * header is written and before the first payload byte. */
static napi_value js_begin_vision(napi_env env, napi_callback_info info)
{
    size_t argc = 1;
    napi_value args[1];
    int32_t handle = -1;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    napi_get_value_int32(env, args[0], &handle);
    reality_client_t *client = lookup_handle(handle);
    if (client == NULL) {
        napi_throw_error(env, NULL, "invalid REALITY handle");
        return NULL;
    }
    reality_job_t *job = new_job(JOB_BEGIN_VISION, handle, client);
    if (job == NULL) {
        napi_throw_error(env, NULL, "out of memory");
        return NULL;
    }
    return run_job(env, job, "realityBeginVision");
}

/* realityRead(handle, capacity, timeoutMs) -> ArrayBuffer (promise) */
static napi_value js_read(napi_env env, napi_callback_info info)
{
    size_t argc = 3;
    napi_value args[3];
    int32_t handle = -1, timeout_ms = 30000;
    uint32_t capacity = 0;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    napi_get_value_int32(env, args[0], &handle);
    napi_get_value_uint32(env, args[1], &capacity);
    if (argc >= 3)
        napi_get_value_int32(env, args[2], &timeout_ms);
    reality_client_t *client = lookup_handle(handle);
    if (client == NULL) {
        napi_throw_error(env, NULL, "invalid REALITY handle");
        return NULL;
    }
    if (capacity == 0 || capacity > 1u << 20) {
        napi_throw_range_error(env, NULL, "capacity out of range");
        return NULL;
    }
    reality_job_t *job = new_job(JOB_READ, handle, client);
    if (job == NULL) {
        napi_throw_error(env, NULL, "out of memory");
        return NULL;
    }
    job->capacity = capacity;
    job->timeout_ms = timeout_ms;
    return run_job(env, job, "realityRead");
}

/* realityWrite(handle, data: ArrayBuffer) -> bytesWritten (promise) */
static napi_value js_write(napi_env env, napi_callback_info info)
{
    size_t argc = 2;
    napi_value args[2];
    int32_t handle = -1;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    napi_get_value_int32(env, args[0], &handle);
    reality_client_t *client = lookup_handle(handle);
    if (client == NULL) {
        napi_throw_error(env, NULL, "invalid REALITY handle");
        return NULL;
    }

    void *raw = NULL;
    size_t length = 0;
    bool is_arraybuffer = false;
    napi_is_arraybuffer(env, args[1], &is_arraybuffer);
    if (is_arraybuffer) {
        napi_get_arraybuffer_info(env, args[1], &raw, &length);
    } else {
        napi_typedarray_type type;
        size_t elements = 0;
        void *typed = NULL;
        napi_value buffer = NULL;
        size_t offset = 0;
        if (napi_get_typedarray_info(env, args[1], &type, &elements, &typed, &buffer, &offset) != napi_ok) {
            napi_throw_type_error(env, NULL, "realityWrite needs an ArrayBuffer or typed array");
            return NULL;
        }
        raw = typed;
        length = elements;
    }
    if (length == 0) {
        /* resolve synchronously so an empty write never occupies a worker */
        napi_value promise = NULL;
        napi_deferred deferred = NULL;
        napi_value zero = NULL;
        napi_create_promise(env, &deferred, &promise);
        napi_create_int32(env, 0, &zero);
        napi_resolve_deferred(env, deferred, zero);
        return promise;
    }

    reality_job_t *job = new_job(JOB_WRITE, handle, client);
    if (job == NULL) {
        napi_throw_error(env, NULL, "out of memory");
        return NULL;
    }
    job->in_data = (uint8_t *)malloc(length);
    if (job->in_data == NULL) {
        free(job);
        napi_throw_error(env, NULL, "out of memory");
        return NULL;
    }
    memcpy(job->in_data, raw, length);
    job->in_len = length;
    return run_job(env, job, "realityWrite");
}

/* realityClose(handle) -> promise<void> */
static napi_value js_close(napi_env env, napi_callback_info info)
{
    size_t argc = 1;
    napi_value args[1];
    int32_t handle = -1;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    napi_get_value_int32(env, args[0], &handle);
    /* take_handle removes it from the table, so a second close is a no-op */
    reality_client_t *client = take_handle(handle);
    if (client == NULL) {
        napi_value promise = NULL;
        napi_deferred deferred = NULL;
        napi_value undefined = NULL;
        napi_create_promise(env, &deferred, &promise);
        napi_get_undefined(env, &undefined);
        napi_resolve_deferred(env, deferred, undefined);
        return promise;
    }
    reality_job_t *job = new_job(JOB_CLOSE, handle, client);
    if (job == NULL) {
        reality_client_free(client);
        napi_throw_error(env, NULL, "out of memory");
        return NULL;
    }
    return run_job(env, job, "realityClose");
}

/* realitySocketFd(handle) -> fd (synchronous, used right after openSocket) */
static napi_value js_socket_fd(napi_env env, napi_callback_info info)
{
    size_t argc = 1;
    napi_value args[1];
    int32_t handle = -1;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    napi_get_value_int32(env, args[0], &handle);
    reality_client_t *client = lookup_handle(handle);
    napi_value out = NULL;
    napi_create_int32(env, client != NULL ? reality_client_fd(client) : -1, &out);
    return out;
}

/* ------------------------------------------------------------------- module */

static napi_value init(napi_env env, napi_value exports)
{
    napi_property_descriptor props[] = {
        {"create", NULL, js_create, NULL, NULL, NULL, napi_default, NULL},
        {"openSocket", NULL, js_open_socket, NULL, NULL, NULL, napi_default, NULL},
        {"handshake", NULL, js_handshake, NULL, NULL, NULL, napi_default, NULL},
        {"beginVision", NULL, js_begin_vision, NULL, NULL, NULL, napi_default, NULL},
        {"read", NULL, js_read, NULL, NULL, NULL, napi_default, NULL},
        {"write", NULL, js_write, NULL, NULL, NULL, napi_default, NULL},
        {"close", NULL, js_close, NULL, NULL, NULL, napi_default, NULL},
        {"socketFd", NULL, js_socket_fd, NULL, NULL, NULL, napi_default, NULL},
    };
    napi_define_properties(env, exports, sizeof(props) / sizeof(props[0]), props);
    OH_LOG_Print(LOG_APP, LOG_INFO, LOG_DOMAIN, LOG_TAG, "fqreality module loaded");
    return exports;
}

static napi_module reality_module = {
    .nm_version = 1,
    .nm_flags = 0,
    .nm_filename = NULL,
    .nm_register_func = init,
    .nm_modname = "fqreality",
    .nm_priv = NULL,
    .reserved = {0},
};

__attribute__((constructor)) static void register_reality_module(void)
{
    napi_module_register(&reality_module);
}

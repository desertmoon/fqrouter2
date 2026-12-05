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
#include "hy2_client.h"
#include "vmess_client.h"
#include "doh_client.h"

#undef LOG_DOMAIN
#undef LOG_TAG
#define LOG_DOMAIN 0xF000
#define LOG_TAG "fqrouter2-reality"
#define MAX_CLIENTS 1024

/* A handle slot keeps a reference count because every napi entry point runs on
 * its own libuv worker thread. A relay tears a connection down while a read or a
 * write of the same connection is still in flight (the TUN loop closes a flow as
 * soon as the client sends FIN), and freeing the client from the close job's
 * completion callback used to leave those workers dereferencing freed memory:
 * SEGV_MAPERR at 0x8, reported as "Cpp Crash" in the VPN process. The close path
 * now only marks the slot as closing; whoever drops the last reference frees. */
typedef struct {
    reality_client_t *client;
    int refs;
    int closing;
} reality_slot_t;

static reality_slot_t g_slots[MAX_CLIENTS];
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

/* ------------------------------------------------------------------ helpers */

static int alloc_handle(reality_client_t *client)
{
    pthread_mutex_lock(&g_lock);
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        if (g_slots[i].client == NULL && g_slots[i].refs == 0 && !g_slots[i].closing) {
            g_slots[i].client = client;
            g_slots[i].refs = 0;
            g_slots[i].closing = 0;
            pthread_mutex_unlock(&g_lock);
            return i;
        }
    }
    pthread_mutex_unlock(&g_lock);
    return -1;
}

/* Take a reference for a job that is about to be queued. Every successful lookup
 * has to be paired with release_handle() in that job's completion callback. */
static reality_client_t *lookup_handle(int32_t handle)
{
    if (handle < 0 || handle >= MAX_CLIENTS)
        return NULL;
    pthread_mutex_lock(&g_lock);
    reality_slot_t *slot = &g_slots[handle];
    reality_client_t *client = NULL;
    if (slot->client != NULL && !slot->closing) {
        slot->refs++;
        client = slot->client;
    }
    pthread_mutex_unlock(&g_lock);
    return client;
}

/* Synchronous callers (socketFd/eof) run on the JS thread, the same thread that
 * takes a handle in js_close(), so they cannot race with the free and do not need
 * a reference. */
static reality_client_t *peek_handle(int32_t handle)
{
    if (handle < 0 || handle >= MAX_CLIENTS)
        return NULL;
    pthread_mutex_lock(&g_lock);
    reality_client_t *client = g_slots[handle].client;
    pthread_mutex_unlock(&g_lock);
    return client;
}

/* Mark the handle as closing and take the reference owned by the close job. The
 * client stays in the table: readers and writers that are already running keep
 * their own references and have to be able to finish first. */
static reality_client_t *take_handle(int32_t handle)
{
    if (handle < 0 || handle >= MAX_CLIENTS)
        return NULL;
    pthread_mutex_lock(&g_lock);
    reality_slot_t *slot = &g_slots[handle];
    reality_client_t *client = NULL;
    if (slot->client != NULL && !slot->closing) {
        slot->closing = 1;
        slot->refs++;
        client = slot->client;
    }
    pthread_mutex_unlock(&g_lock);
    return client;
}

/* Drop one reference; the last one frees the client and empties the slot. */
static void release_handle(int32_t handle)
{
    if (handle < 0 || handle >= MAX_CLIENTS)
        return;
    reality_client_t *doomed = NULL;
    pthread_mutex_lock(&g_lock);
    reality_slot_t *slot = &g_slots[handle];
    if (slot->refs > 0)
        slot->refs--;
    if (slot->closing && slot->refs == 0 && slot->client != NULL) {
        doomed = slot->client;
        slot->client = NULL;
        slot->closing = 0;
    }
    pthread_mutex_unlock(&g_lock);
    if (doomed != NULL)
        reality_client_free(doomed);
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
    /* Every reality job holds exactly one reference: lookup_handle() took it for
     * the data jobs, take_handle() for the close job. The last one frees. */
    job->client = NULL;
    release_handle(job->handle);
    napi_delete_async_work(env, job->work);
    free(job);
}

/* Queue a job and return its promise. Takes ownership of `job`. */
static napi_value run_job(napi_env env, reality_job_t *job, const char *name)
{
    napi_value promise = NULL;
    napi_value resource_name = make_string(env, name);
    if (napi_create_promise(env, &job->deferred, &promise) != napi_ok) {
        release_handle(job->handle);
        free(job);
        throw_last_error(env, "create promise failed");
        return NULL;
    }
    if (napi_create_async_work(env, NULL, resource_name, job_execute, job_complete, job, &job->work) != napi_ok ||
        napi_queue_async_work(env, job->work) != napi_ok) {
        napi_value message = make_string(env, "queue async work failed");
        napi_reject_deferred(env, job->deferred, message);
        /* job_complete never runs, so the reference has to be dropped here */
        release_handle(job->handle);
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
        release_handle(handle);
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
        release_handle(handle);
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
        release_handle(handle);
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
        release_handle(handle);
        napi_throw_range_error(env, NULL, "capacity out of range");
        return NULL;
    }
    reality_job_t *job = new_job(JOB_READ, handle, client);
    if (job == NULL) {
        release_handle(handle);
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
            release_handle(handle);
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
        release_handle(handle);
        napi_create_promise(env, &deferred, &promise);
        napi_create_int32(env, 0, &zero);
        napi_resolve_deferred(env, deferred, zero);
        return promise;
    }

    reality_job_t *job = new_job(JOB_WRITE, handle, client);
    if (job == NULL) {
        release_handle(handle);
        napi_throw_error(env, NULL, "out of memory");
        return NULL;
    }
    job->in_data = (uint8_t *)malloc(length);
    if (job->in_data == NULL) {
        release_handle(handle);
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
    /* take_handle marks the slot as closing and takes the close job's reference;
     * the client is only freed once the reads and writes that are still in flight
     * have dropped theirs. */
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
        release_handle(handle);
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
    reality_client_t *client = peek_handle(handle);
    napi_value out = NULL;
    napi_create_int32(env, client != NULL ? reality_client_fd(client) : -1, &out);
    return out;
}

/* realityEof(handle) -> 1 once the peer closed, 0 while the stream is still live.
 * Synchronous and lock guarded, so it can be asked right after a read returned 0. */
static napi_value js_eof(napi_env env, napi_callback_info info)
{
    size_t argc = 1;
    napi_value args[1];
    int32_t handle = -1;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    napi_get_value_int32(env, args[0], &handle);
    reality_client_t *client = peek_handle(handle);
    napi_value out = NULL;
    napi_create_int32(env, client != NULL ? reality_client_eof(client) : 1, &out);
    return out;
}

/* ---------------------------------------------------------- hy2 NAPI wrappers */

/* Every hy2 call except hy2Create/hy2SocketFd/hy2State/hy2GetLastError can block
 * for seconds (handshake + /auth, TCPResponse round trip, reads). Running those
 * on the JS thread would freeze the UI and the whole tunnel, so they are queued
 * as napi async work and surface as promises. hy2_set_error() uses a
 * thread-local buffer, so the worker copies the message into the job before the
 * completion callback turns it into a rejected promise. */
typedef enum {
    HY2_JOB_CONNECT,
    HY2_JOB_OPEN_STREAM,
    HY2_JOB_READ,
    HY2_JOB_WRITE,
    HY2_JOB_CLOSE_STREAM,
    HY2_JOB_STREAM_EOF,
    HY2_JOB_CLOSE,
    HY2_JOB_UDP_SEND,
    HY2_JOB_UDP_RECV,
} hy2_job_kind_t;

typedef struct {
    napi_async_work work;
    napi_deferred deferred;
    hy2_job_kind_t kind;
    int32_t handle;
    int32_t stream;
    int timeout_ms;
    char *host;      /* HY2_JOB_OPEN_STREAM */
    uint16_t port;   /* HY2_JOB_OPEN_STREAM */
    uint8_t *in_data; /* HY2_JOB_WRITE / HY2_JOB_UDP_SEND */
    size_t in_len;
    size_t capacity; /* HY2_JOB_READ / HY2_JOB_UDP_RECV */
    uint8_t *out_data;
    uint32_t session_id; /* HY2_JOB_UDP_SEND result / HY2_JOB_UDP_RECV output */
    int result;
    char error[256]; /* hy2_set_error() messages are truncated to 256 bytes */
} hy2_job_t;

static void hy2_job_execute(napi_env env, void *data)
{
    (void)env;
    hy2_job_t *job = (hy2_job_t *)data;

    job->result = -1;
    switch (job->kind) {
    case HY2_JOB_CONNECT:
        job->result = hy2_connect(job->handle, job->timeout_ms);
        break;
    case HY2_JOB_OPEN_STREAM:
        job->result = hy2_open_stream(job->handle, job->host, job->port);
        break;
    case HY2_JOB_READ:
        job->out_data = (uint8_t *)malloc(job->capacity > 0 ? job->capacity : 1);
        if (job->out_data == NULL) {
            snprintf(job->error, sizeof(job->error), "out of memory");
            return;
        }
        job->result = hy2_read(job->handle, job->stream, job->out_data, job->capacity, job->timeout_ms);
        break;
    case HY2_JOB_WRITE:
        job->result = hy2_write(job->handle, job->stream, job->in_data, job->in_len);
        break;
    case HY2_JOB_CLOSE_STREAM:
        job->result = hy2_close_stream(job->handle, job->stream);
        break;
    case HY2_JOB_STREAM_EOF:
        job->result = hy2_stream_eof(job->handle, job->stream);
        break;
    case HY2_JOB_CLOSE:
        job->result = hy2_close(job->handle);
        break;
    case HY2_JOB_UDP_SEND: {
        int sid = hy2_udp_send(job->handle, job->host, job->port, job->in_data, job->in_len);
        if (sid >= 0) {
            job->session_id = (uint32_t)sid;
            job->result = 0;
        } else {
            job->result = -1;
        }
        break;
    }
    case HY2_JOB_UDP_RECV: {
        job->out_data = (uint8_t *)malloc(job->capacity > 0 ? job->capacity : 1);
        if (job->out_data == NULL) {
            snprintf(job->error, sizeof(job->error), "out of memory");
            return;
        }
        uint32_t sid = 0;
        job->result = hy2_udp_recv(job->handle, &sid, job->out_data, job->capacity, job->timeout_ms);
        job->session_id = sid;
        break;
    }
    }
    if (job->result < 0)
        snprintf(job->error, sizeof(job->error), "%s", hy2_get_last_error());
}

static void hy2_job_complete(napi_env env, napi_status status, void *data)
{
    hy2_job_t *job = (hy2_job_t *)data;
    napi_value result = NULL;

    if (status != napi_ok) {
        napi_reject_deferred(env, job->deferred, make_string(env, "hy2 native job cancelled"));
        goto Exit;
    }
    if (job->result < 0) {
        napi_reject_deferred(env, job->deferred,
                             make_string(env, job->error[0] != '\0' ? job->error : "hy2 call failed"));
        goto Exit;
    }
    switch (job->kind) {
    case HY2_JOB_OPEN_STREAM:
        napi_create_int32(env, job->result, &result);
        break;
    case HY2_JOB_UDP_SEND:
        napi_create_uint32(env, job->session_id, &result);
        break;
    case HY2_JOB_UDP_RECV: {
        /* { session: number, data: ArrayBuffer } — an empty data buffer means
         * the timeout expired with nothing queued, which is not an error. */
        void *raw = NULL;
        napi_value data = NULL;
        napi_create_arraybuffer(env, (size_t)job->result, &raw, &data);
        if (job->result > 0)
            memcpy(raw, job->out_data, (size_t)job->result);
        napi_create_object(env, &result);
        napi_value session = NULL;
        napi_create_uint32(env, job->session_id, &session);
        napi_set_named_property(env, result, "session", session);
        napi_set_named_property(env, result, "data", data);
        break;
    }
    case HY2_JOB_STREAM_EOF:
        napi_create_int32(env, job->result, &result);
        break;
    case HY2_JOB_READ: {
        void *raw = NULL;
        napi_create_arraybuffer(env, (size_t)job->result, &raw, &result);
        if (job->result > 0)
            memcpy(raw, job->out_data, (size_t)job->result);
        break;
    }
    default:
        napi_get_undefined(env, &result);
        break;
    }
    napi_resolve_deferred(env, job->deferred, result);

Exit:
    free(job->out_data);
    free(job->in_data);
    free(job->host);
    napi_delete_async_work(env, job->work);
    free(job);
}

/* Queues `job` and returns its promise. Takes ownership of `job`. */
static napi_value hy2_run_job(napi_env env, hy2_job_t *job, const char *name)
{
    napi_value promise = NULL;
    napi_value resource_name = make_string(env, name);

    if (job == NULL) {
        napi_throw_error(env, NULL, "out of memory");
        return NULL;
    }
    if (napi_create_promise(env, &job->deferred, &promise) != napi_ok) {
        free(job);
        napi_throw_error(env, NULL, "create promise failed");
        return NULL;
    }
    if (napi_create_async_work(env, NULL, resource_name, hy2_job_execute, hy2_job_complete, job, &job->work) !=
            napi_ok ||
        napi_queue_async_work(env, job->work) != napi_ok) {
        napi_reject_deferred(env, job->deferred, make_string(env, "queue async work failed"));
        free(job);
    }
    return promise;
}

static hy2_job_t *hy2_new_job(hy2_job_kind_t kind, int32_t handle, int32_t stream)
{
    hy2_job_t *job = (hy2_job_t *)calloc(1, sizeof(hy2_job_t));
    if (job == NULL)
        return NULL;
    job->kind = kind;
    job->handle = handle;
    job->stream = stream;
    job->result = -1;
    return job;
}

/* hy2Create(host, port, sni, password) -> handle (sync) */
static napi_value js_hy2_create(napi_env env, napi_callback_info info)
{
    size_t argc = 4;
    napi_value args[4];
    if (napi_get_cb_info(env, info, &argc, args, NULL, NULL) != napi_ok || argc < 2) {
        napi_throw_type_error(env, NULL, "hy2Create needs host, port, sni?, password?");
        return NULL;
    }
    char *host = get_string(env, args[0]);
    int32_t port = 0;
    napi_get_value_int32(env, args[1], &port);
    char *sni = argc >= 3 ? get_string(env, args[2]) : NULL;
    char *password = argc >= 4 ? get_string(env, args[3]) : NULL;
    napi_value out = NULL;
    if (host == NULL) {
        napi_throw_type_error(env, NULL, "hy2Create host must be string");
        free(sni);
        free(password);
        return NULL;
    }
    int h = hy2_create(host, (uint16_t)port, sni, password);
    if (h < 0) {
        napi_throw_error(env, NULL, hy2_get_last_error());
    } else {
        napi_create_int32(env, h, &out);
    }
    free(host);
    free(sni);
    free(password);
    return out;
}

/* hy2SocketFd(handle) -> fd (sync, called BEFORE connect so ArkTS can protect()) */
static napi_value js_hy2_socket_fd(napi_env env, napi_callback_info info)
{
    size_t argc = 1;
    napi_value args[1];
    int32_t handle = -1;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    napi_get_value_int32(env, args[0], &handle);
    int fd = hy2_socket_fd(handle);
    if (fd < 0)
        napi_throw_error(env, NULL, hy2_get_last_error());
    napi_value out = NULL;
    napi_create_int32(env, fd, &out);
    return out;
}

/* hy2Connect(handle, timeoutMs) -> promise<void> */
static napi_value js_hy2_connect(napi_env env, napi_callback_info info)
{
    size_t argc = 2;
    napi_value args[2];
    int32_t handle = -1, timeout_ms = 30000;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc < 1) {
        napi_throw_type_error(env, NULL, "hy2Connect needs a handle");
        return NULL;
    }
    napi_get_value_int32(env, args[0], &handle);
    if (argc >= 2)
        napi_get_value_int32(env, args[1], &timeout_ms);

    hy2_job_t *job = hy2_new_job(HY2_JOB_CONNECT, handle, -1);
    if (job == NULL) {
        napi_throw_error(env, NULL, "out of memory");
        return NULL;
    }
    job->timeout_ms = timeout_ms;
    return hy2_run_job(env, job, "hy2Connect");
}

/* hy2OpenStream(handle, host, port) -> promise<streamId>
 * Sends the Hysteria2 TCPRequest frame and waits for the server's TCPResponse,
 * so it is queued as async work: the proxy may take seconds to dial the target. */
static napi_value js_hy2_open_stream(napi_env env, napi_callback_info info)
{
    size_t argc = 3;
    napi_value args[3];
    int32_t handle = -1;
    int32_t port = 0;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc < 3) {
        napi_throw_type_error(env, NULL, "hy2OpenStream needs handle, host, port");
        return NULL;
    }
    napi_get_value_int32(env, args[0], &handle);
    napi_get_value_int32(env, args[2], &port);
    char *host = get_string(env, args[1]);
    if (host == NULL) {
        napi_throw_type_error(env, NULL, "hy2OpenStream host must be string");
        return NULL;
    }
    hy2_job_t *job = hy2_new_job(HY2_JOB_OPEN_STREAM, handle, -1);
    if (job == NULL) {
        free(host);
        napi_throw_error(env, NULL, "out of memory");
        return NULL;
    }
    job->host = host;
    job->port = (uint16_t)port;
    return hy2_run_job(env, job, "hy2OpenStream");
}

/* Copies a JS ArrayBuffer / typed array into a malloc'd buffer. The data must be
 * copied because the async worker runs after the JS call returns and the backing
 * store could otherwise be detached or collected. Returns 0 on success. */
static int hy2_copy_input(napi_env env, napi_value value, uint8_t **out, size_t *out_len)
{
    void *raw = NULL;
    size_t length = 0;
    size_t elem_size = 1;
    bool is_ab = false;

    *out = NULL;
    *out_len = 0;
    if (napi_is_arraybuffer(env, value, &is_ab) == napi_ok && is_ab) {
        if (napi_get_arraybuffer_info(env, value, &raw, &length) != napi_ok)
            return -1;
    } else {
        napi_typedarray_type type;
        size_t elements = 0;
        void *typed = NULL;
        napi_value buf = NULL;
        size_t off = 0;
        if (napi_get_typedarray_info(env, value, &type, &elements, &typed, &buf, &off) != napi_ok)
            return -1;
        switch (type) {
        case napi_int8_array:
        case napi_uint8_array:
        case napi_uint8_clamped_array:
            elem_size = 1;
            break;
        case napi_int16_array:
        case napi_uint16_array:
            elem_size = 2;
            break;
        case napi_int32_array:
        case napi_uint32_array:
        case napi_float32_array:
            elem_size = 4;
            break;
        case napi_float64_array:
        case napi_bigint64_array:
        case napi_biguint64_array:
            elem_size = 8;
            break;
        default:
            return -1;
        }
        raw = typed;
        length = elements * elem_size;
    }
    if (length == 0)
        return 0;
    uint8_t *copy = (uint8_t *)malloc(length);
    if (copy == NULL)
        return -1;
    memcpy(copy, raw, length);
    *out = copy;
    *out_len = length;
    return 0;
}

/* hy2Write(handle, stream, data: ArrayBuffer|typed array) -> promise<void> */
static napi_value js_hy2_write(napi_env env, napi_callback_info info)
{
    size_t argc = 3;
    napi_value args[3];
    int32_t handle = -1, stream = -1;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc < 3) {
        napi_throw_type_error(env, NULL, "hy2Write needs handle, stream, data");
        return NULL;
    }
    napi_get_value_int32(env, args[0], &handle);
    napi_get_value_int32(env, args[1], &stream);

    uint8_t *data = NULL;
    size_t length = 0;
    if (hy2_copy_input(env, args[2], &data, &length) != 0) {
        napi_throw_type_error(env, NULL, "hy2Write needs ArrayBuffer or typed array");
        return NULL;
    }
    hy2_job_t *job = hy2_new_job(HY2_JOB_WRITE, handle, stream);
    if (job == NULL) {
        free(data);
        napi_throw_error(env, NULL, "out of memory");
        return NULL;
    }
    job->in_data = data;
    job->in_len = length;
    return hy2_run_job(env, job, "hy2Write");
}

/* hy2Read(handle, stream, capacity, timeoutMs) -> promise<ArrayBuffer> */
static napi_value js_hy2_read(napi_env env, napi_callback_info info)
{
    size_t argc = 4;
    napi_value args[4];
    int32_t handle = -1, stream = -1, timeout_ms = 30000;
    uint32_t capacity = 0;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc < 3) {
        napi_throw_type_error(env, NULL, "hy2Read needs handle, stream, capacity");
        return NULL;
    }
    napi_get_value_int32(env, args[0], &handle);
    napi_get_value_int32(env, args[1], &stream);
    napi_get_value_uint32(env, args[2], &capacity);
    if (argc >= 4)
        napi_get_value_int32(env, args[3], &timeout_ms);
    if (capacity == 0 || capacity > 1u << 20) {
        napi_throw_range_error(env, NULL, "capacity out of range");
        return NULL;
    }

    hy2_job_t *job = hy2_new_job(HY2_JOB_READ, handle, stream);
    if (job == NULL) {
        napi_throw_error(env, NULL, "out of memory");
        return NULL;
    }
    job->capacity = capacity;
    job->timeout_ms = timeout_ms;
    return hy2_run_job(env, job, "hy2Read");
}

/* hy2CloseStream(handle, stream) -> promise<void> */
static napi_value js_hy2_close_stream(napi_env env, napi_callback_info info)
{
    size_t argc = 2;
    napi_value args[2];
    int32_t handle = -1, stream = -1;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    napi_get_value_int32(env, args[0], &handle);
    napi_get_value_int32(env, args[1], &stream);
    hy2_job_t *job = hy2_new_job(HY2_JOB_CLOSE_STREAM, handle, stream);
    if (job == NULL) {
        napi_throw_error(env, NULL, "out of memory");
        return NULL;
    }
    return hy2_run_job(env, job, "hy2CloseStream");
}

/* hy2StreamEof(handle, stream) -> promise<number>. Non-zero once the peer has
 * finished the stream, so the relay can tell "no data yet" from "hang-up". */
static napi_value js_hy2_stream_eof(napi_env env, napi_callback_info info)
{
    size_t argc = 2;
    napi_value args[2];
    int32_t handle = -1, stream = -1;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    napi_get_value_int32(env, args[0], &handle);
    napi_get_value_int32(env, args[1], &stream);
    hy2_job_t *job = hy2_new_job(HY2_JOB_STREAM_EOF, handle, stream);
    if (job == NULL) {
        napi_throw_error(env, NULL, "out of memory");
        return NULL;
    }
    return hy2_run_job(env, job, "hy2StreamEof");
}

/* hy2Close(handle) -> promise<void>. Queued as async work because it joins the
 * poll thread, which can take up to one poll interval to notice want_close. */
static napi_value js_hy2_close(napi_env env, napi_callback_info info)
{
    size_t argc = 1;
    napi_value args[1];
    int32_t handle = -1;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    napi_get_value_int32(env, args[0], &handle);
    hy2_job_t *job = hy2_new_job(HY2_JOB_CLOSE, handle, -1);
    if (job == NULL) {
        napi_throw_error(env, NULL, "out of memory");
        return NULL;
    }
    return hy2_run_job(env, job, "hy2Close");
}

/* hy2State(handle) -> int state constant */
static napi_value js_hy2_state(napi_env env, napi_callback_info info)
{
    size_t argc = 1;
    napi_value args[1];
    int32_t handle = -1;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    napi_get_value_int32(env, args[0], &handle);
    hy2_state_t s = hy2_state(handle);
    napi_value out = NULL;
    napi_create_int32(env, (int32_t)s, &out);
    return out;
}

/* hy2GetLastError() -> string (sync) */
static napi_value js_hy2_get_last_error(napi_env env, napi_callback_info info)
{
    (void)info;
    napi_value out = NULL;
    napi_create_string_utf8(env, hy2_get_last_error(), NAPI_AUTO_LENGTH, &out);
    return out;
}

/* hy2UdpSend(handle, host, port, data) -> promise<sessionId> */
static napi_value js_hy2_udp_send(napi_env env, napi_callback_info info)
{
    size_t argc = 4;
    napi_value args[4];
    int32_t handle = -1;
    int32_t port = 0;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc < 4) {
        napi_throw_type_error(env, NULL, "hy2UdpSend needs handle, host, port, data");
        return NULL;
    }
    napi_get_value_int32(env, args[0], &handle);
    napi_get_value_int32(env, args[2], &port);
    char *host = get_string(env, args[1]);
    if (host == NULL) {
        napi_throw_type_error(env, NULL, "hy2UdpSend host must be string");
        return NULL;
    }
    uint8_t *data = NULL;
    size_t data_len = 0;
    if (hy2_copy_input(env, args[3], &data, &data_len) != 0) {
        free(host);
        napi_throw_type_error(env, NULL, "hy2UdpSend data must be an ArrayBuffer");
        return NULL;
    }
    hy2_job_t *job = hy2_new_job(HY2_JOB_UDP_SEND, handle, -1);
    if (job == NULL) {
        free(host);
        free(data);
        napi_throw_error(env, NULL, "out of memory");
        return NULL;
    }
    job->host = host;
    job->port = (uint16_t)port;
    job->in_data = data;
    job->in_len = data_len;
    return hy2_run_job(env, job, "hy2UdpSend");
}

/* hy2UdpRecv(handle, capacity, timeoutMs) -> promise<{session, data}> */
static napi_value js_hy2_udp_recv(napi_env env, napi_callback_info info)
{
    size_t argc = 3;
    napi_value args[3];
    int32_t handle = -1;
    int32_t capacity = 2048;
    int32_t timeout_ms = 30000;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc < 1) {
        napi_throw_type_error(env, NULL, "hy2UdpRecv needs a handle");
        return NULL;
    }
    napi_get_value_int32(env, args[0], &handle);
    if (argc >= 2)
        napi_get_value_int32(env, args[1], &capacity);
    if (argc >= 3)
        napi_get_value_int32(env, args[2], &timeout_ms);
    if (capacity <= 0)
        capacity = 2048;

    hy2_job_t *job = hy2_new_job(HY2_JOB_UDP_RECV, handle, -1);
    if (job == NULL) {
        napi_throw_error(env, NULL, "out of memory");
        return NULL;
    }
    job->capacity = (size_t)capacity;
    job->timeout_ms = timeout_ms;
    return hy2_run_job(env, job, "hy2UdpRecv");
}

/* hy2UdpClose(handle, sessionId) -> void (sync: only drops a local slot) */
static napi_value js_hy2_udp_close(napi_env env, napi_callback_info info)
{
    size_t argc = 2;
    napi_value args[2];
    int32_t handle = -1;
    uint32_t session = 0;
    napi_value out = NULL;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc >= 2) {
        napi_get_value_int32(env, args[0], &handle);
        napi_get_value_uint32(env, args[1], &session);
        hy2_udp_close(handle, session);
    }
    napi_get_undefined(env, &out);
    return out;
}

/* -------------------------------------------------------------------- vmess */

/*
 * The VMess codec is pure computation (HMAC, AES-GCM, fnv1a) over a few hundred
 * bytes, so unlike the REALITY and Hysteria2 bindings these calls run
 * synchronously. Keeping them sync also matters for correctness: the caller
 * encodes a chunk and writes it to the socket in the same tick, so chunk order
 * can never be inverted by two workers racing on one session.
 */
#define VMESS_MAX_SESSIONS 256

static vmess_session_t *g_vmess[VMESS_MAX_SESSIONS];
static pthread_mutex_t g_vmess_lock = PTHREAD_MUTEX_INITIALIZER;

static int vmess_alloc(vmess_session_t *session)
{
    pthread_mutex_lock(&g_vmess_lock);
    for (int i = 0; i < VMESS_MAX_SESSIONS; ++i) {
        if (g_vmess[i] == NULL) {
            g_vmess[i] = session;
            pthread_mutex_unlock(&g_vmess_lock);
            return i;
        }
    }
    pthread_mutex_unlock(&g_vmess_lock);
    return -1;
}

static vmess_session_t *vmess_lookup(int32_t handle)
{
    if (handle < 0 || handle >= VMESS_MAX_SESSIONS)
        return NULL;
    pthread_mutex_lock(&g_vmess_lock);
    vmess_session_t *session = g_vmess[handle];
    pthread_mutex_unlock(&g_vmess_lock);
    return session;
}

static napi_value vmess_buffer(napi_env env, const uint8_t *data, size_t length)
{
    napi_value out = NULL;
    void *raw = NULL;
    if (napi_create_arraybuffer(env, length, &raw, &out) != napi_ok)
        return NULL;
    if (length > 0 && data != NULL)
        memcpy(raw, data, length);
    return out;
}

/* vmessCreate(uuid) -> handle */
static napi_value js_vmess_create(napi_env env, napi_callback_info info)
{
    size_t argc = 1;
    napi_value args[1];
    napi_value out = NULL;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc < 1) {
        napi_throw_type_error(env, NULL, "vmessCreate needs a uuid");
        return NULL;
    }
    char *uuid = get_string(env, args[0]);
    if (uuid == NULL) {
        napi_throw_type_error(env, NULL, "vmessCreate uuid must be a string");
        return NULL;
    }
    vmess_session_t *session = (vmess_session_t *)calloc(1, sizeof(vmess_session_t));
    if (session == NULL) {
        free(uuid);
        napi_throw_error(env, NULL, "out of memory");
        return NULL;
    }
    if (vmess_session_init(session, uuid) != 0) {
        free(session);
        free(uuid);
        napi_throw_error(env, NULL, "vmess: uuid could not be parsed");
        return NULL;
    }
    free(uuid);
    int handle = vmess_alloc(session);
    if (handle < 0) {
        free(session);
        napi_throw_error(env, NULL, "vmess: too many sessions");
        return NULL;
    }
    napi_create_int32(env, handle, &out);
    return out;
}

/* vmessHeader(handle, host, port) -> ArrayBuffer */
static napi_value js_vmess_header(napi_env env, napi_callback_info info)
{
    size_t argc = 3;
    napi_value args[3];
    int32_t handle = -1;
    int32_t port = 0;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc < 3) {
        napi_throw_type_error(env, NULL, "vmessHeader needs handle, host, port");
        return NULL;
    }
    napi_get_value_int32(env, args[0], &handle);
    napi_get_value_int32(env, args[2], &port);
    vmess_session_t *session = vmess_lookup(handle);
    if (session == NULL) {
        napi_throw_error(env, NULL, "vmess: unknown handle");
        return NULL;
    }
    char *host = get_string(env, args[1]);
    if (host == NULL) {
        napi_throw_type_error(env, NULL, "vmessHeader host must be a string");
        return NULL;
    }
    uint8_t buffer[VMESS_MAX_HEADER];
    int length = vmess_build_request_header(session, host, (uint16_t)port, buffer, sizeof(buffer));
    free(host);
    if (length < 0) {
        napi_throw_error(env, NULL, "vmess: request header could not be built");
        return NULL;
    }
    return vmess_buffer(env, buffer, (size_t)length);
}

/* vmessEncode(handle, data) -> ArrayBuffer (one chunk, or the terminator when
 * data is empty) */
static napi_value js_vmess_encode(napi_env env, napi_callback_info info)
{
    size_t argc = 2;
    napi_value args[2];
    int32_t handle = -1;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc < 2) {
        napi_throw_type_error(env, NULL, "vmessEncode needs handle and data");
        return NULL;
    }
    napi_get_value_int32(env, args[0], &handle);
    vmess_session_t *session = vmess_lookup(handle);
    if (session == NULL) {
        napi_throw_error(env, NULL, "vmess: unknown handle");
        return NULL;
    }
    uint8_t *data = NULL;
    size_t length = 0;
    if (hy2_copy_input(env, args[1], &data, &length) != 0) {
        napi_throw_type_error(env, NULL, "vmessEncode data must be an ArrayBuffer");
        return NULL;
    }
    uint8_t buffer[VMESS_MAX_CHUNK + 2 + 16];
    int written = length == 0
                      ? vmess_encode_terminator(session, buffer, sizeof(buffer))
                      : vmess_encode_chunk(session, data, length, buffer, sizeof(buffer));
    free(data);
    if (written < 0) {
        napi_throw_error(env, NULL, "vmess: chunk could not be encoded");
        return NULL;
    }
    return vmess_buffer(env, buffer, (size_t)written);
}

/* vmessParseResponse(handle, data) -> { status, consumed }
 * status: 1 = header complete, 0 = need more bytes, -1 = protocol error */
static napi_value js_vmess_parse_response(napi_env env, napi_callback_info info)
{
    size_t argc = 2;
    napi_value args[2];
    int32_t handle = -1;
    napi_value out = NULL;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc < 2) {
        napi_throw_type_error(env, NULL, "vmessParseResponse needs handle and data");
        return NULL;
    }
    napi_get_value_int32(env, args[0], &handle);
    vmess_session_t *session = vmess_lookup(handle);
    if (session == NULL) {
        napi_throw_type_error(env, NULL, "vmess: unknown handle");
        return NULL;
    }
    uint8_t *data = NULL;
    size_t length = 0;
    if (hy2_copy_input(env, args[1], &data, &length) != 0) {
        napi_throw_type_error(env, NULL, "vmessParseResponse data must be an ArrayBuffer");
        return NULL;
    }
    size_t consumed = 0;
    int status = vmess_parse_response_header(session, data, length, &consumed);
    free(data);

    napi_create_object(env, &out);
    napi_value status_value = NULL;
    napi_value consumed_value = NULL;
    napi_create_int32(env, status, &status_value);
    napi_create_int32(env, (int32_t)consumed, &consumed_value);
    napi_set_named_property(env, out, "status", status_value);
    napi_set_named_property(env, out, "consumed", consumed_value);
    return out;
}

/* vmessDecode(handle, data) -> { status, consumed, payload }
 * status: 1 = one chunk decoded, 0 = need more bytes, -1 = decrypt error.
 * A decoded chunk with an empty payload means end of stream. */
static napi_value js_vmess_decode(napi_env env, napi_callback_info info)
{
    size_t argc = 2;
    napi_value args[2];
    int32_t handle = -1;
    napi_value out = NULL;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc < 2) {
        napi_throw_type_error(env, NULL, "vmessDecode needs handle and data");
        return NULL;
    }
    napi_get_value_int32(env, args[0], &handle);
    vmess_session_t *session = vmess_lookup(handle);
    if (session == NULL) {
        napi_throw_type_error(env, NULL, "vmess: unknown handle");
        return NULL;
    }
    uint8_t *data = NULL;
    size_t length = 0;
    if (hy2_copy_input(env, args[1], &data, &length) != 0) {
        napi_throw_type_error(env, NULL, "vmessDecode data must be an ArrayBuffer");
        return NULL;
    }
    uint8_t buffer[VMESS_MAX_CHUNK];
    size_t payload_len = 0;
    size_t consumed = 0;
    int status = vmess_decode_chunk(session, data, length, buffer, sizeof(buffer), &payload_len, &consumed);
    free(data);

    napi_create_object(env, &out);
    napi_value status_value = NULL;
    napi_value consumed_value = NULL;
    napi_create_int32(env, status, &status_value);
    napi_create_int32(env, (int32_t)consumed, &consumed_value);
    napi_set_named_property(env, out, "status", status_value);
    napi_set_named_property(env, out, "consumed", consumed_value);
    if (status == 1) {
        napi_value payload = vmess_buffer(env, buffer, payload_len);
        napi_set_named_property(env, out, "payload", payload);
    }
    return out;
}

/* vmessFree(handle) -> void */
static napi_value js_vmess_free(napi_env env, napi_callback_info info)
{
    size_t argc = 1;
    napi_value args[1];
    int32_t handle = -1;
    napi_value out = NULL;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc >= 1) {
        napi_get_value_int32(env, args[0], &handle);
        if (handle >= 0 && handle < VMESS_MAX_SESSIONS) {
            pthread_mutex_lock(&g_vmess_lock);
            vmess_session_t *session = g_vmess[handle];
            g_vmess[handle] = NULL;
            pthread_mutex_unlock(&g_vmess_lock);
            free(session);
        }
    }
    napi_get_undefined(env, &out);
    return out;
}

/* ---------------------------------------------------------------------- DoH */

/*
 * DNS-over-HTTPS over an existing tunnel stream.
 *
 * The TLS record layer lives in doh_client.c and never touches a socket: ArkTS
 * pumps bytes between the Stream and the engine, so every call here is a short
 * pure-computation step and runs synchronously on the JS thread. Keeping them
 * synchronous also preserves ordering, which matters because a record and the
 * response that follows it are two halves of one exchange.
 */
#define DOH_SCRATCH (32 * 1024)

/* dohCreate(host) -> handle */
static napi_value js_doh_create(napi_env env, napi_callback_info info)
{
    size_t argc = 1;
    napi_value args[1];
    napi_value out = NULL;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc < 1) {
        napi_throw_type_error(env, NULL, "dohCreate needs a host");
        return NULL;
    }
    char *host = get_string(env, args[0]);
    if (host == NULL) {
        napi_throw_type_error(env, NULL, "dohCreate host must be a string");
        return NULL;
    }
    int32_t handle = doh_create(host);
    free(host);
    if (handle < 0) {
        napi_throw_error(env, NULL, "doh: could not create a client");
        return NULL;
    }
    napi_create_int32(env, handle, &out);
    return out;
}

/* dohPush(handle, input: ArrayBuffer | null) -> ArrayBuffer (bytes to send) */
static napi_value js_doh_push(napi_env env, napi_callback_info info)
{
    size_t argc = 2;
    napi_value args[2];
    int32_t handle = -1;
    napi_value out = NULL;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc < 1) {
        napi_throw_type_error(env, NULL, "dohPush needs a handle");
        return NULL;
    }
    napi_get_value_int32(env, args[0], &handle);

    uint8_t *input = NULL;
    size_t input_len = 0;
    if (argc >= 2) {
        napi_valuetype type = napi_undefined;
        napi_typeof(env, args[1], &type);
        if (type != napi_null && type != napi_undefined) {
            if (hy2_copy_input(env, args[1], &input, &input_len) != 0) {
                napi_throw_type_error(env, NULL, "dohPush input must be an ArrayBuffer or null");
                return NULL;
            }
        }
    }

    uint8_t *scratch = (uint8_t *)malloc(DOH_SCRATCH);
    if (scratch == NULL) {
        free(input);
        napi_throw_error(env, NULL, "out of memory");
        return NULL;
    }
    int32_t written = doh_push(handle, input, input_len, scratch, DOH_SCRATCH);
    free(input);
    if (written < 0) {
        free(scratch);
        /* Not thrown: the caller reads dohError() and falls back, and an exception
         * here would have to be caught at every pump step. */
        return vmess_buffer(env, NULL, 0);
    }
    out = vmess_buffer(env, scratch, (size_t)written);
    free(scratch);
    return out;
}

/* dohRequest(handle, body) -> ArrayBuffer (bytes to send, empty when not ready) */
static napi_value js_doh_request(napi_env env, napi_callback_info info)
{
    size_t argc = 2;
    napi_value args[2];
    int32_t handle = -1;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc < 2) {
        napi_throw_type_error(env, NULL, "dohRequest needs a handle and a body");
        return NULL;
    }
    napi_get_value_int32(env, args[0], &handle);
    uint8_t *body = NULL;
    size_t body_len = 0;
    if (hy2_copy_input(env, args[1], &body, &body_len) != 0) {
        napi_throw_type_error(env, NULL, "dohRequest body must be an ArrayBuffer");
        return NULL;
    }
    uint8_t *scratch = (uint8_t *)malloc(DOH_SCRATCH);
    if (scratch == NULL) {
        free(body);
        napi_throw_error(env, NULL, "out of memory");
        return NULL;
    }
    int32_t written = doh_request(handle, body, body_len, scratch, DOH_SCRATCH);
    free(body);
    if (written < 0) {
        free(scratch);
        return vmess_buffer(env, NULL, 0);
    }
    napi_value out = vmess_buffer(env, scratch, (size_t)written);
    free(scratch);
    return out;
}

/* dohBody(handle) -> ArrayBuffer (decrypted response bytes so far) */
static napi_value js_doh_body(napi_env env, napi_callback_info info)
{
    size_t argc = 1;
    napi_value args[1];
    int32_t handle = -1;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc < 1) {
        napi_throw_type_error(env, NULL, "dohBody needs a handle");
        return NULL;
    }
    napi_get_value_int32(env, args[0], &handle);
    int32_t available = doh_body_available(handle);
    if (available <= 0)
        return vmess_buffer(env, NULL, 0);
    if (available > DOH_SCRATCH)
        available = DOH_SCRATCH;
    uint8_t *scratch = (uint8_t *)malloc((size_t)available);
    if (scratch == NULL) {
        napi_throw_error(env, NULL, "out of memory");
        return NULL;
    }
    int32_t taken = doh_body_take(handle, scratch, (size_t)available);
    if (taken < 0)
        taken = 0;
    napi_value out = vmess_buffer(env, scratch, (size_t)taken);
    free(scratch);
    return out;
}

/* dohReady(handle) -> boolean (TLS handshake finished, no query spent) */
static napi_value js_doh_ready(napi_env env, napi_callback_info info)
{
    size_t argc = 1;
    napi_value args[1];
    int32_t handle = -1;
    napi_value out = NULL;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc >= 1)
        napi_get_value_int32(env, args[0], &handle);
    napi_get_boolean(env, doh_ready(handle) == 1, &out);
    return out;
}

/* dohDone(handle) -> boolean */
static napi_value js_doh_done(napi_env env, napi_callback_info info)
{
    size_t argc = 1;
    napi_value args[1];
    int32_t handle = -1;
    napi_value out = NULL;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc >= 1)
        napi_get_value_int32(env, args[0], &handle);
    napi_get_boolean(env, doh_done(handle) == 1, &out);
    return out;
}

/* dohError(handle) -> string ("" while the connection is healthy) */
static napi_value js_doh_error(napi_env env, napi_callback_info info)
{
    size_t argc = 1;
    napi_value args[1];
    int32_t handle = -1;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc < 1) {
        napi_throw_type_error(env, NULL, "dohError needs a handle");
        return NULL;
    }
    napi_get_value_int32(env, args[0], &handle);
    return make_string(env, doh_error(handle));
}

/* dohClose(handle) -> void */
static napi_value js_doh_close(napi_env env, napi_callback_info info)
{
    size_t argc = 1;
    napi_value args[1];
    int32_t handle = -1;
    napi_value out = NULL;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc >= 1) {
        napi_get_value_int32(env, args[0], &handle);
        doh_close(handle);
    }
    napi_get_undefined(env, &out);
    return out;
}

/* ------------------------------------------------------------------- module */

static napi_value init(napi_env env, napi_value exports)
{
    OH_LOG_Print(LOG_APP, LOG_INFO, LOG_DOMAIN, LOG_TAG,
                 "init() entered");
    napi_property_descriptor props[] = {
        {"create", NULL, js_create, NULL, NULL, NULL, napi_default, NULL},
        {"openSocket", NULL, js_open_socket, NULL, NULL, NULL, napi_default, NULL},
        {"handshake", NULL, js_handshake, NULL, NULL, NULL, napi_default, NULL},
        {"beginVision", NULL, js_begin_vision, NULL, NULL, NULL, napi_default, NULL},
        {"read", NULL, js_read, NULL, NULL, NULL, napi_default, NULL},
        {"write", NULL, js_write, NULL, NULL, NULL, napi_default, NULL},
        {"close", NULL, js_close, NULL, NULL, NULL, napi_default, NULL},
        {"socketFd", NULL, js_socket_fd, NULL, NULL, NULL, napi_default, NULL},
        {"eof", NULL, js_eof, NULL, NULL, NULL, napi_default, NULL},

        /* Hysteria2: QUIC/TLS transport + HTTP/3 auth + TCP proxy framing */
        {"hy2Create", NULL, js_hy2_create, NULL, NULL, NULL, napi_default, NULL},
        {"hy2SocketFd", NULL, js_hy2_socket_fd, NULL, NULL, NULL, napi_default, NULL},
        {"hy2Connect", NULL, js_hy2_connect, NULL, NULL, NULL, napi_default, NULL},
        {"hy2OpenStream", NULL, js_hy2_open_stream, NULL, NULL, NULL, napi_default, NULL},
        {"hy2Write", NULL, js_hy2_write, NULL, NULL, NULL, napi_default, NULL},
        {"hy2Read", NULL, js_hy2_read, NULL, NULL, NULL, napi_default, NULL},
        {"hy2CloseStream", NULL, js_hy2_close_stream, NULL, NULL, NULL, napi_default, NULL},
        {"hy2StreamEof", NULL, js_hy2_stream_eof, NULL, NULL, NULL, napi_default, NULL},
        {"hy2Close", NULL, js_hy2_close, NULL, NULL, NULL, napi_default, NULL},
        {"hy2State", NULL, js_hy2_state, NULL, NULL, NULL, napi_default, NULL},
        {"hy2GetLastError", NULL, js_hy2_get_last_error, NULL, NULL, NULL, napi_default, NULL},
        /* Hysteria2 UDP relay: UDPMessage over QUIC DATAGRAM */
        {"hy2UdpSend", NULL, js_hy2_udp_send, NULL, NULL, NULL, napi_default, NULL},
        {"hy2UdpRecv", NULL, js_hy2_udp_recv, NULL, NULL, NULL, napi_default, NULL},
        {"hy2UdpClose", NULL, js_hy2_udp_close, NULL, NULL, NULL, napi_default, NULL},

        /* VMess AEAD: header + chunk codec, driven from ArkTS */
        {"vmessCreate", NULL, js_vmess_create, NULL, NULL, NULL, napi_default, NULL},
        {"vmessHeader", NULL, js_vmess_header, NULL, NULL, NULL, napi_default, NULL},
        {"vmessEncode", NULL, js_vmess_encode, NULL, NULL, NULL, napi_default, NULL},
        {"vmessParseResponse", NULL, js_vmess_parse_response, NULL, NULL, NULL, napi_default, NULL},
        {"vmessDecode", NULL, js_vmess_decode, NULL, NULL, NULL, napi_default, NULL},
        {"vmessFree", NULL, js_vmess_free, NULL, NULL, NULL, napi_default, NULL},

        /* DNS-over-HTTPS over an existing tunnel stream: TLS 1.3 in C, driven by
         * the JS thread pumping bytes between a Stream and the record layer. */
        {"dohCreate", NULL, js_doh_create, NULL, NULL, NULL, napi_default, NULL},
        {"dohPush", NULL, js_doh_push, NULL, NULL, NULL, napi_default, NULL},
        {"dohRequest", NULL, js_doh_request, NULL, NULL, NULL, napi_default, NULL},
        {"dohBody", NULL, js_doh_body, NULL, NULL, NULL, napi_default, NULL},
        {"dohReady", NULL, js_doh_ready, NULL, NULL, NULL, napi_default, NULL},
        {"dohDone", NULL, js_doh_done, NULL, NULL, NULL, napi_default, NULL},
        {"dohError", NULL, js_doh_error, NULL, NULL, NULL, napi_default, NULL},
        {"dohClose", NULL, js_doh_close, NULL, NULL, NULL, napi_default, NULL},
    };
    OH_LOG_Print(LOG_APP, LOG_INFO, LOG_DOMAIN, LOG_TAG,
                 "init() about to napi_define_properties count=%zu",
                 sizeof(props) / sizeof(props[0]));
    napi_define_properties(env, exports, sizeof(props) / sizeof(props[0]), props);
    OH_LOG_Print(LOG_APP, LOG_INFO, LOG_DOMAIN, LOG_TAG,
                 "init() napi_define_properties ok, fqreality module loaded");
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
    OH_LOG_Print(LOG_APP, LOG_INFO, LOG_DOMAIN, LOG_TAG,
                 "register_reality_module() constructor entered");
    /* Every REALITY handshake runs as a napi async work item, so the whole tunnel
     * can only dial as many connections in parallel as libuv's pool has threads -
     * four by default. A browser opening a page asks for dozens of flows at once,
     * and with four workers the backlog grew to hundreds while each handshake
     * held a thread for over a second. libuv reads this variable the first time
     * the pool is used, which happens after module registration, so setting it
     * here raises the ceiling before any dial is queued. */
    setenv("UV_THREADPOOL_SIZE", "32", 1);
    napi_module_register(&reality_module);
    OH_LOG_Print(LOG_APP, LOG_INFO, LOG_DOMAIN, LOG_TAG,
                 "register_reality_module() constructor done");
}


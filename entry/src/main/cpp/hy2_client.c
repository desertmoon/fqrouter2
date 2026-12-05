/*
 * hy2_client.c - Hysteria2 client: QUIC/TLS transport + HTTP/3 auth + proxy frames.
 *
 * Layer stack (bottom to top):
 *   1. quicly (QUIC v1) + picotls/minicrypto (TLS 1.3) - the transport.
 *   2. hy2_h3.c - HTTP/3 framing, QPACK field-section encode/decode and the
 *      RFC 7541 Huffman codec. No quicly dependency, unit-testable on a host.
 *   3. this file - wires the two together: opens the HTTP/3 control and QPACK
 *      streams, performs the /auth handshake, then multiplexes proxy streams.
 *
 * Connection flow:
 *   hy2_create()  - allocate a client slot, open and bind the UDP socket.
 *   hy2_socket_fd() - the ArkTS side protect()s the fd before connecting.
 *   hy2_connect() - spawn the poll thread, drive the QUIC handshake, then open
 *                   the three unidirectional HTTP/3 streams (control 0x00 with
 *                   SETTINGS, QPACK encoder 0x02, QPACK decoder 0x03), send the
 *                   /auth request and wait for ":status: 233". It returns 0 only
 *                   once the server has accepted the password, so callers never
 *                   observe a half-open proxy.
 *   hy2_open_stream(handle, host, port) - open a bidirectional stream, send the
 *                   TCPRequest frame and block until the TCPResponse says OK.
 *                   After that the stream is a raw byte pipe for hy2_write /
 *                   hy2_read.
 *
 * Threading:
 *   quicly is not thread-safe. One poll thread owns the connection and holds
 *   poll_lock for every burst of quicly calls. Application threads (napi
 *   workers) take poll_lock before touching quicly, and take the bookkeeping
 *   mutex "lock" only while already holding poll_lock, so the order is always
 *   poll_lock -> lock. A self-pipe (kick_pipe) wakes select() so an application
 *   thread never has to wait a full poll interval for its data to go out.
 *   The condition variables read_cond / send_cond / auth_cond are signalled by
 *   the poll thread under "lock"; waiters use short timed waits so a missed
 *   wakeup can only cost latency, never a hang.
 *
 * Error reporting:
 *   Thread-local error buffer via pthread_key_t. Each failing hy2_* entry point
 *   snprintf()s a message; hy2_get_last_error() returns the calling thread's
 *   slot, and napi_reality.c forwards it to ArkTS.
 *
 * KNOWN LIMITATIONS (deliberate):
 *   - The server certificate is not verified: this build has no CA store and
 *     minicrypto does no certificate parsing. Acceptable for the self-signed
 *     deployments Hysteria2 typically uses, but not for general browsing.
 *   - QPACK is used with a zero-capacity dynamic table (static table plus
 *     literals only), which is what the SETTINGS we send advertise. A peer that
 *     insists on dynamic-table insertions in its responses is rejected with an
 *     explicit error instead of being decoded incorrectly.
 *   - No 0-RTT early data and no session resumption.
 *   - UDP proxying (the Hysteria2 UDPMessage datagram format) is not
 *     implemented; the datagram callback only logs. TCP proxying is complete.
 *   - One UDP socket and one poll thread per client; no epoll batching.
 */

#include "hy2_client.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <hilog/log.h>

#include <quicly.h>
#include <quicly/constants.h>
#include <quicly/defaults.h>
#include <quicly/streambuf.h>
#include <picotls.h>
#include <picotls/minicrypto.h>

#include "hy2_h3.h"

/* ------------------------------ error handling ------------------------------ */

#define HY2_ERRBUF_SIZE 256
static pthread_key_t TlsErrorBufKey;
static pthread_once_t TlsErrorBufOnce = PTHREAD_ONCE_INIT;

static void hy2_error_buf_destroy(void *p) { free(p); }
static void hy2_error_buf_init(void)
{
    pthread_key_create(&TlsErrorBufKey, hy2_error_buf_destroy);
}
static char *hy2_error_buf_slot(void)
{
    pthread_once(&TlsErrorBufOnce, hy2_error_buf_init);
    char *buf = (char *)pthread_getspecific(TlsErrorBufKey);
    if (buf == NULL) {
        buf = (char *)calloc(1, HY2_ERRBUF_SIZE);
        if (buf != NULL)
            pthread_setspecific(TlsErrorBufKey, buf);
    }
    return buf;
}
/* OHOS native hilog logger - app domain matches ArkTS 0xF000. */
#define HY2_DOMAIN 0xF000
#define HY2_TAG "hy2"
static void hy2_dbg(const char *fmt, ...)
{
    char buf[512];
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n < 0) n = 0;
    if (n >= sizeof(buf)) n = sizeof(buf) - 1;
    buf[n] = '\0';
    OH_LOG_Print(LOG_APP, LOG_INFO, HY2_DOMAIN, HY2_TAG, "%{public}s", buf);
}

/* Per-packet tracing. OH_LOG_Print() is a synchronous write into the hilog
 * socket, and the QUIC poll loop used to call it for every datagram (twice, plus
 * a 48-byte hex dump) and for every quicly_send(). With four clients on one node
 * that is thousands of writes per second, which stalls the poll thread long
 * enough for the app to be flagged unresponsive and frozen by the resource
 * scheduler (observed as DOZE_BY_START_WINDOW_TIMEOUT and the VPN process
 * disappearing). Keep the per-packet chatter behind HY2_TRACE=1; everything that
 * matters for diagnosis (handshake, auth, close reason, errors) still uses
 * hy2_dbg() and stays unconditional. */
static int hy2_trace_enabled(void)
{
    static int cached = -1;
    if (cached < 0) {
        const char *v = getenv("HY2_TRACE");
        cached = (v != NULL && v[0] == '1') ? 1 : 0;
    }
    return cached;
}

static void hy2_trace(const char *fmt, ...)
{
    if (!hy2_trace_enabled())
        return;
    char buf[512];
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n < 0) n = 0;
    if (n >= sizeof(buf)) n = sizeof(buf) - 1;
    buf[n] = '\0';
    OH_LOG_Print(LOG_APP, LOG_INFO, HY2_DOMAIN, HY2_TAG, "%{public}s", buf);
}

static void hy2_set_error(const char *fmt, ...)
{
    char *buf = hy2_error_buf_slot();
    if (buf == NULL)
        return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, HY2_ERRBUF_SIZE, fmt, ap);
    va_end(ap);
}
static void hy2_set_error_errno(const char *prefix)
{
    hy2_set_error("%s: %s", prefix, strerror(errno));
}

const char *hy2_get_last_error(void)
{
    char *b = hy2_error_buf_slot();
    return b != NULL ? b : "";
}

/* ---------------------------- monotonic clock ---------------------------- */

static int64_t hy2_monotonic_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* ------------------------------- stream slot ------------------------------- */

/* One QUIC connection now serves every proxied TCP flow on this node, so the
 * per-connection stream budget has to cover what a browser opens at once.
 * Hysteria2 servers advertise a large bidi limit; 256 slots cost ~40 KB. */
#define HY2_MAX_STREAMS_PER_CLIENT 256

/* Hysteria2 proxy framing (see core/frame in the Go implementation). */
#define HY2_FRAME_TCP_REQUEST 0x401u
#define HY2_TCP_STATUS_OK 0x00u

/* UDP replies buffered per connection before the ArkTS side drains them. A
 * browser opens a handful of QUIC sessions at once; 64 slots of ~1.2 KB cover
 * a full round of replies without letting an idle tunnel grow without bound. */
#define HY2_MAX_UDP_REPLIES 64

/* Concurrent proxied UDP flows per connection. A browser holds a few QUIC
 * sessions plus DNS; 64 leaves room for a media player without pinning memory. */
#define HY2_MAX_UDP_SESSIONS 64

struct hy2_udp_reply {
    int used;
    uint32_t session_id;
    size_t len;
    uint8_t *data;
};

/* One proxied UDP flow. Hysteria2 has no per-flow handshake: the client picks a
 * Session ID, sends it with every datagram, and the proxy uses it to keep the
 * NAT binding alive. The address travels inside each frame, so it is cached
 * here instead of being re-formatted on every packet. */
struct hy2_udp_session {
    int used;
    uint32_t id;
    uint16_t next_packet_id;
    char addr[300];                   /* "host:port" exactly as put on the wire */
};

struct hy2_stream_slot {
    int used;
    quicly_stream_t *qstream;
    pthread_mutex_t send_mutex;      /* serialize write() calls for this stream */
    pthread_cond_t read_cond;        /* signalled when new bytes land in recvbuf */
    pthread_cond_t send_cond;        /* signalled when the peer frees send window */
    int eof;                          /* set when peer FINs */
    int fatal;                        /* non-zero when stream is killed */
    int idx;                          /* so callbacks know which slot this is */
    int egress_closed;                /* FIN already queued for the send side */
    int resp_done;                    /* TCPResponse consumed; raw forwarding now */
};

/* ------------------------------- client slot ------------------------------- */

struct hy2_client {
    int used;
    pthread_mutex_t lock;
    pthread_mutex_t poll_lock;        /* held by poll thread while it drives quicly */
    pthread_cond_t ready_cond;       /* hy2_connect waits here */
    pthread_cond_t kick_cond;         /* napi threads use this to wake poll */

    char host[256];
    uint16_t port;
    char sni[256];

    int udp_fd;
    struct sockaddr_in6 local_addr;
    struct sockaddr_in6 remote_addr;
    int have_remote;

    quicly_context_t ctx;
    /* The clock object must outlive the poll thread: quicly keeps the pointer
     * from ctx.now and dereferences it inside quicly_free(), which runs after
     * the thread is joined. A compound literal on the poll thread's stack (the
     * previous form) left a dangling pointer there and the process died with
     * SIGSEGV immediately after the tunnel was torn down. */
    quicly_now_t now;
    ptls_context_t ptls;
    quicly_conn_t *qconn;

    pthread_t poll_thread;
    int poll_thread_started;
    int poll_thread_done;

    hy2_state_t state;

    int client_ready;                /* set by poll loop when quicly_connection_is_ready */
    int want_close;

    /* Timestamp of the last time quicly put anything on the wire, and the
     * keepalive cadence derived from the peer's max_idle_timeout. A proxy
     * tunnel is idle most of the time, yet the peer closes it after
     * min(our, their) max_idle_timeout of silence (RFC 9000), so the poll loop
     * emits a PING well before that deadline. */
    int64_t last_activity_ms;
    int64_t keepalive_ms;

    /* Number of DATAGRAM frames quicly has actually put on the wire. quicly
     * clears its datagram queue at the end of every quicly_send(), dropping
     * anything it could not fit without telling the application, so the only
     * way to tell "the proxy never answered" from "we never sent it" is to
     * watch this counter. */
    uint64_t datagram_sent_seen;

    struct hy2_stream_slot streams[HY2_MAX_STREAMS_PER_CLIENT];

    /* ---- HTTP/3 state ---- */
    int h3_ready;                    /* control + QPACK streams are up */
    quicly_stream_t *h3_control;
    quicly_stream_t *h3_qpack_enc;
    quicly_stream_t *h3_qpack_dec;
    quicly_stream_t *auth_stream;
    char password[256];
    int auth_sent;
    int auth_done;                   /* response headers parsed (or failed) */
    int auth_status;                 /* :status value, -1 when unknown */
    int auth_failed;                 /* non-zero when the auth exchange failed */
    char auth_error[HY2_ERRBUF_SIZE]; /* reason, propagated to hy2_set_error */
    pthread_cond_t auth_cond;         /* signalled when auth_done flips */

    /* Self-pipe used to interrupt select() so a freshly queued write is flushed
     * immediately instead of waiting for the next timeout tick. */
    int kick_pipe[2];

    /* ---- UDP relay (Hysteria2 UDPMessage over QUIC DATAGRAM) ----
     * The tunnel has no per-session socket: every proxied UDP flow is addressed
     * by the Session ID we assign, and replies arrive on the same QUIC
     * connection as datagram frames. They are parked here until ArkTS polls
     * them, because the datagram callback runs on the poll thread. */
    uint32_t next_session_id;
    struct hy2_udp_reply udp_replies[HY2_MAX_UDP_REPLIES];
    int udp_unsupported;              /* set when the proxy said Hysteria-UDP: false */
    pthread_cond_t udp_cond;          /* signalled when a reply lands in the ring */
    struct hy2_udp_session udp_sessions[HY2_MAX_UDP_SESSIONS];
};

/* Locking discipline
 * ------------------
 * quicly is not thread-safe, so every call that touches `qconn` (or any
 * quicly_stream_t) must hold `poll_lock`. The poll thread takes it for the
 * whole receive+send burst of one loop iteration; the API entry points take it
 * around their own quicly calls. `lock` only ever guards the plain bookkeeping
 * fields (state, slot flags, condvars) and is always acquired *inside*
 * poll_lock, never the other way round. */

static struct hy2_client g_clients[HY2_MAX_CLIENTS];
static pthread_mutex_t g_clients_lock = PTHREAD_MUTEX_INITIALIZER;

/* Serialises "hand a slot to a new client" against "tear an old client down".
 *
 * hy2_close() has to stop advertising a slot immediately (lookup_client() must
 * stop handing it out), but the slot is not reusable until client_destroy() has
 * joined the poll thread and freed the quicly connection. Without this lock the
 * window between those two points is wide open: a dial that starts while the
 * previous client is still being joined lands on the same slot, client_init()
 * memsets the struct - including the mutexes, the condvars and the kick pipe
 * that the dying poll thread is still using - and the process dies with
 * "Cpp Crash" a few milliseconds later. */
static pthread_mutex_t g_slot_lock = PTHREAD_MUTEX_INITIALIZER;

/* ---------------------------- client lifecycle ---------------------------- */

static void client_init(struct hy2_client *c, const char *host, uint16_t port, const char *sni)
{
    memset(c, 0, sizeof(*c));
    c->used = 1;
    pthread_mutex_init(&c->lock, NULL);
    pthread_mutex_init(&c->poll_lock, NULL);
    pthread_cond_init(&c->ready_cond, NULL);
    pthread_cond_init(&c->kick_cond, NULL);
    pthread_cond_init(&c->auth_cond, NULL);
    pthread_cond_init(&c->udp_cond, NULL);
    strncpy(c->host, host ? host : "", sizeof(c->host) - 1);
    strncpy(c->sni, sni ? sni : "", sizeof(c->sni) - 1);
    c->port = port;
    c->state = HY2_STATE_IDLE;
    c->udp_fd = -1;
    c->auth_status = -1;
    /* Keepalive is off until the handshake reveals the peer's idle timeout. */
    c->keepalive_ms = 0;
    c->last_activity_ms = hy2_monotonic_ms();
    c->kick_pipe[0] = -1;
    c->kick_pipe[1] = -1;
    /* Self-pipe used to wake the poll thread's select() when another thread has
     * queued data. Both ends stay non-blocking so a full pipe never stalls. */
    if (pipe(c->kick_pipe) == 0) {
        for (int i = 0; i < 2; ++i) {
            int flags = fcntl(c->kick_pipe[i], F_GETFL, 0);
            if (flags >= 0)
                fcntl(c->kick_pipe[i], F_SETFL, flags | O_NONBLOCK);
        }
    } else {
        c->kick_pipe[0] = -1;
        c->kick_pipe[1] = -1;
        hy2_dbg("pipe() for the kick pipe failed: %d", errno);
    }
}

static void client_destroy(struct hy2_client *c)
{
    hy2_dbg("client_destroy: enter (fd=%d state=%d)", c->udp_fd, (int)c->state);
    pthread_mutex_lock(&c->lock);
    c->want_close = 1;
    pthread_cond_broadcast(&c->kick_cond);
    pthread_mutex_unlock(&c->lock);

    if (c->poll_thread_started) {
        hy2_dbg("client_destroy: joining the poll thread");
        pthread_join(c->poll_thread, NULL);
        c->poll_thread_started = 0;
        hy2_dbg("client_destroy: poll thread joined");
    }

    /* Wake every waiter and make the client look closed *before* the connection
     * goes away, so a thread blocked in hy2_read()/hy2_open_stream() returns
     * instead of dereferencing freed quicly state. */
    pthread_mutex_lock(&c->lock);
    c->state = HY2_STATE_CLOSED;
    c->client_ready = 0;
    if (!c->auth_done) {
        c->auth_done = 1;
        c->auth_failed = 1;
        snprintf(c->auth_error, sizeof(c->auth_error), "client closed");
    }
    pthread_cond_broadcast(&c->auth_cond);
    pthread_cond_broadcast(&c->ready_cond);
    pthread_cond_broadcast(&c->udp_cond);
    for (int i = 0; i < HY2_MAX_UDP_REPLIES; ++i) {
        /* Datagram replies are heap buffers owned by the ring; the poll thread
         * is gone by now, so releasing them here cannot race with a writer. */
        free(c->udp_replies[i].data);
        c->udp_replies[i].data = NULL;
        c->udp_replies[i].used = 0;
        c->udp_replies[i].len = 0;
    }
    for (int i = 0; i < HY2_MAX_STREAMS_PER_CLIENT; ++i) {
        /* Clear the slot outright, not just its flags: a thread that already
         * passed lookup_client() and is about to peek at s->qstream must see a
         * NULL here, otherwise it dereferences quicly state that
         * quicly_free() below is about to release (use-after-free, SIGSEGV). */
        c->streams[i].used = 0;
        c->streams[i].qstream = NULL;
        c->streams[i].fatal = 1;
        c->streams[i].eof = 1;
        pthread_cond_broadcast(&c->streams[i].read_cond);
        pthread_cond_broadcast(&c->streams[i].send_cond);
    }
    pthread_mutex_unlock(&c->lock);

    /* quicly_free() is a quicly call, so it needs poll_lock even though the poll
     * thread is gone: another thread may still be inside hy2_write/hy2_read. */
    pthread_mutex_lock(&c->poll_lock);
    if (c->qconn != NULL) {
        hy2_dbg("client_destroy: quicly_free");
        quicly_free(c->qconn);
        c->qconn = NULL;
    }
    c->auth_stream = NULL;
    c->h3_control = NULL;
    c->h3_qpack_enc = NULL;
    c->h3_qpack_dec = NULL;
    pthread_mutex_unlock(&c->poll_lock);

    if (c->udp_fd >= 0) {
        close(c->udp_fd);
        c->udp_fd = -1;
    }
    for (int i = 0; i < 2; ++i) {
        if (c->kick_pipe[i] >= 0) {
            close(c->kick_pipe[i]);
            c->kick_pipe[i] = -1;
        }
    }
    hy2_dbg("client_destroy: done");
    /* The mutexes and condvars are deliberately NOT destroyed: a thread that was
     * blocked in hy2_read()/hy2_open_stream() may still be waking up on them, and
     * destroying a condvar someone is waiting on is undefined behaviour. They are
     * plain futex-backed objects on musl (no fd, no heap), and client_init()
     * re-initialises them when the slot is handed out again. */
}

static struct hy2_client *lookup_client(hy2_handle_t h)
{
    if (h < 0 || h >= HY2_MAX_CLIENTS)
        return NULL;
    pthread_mutex_lock(&g_clients_lock);
    struct hy2_client *c = g_clients[h].used ? &g_clients[h] : NULL;
    pthread_mutex_unlock(&g_clients_lock);
    return c;
}

/* ----------------------------- stream callbacks ----------------------------- */

/* Defined with the rest of the HTTP/3 layer further down. */
static void h3_fail(struct hy2_client *c, const char *fmt, ...);
static void h3_pump_auth(struct hy2_client *c);

/* quicly_streambuf_create() asserts stream->data == NULL and then stores the
 * streambuf pointer there, so a stream cannot carry its slot index in
 * stream->data. Look the slot up by identity instead. Returns -1 for streams the
 * peer opened (which have no slot). */
static int stream_slot_of(struct hy2_client *c, quicly_stream_t *stream)
{
    for (int i = 0; i < HY2_MAX_STREAMS_PER_CLIENT; ++i)
        if (c->streams[i].used && c->streams[i].qstream == stream)
            return i;
    return -1;
}

static void stream_on_destroy(quicly_stream_t *stream, quicly_error_t err)
{
    (void)err;
    struct hy2_client *c = (struct hy2_client *)*quicly_get_data(stream->conn);
    if (c == NULL) {
        quicly_streambuf_destroy(stream, err);
        return;
    }
    int idx = stream_slot_of(c, stream);
    if (idx >= 0 && idx < HY2_MAX_STREAMS_PER_CLIENT) {
        pthread_mutex_lock(&c->lock);
        if (c->streams[idx].used) {
            c->streams[idx].used = 0;
            c->streams[idx].qstream = NULL;
            c->streams[idx].fatal = 1;
            c->streams[idx].eof = 1;
            pthread_cond_broadcast(&c->streams[idx].read_cond);
            pthread_cond_broadcast(&c->streams[idx].send_cond);
        }
        pthread_mutex_unlock(&c->lock);
    }
    /* The /auth response usually arrives together with the peer's FIN, and
     * quicly destroys the stream right after delivering both. Parse whatever is
     * still buffered before the pointer is dropped, otherwise a perfectly good
     * "233 HyOK" is thrown away and the dial fails with "closed before a
     * response arrived". */
    if (c->auth_stream == stream) {
        if (!c->auth_done)
            h3_pump_auth(c);
        c->auth_stream = NULL;
        if (!c->auth_done)
            h3_fail(c, "the /auth stream was closed before a response arrived");
    }
    if (c->h3_control == stream) c->h3_control = NULL;
    if (c->h3_qpack_enc == stream) c->h3_qpack_enc = NULL;
    if (c->h3_qpack_dec == stream) c->h3_qpack_dec = NULL;
    quicly_streambuf_destroy(stream, err);
}

static void stream_on_send_shift(quicly_stream_t *stream, size_t delta)
{
    quicly_streambuf_egress_shift(stream, delta);
    struct hy2_client *c = (struct hy2_client *)*quicly_get_data(stream->conn);
    if (c == NULL) return;
    int idx = stream_slot_of(c, stream);
    if (idx >= 0 && idx < HY2_MAX_STREAMS_PER_CLIENT) {
        pthread_mutex_lock(&c->lock);
        pthread_cond_broadcast(&c->streams[idx].send_cond);
        pthread_mutex_unlock(&c->lock);
    }
}

static void stream_on_receive(quicly_stream_t *stream, size_t off, const void *src, size_t len)
{
    int rc = quicly_streambuf_ingress_receive(stream, off, src, len);
    if (rc != 0)
        return;
    struct hy2_client *c = (struct hy2_client *)*quicly_get_data(stream->conn);
    if (c == NULL) return;
    int idx = stream_slot_of(c, stream);
    if (idx >= 0 && idx < HY2_MAX_STREAMS_PER_CLIENT) {
        /* A clean FIN from the peer is a normal end of stream, not an error:
         * record it so hy2_read() can return 0 instead of waiting for more. */
        int fin = quicly_recvstate_transfer_complete(&stream->recvstate);
        hy2_dbg("stream %d recv %zu bytes off=%zu fin=%d", idx, len, off, fin);
        pthread_mutex_lock(&c->lock);
        if (fin)
            c->streams[idx].eof = 1;
        pthread_cond_broadcast(&c->streams[idx].read_cond);
        pthread_mutex_unlock(&c->lock);
    } else if (stream != c->auth_stream) {
        /* A stream the peer opened (its own HTTP/3 control or QPACK streams) or
         * one of our control streams. Nothing reads them, but the bytes must be
         * consumed or the ingress buffer grows for the whole life of the
         * connection and the peer never gets flow-control credit back.
         * c->auth_stream is excluded: h3_pump_auth() parses its ingress buffer. */
        ptls_iovec_t v = quicly_streambuf_ingress_get(stream);
        if (v.len > 0)
            quicly_streambuf_ingress_shift(stream, v.len);
    }
}

static void stream_on_receive_reset(quicly_stream_t *stream, quicly_error_t err)
{
    (void)err;
    struct hy2_client *c = (struct hy2_client *)*quicly_get_data(stream->conn);
    if (c == NULL) return;
    int idx = stream_slot_of(c, stream);
    if (idx >= 0 && idx < HY2_MAX_STREAMS_PER_CLIENT) {
        pthread_mutex_lock(&c->lock);
        c->streams[idx].fatal = 1;
        c->streams[idx].eof = 1;
        pthread_cond_broadcast(&c->streams[idx].read_cond);
        pthread_cond_broadcast(&c->streams[idx].send_cond);
        pthread_mutex_unlock(&c->lock);
    }
}

static void stream_on_send_stop(quicly_stream_t *stream, quicly_error_t err)
{
    (void)stream;
    (void)err;
}

/* Stream callbacks shared by every stream, peer- and locally opened alike (quicly
 * routes local opens through on_stream_open as well). stream->data is owned by
 * quicly_streambuf_create(), so the callbacks look their slot up by identity via
 * stream_slot_of(); streams without a slot (HTTP/3 control/QPACK, peer-opened)
 * simply skip the bookkeeping. */
static const quicly_stream_callbacks_t hy2_stream_callbacks = {
    .on_destroy = stream_on_destroy,
    .on_send_shift = stream_on_send_shift,
    .on_send_emit = quicly_streambuf_egress_emit,
    .on_send_stop = stream_on_send_stop,
    .on_receive = stream_on_receive,
    .on_receive_reset = stream_on_receive_reset,
};

/* quicly dereferences ctx->stream_open unconditionally (quicly.c:8224 for
 * locally opened streams, :6399 for peer-opened ones). quicly_spec_context
 * leaves it NULL, which is a guaranteed SIGSEGV. An HTTP/3 peer opens three
 * unidirectional streams as soon as the handshake completes, so this is hit
 * immediately rather than eventually. */
static quicly_error_t on_stream_open(quicly_stream_open_t *self, quicly_stream_t *stream)
{
    (void)self;
    int rc = quicly_streambuf_create(stream, sizeof(quicly_streambuf_t));
    if (rc != 0)
        return rc;
    stream->callbacks = &hy2_stream_callbacks;
    hy2_dbg("%s stream %llu (uni=%d)",
            quicly_stream_has_send_side(1, stream->stream_id) ? "local" : "peer",
            (unsigned long long)stream->stream_id,
            quicly_stream_is_unidirectional(stream->stream_id) ? 1 : 0);
    return 0;
}

static quicly_stream_open_t hy2_stream_open_cb = {&on_stream_open};

/* Hysteria2 UDPMessage (PROTOCOL.md), all integers big-endian, address length a
 * QUIC varint:
 *
 *   [uint32] Session ID   [uint16] Packet ID   [uint8] Fragment ID
 *   [uint8]  Fragment count  [varint] Address length
 *   [bytes]  Address (host:port)  [bytes] Payload
 *
 * Replies come back in the same shape; the Session ID is the one we picked in
 * hy2_udp_send, which is how a reply is matched to the flow that caused it. */
static void on_receive_datagram_frame(quicly_receive_datagram_frame_t *self, quicly_conn_t *conn, ptls_iovec_t payload)
{
    (void)self;
    struct hy2_client *c = (struct hy2_client *)*quicly_get_data(conn);
    const uint8_t *p = payload.base;
    const uint8_t *end = payload.base + payload.len;
    uint32_t session_id;
    uint64_t addr_len = 0;

    /* Logged before any validation so that "the server never answered" and
     * "the answer arrived but we could not parse it" stay distinguishable. */
    hy2_dbg("datagram frame: %zu bytes", payload.len);
    if (c == NULL)
        return;
    /* Session ID (4) + Packet ID (2) + Fragment ID (1) + Fragment count (1) */
    if (payload.len < 8)
        return;
    session_id = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
    p += 8;
    if (hy2_decode_quicint(&p, end, &addr_len) != 0)
        return;
    if ((uint64_t)(end - p) < addr_len)
        return;
    p += (size_t)addr_len; /* address string: only the payload matters here */
    if (p >= end)
        return;

    size_t len = (size_t)(end - p);
    uint8_t *copy = (uint8_t *)malloc(len);
    if (copy == NULL)
        return;
    memcpy(copy, p, len);

    pthread_mutex_lock(&c->lock);
    int slot = -1;
    for (int i = 0; i < HY2_MAX_UDP_REPLIES; ++i) {
        if (!c->udp_replies[i].used) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        /* Ring full: drop the oldest entry rather than stalling the poll thread. */
        slot = 0;
        free(c->udp_replies[0].data);
    }
    c->udp_replies[slot].used = 1;
    c->udp_replies[slot].session_id = session_id;
    c->udp_replies[slot].data = copy;
    c->udp_replies[slot].len = len;
    pthread_cond_broadcast(&c->udp_cond);
    pthread_mutex_unlock(&c->lock);
    hy2_trace("udp reply session=%u %zu bytes", session_id, len);
}

static quicly_receive_datagram_frame_t hy2_datagram_cb = {&on_receive_datagram_frame};

/* ------------------------------ HTTP/3 layer ------------------------------- */
/*
 * Hysteria2 speaks HTTP/3 only far enough to carry its own framing:
 *
 *   - three unidirectional streams (control + QPACK encoder + QPACK decoder)
 *     so that the server's HTTP/3 stack is satisfied and does not tear the
 *     connection down with closeErrCodeOK (0x100);
 *   - one bidirectional stream carrying a POST /auth request whose response
 *     status must be 233;
 *   - afterwards, one bidirectional stream per proxied TCP connection, each
 *     starting with a TCPRequest frame.
 *
 * Everything below runs on the poll thread (or under poll_lock), because
 * quicly is not thread-safe.
 */

static const char h3_pad_alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/* Write raw bytes into a stream's egress buffer and arm the scheduler. */
static int h3_egress(quicly_stream_t *stream, const void *data, size_t len)
{
    if (stream == NULL)
        return -1;
    if (len == 0)
        return 0;
    int rc = quicly_streambuf_egress_write(stream, data, len);
    if (rc != 0)
        return rc;
    return quicly_stream_sync_sendbuf(stream, 1);
}

static int h3_put_frame(hy2_buf_t *b, uint64_t type, const void *payload, size_t len)
{
    if (hy2_h3_frame_header(b, type, len) != 0)
        return -1;
    if (len > 0 && hy2_buf_put(b, payload, len) != 0)
        return -1;
    return 0;
}

/* Records an auth failure and wakes everyone waiting in h3_wait_auth(). */
static void h3_fail(struct hy2_client *c, const char *fmt, ...)
{
    va_list ap;
    char msg[HY2_ERRBUF_SIZE];

    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    pthread_mutex_lock(&c->lock);
    if (!c->auth_done) {
        c->auth_done = 1;
        c->auth_failed = 1;
        c->auth_status = -1;
        snprintf(c->auth_error, sizeof(c->auth_error), "%s", msg);
        pthread_cond_broadcast(&c->auth_cond);
    }
    pthread_mutex_unlock(&c->lock);
    hy2_dbg("HTTP/3 auth failed: %s", msg);
}

/* Opens a locally initiated stream and prefixes it with its HTTP/3 stream type
 * (RFC 9114 6.2). quicly routes local opens through on_stream_open(), so the
 * streambuf and hy2_stream_callbacks are already in place when we return. */
static quicly_stream_t *h3_open_typed(struct hy2_client *c, int unidirectional, uint64_t stream_type)
{
    quicly_stream_t *s = NULL;
    quicly_error_t rc = quicly_open_stream(c->qconn, &s, unidirectional);
    if (rc != 0) {
        hy2_dbg("quicly_open_stream(uni=%d) failed: %d", unidirectional, (int)rc);
        return NULL;
    }
    uint8_t buf[PTLS_ENCODE_QUICINT_CAPACITY];
    uint8_t *p = ptls_encode_quicint(buf, stream_type);
    if (h3_egress(s, buf, (size_t)(p - buf)) != 0) {
        hy2_dbg("failed to write stream type 0x%llx", (unsigned long long)stream_type);
        return NULL;
    }
    hy2_dbg("opened local stream %llu uni=%d type=0x%llx", (unsigned long long)s->stream_id,
            unidirectional, (unsigned long long)stream_type);
    return s;
}

/* SETTINGS on the control stream: no dynamic QPACK table, no blocking, and a
 * generous field-section limit (the auth response carries long values). */
static int h3_send_settings(struct hy2_client *c)
{
    hy2_buf_t payload, frame;
    int rc;

    hy2_buf_init(&payload);
    hy2_buf_init(&frame);

    hy2_buf_put_quicint(&payload, HY2_H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY);
    hy2_buf_put_quicint(&payload, HY2_QPACK_MAX_TABLE_CAPACITY);
    hy2_buf_put_quicint(&payload, HY2_H3_SETTINGS_MAX_FIELD_SECTION_SIZE);
    hy2_buf_put_quicint(&payload, HY2_H3_MAX_FIELD_SECTION_SIZE);
    hy2_buf_put_quicint(&payload, HY2_H3_SETTINGS_QPACK_BLOCKED_STREAMS);
    hy2_buf_put_quicint(&payload, HY2_QPACK_BLOCKED_STREAMS);

    if (h3_put_frame(&frame, HY2_H3_FRAME_SETTINGS, payload.base, payload.len) != 0) {
        rc = -1;
    } else {
        rc = h3_egress(c->h3_control, frame.base, frame.len);
        hy2_dbg("sent SETTINGS: %zu bytes", frame.len);
    }
    hy2_buf_free(&payload);
    hy2_buf_free(&frame);
    return rc;
}

/* Builds the /auth HEADERS field section and sends it as a single HEADERS frame,
 * then half-closes the stream (the server answers and FINs its side). */
static int h3_send_auth(struct hy2_client *c)
{
    quicly_stream_t *s = NULL;
    hy2_buf_t fields, frame;
    uint8_t rnd[64];
    char pad[65];
    size_t padlen, i;
    quicly_error_t rc;
    int bad = 0;

    rc = quicly_open_stream(c->qconn, &s, 0);
    if (rc != 0) {
        h3_fail(c, "cannot open the /auth stream: %d", (int)rc);
        return -1;
    }

    /* 16..64 bytes of random padding, printable so logs stay readable. */
    ptls_minicrypto_random_bytes(rnd, sizeof(rnd));
    padlen = 16 + (size_t)(rnd[0] % 49);
    for (i = 0; i < padlen; ++i)
        pad[i] = h3_pad_alphabet[rnd[(i + 1) % sizeof(rnd)] % (sizeof(h3_pad_alphabet) - 1)];
    pad[padlen] = '\0';

    hy2_buf_init(&fields);
    hy2_buf_init(&frame);

    if (hy2_qpack_encode_prefix(&fields) != 0)
        bad = 1;
    /* HTTP/3 requires lower-case field names; Go's http3 server rejects
     * anything else with a protocol error. */
    if (!bad && hy2_qpack_encode_literal(&fields, ":method", "POST") != 0) bad = 1;
    if (!bad && hy2_qpack_encode_literal(&fields, ":scheme", "https") != 0) bad = 1;
    if (!bad && hy2_qpack_encode_literal(&fields, ":path", "/auth") != 0) bad = 1;
    if (!bad && hy2_qpack_encode_literal(&fields, ":authority", "hysteria") != 0) bad = 1;
    if (!bad && hy2_qpack_encode_literal(&fields, "hysteria-auth", c->password) != 0) bad = 1;
    if (!bad && hy2_qpack_encode_literal(&fields, "hysteria-cc-rx", "0") != 0) bad = 1;
    if (!bad && hy2_qpack_encode_literal(&fields, "hysteria-padding", pad) != 0) bad = 1;

    if (!bad && h3_put_frame(&frame, HY2_H3_FRAME_HEADERS, fields.base, fields.len) != 0)
        bad = 1;
    if (!bad) {
        if (h3_egress(s, frame.base, frame.len) != 0) {
            bad = 1;
        } else {
            /* No request body: FIN the send side so the server can answer. */
            quicly_streambuf_egress_shutdown(s);
            c->auth_stream = s;
            c->auth_sent = 1;
            hy2_dbg("sent /auth HEADERS: fields=%zu frame=%zu pad=%zu", fields.len, frame.len, padlen);
        }
    }
    hy2_buf_free(&fields);
    hy2_buf_free(&frame);

    if (bad) {
        h3_fail(c, "cannot build the /auth request");
        return -1;
    }
    return 0;
}

struct h3_status_ctx {
    int status;
    int seen_status;
    int udp_ok;      /* Hysteria-UDP: true/false, -1 when the header is absent */
};

static int h3_field_cb(void *ctx, const char *name, size_t name_len, const char *value, size_t value_len)
{
    struct h3_status_ctx *sc = (struct h3_status_ctx *)ctx;

    if (name_len == 7 && memcmp(name, ":status", 7) == 0) {
        int v = 0;
        size_t i;
        for (i = 0; i < value_len; ++i) {
            if (value[i] < '0' || value[i] > '9')
                return 0;
            v = v * 10 + (value[i] - '0');
            if (v > 999)
                return 0;
        }
        sc->status = v;
        sc->seen_status = 1;
    } else if (name_len == 12 && memcmp(name, "hysteria-udp", 12) == 0) {
        /* Advertises whether the proxy will relay UDP at all. A server that says
         * false silently drops every UDPMessage, so record it and refuse early
         * instead of blackholing the client's datagrams. */
        if (value_len == 4 && memcmp(value, "true", 4) == 0)
            sc->udp_ok = 1;
        else if (value_len == 5 && memcmp(value, "false", 5) == 0)
            sc->udp_ok = 0;
    }
    return 0;
}

/* Drains complete HTTP/3 frames from the /auth response stream. Only the
 * :status of a HEADERS frame matters; everything else is skipped. */
static void h3_pump_auth(struct hy2_client *c)
{
    if (c->auth_stream == NULL || c->auth_done)
        return;

    for (;;) {
        ptls_iovec_t v = quicly_streambuf_ingress_get(c->auth_stream);
        const uint8_t *p, *end, *q;
        uint64_t type = 0, len = 0;
        size_t consumed;

        if (v.len == 0)
            break;
        p = v.base;
        end = v.base + v.len;
        q = p;
        if (hy2_decode_quicint(&q, end, &type) != 0)
            break;
        if (hy2_decode_quicint(&q, end, &len) != 0)
            break;
        if ((uint64_t)(end - q) < len)
            break; /* frame still incomplete, wait for more bytes */

        consumed = (size_t)(q - p) + (size_t)len;
        if (type == HY2_H3_FRAME_HEADERS) {
            struct h3_status_ctx sc;
            sc.status = -1;
            sc.seen_status = 0;
            sc.udp_ok = -1;
            if (hy2_qpack_decode_field_section(q, (size_t)len, h3_field_cb, &sc) != 0) {
                h3_fail(c, "cannot decode the /auth response field section");
                return;
            }
            if (sc.seen_status) {
                pthread_mutex_lock(&c->lock);
                c->auth_status = sc.status;
                c->auth_done = 1;
                c->auth_failed = (sc.status != 233);
                /* Absent header means the server predates UDP relay support. */
                c->udp_unsupported = (sc.udp_ok == 0);
                if (c->auth_failed)
                    snprintf(c->auth_error, sizeof(c->auth_error),
                             "HTTP/3 auth rejected: :status=%d (expected 233)", sc.status);
                pthread_cond_broadcast(&c->auth_cond);
                pthread_mutex_unlock(&c->lock);
                quicly_streambuf_ingress_shift(c->auth_stream, consumed);
                hy2_dbg("auth response :status=%d udp=%s", sc.status,
                        sc.udp_ok == 1 ? "true" : (sc.udp_ok == 0 ? "false" : "unspecified"));
                return;
            }
        } else {
            hy2_dbg("auth response: skipping frame type=0x%llx len=%llu",
                    (unsigned long long)type, (unsigned long long)len);
        }
        quicly_streambuf_ingress_shift(c->auth_stream, consumed);
    }
}

/* Called once the QUIC handshake is ready: brings up HTTP/3 and starts auth. */
static void h3_start(struct hy2_client *c)
{
    c->h3_ready = 1; /* set first so a failure is not retried every iteration */

    c->h3_control = h3_open_typed(c, 1, HY2_H3_STREAM_CONTROL);
    c->h3_qpack_enc = h3_open_typed(c, 1, HY2_H3_STREAM_QPACK_ENCODER);
    c->h3_qpack_dec = h3_open_typed(c, 1, HY2_H3_STREAM_QPACK_DECODER);
    if (c->h3_control == NULL || c->h3_qpack_enc == NULL || c->h3_qpack_dec == NULL) {
        h3_fail(c, "cannot open the HTTP/3 unidirectional streams");
        return;
    }
    if (h3_send_settings(c) != 0) {
        h3_fail(c, "cannot send HTTP/3 SETTINGS");
        return;
    }
    h3_send_auth(c);
}

/* Waits for the /auth exchange to finish and validates the status code. */
static int h3_wait_auth(struct hy2_client *c, int64_t deadline)
{
    int done, failed, status, closed;
    char err[HY2_ERRBUF_SIZE];

    pthread_mutex_lock(&c->lock);
    for (;;) {
        if (c->auth_done || c->state == HY2_STATE_CLOSED)
            break;
        int64_t left = deadline - hy2_monotonic_ms();
        if (left <= 0)
            break;
        if (left > 100) left = 100; /* slice so a close is noticed promptly */
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += left / 1000;
        ts.tv_nsec += (left % 1000) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
        pthread_cond_timedwait(&c->auth_cond, &c->lock, &ts);
    }
    done = c->auth_done;
    failed = c->auth_failed;
    status = c->auth_status;
    closed = (c->state == HY2_STATE_CLOSED);
    memcpy(err, c->auth_error, sizeof(err));
    err[sizeof(err) - 1] = '\0';
    pthread_mutex_unlock(&c->lock);

    if (!done) {
        if (closed)
            hy2_set_error("connection closed before the HTTP/3 auth response");
        else
            hy2_set_error("HTTP/3 auth timed out waiting for :status");
        return -1;
    }
    if (failed) {
        hy2_set_error("%s", err[0] != '\0' ? err : "HTTP/3 auth failed");
        return -1;
    }
    if (status != 233) {
        hy2_set_error("HTTP/3 auth rejected: :status=%d (expected 233)", status);
        return -1;
    }
    return 0;
}

/* Pokes the poll thread so freshly queued bytes are flushed without waiting for
 * the next timer tick. Best effort: a full pipe already implies a pending wake. */
static void h3_kick(struct hy2_client *c)
{
    if (c->kick_pipe[1] >= 0) {
        char b = 1;
        ssize_t n = write(c->kick_pipe[1], &b, 1);
        (void)n;
    }
}

/* ------------------------------- poll thread ------------------------------- */

static void hy2_now_cb(struct st_quicly_now_t *self, double *now)
{
    (void)self;
    *now = (double)hy2_monotonic_ms();
}

static int build_remote(struct hy2_client *c, struct sockaddr_in6 *out)
{
    memset(out, 0, sizeof(*out));
    out->sin6_family = AF_INET6;
    out->sin6_port = htons(c->port);

    /* Try numeric address first - IPv4 or IPv6 literal. */
    if (inet_pton(AF_INET6, c->host, &out->sin6_addr) == 1) {
        return 0;
    }
    /* IPv4 literal -> convert to IPv4-mapped IPv6 (::ffff:a.b.c.d). */
    struct in_addr v4;
    if (inet_pton(AF_INET, c->host, &v4) == 1) {
        out->sin6_addr.s6_addr[10] = 0xff;
        out->sin6_addr.s6_addr[11] = 0xff;
        memcpy(out->sin6_addr.s6_addr + 12, &v4.s_addr, 4);
        return 0;
    }

    /* DNS lookup. */
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    /* Resolution inside the VPN process goes through our own TUN: the resolver's
     * UDP query is captured by handleUdp(), relayed on a protected socket and the
     * answer is injected back. That round trip can take seconds and the system
     * resolver gives up with EAI_AGAIN long before the answer lands - we measured
     * the reply arriving 12 ms after getaddrinfo() had already failed. Retry
     * instead of tearing the whole handshake down on a transient EAI_AGAIN. */
    struct addrinfo *res = NULL;
    char portbuf[16];
    snprintf(portbuf, sizeof(portbuf), "%u", c->port);
    int gai = 0;
    int64_t resolve_deadline = hy2_monotonic_ms() + 25000;
    for (int attempt = 0;; ++attempt) {
        res = NULL;
        gai = getaddrinfo(c->host, portbuf, &hints, &res);
        if (gai == 0 && res != NULL) {
            if (attempt > 0) hy2_dbg("build_remote: getaddrinfo(%s) succeeded on attempt %d", c->host, attempt + 1);
            break;
        }
        if (res != NULL) { freeaddrinfo(res); res = NULL; }
        hy2_dbg("build_remote: getaddrinfo(%s) attempt %d failed gai=%d (%s)",
                c->host, attempt + 1, gai, gai_strerror(gai));
        /* EAI_AGAIN is the only retryable outcome; a NXDOMAIN-style failure will
         * not fix itself. */
        if (gai != EAI_AGAIN || hy2_monotonic_ms() >= resolve_deadline) break;
        struct timespec pause = { .tv_sec = 0, .tv_nsec = 200 * 1000 * 1000 };
        nanosleep(&pause, NULL);
    }
    if (gai != 0 || res == NULL) {
        hy2_dbg("build_remote: getaddrinfo(%s) gave up gai=%d (%s)", c->host, gai, gai_strerror(gai));
        hy2_set_error("getaddrinfo(%s) failed: %s", c->host, gai_strerror(gai));
        return -1;
    }

    /* Prefer IPv6, fall back to IPv4. */
    struct addrinfo *best = NULL;
    for (struct addrinfo *p = res; p != NULL; p = p->ai_next) {
        if (p->ai_family == AF_INET6) { best = p; break; }
        if (p->ai_family == AF_INET && best == NULL) best = p;
    }
    if (best == NULL) {
        freeaddrinfo(res);
        hy2_set_error("no usable address for %s", c->host);
        return -1;
    }
    if (best->ai_family == AF_INET6) {
        memcpy(out, best->ai_addr, sizeof(*out));
        out->sin6_family = AF_INET6;
    } else {
        struct sockaddr_in *v4a = (struct sockaddr_in *)best->ai_addr;
        out->sin6_addr.s6_addr[10] = 0xff;
        out->sin6_addr.s6_addr[11] = 0xff;
        memcpy(out->sin6_addr.s6_addr + 12, &v4a->sin_addr.s_addr, 4);
        out->sin6_port = v4a->sin_port;
    }
    freeaddrinfo(res);
    return 0;
}

static void *poll_thread(void *arg)
{
    struct hy2_client *c = (struct hy2_client *)arg;
    c->poll_thread_done = 0;
    hy2_dbg("poll_thread start: c=%p host=%s port=%d sni=%s", (void*)c, c->host, c->port, c->sni);

    /* Build ptls context */
    memset(&c->ptls, 0, sizeof(c->ptls));
    c->ptls.random_bytes = ptls_minicrypto_random_bytes;
    c->ptls.get_time = &ptls_get_time;
    /* minicrypto's default key-exchange list only ships secp256r1; QUIC stacks
     * (and Hysteria2 servers in particular) overwhelmingly expect X25519, so
     * offer it first. */
    static ptls_key_exchange_algorithm_t *hy2_key_exchanges[] = {&ptls_minicrypto_x25519, &ptls_minicrypto_secp256r1, NULL};
    c->ptls.key_exchanges = hy2_key_exchanges;
    /* Without this the client handshake dereferences a NULL cipher-suite table
     * inside ptls_client_new and takes the process down with SIGSEGV. */
    c->ptls.cipher_suites = ptls_minicrypto_cipher_suites;

    /* quicly context: zero-init, then copy defaults and override now+ptls */
    quicly_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx = quicly_spec_context;
    c->now.cb = hy2_now_cb;
    ctx.now = &c->now;
    ctx.tls = &c->ptls;

    /* quicly_spec_context advertises max_streams_uni = 0, i.e. "you may not open
     * any unidirectional stream towards me". An HTTP/3 peer always opens three
     * of them (control + QPACK encoder + QPACK decoder), so quic-go's
     * OpenUniStream fails immediately, ServeQUICConn returns an error and the
     * server closes the connection with 0x100 (closeErrCodeOK, see
     * hysteria core/server/server.go). That is exactly the 37 ms teardown we
     * saw after a successful handshake. Advertise room for the mandatory three
     * plus a few spares. */
    ctx.transport_params.max_streams_uni = 16;
    /* quicly dereferences these two unconditionally. */
    ctx.stream_open = &hy2_stream_open_cb;
    ctx.receive_datagram_frame = &hy2_datagram_cb;
    /* Hysteria2 carries UDP payloads in QUIC DATAGRAM frames; advertising a
     * non-zero size is a prerequisite for receiving them later. */
    ctx.transport_params.max_datagram_frame_size = 1200;
    /* quicly_spec_context ships a 30 s idle timeout, tuned for a
     * request/response client. This connection is a long-lived proxy tunnel
     * shared by every TCP stream and datagram flow, so half a minute of quiet
     * would tear it down and force every queued dial to re-handshake. RFC 9000
     * takes the minimum of the two advertised values, so ours can only raise
     * the ceiling; the effective value is logged once the handshake lands. */
    ctx.transport_params.max_idle_timeout = 300 * 1000;

    quicly_amend_ptls_context(ctx.tls);

    c->ctx = ctx;

    /* Build remote address (IPv4 or IPv6). */
    struct sockaddr_in6 remote_sa;
    if (build_remote(c, &remote_sa) != 0) {
        pthread_mutex_lock(&c->lock);
        c->state = HY2_STATE_CLOSED;
        pthread_cond_broadcast(&c->ready_cond);
        pthread_mutex_unlock(&c->lock);
        c->poll_thread_done = 1;
        return NULL;
    }
    c->remote_addr = remote_sa;
    c->have_remote = 1;
    char remote_ip[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &remote_sa.sin6_addr, remote_ip, sizeof(remote_ip));
    hy2_dbg("build_remote OK: %s:%d", remote_ip, ntohs(remote_sa.sin6_port));

    /* Hysteria2 disguises itself as HTTP/3, and its server-side ALPN list
     * defaults to "h3" (the Clash/Surge docs say the default is h3). Offering
     * "hysteria" made the server tear the connection down with a fatal
     * no_application_protocol alert (0x178 = 0x100 + 120). Offer h3 first and
     * keep "hysteria" as a fallback for servers that were configured that way. */
    static const char alpn_h3[] = "h3";
    static const char alpn_hysteria[] = "hysteria";
    static ptls_iovec_t alpn_list[2];
    alpn_list[0] = ptls_iovec_init(alpn_h3, sizeof(alpn_h3) - 1);
    alpn_list[1] = ptls_iovec_init(alpn_hysteria, sizeof(alpn_hysteria) - 1);
    ptls_handshake_properties_t hp;
    memset(&hp, 0, sizeof(hp));
    hp.client.negotiated_protocols.list = alpn_list;
    hp.client.negotiated_protocols.count = 2;

    hy2_dbg("quicly_connect calling: host=%s port=%d sni=%s", c->host, c->port, c->sni);
    quicly_error_t rc = quicly_connect(&c->qconn, &c->ctx, c->sni,
                                       (struct sockaddr *)&remote_sa,
                                       (struct sockaddr *)&c->local_addr,
                                       NULL, ptls_iovec_init(NULL, 0),
                                       &hp, NULL, c);
    hy2_dbg("quicly_connect returned rc=%d qconn=%p", rc, (void*)c->qconn);
    if (rc != 0) {
        hy2_dbg("quicly_connect FAILED: %s (rc=%d)", strerror(-rc), rc);
        pthread_mutex_lock(&c->lock);
        c->state = HY2_STATE_CLOSED;
        pthread_cond_broadcast(&c->ready_cond);
        pthread_mutex_unlock(&c->lock);
        c->poll_thread_done = 1;
        return NULL;
    }

    pthread_mutex_lock(&c->lock);
    c->state = HY2_STATE_CONNECTING;
    pthread_mutex_unlock(&c->lock);

    uint8_t send_buf[2048];
    uint8_t recv_buf[4096];

    for (;;) {
        pthread_mutex_lock(&c->lock);
        if (c->want_close) {
            pthread_mutex_unlock(&c->lock);
            /* Out: expects poll_lock to be held (it drives quicly). */
            pthread_mutex_lock(&c->poll_lock);
            break;
        }
        pthread_mutex_unlock(&c->lock);

        /* quicly is not thread-safe, so every quicly call in this loop runs
         * under poll_lock. The lock is dropped for select() itself: holding it
         * across the wait would starve hy2_open_stream/hy2_write/hy2_read,
         * which need it for their own (short) quicly calls. */
        pthread_mutex_lock(&c->poll_lock);
        int64_t now = hy2_monotonic_ms();
        int64_t timeout_ms = quicly_get_first_timeout(c->qconn);
        int ready_pre = quicly_connection_is_ready(c->qconn);
        pthread_mutex_unlock(&c->poll_lock);
        if (!c->client_ready) hy2_trace("poll loop: timeout=%ld ms ready=%d", (long)timeout_ms, ready_pre);
        int64_t wait_ms = timeout_ms - now;
        if (wait_ms < 0) wait_ms = 0;
        if (wait_ms > 1000) wait_ms = 1000;

        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(c->udp_fd, &rfds);
        int maxfd = c->udp_fd;
        if (c->kick_pipe[0] >= 0) {
            FD_SET(c->kick_pipe[0], &rfds);
            if (c->kick_pipe[0] > maxfd) maxfd = c->kick_pipe[0];
        }

        struct timeval tv;
        tv.tv_sec = wait_ms / 1000;
        tv.tv_usec = (wait_ms % 1000) * 1000;
        select(maxfd + 1, &rfds, NULL, NULL, &tv);

        /* Drain the self-pipe. A byte in it only means "some thread queued
         * work"; the actual work is already visible through poll_lock. */
        if (c->kick_pipe[0] >= 0 && FD_ISSET(c->kick_pipe[0], &rfds)) {
            char drain[64];
            while (read(c->kick_pipe[0], drain, sizeof(drain)) > 0) {
            }
        }

        pthread_mutex_lock(&c->poll_lock);

        /* Receive packets */
        for (;;) {
            struct sockaddr_in6 src_sa;
            socklen_t src_len = sizeof(src_sa);
            memset(&src_sa, 0, sizeof(src_sa));
            ssize_t nr = recvfrom(c->udp_fd, recv_buf, sizeof(recv_buf), 0,
                                  (struct sockaddr *)&src_sa, &src_len);
            if (nr < 0) break;
            char src_ip[INET6_ADDRSTRLEN];
            inet_ntop(AF_INET6, &src_sa.sin6_addr, src_ip, sizeof(src_ip));
            hy2_trace("recvfrom %zd bytes from %s:%d", nr, src_ip, ntohs(src_sa.sin6_port));
            {
                char hex[3 * 48 + 1];
                size_t hn = (size_t)nr < 48 ? (size_t)nr : 48;
                for (size_t i = 0; i < hn; ++i)
                    snprintf(hex + i * 3, 4, "%02x ", recv_buf[i]);
                hex[hn * 3] = '\0';
                hy2_trace("recv head [%s] state=%d", hex, (int)quicly_get_state(c->qconn));
            }
            /* A datagram can carry several coalesced QUIC packets, and each one
             * has to be decoded before quicly will look at it: handing receive()
             * a zeroed quicly_decoded_packet_t makes every packet look like
             * garbage, so the handshake never advances. */
            size_t off = 0;
            while (off < (size_t)nr) {
                quicly_decoded_packet_t dec;
                memset(&dec, 0, sizeof(dec));
                if (quicly_decode_packet(&c->ctx, &dec, recv_buf, (size_t)nr, &off) == SIZE_MAX) {
                    hy2_dbg("quicly_decode_packet failed at off=%zu of %zd", off, nr);
                    break;
                }
                quicly_error_t rr = quicly_receive(c->qconn, NULL, (struct sockaddr *)&src_sa, &dec);
                if (rr != 0) hy2_dbg("quicly_receive: %s (rr=%d)", strerror(-rr), rr);
            }
            int ready_now = quicly_connection_is_ready(c->qconn);
            if (ready_now && !c->client_ready) {
                /* RFC 9000 negotiates the idle timeout as the minimum of the two
                 * advertised values, so the server's number decides how long a
                 * quiet tunnel survives. Ping at a third of it: comfortably
                 * inside the deadline, and cheap enough to be invisible. */
                const quicly_transport_parameters_t *peer_tp = quicly_get_remote_transport_parameters(c->qconn);
                uint64_t peer_idle = peer_tp != NULL ? peer_tp->max_idle_timeout : 0;
                uint64_t ours_idle = ctx.transport_params.max_idle_timeout;
                uint64_t effective = peer_idle == 0 ? ours_idle : (ours_idle == 0 ? peer_idle : (peer_idle < ours_idle ? peer_idle : ours_idle));
                c->keepalive_ms = effective == 0 ? 0 : (int64_t)(effective / 3);
                hy2_dbg("handshake ready: peer idle timeout=%llu ms, ours=%llu ms, keepalive every %lld ms",
                        (unsigned long long)peer_idle, (unsigned long long)ours_idle, (long long)c->keepalive_ms);
            }
            if (ready_now) hy2_trace("quicly_connection_is_ready = 1 !!!");
            hy2_trace("after receive: state=%d ready=%d", (int)quicly_get_state(c->qconn), ready_now);
            if (quicly_get_state(c->qconn) >= QUICLY_STATE_CLOSING) {
                uint64_t frame_type = 0;
                const char *reason = NULL;
                int is_remote = 0;
                quicly_error_t cr = quicly_get_close_reason(c->qconn, &frame_type, &reason, &is_remote);
                hy2_dbg("CLOSE REASON: err=%d (0x%llx) remote=%d frame=%llu phrase=%s",
                        cr, (unsigned long long)(cr < 0 ? -(int64_t)cr : cr), is_remote,
                        (unsigned long long)frame_type, reason != NULL ? reason : "(none)");
            }
        }

        /* Ask for a PING before the send loop, so the frame rides along with
         * whatever else is queued. Only meaningful once the handshake has
         * landed (keepalive_ms is 0 until then). */
        if (c->keepalive_ms > 0 && hy2_monotonic_ms() - c->last_activity_ms >= c->keepalive_ms) {
            quicly_request_keepalive(c->qconn);
            c->last_activity_ms = hy2_monotonic_ms();
            hy2_trace("keepalive: requested a PING after %lld ms of silence", (long long)c->keepalive_ms);
        }

        /* Send packets */
        for (;;) {
            quicly_address_t dest, src;
            memset(&dest, 0, sizeof(dest));
            memset(&src, 0, sizeof(src));
            struct iovec dgrams = { .iov_base = send_buf, .iov_len = 0 };
            size_t num = 1;
            quicly_error_t qr = quicly_send(c->qconn, &dest, &src, &dgrams, &num, send_buf, sizeof(send_buf));
            if (qr == QUICLY_ERROR_FREE_CONNECTION) {
                hy2_dbg("quicly_send: FREE_CONNECTION, closing");
                goto Out;
            }
            if (qr != 0) {
                hy2_dbg("quicly_send FAILED: %s (qr=%d)", strerror(-qr), qr);
                break;
            }
            if (num > 0 && dgrams.iov_len > 0) {
                hy2_trace("quicly_send: %zu bytes", dgrams.iov_len);
                c->last_activity_ms = hy2_monotonic_ms();
                /* Unconditional: if a datagram was queued but this counter never
                 * moves, quicly silently dropped it (see the queue-clearing in
                 * quicly_send), which looks exactly like an unresponsive proxy. */
                {
                    quicly_stats_t st;
                    if (quicly_get_stats(c->qconn, &st) == 0 &&
                        st.num_frames_sent.datagram != c->datagram_sent_seen) {
                        c->datagram_sent_seen = st.num_frames_sent.datagram;
                        hy2_dbg("datagram frame on the wire: %llu so far",
                                (unsigned long long)c->datagram_sent_seen);
                    }
                }
            }
            if (num == 0 || dgrams.iov_len == 0)
                break;
            /* quicly hands back a quicly_address_t union; its sockaddr family
             * decides how much of it sendto() should look at. Passing the union
             * size for an AF_INET peer is harmless, but a silent failure here is
             * indistinguishable from "the server never answered", so report it. */
            socklen_t dest_len = (dest.sa.sa_family == AF_INET6)
                ? (socklen_t)sizeof(struct sockaddr_in6)
                : (socklen_t)sizeof(struct sockaddr_in);
            ssize_t sent = sendto(c->udp_fd, dgrams.iov_base, dgrams.iov_len, 0,
                                  (struct sockaddr *)&dest, dest_len);
            if (sent < 0) {
                hy2_dbg("sendto failed: %s (errno=%d) family=%d len=%d",
                        strerror(errno), errno, (int)dest.sa.sa_family, (int)dgrams.iov_len);
            } else if (sent != (ssize_t)dgrams.iov_len) {
                hy2_dbg("sendto short: %zd of %zu", sent, dgrams.iov_len);
            }
        }

        /* Check ready */
        if (!c->client_ready && quicly_connection_is_ready(c->qconn)) {
            pthread_mutex_lock(&c->lock);
            c->client_ready = 1;
            c->state = HY2_STATE_READY;
            pthread_cond_broadcast(&c->ready_cond);
            pthread_mutex_unlock(&c->lock);
        }

        /* HTTP/3 bring-up, then the /auth exchange, then its response. */
        if (c->client_ready && !c->h3_ready)
            h3_start(c);
        if (c->h3_ready && c->auth_stream != NULL && !c->auth_done)
            h3_pump_auth(c);

        /* A peer FIN that carries no data never reaches stream_on_receive(), so
         * sweep the slots here and flag the cleanly ended streams. Without this
         * hy2_read() would block until its timeout after the target hung up. */
        for (int i = 0; i < HY2_MAX_STREAMS_PER_CLIENT; ++i) {
            if (!c->streams[i].used || c->streams[i].qstream == NULL || c->streams[i].eof)
                continue;
            if (quicly_recvstate_transfer_complete(&c->streams[i].qstream->recvstate)) {
                pthread_mutex_lock(&c->lock);
                c->streams[i].eof = 1;
                pthread_cond_broadcast(&c->streams[i].read_cond);
                pthread_mutex_unlock(&c->lock);
                hy2_dbg("stream %d: peer finished sending", i);
            }
        }

        pthread_mutex_unlock(&c->poll_lock);
    }

Out:
    /* Last send drive for close frame */
    for (int i = 0; i < 3; ++i) {
        quicly_address_t dest, src;
        memset(&dest, 0, sizeof(dest));
        memset(&src, 0, sizeof(src));
        struct iovec dgrams = { .iov_base = send_buf, .iov_len = 0 };
        size_t num = 1;
        quicly_error_t qr = quicly_send(c->qconn, &dest, &src, &dgrams, &num, send_buf, sizeof(send_buf));
        if (qr != 0) break;
        if (num == 0 || dgrams.iov_len == 0) break;
        socklen_t dest_len = (dest.sa.sa_family == AF_INET6)
            ? (socklen_t)sizeof(struct sockaddr_in6)
            : (socklen_t)sizeof(struct sockaddr_in);
        sendto(c->udp_fd, dgrams.iov_base, dgrams.iov_len, 0,
               (struct sockaddr *)&dest, dest_len);
    }
    pthread_mutex_unlock(&c->poll_lock);

    pthread_mutex_lock(&c->lock);
    c->state = HY2_STATE_CLOSED;
    c->poll_thread_done = 1;
    /* Release anyone still blocked in h3_wait_auth(). */
    if (!c->auth_done) {
        c->auth_done = 1;
        c->auth_failed = 1;
        snprintf(c->auth_error, sizeof(c->auth_error),
                 "connection closed before the HTTP/3 auth response");
    }
    pthread_cond_broadcast(&c->auth_cond);
    pthread_cond_broadcast(&c->ready_cond);
    for (int i = 0; i < HY2_MAX_STREAMS_PER_CLIENT; ++i) {
        pthread_cond_broadcast(&c->streams[i].read_cond);
        pthread_cond_broadcast(&c->streams[i].send_cond);
    }
    pthread_mutex_unlock(&c->lock);
    return NULL;
}

/* --------------------------------- public API --------------------------------- */

int hy2_create(const char *host, uint16_t port, const char *sni, const char *password)
{
    if (host == NULL || *host == '\0') {
        hy2_set_error("host required");
        return -1;
    }
    if (sni == NULL || *sni == '\0')
        sni = host;
    if (password == NULL)
        password = "";

    /* Hold g_slot_lock across the whole "pick a slot and initialise it" step so
     * a slot whose client is still being destroyed cannot be handed out. */
    pthread_mutex_lock(&g_slot_lock);
    pthread_mutex_lock(&g_clients_lock);
    int h = -1;
    struct hy2_client *slot = NULL;
    for (int i = 0; i < HY2_MAX_CLIENTS; ++i) {
        if (!g_clients[i].used) {
            client_init(&g_clients[i], host, port, sni);
            strncpy(g_clients[i].password, password, sizeof(g_clients[i].password) - 1);
            h = i;
            slot = &g_clients[i];
            break;
        }
    }
    pthread_mutex_unlock(&g_clients_lock);
    pthread_mutex_unlock(&g_slot_lock);
    if (h < 0) {
        hy2_set_error("too many hy2 clients (max %d)", HY2_MAX_CLIENTS);
        return -1;
    }

    /* Create + bind UDP socket NOW so ArkTS can protect() it before hy2_connect.
     * Use AF_INET6 - it accepts both IPv4-mapped and pure IPv6 packets. */
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0) {
        pthread_mutex_lock(&g_clients_lock);
        slot->used = 0;
        pthread_mutex_unlock(&g_clients_lock);
        hy2_set_error_errno("socket(AF_INET6)");
        return -1;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    struct sockaddr_in6 local;
    memset(&local, 0, sizeof(local));
    local.sin6_family = AF_INET6;
    local.sin6_addr = in6addr_any;
    local.sin6_port = 0;
    if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
        close(fd);
        pthread_mutex_lock(&g_clients_lock);
        slot->used = 0;
        pthread_mutex_unlock(&g_clients_lock);
        hy2_set_error_errno("bind()");
        return -1;
    }
    socklen_t llen = sizeof(local);
    getsockname(fd, (struct sockaddr *)&local, &llen);

    pthread_mutex_lock(&slot->lock);
    slot->local_addr = local;
    slot->udp_fd = fd;
    pthread_mutex_unlock(&slot->lock);
    hy2_dbg("hy2_create done: fd=%d host=%s port=%d sni=%s local_port=%d", fd, host, port, sni, ntohs(local.sin6_port));
    return h;
}

int hy2_socket_fd(hy2_handle_t handle)
{
    struct hy2_client *c = lookup_client(handle);
    if (c == NULL) {
        hy2_set_error("invalid handle %d", handle);
        return -1;
    }
    pthread_mutex_lock(&c->lock);
    int fd = c->udp_fd;
    pthread_mutex_unlock(&c->lock);
    return fd;
}

int hy2_connect(hy2_handle_t handle, int timeout_ms)
{
    struct hy2_client *c = lookup_client(handle);
    if (c == NULL) {
        hy2_set_error("invalid handle %d", handle);
        return -1;
    }

    pthread_mutex_lock(&c->lock);
    if (c->state == HY2_STATE_READY) {
        pthread_mutex_unlock(&c->lock);
        /* Already handshaken: only the auth result is still outstanding. */
        return h3_wait_auth(c, hy2_monotonic_ms() + (timeout_ms > 0 ? timeout_ms : 30000));
    }
    if (c->state == HY2_STATE_CONNECTING) {
        /* someone else is already driving */
        int64_t deadline = hy2_monotonic_ms() + (timeout_ms > 0 ? timeout_ms : 30000);
        while (c->state != HY2_STATE_READY && c->state != HY2_STATE_CLOSED) {
            int64_t left = deadline - hy2_monotonic_ms();
            if (left <= 0) break;
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_sec += left / 1000;
            ts.tv_nsec += (left % 1000) * 1000000L;
            if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
            pthread_cond_timedwait(&c->ready_cond, &c->lock, &ts);
        }
        int ready = c->state == HY2_STATE_READY;
        pthread_mutex_unlock(&c->lock);
        if (!ready)
            return -1;
        return h3_wait_auth(c, deadline);
    }

    /* state is IDLE - the udp_fd was already created in hy2_create */
    pthread_mutex_unlock(&c->lock);

    /* Start poll thread */
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    int rc = pthread_create(&c->poll_thread, &attr, poll_thread, c);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        pthread_mutex_lock(&c->lock);
        int old_fd = c->udp_fd;
        c->udp_fd = -1;
        pthread_mutex_unlock(&c->lock);
        close(old_fd);
        hy2_set_error("pthread_create: %s", strerror(rc));
        return -1;
    }
    pthread_mutex_lock(&c->lock);
    c->poll_thread_started = 1;
    pthread_mutex_unlock(&c->lock);

    /* Wait for ready */
    pthread_mutex_lock(&c->lock);
    int64_t started_at = hy2_monotonic_ms();
    int64_t deadline = started_at + (timeout_ms > 0 ? timeout_ms : 30000);
    while (!c->client_ready && c->state != HY2_STATE_CLOSED) {
        int64_t left = deadline - hy2_monotonic_ms();
        if (left <= 0) break;
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += left / 1000;
        ts.tv_nsec += (left % 1000) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
        pthread_cond_timedwait(&c->ready_cond, &c->lock, &ts);
    }
    int ready = c->client_ready;
    int state = (int)c->state;
    pthread_mutex_unlock(&c->lock);

    if (!ready) {
        pthread_mutex_lock(&c->lock);
        c->want_close = 1;
        pthread_cond_broadcast(&c->kick_cond);
        pthread_mutex_unlock(&c->lock);
        h3_kick(c);
        /* Report what actually happened. The poll thread flips the state to CLOSED
         * as soon as address resolution fails, so this used to claim a full
         * timeout had elapsed when it had really aborted after a few hundred ms. */
        hy2_set_error("QUIC handshake not ready: state=%d after %lld ms (timeout %d ms)",
                      state, (long long)(hy2_monotonic_ms() - started_at), timeout_ms);
        return -1;
    }

    /* The QUIC handshake alone is not enough: Hysteria2 only starts proxying
     * after POST /auth returns 233. Run that exchange before reporting ready. */
    return h3_wait_auth(c, deadline);
}

/* Formats "host:port", bracketing IPv6 literals. */
static int h3_format_addr(char *out, size_t cap, const char *host, uint16_t port)
{
    if (strchr(host, ':') != NULL)
        return snprintf(out, cap, "[%s]:%u", host, (unsigned)port);
    return snprintf(out, cap, "%s:%u", host, (unsigned)port);
}

/* TCPRequest: [varint 0x401][varint addrLen][addr][varint padLen][pad] */
static int h3_send_tcp_request(struct hy2_client *c, quicly_stream_t *s, const char *host, uint16_t port)
{
    hy2_buf_t b;
    char addr[300];
    uint8_t rnd[16];
    size_t padlen, i;
    int rc;

    h3_format_addr(addr, sizeof(addr), host, port);

    hy2_buf_init(&b);
    hy2_buf_put_quicint(&b, HY2_FRAME_TCP_REQUEST);
    hy2_buf_put_quicint(&b, (uint64_t)strlen(addr));
    hy2_buf_put(&b, addr, strlen(addr));

    /* The padding length is part of the frame; Hysteria2 only uses it to blur
     * the request size, so 0..15 random bytes is plenty. */
    ptls_minicrypto_random_bytes(rnd, sizeof(rnd));
    padlen = (size_t)(rnd[0] % 16);
    hy2_buf_put_quicint(&b, (uint64_t)padlen);
    for (i = 0; i < padlen; ++i)
        hy2_buf_putc(&b, (uint8_t)h3_pad_alphabet[rnd[(i + 1) % sizeof(rnd)] % (sizeof(h3_pad_alphabet) - 1)]);

    rc = h3_egress(s, b.base, b.len);
    hy2_dbg("sent TCPRequest %s (%zu bytes, pad=%zu) rc=%d", addr, b.len, padlen, rc);
    hy2_buf_free(&b);
    return rc;
}

/* QUIC varint decode that distinguishes "incomplete" from "invalid", which the
 * incremental frame parsers need: returns 1 = decoded, 0 = need more bytes,
 * -1 = not a varint. */
static int h3_decode_quicint_partial(const uint8_t **src, const uint8_t *end, uint64_t *out)
{
    const uint8_t *p = *src;
    unsigned len, i;
    uint64_t v;

    if (p >= end)
        return 0;
    len = 1u << (*p >> 6);
    if ((size_t)(end - p) < len)
        return 0;
    v = (uint64_t)(*p & 0x3f);
    for (i = 1; i < len; i++)
        v = (v << 8) | p[i];
    *src = p + len;
    *out = v;
    return 1;
}

/* TCPResponse: [uint8 status][varint msgLen][msg][varint padLen][pad]
 * Returns 1 when a complete response was parsed, 0 when more bytes are needed,
 * -1 on a malformed frame. `*consumed` is the frame size when it returns 1. */
static int h3_parse_tcp_response(const uint8_t *p, size_t len, size_t *consumed,
                                 int *status, char *msg, size_t msgcap)
{
    const uint8_t *q = p, *end = p + len;
    uint64_t mlen = 0, plen = 0;
    int dr;

    if (len < 1)
        return 0;
    *status = p[0];
    q = p + 1;

    dr = h3_decode_quicint_partial(&q, end, &mlen);
    if (dr <= 0)
        return dr;
    if ((uint64_t)(end - q) < mlen)
        return 0;
    if (msg != NULL && msgcap > 0) {
        size_t n = (size_t)mlen < msgcap - 1 ? (size_t)mlen : msgcap - 1;
        memcpy(msg, q, n);
        msg[n] = '\0';
    }
    q += mlen;

    dr = h3_decode_quicint_partial(&q, end, &plen);
    if (dr <= 0)
        return dr;
    if ((uint64_t)(end - q) < plen)
        return 0;
    q += plen;

    *consumed = (size_t)(q - p);
    return 1;
}

int hy2_open_stream(hy2_handle_t handle, const char *host, uint16_t port)
{
    struct hy2_client *c = lookup_client(handle);
    if (c == NULL) {
        hy2_set_error("invalid handle %d", handle);
        return -1;
    }
    if (host == NULL || *host == '\0') {
        hy2_set_error("target host required");
        return -1;
    }
    if (port == 0) {
        hy2_set_error("target port required");
        return -1;
    }

    pthread_mutex_lock(&c->lock);
    if (c->state != HY2_STATE_READY || !c->client_ready) {
        pthread_mutex_unlock(&c->lock);
        hy2_set_error("client not ready (state=%d)", (int)c->state);
        return -1;
    }
    int slot = -1;
    for (int i = 0; i < HY2_MAX_STREAMS_PER_CLIENT; ++i) {
        if (!c->streams[i].used) {
            slot = i;
            memset(&c->streams[i], 0, sizeof(c->streams[i]));
            c->streams[i].used = 1;
            c->streams[i].idx = i;
            pthread_mutex_init(&c->streams[i].send_mutex, NULL);
            pthread_cond_init(&c->streams[i].read_cond, NULL);
            pthread_cond_init(&c->streams[i].send_cond, NULL);
            break;
        }
    }
    pthread_mutex_unlock(&c->lock);
    if (slot < 0) {
        hy2_set_error("too many streams on this client");
        return -1;
    }

    struct hy2_stream_slot *s = &c->streams[slot];

    /* All quicly interaction happens under poll_lock: the poll thread owns the
     * connection and this call comes from the ArkTS worker thread. */
    pthread_mutex_lock(&c->poll_lock);
    quicly_stream_t *qstream = NULL;
    quicly_error_t rc = quicly_open_stream(c->qconn, &qstream, 0);
    if (rc == 0 && qstream != NULL) {
        pthread_mutex_lock(&c->lock);
        s->qstream = qstream;
        pthread_mutex_unlock(&c->lock);
        if (h3_send_tcp_request(c, qstream, host, port) != 0) {
            hy2_set_error("cannot send the TCPRequest frame");
            rc = -1;
        }
    } else {
        hy2_set_error("quicly_open_stream: %d", (int)rc);
    }
    pthread_mutex_unlock(&c->poll_lock);

    if (rc != 0) {
        pthread_mutex_lock(&c->lock);
        s->used = 0;
        s->qstream = NULL;
        pthread_mutex_unlock(&c->lock);
        pthread_mutex_destroy(&s->send_mutex);
        pthread_cond_destroy(&s->read_cond);
        pthread_cond_destroy(&s->send_cond);
        return -1;
    }

    h3_kick(c);

    /* Wait for the server's TCPResponse before handing the stream back: the
     * caller must not push payload bytes before the proxy accepted the target. */
    int64_t deadline = hy2_monotonic_ms() + 30000;
    for (;;) {
        int complete = 0, status = -1, dead = 0;
        size_t consumed = 0;
        char msg[256];

        msg[0] = '\0';
        pthread_mutex_lock(&c->poll_lock);
        pthread_mutex_lock(&c->lock);
        dead = (!s->used || s->fatal || s->qstream == NULL);
        pthread_mutex_unlock(&c->lock);
        if (!dead) {
            ptls_iovec_t v = quicly_streambuf_ingress_get(s->qstream);
            if (v.len > 0) {
                int pr = h3_parse_tcp_response(v.base, v.len, &consumed, &status, msg, sizeof(msg));
                if (pr == 1) {
                    quicly_streambuf_ingress_shift(s->qstream, consumed);
                    complete = 1;
                } else if (pr < 0) {
                    dead = 1;
                    hy2_set_error("malformed TCPResponse from the proxy");
                }
            }
        }
        pthread_mutex_unlock(&c->poll_lock);

        if (dead) {
            hy2_close_stream(handle, slot);
            if (hy2_get_last_error()[0] == '\0')
                hy2_set_error("stream closed while waiting for the TCPResponse");
            return -1;
        }
        if (complete) {
            if (status != HY2_TCP_STATUS_OK) {
                hy2_set_error("proxy refused %s:%u: status=0x%02x %s", host, (unsigned)port,
                              (unsigned)status, msg[0] != '\0' ? msg : "(no message)");
                hy2_close_stream(handle, slot);
                return -1;
            }
            pthread_mutex_lock(&c->lock);
            s->resp_done = 1;
            pthread_mutex_unlock(&c->lock);
            hy2_dbg("TCPResponse OK for %s:%u (frame=%zu bytes)", host, (unsigned)port, consumed);
            return slot;
        }

        int64_t left = deadline - hy2_monotonic_ms();
        if (left <= 0) {
            /* "No response" can mean three very different things: the request
             * never left this process, the server never answered, or the answer
             * arrived and could not be parsed. Report enough state to tell them
             * apart instead of guessing from the outside. */
            pthread_mutex_lock(&c->poll_lock);
            size_t ingress = 0, unsent = 0;
            uint64_t acked = 0;
            int qstate = -1, ready_now = 0, recv_done = 0;
            if (s->qstream != NULL) {
                ingress = quicly_streambuf_ingress_get(s->qstream).len;
                if (s->qstream->sendstate.pending.num_ranges > 0) {
                    unsent = (size_t)(s->qstream->sendstate.pending.ranges[0].end -
                                      s->qstream->sendstate.pending.ranges[0].start);
                }
                if (s->qstream->sendstate.acked.num_ranges > 0)
                    acked = s->qstream->sendstate.acked.ranges[0].end;
                recv_done = quicly_recvstate_transfer_complete(&s->qstream->recvstate) ? 1 : 0;
            }
            if (c->qconn != NULL) {
                qstate = (int)quicly_get_state(c->qconn);
                ready_now = quicly_connection_is_ready(c->qconn) ? 1 : 0;
            }
            pthread_mutex_unlock(&c->poll_lock);
            hy2_dbg("TCPResponse timeout: ingress=%zu unsent=%zu acked=%llu recv_done=%d conn_state=%d ready=%d client_ready=%d",
                    ingress, unsent, (unsigned long long)acked, recv_done, qstate, ready_now,
                    c->client_ready);
            hy2_set_error("timeout waiting for the TCPResponse from %s:%u", host, (unsigned)port);
            hy2_close_stream(handle, slot);
            return -1;
        }
        if (left > 100) left = 100;
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += left / 1000;
        ts.tv_nsec += (left % 1000) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
        pthread_mutex_lock(&c->lock);
        if (s->used && !s->fatal)
            pthread_cond_timedwait(&s->read_cond, &c->lock, &ts);
        pthread_mutex_unlock(&c->lock);
    }
}

int hy2_write(hy2_handle_t handle, hy2_stream_t stream, const uint8_t *data, size_t len)
{
    if (data == NULL && len > 0) {
        hy2_set_error("null data");
        return -1;
    }
    if (len == 0) return 0;

    struct hy2_client *c = lookup_client(handle);
    if (c == NULL) {
        hy2_set_error("invalid handle %d", handle);
        return -1;
    }
    if (stream < 0 || stream >= HY2_MAX_STREAMS_PER_CLIENT) {
        hy2_set_error("invalid stream %d", stream);
        return -1;
    }
    struct hy2_stream_slot *s = &c->streams[stream];

    pthread_mutex_lock(&s->send_mutex);
    pthread_mutex_lock(&c->poll_lock);
    pthread_mutex_lock(&c->lock);
    int bad = (!s->used || s->fatal || s->qstream == NULL || s->egress_closed);
    pthread_mutex_unlock(&c->lock);
    if (bad) {
        pthread_mutex_unlock(&c->poll_lock);
        pthread_mutex_unlock(&s->send_mutex);
        hy2_set_error("stream closed");
        return -1;
    }

    /* quicly_streambuf_egress_write only appends to the send buffer (the poll
     * thread does the actual transmission), so a single call always takes
     * everything. The old code gated this on quicly_can_send_data(conn, NULL),
     * which dereferences the NULL send context and would have crashed. */
    int rc = quicly_streambuf_egress_write(s->qstream, data, len);
    if (rc == 0)
        rc = quicly_stream_sync_sendbuf(s->qstream, 1);
    pthread_mutex_unlock(&c->poll_lock);
    pthread_mutex_unlock(&s->send_mutex);

    if (rc != 0) {
        hy2_set_error("quicly_streambuf_egress_write: %d", rc);
        return -1;
    }
    h3_kick(c);
    return 0;
}

int hy2_read(hy2_handle_t handle, hy2_stream_t stream, uint8_t *buf, size_t capacity, int timeout_ms)
{
    if (buf == NULL || capacity == 0) {
        hy2_set_error("bad read buf");
        return -1;
    }
    struct hy2_client *c = lookup_client(handle);
    if (c == NULL) {
        hy2_set_error("invalid handle %d", handle);
        return -1;
    }
    if (stream < 0 || stream >= HY2_MAX_STREAMS_PER_CLIENT) {
        hy2_set_error("invalid stream %d", stream);
        return -1;
    }
    struct hy2_stream_slot *s = &c->streams[stream];

    /* timeout_ms <= 0 means "poll once, do not block": the caller (the TUN
     * relay's pump loop) polls every few milliseconds on the ArkTS side and
     * sleeps there, which costs no libuv pool thread. Treating 0 as "default
     * 30 seconds" made every poll block for half a minute and then fail with
     * "read timeout", which the ArkTS layer reports as a dead connection - it
     * tore down healthy pooled QUIC connections while their streams were idle. */
    int64_t deadline = hy2_monotonic_ms() + (timeout_ms > 0 ? timeout_ms : 0);
    for (;;) {
        int dead = 0, fatal = 0, got = 0, drained = 0;
        size_t take = 0;

        /* The ingress peek/shift are quicly calls, hence poll_lock. It is
         * dropped again before sleeping so the poll thread can make progress. */
        pthread_mutex_lock(&c->poll_lock);
        pthread_mutex_lock(&c->lock);
        if (!s->used) {
            dead = 1;
        } else if (s->fatal) {
            dead = 1;
            fatal = 1;
        } else if (s->qstream != NULL) {
            ptls_iovec_t peek = quicly_streambuf_ingress_get(s->qstream);
            if (peek.len > 0) {
                take = peek.len < capacity ? peek.len : capacity;
                memcpy(buf, peek.base, take);
                quicly_streambuf_ingress_shift(s->qstream, take);
                got = 1;
            } else if (s->eof || quicly_recvstate_transfer_complete(&s->qstream->recvstate)) {
                /* Peer FIN'd and every byte has been handed to the caller. */
                drained = 1;
            }
        }
        pthread_mutex_unlock(&c->lock);
        pthread_mutex_unlock(&c->poll_lock);

        if (got)
            return (int)take;
        if (dead) {
            if (fatal) {
                hy2_set_error("stream reset");
                return -1;
            }
            return 0;
        }
        if (drained)
            return 0;

        int64_t left = deadline - hy2_monotonic_ms();
        if (left <= 0) {
            /* Both poll mode and an expired blocking wait report "no bytes", not
             * an error. hy2_client.h documents it that way, and the ArkTS side
             * depends on it: a -1 here makes Stream.readSome treat an idle but
             * healthy stream as a dead connection, and DohClient - which polls
             * with a 100 ms timeout - tore down a working QUIC connection on
             * every single query. Whether the peer really hung up is asked
             * separately through hy2_stream_eof(). */
            return 0;
        }
        if (left > 100) left = 100;
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += left / 1000;
        ts.tv_nsec += (left % 1000) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
        pthread_mutex_lock(&c->lock);
        if (s->used && !s->fatal)
            pthread_cond_timedwait(&s->read_cond, &c->lock, &ts);
        pthread_mutex_unlock(&c->lock);
    }
}

/* ---------------------------- UDP relay (datagram) ---------------------------- */

/* Formats "host:port" the way Hysteria2 expects it on the wire: bare IPv6
 * literals are bracketed so the proxy's SplitHostPort can parse them. */
static void format_addr(char *out, size_t cap, const char *host, uint16_t port)
{
    if (strchr(host, ':') != NULL && host[0] != '[') {
        snprintf(out, cap, "[%s]:%u", host, (unsigned)port);
    } else {
        snprintf(out, cap, "%s:%u", host, (unsigned)port);
    }
}

/* Finds the session bound to addr, or claims a free slot for it. Caller holds
 * c->lock. Returns NULL when every slot is taken. */
static struct hy2_udp_session *udp_session_for(struct hy2_client *c, const char *addr)
{
    for (int i = 0; i < HY2_MAX_UDP_SESSIONS; ++i) {
        if (c->udp_sessions[i].used && strcmp(c->udp_sessions[i].addr, addr) == 0)
            return &c->udp_sessions[i];
    }
    for (int i = 0; i < HY2_MAX_UDP_SESSIONS; ++i) {
        if (!c->udp_sessions[i].used) {
            struct hy2_udp_session *s = &c->udp_sessions[i];
            s->used = 1;
            /* Session IDs must be unique per client and non-zero; the proxy
             * treats an unknown ID as a new session, so wrapping is harmless. */
            if (++c->next_session_id == 0)
                c->next_session_id = 1;
            s->id = c->next_session_id;
            s->next_packet_id = 0;
            snprintf(s->addr, sizeof(s->addr), "%s", addr);
            return s;
        }
    }
    return NULL;
}

int hy2_udp_send(hy2_handle_t handle, const char *host, uint16_t port, const uint8_t *data, size_t len)
{
    if (host == NULL || (data == NULL && len > 0)) {
        hy2_set_error("bad udp arguments");
        return -1;
    }
    struct hy2_client *c = lookup_client(handle);
    if (c == NULL) {
        hy2_set_error("invalid handle %d", handle);
        return -1;
    }

    char addr[300];
    format_addr(addr, sizeof(addr), host, port);

    pthread_mutex_lock(&c->lock);
    if (c->udp_unsupported) {
        pthread_mutex_unlock(&c->lock);
        hy2_set_error("the proxy does not relay UDP (Hysteria-UDP: false)");
        return -1;
    }
    struct hy2_udp_session *s = udp_session_for(c, addr);
    if (s == NULL) {
        pthread_mutex_unlock(&c->lock);
        hy2_set_error("no free UDP session slot");
        return -1;
    }
    uint32_t session_id = s->id;
    uint16_t packet_id = s->next_packet_id++;
    pthread_mutex_unlock(&c->lock);

    hy2_buf_t b;
    hy2_buf_init(&b);
    int rc = -1;
    /* [uint32] Session ID, big-endian per the protocol. */
    uint8_t hdr[8];
    hdr[0] = (uint8_t)(session_id >> 24);
    hdr[1] = (uint8_t)(session_id >> 16);
    hdr[2] = (uint8_t)(session_id >> 8);
    hdr[3] = (uint8_t)session_id;
    hdr[4] = (uint8_t)(packet_id >> 8);
    hdr[5] = (uint8_t)packet_id;
    hdr[6] = 0; /* Fragment ID */
    hdr[7] = 1; /* Fragment count: 1 means "not fragmented" */
    if (hy2_buf_put(&b, hdr, sizeof(hdr)) != 0)
        goto Exit;
    if (hy2_buf_put_quicint(&b, (uint64_t)strlen(addr)) != 0)
        goto Exit;
    if (hy2_buf_put(&b, addr, strlen(addr)) != 0)
        goto Exit;
    if (hy2_buf_put(&b, data, len) != 0)
        goto Exit;

    pthread_mutex_lock(&c->poll_lock);
    if (c->qconn == NULL) {
        pthread_mutex_unlock(&c->poll_lock);
        hy2_set_error("connection closed");
        goto Exit;
    }
    ptls_iovec_t vec = ptls_iovec_init(b.base, b.len);
    /* Datagram frames bypass congestion control and may be dropped under
     * amplification limits; that matches UDP semantics, so a short return here
     * is not an error. The peer's advertised limit is what quicly checks before
     * writing the frame, so report both sides: a zero or too small value is the
     * difference between "the proxy dropped it" and "we never sent it". */
    {
        const quicly_transport_parameters_t *peer = quicly_get_remote_transport_parameters(c->qconn);
        uint16_t peer_max = peer != NULL ? peer->max_datagram_frame_size : 0;
        hy2_dbg("udp send %zu bytes to %s (peer max datagram=%u, ours=%u)",
                b.len, addr, (unsigned)peer_max,
                (unsigned)c->ctx.transport_params.max_datagram_frame_size);
        /* RFC 9221 section 3: a peer that did not send the transport parameter
         * does not support DATAGRAM at all. quicly would then drop every frame
         * silently, so surface it instead of pretending the datagram was sent. */
        if (peer_max == 0) {
            pthread_mutex_unlock(&c->poll_lock);
            hy2_set_error("the proxy did not advertise QUIC DATAGRAM support");
            goto Exit;
        }
        if (b.len > peer_max) {
            pthread_mutex_unlock(&c->poll_lock);
            hy2_set_error("udp payload of %zu bytes exceeds the proxy's datagram limit of %u",
                          b.len, (unsigned)peer_max);
            goto Exit;
        }
    }
    quicly_send_datagram_frames(c->qconn, &vec, 1);
    pthread_mutex_unlock(&c->poll_lock);
    rc = (int)session_id;

Exit:
    hy2_buf_free(&b);
    if (rc >= 0)
        h3_kick(c);
    return rc;
}

int hy2_udp_recv(hy2_handle_t handle, uint32_t *out_session, uint8_t *buf, size_t capacity, int timeout_ms)
{
    if (buf == NULL || capacity == 0 || out_session == NULL) {
        hy2_set_error("bad udp recv buffer");
        return -1;
    }
    struct hy2_client *c = lookup_client(handle);
    if (c == NULL) {
        hy2_set_error("invalid handle %d", handle);
        return -1;
    }

    int64_t deadline = hy2_monotonic_ms() + (timeout_ms > 0 ? timeout_ms : 30000);
    for (;;) {
        pthread_mutex_lock(&c->lock);
        for (int i = 0; i < HY2_MAX_UDP_REPLIES; ++i) {
            if (!c->udp_replies[i].used)
                continue;
            size_t take = c->udp_replies[i].len < capacity ? c->udp_replies[i].len : capacity;
            memcpy(buf, c->udp_replies[i].data, take);
            *out_session = c->udp_replies[i].session_id;
            free(c->udp_replies[i].data);
            c->udp_replies[i].data = NULL;
            c->udp_replies[i].used = 0;
            c->udp_replies[i].len = 0;
            pthread_mutex_unlock(&c->lock);
            return (int)take;
        }
        int closed = (c->state == HY2_STATE_CLOSED);
        pthread_mutex_unlock(&c->lock);
        if (closed) {
            hy2_set_error("connection closed");
            return -1;
        }

        int64_t left = deadline - hy2_monotonic_ms();
        if (left <= 0)
            return 0; /* idle timeout: not an error, the caller just polls again */
        if (left > 100) left = 100;
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += left / 1000;
        ts.tv_nsec += (left % 1000) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
        pthread_mutex_lock(&c->lock);
        if (c->state != HY2_STATE_CLOSED)
            pthread_cond_timedwait(&c->udp_cond, &c->lock, &ts);
        pthread_mutex_unlock(&c->lock);
    }
}

int hy2_udp_close(hy2_handle_t handle, uint32_t session_id)
{
    struct hy2_client *c = lookup_client(handle);
    if (c == NULL) return -1;
    pthread_mutex_lock(&c->lock);
    for (int i = 0; i < HY2_MAX_UDP_SESSIONS; ++i) {
        if (c->udp_sessions[i].used && c->udp_sessions[i].id == session_id) {
            /* No teardown frame exists in the protocol: forgetting the ID is all
             * a client can do, the proxy expires the binding on its own. */
            c->udp_sessions[i].used = 0;
            pthread_mutex_unlock(&c->lock);
            return 0;
        }
    }
    pthread_mutex_unlock(&c->lock);
    return 0;
}

int hy2_stream_eof(hy2_handle_t handle, hy2_stream_t stream)
{
    struct hy2_client *c = lookup_client(handle);
    if (c == NULL) return 1;
    if (stream < 0 || stream >= HY2_MAX_STREAMS_PER_CLIENT) return 1;
    struct hy2_stream_slot *s = &c->streams[stream];

    int eof = 1;
    pthread_mutex_lock(&c->poll_lock);
    pthread_mutex_lock(&c->lock);
    if (s->used) {
        if (s->fatal) {
            eof = 1;
        } else if (s->qstream != NULL) {
            /* Only report EOF once the ingress buffer has been drained: the peer
             * may FIN while bytes are still queued for the caller. */
            ptls_iovec_t peek = quicly_streambuf_ingress_get(s->qstream);
            eof = peek.len == 0 && (s->eof || quicly_recvstate_transfer_complete(&s->qstream->recvstate));
        }
    }
    pthread_mutex_unlock(&c->lock);
    pthread_mutex_unlock(&c->poll_lock);
    return eof;
}

int hy2_close_stream(hy2_handle_t handle, hy2_stream_t stream)
{
    struct hy2_client *c = lookup_client(handle);
    if (c == NULL) return -1;
    if (stream < 0 || stream >= HY2_MAX_STREAMS_PER_CLIENT) return -1;
    struct hy2_stream_slot *s = &c->streams[stream];

    pthread_mutex_lock(&c->poll_lock);
    pthread_mutex_lock(&c->lock);
    /* quicly_reset_stream() must not run twice on the same stream (it asserts
     * in debug builds and corrupts the send state otherwise), so the fatal flag
     * doubles as the "already reset" marker. */
    if (s->qstream != NULL && !s->fatal) {
        quicly_reset_stream(s->qstream, QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE(0));
        s->fatal = 1;
        s->eof = 1;
        pthread_cond_broadcast(&s->read_cond);
        pthread_cond_broadcast(&s->send_cond);
    }
    pthread_mutex_unlock(&c->lock);
    pthread_mutex_unlock(&c->poll_lock);
    h3_kick(c);
    return 0;
}

int hy2_close(hy2_handle_t handle)
{
    if (handle < 0 || handle >= HY2_MAX_CLIENTS) return -1;
    /* g_slot_lock must be held *before* the slot is marked free, otherwise a
     * concurrent hy2_create() can grab the slot in the gap between "used = 0"
     * and "client_destroy() finished joining the poll thread", memset the struct
     * and kill the process. Lock order is always g_slot_lock -> g_clients_lock. */
    pthread_mutex_lock(&g_slot_lock);
    /* Claim the slot first: two threads closing the same handle would otherwise
     * both run client_destroy() and free the same quicly connection twice. */
    pthread_mutex_lock(&g_clients_lock);
    struct hy2_client *c = &g_clients[handle];
    int valid = c->used;
    if (valid)
        c->used = 0;
    pthread_mutex_unlock(&g_clients_lock);
    if (!valid) {
        pthread_mutex_unlock(&g_slot_lock);
        return -1;
    }
    client_destroy(c);
    pthread_mutex_unlock(&g_slot_lock);
    return 0;
}

hy2_state_t hy2_state(hy2_handle_t handle)
{
    struct hy2_client *c = lookup_client(handle);
    if (c == NULL) return HY2_STATE_IDLE;
    pthread_mutex_lock(&c->lock);
    hy2_state_t s = c->state;
    pthread_mutex_unlock(&c->lock);
    return s;
}

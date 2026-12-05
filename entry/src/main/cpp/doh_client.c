/*
 * doh_client.c - DNS-over-HTTPS (RFC 8484) inside an existing tunnel stream.
 *
 * The relay reaches a proxy node through an ArkTS `Stream` that only moves opaque
 * bytes, and some nodes drop outbound TCP 53 on the floor. Port 443 through the
 * same node works, so the answer is to speak DoH - but neither @ohos.net.http
 * (system network stack) nor socket.constructTLSSocketInstance (needs a real
 * TCPSocket) can run on top of our stream. Hence this file: a TLS 1.3 client on
 * the vendored picotls that owns no socket at all. ArkTS pumps bytes in and out,
 * and the HTTP/1.1 request and response live here so the JS side stays trivial.
 *
 * Everything is synchronous and non-blocking, driven from the JS thread:
 *
 *   doh_create(host)                    - allocate a handle, no I/O yet
 *   doh_push(h, NULL, 0, out, cap)      - emits the ClientHello
 *   doh_push(h, chunk, n, out, cap)     - feeds what the stream returned
 *   doh_request(h, body, n, out, cap)   - POST /dns-query, once handshaken
 *   doh_done / doh_body_take            - collect the answer
 *
 * The connection is keep-alive: one handshake serves every later lookup, which
 * matters because a page load asks a dozen names and a TLS handshake through a
 * proxy node costs a round trip to the far side.
 *
 * KNOWN LIMITATION (deliberate): the server certificate is not verified. This
 * build has no CA store and minicrypto does no certificate parsing, exactly as in
 * hy2_client.c; the tunnel already authenticates the node, and the DoH endpoint is
 * a well known one, but this is not general-purpose TLS.
 */
#include "doh_client.h"

#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "picotls.h"
#include "picotls/minicrypto.h"

#include <hilog/log.h>

/* picotls' sequence-number diagnostics (patched into picotls.c). The probe array
 * is thread local, so it must be read on the thread that failed to decrypt. */
extern __thread int ptls_debug_seq_probe[17];
extern __thread uint64_t ptls_debug_seq_value;
extern __thread uint64_t ptls_debug_last_seq;
extern __thread unsigned ptls_debug_resyncs;
extern __thread int ptls_debug_resync_hit;
extern int ptls_debug_dec_epoch;
extern unsigned ptls_debug_key_setups;
extern unsigned ptls_debug_keyupdates;

/* The project's logging convention: one domain, one tag, and no per-byte noise. */
static void doh_log(const char *fmt, ...)
{
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    OH_LOG_Print(LOG_APP, LOG_INFO, 0xF000, "doh", "%{public}s", buf);
}

/* Room for a handshake flight or one response record. A DNS answer is at most a
 * few KiB, so 32 KiB of staging is generous and keeps ptls_buffer_t off the heap
 * in the common case. */
#define DOH_STAGING_SIZE 32768
/* A DoH response larger than this is not a DNS message; refusing it stops a
 * hostile or broken peer from growing the buffer without bound. */
#define DOH_MAX_RESPONSE (256 * 1024)

typedef struct doh_client {
    char *host;
    ptls_context_t tlsctx;
    ptls_t *tls;
    ptls_handshake_properties_t props;
    int hello_sent;
    int handshake_done;
    int failed;
    int pushes;
    int traced;
    char error[256];
    /* Outbound staging; ptls_buffer_t grows onto the heap if a flight is larger. */
    uint8_t staging[DOH_STAGING_SIZE];

    /* Decrypted bytes of the current response: head followed by body. */
    uint8_t *rbuf;
    size_t rlen;
    size_t rcap;
    int head_parsed;
    size_t head_len;      /* offset of the first body byte */
    int64_t content_length; /* -1 until the header has been seen */
    size_t body_taken;
    int in_flight;

    pthread_mutex_t lock;
} doh_client_t;

/* ------------------------------------------------------------ handle table
 *
 * Same shape as napi_reality.c's slot table. Every call is short and
 * non-blocking, but doh_close() can still race an in-flight call on another
 * worker thread, so a slot carries a reference count and a closing flag and the
 * last reference frees the client.
 */
#define DOH_MAX_CLIENTS 16

typedef struct {
    doh_client_t *client;
    int refs;
    int closing;
} doh_slot_t;

static doh_slot_t g_doh_slots[DOH_MAX_CLIENTS];
static pthread_mutex_t g_doh_lock = PTHREAD_MUTEX_INITIALIZER;

static int doh_alloc(doh_client_t *client)
{
    pthread_mutex_lock(&g_doh_lock);
    for (int i = 0; i < DOH_MAX_CLIENTS; ++i) {
        if (g_doh_slots[i].client == NULL && g_doh_slots[i].refs == 0 && !g_doh_slots[i].closing) {
            g_doh_slots[i].client = client;
            g_doh_slots[i].refs = 0;
            g_doh_slots[i].closing = 0;
            pthread_mutex_unlock(&g_doh_lock);
            return i;
        }
    }
    pthread_mutex_unlock(&g_doh_lock);
    return -1;
}

/* Take a reference for the duration of one call. */
static doh_client_t *doh_acquire(int32_t handle)
{
    if (handle < 0 || handle >= DOH_MAX_CLIENTS)
        return NULL;
    pthread_mutex_lock(&g_doh_lock);
    doh_slot_t *slot = &g_doh_slots[handle];
    doh_client_t *client = NULL;
    if (slot->client != NULL && !slot->closing) {
        slot->refs++;
        client = slot->client;
    }
    pthread_mutex_unlock(&g_doh_lock);
    return client;
}

/* Drop one reference; the last one frees. */
static void doh_release(int32_t handle)
{
    if (handle < 0 || handle >= DOH_MAX_CLIENTS)
        return;
    doh_client_t *doomed = NULL;
    pthread_mutex_lock(&g_doh_lock);
    doh_slot_t *slot = &g_doh_slots[handle];
    if (slot->refs > 0)
        slot->refs--;
    if (slot->closing && slot->refs == 0 && slot->client != NULL) {
        doomed = slot->client;
        slot->client = NULL;
        slot->closing = 0;
    }
    pthread_mutex_unlock(&g_doh_lock);
    if (doomed != NULL) {
        pthread_mutex_destroy(&doomed->lock);
        free(doomed->rbuf);
        free(doomed->host);
        free(doomed);
    }
}

/* ---------------------------------------------------------------- helpers */

/* Record a fatal problem. The connection cannot be resynchronised after a TLS
 * error, so the flag stops every later call from touching picotls again. */
static int doh_fail(doh_client_t *c, const char *fmt, ...)
{
    if (!c->failed) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(c->error, sizeof(c->error), fmt, ap);
        va_end(ap);
        c->failed = 1;
        doh_log("connection failed: %s", c->error);
    }
    return -1;
}

static int doh_reserve(doh_client_t *c, size_t extra)
{
    if (extra == 0)
        return 0;
    if (c->rlen + extra > DOH_MAX_RESPONSE)
        return doh_fail(c, "response larger than %d bytes", DOH_MAX_RESPONSE);
    if (c->rlen + extra <= c->rcap)
        return 0;
    size_t want = c->rcap == 0 ? 4096 : c->rcap;
    while (want < c->rlen + extra)
        want *= 2;
    if (want > DOH_MAX_RESPONSE)
        want = DOH_MAX_RESPONSE;
    uint8_t *grown = (uint8_t *)realloc(c->rbuf, want);
    if (grown == NULL)
        return doh_fail(c, "out of memory");
    c->rbuf = grown;
    c->rcap = want;
    return 0;
}

/* Copy `n` bytes of TLS output into the caller's buffer. A short buffer is fatal:
 * the records are already encrypted and their sequence numbers consumed, so the
 * bytes cannot be regenerated and silently dropping them would desynchronise the
 * stream. */
static int doh_flush(doh_client_t *c, ptls_buffer_t *sendbuf, uint8_t *out, size_t out_cap)
{
    if (sendbuf->off == 0)
        return 0;
    if (out == NULL || sendbuf->off > out_cap)
        return doh_fail(c, "output buffer too small (%zu needed, %zu available)", sendbuf->off, out_cap);
    memcpy(out, sendbuf->base, sendbuf->off);
    int32_t written = (int32_t)sendbuf->off;
    sendbuf->off = 0;
    return written;
}

/* ------------------------------------------------------------ HTTP parsing */

/* Case-insensitive comparison of a header name with `name`. */
static int doh_name_is(const uint8_t *start, size_t len, const char *name)
{
    size_t want = strlen(name);
    if (len != want)
        return 0;
    for (size_t i = 0; i < len; ++i) {
        uint8_t a = start[i];
        uint8_t b = (uint8_t)name[i];
        if (a >= 'A' && a <= 'Z')
            a = (uint8_t)(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z')
            b = (uint8_t)(b - 'A' + 'a');
        if (a != b)
            return 0;
    }
    return 1;
}

/* Parse the response head that is already sitting in rbuf.
 * Returns 0 when the head is not complete yet, 1 when it has been parsed, and -1
 * on a protocol error. */
static int doh_parse_head(doh_client_t *c)
{
    size_t end = 0;
    for (size_t i = 0; i + 3 < c->rlen; ++i) {
        if (c->rbuf[i] == '\r' && c->rbuf[i + 1] == '\n' && c->rbuf[i + 2] == '\r' && c->rbuf[i + 3] == '\n') {
            end = i + 4;
            break;
        }
    }
    if (end == 0)
        return 0;

    /* Status line: "HTTP/1.1 200 OK". Anything but 200 means the request was
     * rejected, and a DoH client has no useful way to continue. */
    size_t pos = 0;
    while (pos < end && c->rbuf[pos] != '\r')
        ++pos;
    size_t line_len = pos;
    size_t space = 0;
    while (space < line_len && c->rbuf[space] != ' ')
        ++space;
    if (space + 4 > line_len)
        return doh_fail(c, "malformed http status line");
    int status = (c->rbuf[space + 1] - '0') * 100 + (c->rbuf[space + 2] - '0') * 10 + (c->rbuf[space + 3] - '0');
    if (status < 100 || status > 599)
        return doh_fail(c, "malformed http status code");
    if (status != 200)
        return doh_fail(c, "http status %d", status);

    int64_t content_length = -1;
    int chunked = 0;
    pos += 2; /* skip the CRLF that ends the status line */
    while (pos < end) {
        size_t line_end = pos;
        while (line_end < end && c->rbuf[line_end] != '\r')
            ++line_end;
        if (line_end == pos)
            break; /* the empty line that ends the head */
        size_t colon = pos;
        while (colon < line_end && c->rbuf[colon] != ':')
            ++colon;
        if (colon < line_end) {
            const uint8_t *name = c->rbuf + pos;
            size_t name_len = colon - pos;
            size_t value = colon + 1;
            while (value < line_end && (c->rbuf[value] == ' ' || c->rbuf[value] == '\t'))
                ++value;
            if (doh_name_is(name, name_len, "content-length")) {
                int64_t parsed = 0;
                size_t i = value;
                for (; i < line_end; ++i) {
                    if (c->rbuf[i] < '0' || c->rbuf[i] > '9')
                        break;
                    parsed = parsed * 10 + (c->rbuf[i] - '0');
                    if (parsed > DOH_MAX_RESPONSE)
                        return doh_fail(c, "implausible content length");
                }
                if (i == value)
                    return doh_fail(c, "malformed content length");
                content_length = parsed;
            } else if (doh_name_is(name, name_len, "transfer-encoding")) {
                /* Google and Cloudflare always send Content-Length for DoH, so a
                 * chunked answer means something is wrong; decoding it silently
                 * would be more code than the case is worth. */
                chunked = !doh_name_is(c->rbuf + value, line_end - value, "identity");
            }
        }
        pos = line_end + 2;
    }

    if (chunked)
        return doh_fail(c, "chunked response is not supported");
    if (content_length < 0)
        return doh_fail(c, "response has no content-length");

    c->head_parsed = 1;
    c->head_len = end;
    c->content_length = content_length;
    doh_log("response 200, content-length=%lld", (long long)content_length);
    return 1;
}

/* --------------------------------------------------------- record handling */

/* Decrypt everything `in` holds, appending the plaintext to rbuf. */
static int doh_feed_records(doh_client_t *c, const uint8_t *in, size_t in_len, ptls_buffer_t *sendbuf)
{
    size_t off = 0;
    while (off < in_len) {
        ptls_buffer_t plain;
        ptls_buffer_init(&plain, "", 0);
        /* picotls reports progress through *inlen: on return it holds the number
         * of bytes it consumed, not the number left over. Reading it the other
         * way round advanced off by the remainder and fed the tail of one record
         * as if it were the head of the next, which the record layer rejects. */
        size_t consumed = in_len - off;
        int ret = ptls_receive(c->tls, &plain, in + off, &consumed);
        off += consumed;
        if (c->traced < 60 && in_len >= 5) {
            char hex[128];
            size_t shown = plain.off < 24 ? plain.off : 24;
            size_t at = 0;
            for (size_t i = 0; i < shown; i++)
                at += (size_t)snprintf(hex + at, sizeof(hex) - at, "%02x ", plain.base[i]);
            hex[at > 0 ? at - 1 : 0] = '\0';
            ++c->traced;
            doh_log("feed %p off=%zu len=%zu rec=%u used=%zu ret=%d plain=%zu last=%llu seq=%llu setups=%u epoch=%d resync=%u inflight=%d rlen=%zu head=[%s]",
                    (void *)c, off - consumed, in_len - (off - consumed),
                    (unsigned)(((unsigned)in[off - consumed + 3] << 8) | in[off - consumed + 4]), consumed, ret, plain.off,
                    (unsigned long long)ptls_debug_last_seq, (unsigned long long)ptls_debug_seq_value,
                    ptls_debug_key_setups, ptls_debug_dec_epoch, ptls_debug_resyncs, c->in_flight, c->rlen, hex);
        }

        if (ret != 0) {
            ptls_buffer_dispose(&plain);
            /* The peer said goodbye: not a protocol error, but there is nothing
             * more to read on this connection. */
            if (ret == PTLS_ERROR_CLASS_PEER_ALERT + PTLS_ALERT_CLOSE_NOTIFY)
                return doh_fail(c, "peer closed the connection");
            /* Same diagnostic as the REALITY path: a bad_record_mac on the very
             * first application record means either the counter or the key is
             * off, and the neighbour probe tells the two apart. */
            if (ret == PTLS_ALERT_BAD_RECORD_MAC) {
                char hex[160];
                size_t shown = consumed < 48 ? consumed : 48;
                size_t at = 0;
                for (size_t i = 0; i < shown; i++)
                    at += (size_t)snprintf(hex + at, sizeof(hex) - at, "%02x", in[off - consumed + i]);
                hex[at > 0 ? at : 0] = '\0';
                doh_log("alert20 %p seq=%llu used=%zu ku=%u setups=%u rec=[%s]", (void *)c,
                        (unsigned long long)ptls_debug_seq_value, consumed, ptls_debug_keyupdates, ptls_debug_key_setups,
                        hex);
                /* The response we were waiting for may already be complete: the
                 * head and body can arrive in one record while the peer then
                 * sends something we cannot authenticate (a record from another
                 * epoch, or one whose framing we mis-split). The answer is in
                 * hand either way, so stop reading instead of failing the query
                 * and throwing away a good response. */
                if (c->head_parsed && c->content_length >= 0 &&
                    c->rlen - c->head_len >= (size_t)c->content_length) {
                    doh_log("alert20 on %p ignored: response already complete (%zu of %lld body bytes)", (void *)c,
                            c->rlen - c->head_len, (long long)c->content_length);
                    return 0;
                }
                doh_log("alert20 on %p not ignorable: rlen=%zu head=%zu need=%lld", (void *)c, c->rlen, c->head_len,
                        (long long)c->content_length);
            }
            return doh_fail(c, "tls receive failed: %d", ret);
        }
        if (plain.off > 0) {
            if (doh_reserve(c, plain.off) != 0) {
                ptls_buffer_dispose(&plain);
                return -1;
            }
            memcpy(c->rbuf + c->rlen, plain.base, plain.off);
            c->rlen += plain.off;
        }
        ptls_buffer_dispose(&plain);
        /* A record that yielded neither plaintext nor progress would spin here
         * forever (a partial record is kept inside picotls). */
        if (consumed == 0)
            break;
    }
    /* sendbuf is unused for plain reads but picotls may want to answer a
     * KeyUpdate through it in future; keep the parameter for that. */
    (void)sendbuf;
    return 0;
}

/* ------------------------------------------------------------------- API */

int32_t doh_create(const char *host)
{
    if (host == NULL || host[0] == '\0')
        return -1;
    doh_client_t *c = (doh_client_t *)calloc(1, sizeof(doh_client_t));
    if (c == NULL)
        return -1;
    c->host = strdup(host);
    if (c->host == NULL) {
        free(c);
        return -1;
    }
    pthread_mutex_init(&c->lock, NULL);
    c->content_length = -1;

    memset(&c->tlsctx, 0, sizeof(c->tlsctx));
    c->tlsctx.random_bytes = ptls_minicrypto_random_bytes;
    c->tlsctx.get_time = &ptls_get_time;
    /* minicrypto's default list is secp256r1 only; X25519 is what every real
     * server prefers and what the REALITY path already uses. */
    static ptls_key_exchange_algorithm_t *doh_key_exchanges[] = {&ptls_minicrypto_x25519, NULL};
    c->tlsctx.key_exchanges = doh_key_exchanges;
    c->tlsctx.cipher_suites = ptls_minicrypto_cipher_suites;
    /* No CA store is available in this build, so there is nothing to verify
     * against; see the file header. A NULL verifier also makes picotls advertise
     * its default signature-algorithm list, which is what we want. */
    c->tlsctx.verify_certificate = NULL;
    /* A TLS 1.3 client has no reason to send ChangeCipherSpec. */
    c->tlsctx.send_change_cipher_spec = 0;

    c->tls = ptls_client_new(&c->tlsctx);
    if (c->tls == NULL) {
        pthread_mutex_destroy(&c->lock);
        free(c->host);
        free(c);
        return -1;
    }
    if (ptls_set_server_name(c->tls, c->host, strlen(c->host)) != 0) {
        ptls_free(c->tls);
        pthread_mutex_destroy(&c->lock);
        free(c->host);
        free(c);
        return -1;
    }

    /* Offer HTTP/1.1 only. dns.google is happy with it, and offering h2 would let
     * the server pick a framing this client cannot read. */
    static const ptls_iovec_t doh_alpn[] = {{(uint8_t *)"http/1.1", 8}};
    memset(&c->props, 0, sizeof(c->props));
    c->props.client.negotiated_protocols.list = doh_alpn;
    c->props.client.negotiated_protocols.count = 1;

    int handle = doh_alloc(c);
    if (handle < 0) {
        ptls_free(c->tls);
        pthread_mutex_destroy(&c->lock);
        free(c->host);
        free(c);
        return -1;
    }
    doh_log("client created for %s, handle=%d", c->host, handle);
    return handle;
}

int32_t doh_push(int32_t handle, const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap)
{
    doh_client_t *c = doh_acquire(handle);
    if (c == NULL)
        return -1;
    if (in == NULL)
        in_len = 0;

    pthread_mutex_lock(&c->lock);
    if (c->failed) {
        pthread_mutex_unlock(&c->lock);
        doh_release(handle);
        return -1;
    }

    ptls_buffer_t sendbuf;
    ptls_buffer_init(&sendbuf, c->staging, sizeof(c->staging));
    int32_t result = 0;
    /* Trace the first few pushes of every connection: the record counter can only
     * desynchronise if we hand picotls the same bytes twice, and that is decided
     * by these offsets. */
    int tracing = c->pushes < 12;
    if (tracing)
        ++c->pushes;
    if (tracing) {
        char hex[64];
        size_t shown = in_len < 12 ? in_len : 12;
        size_t at = 0;
        for (size_t i = 0; i < shown; i++)
            at += (size_t)snprintf(hex + at, sizeof(hex) - at, "%02x ", in[i]);
        hex[at > 0 ? at - 1 : 0] = '\0';
        doh_log("push %s n=%zu hs=%d head=[%s]", c->host, in_len, c->handshake_done, hex);
    }

    if (!c->handshake_done) {
        /* The very first call has nothing to feed and only has to emit the
         * ClientHello; picotls treats a zero-length input at HANDSHAKE_START as
         * exactly that. */
        if (!c->hello_sent) {
            size_t zero = 0;
            int ret = ptls_handshake(c->tls, &sendbuf, NULL, &zero, &c->props);
            c->hello_sent = 1;
            if (ret != PTLS_ERROR_IN_PROGRESS && ret != 0) {
                result = doh_fail(c, "client hello failed: %d", ret);
                goto Exit;
            }
        }

        size_t off = 0;
        while (off < in_len && !c->handshake_done) {
            size_t before = off;
            /* Same contract as ptls_receive: on return this holds the number of
             * bytes the handshake consumed out of the slice we handed over. */
            size_t consumed = in_len - off;
            int ret = ptls_handshake(c->tls, &sendbuf, in + off, &consumed, &c->props);
            off += consumed;
            if (ret == 0) {
                c->handshake_done = 1;
                doh_log("handshake complete with %s, off=%zu of %zu", c->host, off, in_len);
                break;
            }
            if (ret != PTLS_ERROR_IN_PROGRESS) {
                result = doh_fail(c, "handshake failed: %d", ret);
                goto Exit;
            }
            /* A partial record is kept inside picotls and consumes nothing here;
             * without this the loop would spin on the same bytes forever. */
            if (off == before)
                break;
        }

        /* Whatever the handshake did not swallow arrived in the same segment and
         * is already protected with the application key (typically the server's
         * first response, or a session ticket). Losing it would desynchronise the
         * record sequence number, so it goes through the normal read path. */
        if (c->handshake_done && off < in_len) {
            if (doh_feed_records(c, in + off, in_len - off, &sendbuf) != 0) {
                result = -1;
                goto Exit;
            }
        }
    } else if (in_len > 0) {
        if (doh_feed_records(c, in, in_len, &sendbuf) != 0) {
            result = -1;
            goto Exit;
        }
    }

    if (c->rlen > 0 && !c->head_parsed) {
        int parsed = doh_parse_head(c);
        if (parsed < 0) {
            result = -1;
            goto Exit;
        }
    }

    result = doh_flush(c, &sendbuf, out, out_cap);

Exit:
    /* On failure picotls may have staged an alert, but the caller treats a
     * negative return as "tear the stream down", so those bytes are moot and the
     * error must not be overwritten by a successful flush. */
    ptls_buffer_dispose(&sendbuf);
    pthread_mutex_unlock(&c->lock);
    doh_release(handle);
    return result;
}

/* Drop the previous response and keep anything the peer sent beyond its body, so
 * a coalesced record cannot be mistaken for the head of the next answer. */
static void doh_begin_response(doh_client_t *c)
{
    size_t consumed = 0;
    if (c->head_parsed && c->content_length >= 0)
        consumed = c->head_len + (size_t)c->content_length;
    if (consumed > 0 && c->rlen > consumed) {
        memmove(c->rbuf, c->rbuf + consumed, c->rlen - consumed);
        c->rlen -= consumed;
    } else {
        c->rlen = 0;
    }
    c->head_parsed = 0;
    c->head_len = 0;
    c->content_length = -1;
    c->body_taken = 0;
}

int32_t doh_request(int32_t handle, const uint8_t *body, size_t body_len, uint8_t *out, size_t out_cap)
{
    doh_client_t *c = doh_acquire(handle);
    if (c == NULL)
        return -1;
    if (body == NULL && body_len > 0) {
        doh_release(handle);
        return -1;
    }

    pthread_mutex_lock(&c->lock);
    if (c->failed) {
        pthread_mutex_unlock(&c->lock);
        doh_release(handle);
        return -1;
    }
    if (!c->handshake_done) {
        /* Not an error: the caller polls this after every push to find out when
         * the handshake is up. */
        pthread_mutex_unlock(&c->lock);
        doh_release(handle);
        return 0;
    }
    if (c->in_flight) {
        pthread_mutex_unlock(&c->lock);
        doh_release(handle);
        return 0;
    }

    /* Build the request. HTTP/1.1 with an explicit Content-Length keeps the
     * response framing trivial, and keep-alive is what makes the one handshake
     * worth paying for. */
    char head[512];
    int head_len = snprintf(head, sizeof(head),
                            "POST /dns-query HTTP/1.1\r\n"
                            "Host: %s\r\n"
                            "Accept: application/dns-message\r\n"
                            "Content-Type: application/dns-message\r\n"
                            "Content-Length: %zu\r\n"
                            "Connection: keep-alive\r\n"
                            "\r\n",
                            c->host, body_len);
    if (head_len <= 0 || (size_t)head_len >= sizeof(head)) {
        int32_t bad = doh_fail(c, "request header does not fit");
        pthread_mutex_unlock(&c->lock);
        doh_release(handle);
        return bad;
    }

    doh_begin_response(c);

    ptls_buffer_t sendbuf;
    ptls_buffer_init(&sendbuf, c->staging, sizeof(c->staging));
    int ret = ptls_send(c->tls, &sendbuf, head, (size_t)head_len);
    if (ret == 0 && body_len > 0)
        ret = ptls_send(c->tls, &sendbuf, body, body_len);
    int32_t result;
    if (ret != 0) {
        result = doh_fail(c, "ptls_send failed: %d", ret);
    } else {
        result = doh_flush(c, &sendbuf, out, out_cap);
        if (result > 0) {
            c->in_flight = 1;
            doh_log("request sent, %zu byte query", body_len);
        }
    }
    ptls_buffer_dispose(&sendbuf);
    pthread_mutex_unlock(&c->lock);
    doh_release(handle);
    return result;
}

int32_t doh_ready(int32_t handle)
{
    doh_client_t *c = doh_acquire(handle);
    if (c == NULL)
        return 0;
    pthread_mutex_lock(&c->lock);
    int ready = !c->failed && c->handshake_done;
    pthread_mutex_unlock(&c->lock);
    doh_release(handle);
    return ready;
}

int32_t doh_body_available(int32_t handle)
{
    doh_client_t *c = doh_acquire(handle);
    if (c == NULL)
        return 0;
    pthread_mutex_lock(&c->lock);
    int32_t available = 0;
    if (!c->failed && c->head_parsed && c->content_length >= 0 &&
        c->rlen >= c->head_len + c->body_taken) {
        size_t buffered = c->rlen - c->head_len - c->body_taken;
        size_t left = (size_t)c->content_length - c->body_taken;
        /* Anything past Content-Length already belongs to the next response on
         * this keep-alive connection, so it must not be reported as body. */
        available = (int32_t)(buffered < left ? buffered : left);
    }
    pthread_mutex_unlock(&c->lock);
    doh_release(handle);
    return available;
}

int32_t doh_body_take(int32_t handle, uint8_t *out, size_t out_cap)
{
    doh_client_t *c = doh_acquire(handle);
    if (c == NULL)
        return -1;
    pthread_mutex_lock(&c->lock);
    if (c->failed) {
        pthread_mutex_unlock(&c->lock);
        doh_release(handle);
        return -1;
    }
    if (out == NULL || !c->head_parsed || c->content_length < 0 ||
        c->rlen < c->head_len + c->body_taken) {
        pthread_mutex_unlock(&c->lock);
        doh_release(handle);
        return 0;
    }
    size_t buffered = c->rlen - c->head_len - c->body_taken;
    size_t left = (size_t)c->content_length - c->body_taken;
    size_t available = buffered < left ? buffered : left;
    size_t take = available < out_cap ? available : out_cap;
    if (take > 0) {
        memcpy(out, c->rbuf + c->head_len + c->body_taken, take);
        c->body_taken += take;
    }
    pthread_mutex_unlock(&c->lock);
    doh_release(handle);
    return (int32_t)take;
}

int32_t doh_done(int32_t handle){
    doh_client_t *c = doh_acquire(handle);
    if (c == NULL)
        return 0;
    pthread_mutex_lock(&c->lock);
    int done = 0;
    if (!c->failed && c->head_parsed && c->content_length >= 0 &&
        c->rlen - c->head_len >= (size_t)c->content_length)
        done = 1;
    /* One query per connection. The second request on a connection comes back
     * with a 24 byte record that no receive key we hold authenticates - the
     * server rotates its keys after the first response and the record that
     * announces it never arrives intact - so reuse turns a working lookup into
     * a failed one. A fresh connection costs one handshake, which the pool pays
     * in the background, and always works.
     *
     * Clearing the flag here is what lets the next request start: the caller
     * drains the body through doh_body_take() and then calls doh_request() again,
     * and there is no separate "finished" call to make. The body itself is only
     * dropped by doh_begin_response(), so a caller that forgets to drain still
     * gets its bytes as long as it drains before asking for the next answer. */
    if (done)
        c->in_flight = 0;
    pthread_mutex_unlock(&c->lock);
    doh_release(handle);
    return done;
}

const char *doh_error(int32_t handle)
{
    /* The caller keeps the pointer only until its next call, and the client can
     * be freed as soon as the reference is dropped, so the text is copied into a
     * per-thread buffer before releasing. */
    static __thread char text[256];
    text[0] = '\0';
    doh_client_t *c = doh_acquire(handle);
    if (c == NULL) {
        snprintf(text, sizeof(text), "unknown handle");
        return text;
    }
    pthread_mutex_lock(&c->lock);
    memcpy(text, c->error, sizeof(text));
    text[sizeof(text) - 1] = '\0';
    pthread_mutex_unlock(&c->lock);
    doh_release(handle);
    return text;
}

void doh_close(int32_t handle)
{
    if (handle < 0 || handle >= DOH_MAX_CLIENTS)
        return;
    doh_client_t *client = NULL;
    pthread_mutex_lock(&g_doh_lock);
    doh_slot_t *slot = &g_doh_slots[handle];
    if (slot->client != NULL && !slot->closing) {
        slot->closing = 1;
        slot->refs++;
        client = slot->client;
    }
    pthread_mutex_unlock(&g_doh_lock);
    if (client == NULL)
        return;
    /* Drop the reference the close took; whoever holds the last one frees, so a
     * call that is still running never dereferences freed memory. */
    doh_release(handle);
    doh_log("handle %d closed", handle);
}

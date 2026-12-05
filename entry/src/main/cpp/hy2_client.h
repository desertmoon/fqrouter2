/*
 * hy2_client.h — Hysteria2 client: QUIC/TLS transport + HTTP/3 auth + proxy frames.
 *
 * The layer stack is:
 *   quicly + picotls        QUIC v1 / TLS 1.3 transport (ALPN "h3")
 *   hy2_h3.c                HTTP/3 control streams, QPACK (static-only), HPACK
 *                           Huffman decoding, /auth request
 *   this file               connection lifecycle, stream table, TCPRequest /
 *                           TCPResponse framing, byte forwarding
 *
 * hy2_connect() only returns success once POST /auth answered 233, so a ready
 * client can immediately open proxy streams.
 */
#ifndef HY2_CLIENT_H
#define HY2_CLIENT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Maximum number of concurrent Hysteria2 clients in this process. */
#define HY2_MAX_CLIENTS 32

/* Opaque client handle returned by hy2_create. Value >= 0 on success. */
typedef int hy2_handle_t;

/* Opaque stream handle. Value >= 0 on success. */
typedef int hy2_stream_t;

/* Client state machine — used to decide what the poll loop is doing. */
typedef enum {
    HY2_STATE_IDLE = 0,        /* created, no poll thread yet */
    HY2_STATE_CONNECTING = 1,  /* poll thread is driving handshake */
    HY2_STATE_READY = 2,       /* QUIC connection ready, streams usable */
    HY2_STATE_CLOSED = 3,      /* closed or failed */
} hy2_state_t;

/* Create a new Hysteria2 client.
 * Returns handle >= 0 on success, -1 on failure.
 * Writes host/port/sni/password copies internally — caller can free its strings.
 * `password` is the Hysteria2 auth secret sent as the Hysteria-Auth header; pass
 * NULL or "" for a password-less server.
 * The underlying UDP socket IS opened here (so ArkTS can protect() it before
 * connect); the QUIC handshake happens in hy2_connect(). */
int hy2_create(const char *host, uint16_t port, const char *sni, const char *password);

/* Get the raw UDP socket fd so ArkTS can protect() it before connect().
 * Returns -1 if no socket has been opened yet or handle is invalid. */
int hy2_socket_fd(hy2_handle_t handle);

/* Drive the QUIC handshake and then the HTTP/3 /auth exchange until both are
 * done or the timeout expires. Returns 0 only when the proxy is authenticated
 * and usable, -1 otherwise (see hy2_get_last_error). */
int hy2_connect(hy2_handle_t handle, int timeout_ms);

/* Open a proxied TCP connection to host:port.
 * Sends the Hysteria2 TCPRequest frame, waits for the server's TCPResponse and
 * returns a stream handle >= 0 only when the proxy reported status OK. After
 * that, hy2_write/hy2_read move raw payload bytes for that TCP connection.
 * Returns -1 on failure (refused target, timeout, malformed frame). */
int hy2_open_stream(hy2_handle_t handle, const char *host, uint16_t port);

/* Write exactly len bytes to a stream. Returns 0 on success, -1 on failure.
 * Blocks until all bytes are queued into the QUIC send buffer. */
int hy2_write(hy2_handle_t handle, hy2_stream_t stream, const uint8_t *data, size_t len);

/* Read up to capacity bytes from a stream into buf. Returns number of bytes
 * actually read, 0 when nothing is buffered (with timeout_ms <= 0 that is a
 * non-blocking poll, otherwise the wait expired), or -1 on hard error. EOF is
 * NOT reported here: ask hy2_stream_eof() instead, because a poll returning 0
 * and a peer FIN both look like "no bytes". */
int hy2_read(hy2_handle_t handle, hy2_stream_t stream, uint8_t *buf, size_t capacity, int timeout_ms);

/* Non-zero once the peer has finished the stream (FIN received and every byte
 * handed to the caller) or the stream was reset. Lets the relay tell "idle" from
 * "closed" without treating every empty poll as a hang-up. */
int hy2_stream_eof(hy2_handle_t handle, hy2_stream_t stream);

/* Close a single stream. Safe to call multiple times. */
int hy2_close_stream(hy2_handle_t handle, hy2_stream_t stream);

/* ---- UDP relay (Hysteria2 UDPMessage over QUIC DATAGRAM) ----
 *
 * UDP has no stream and no handshake: the client picks a Session ID per target
 * address, and every datagram carries that ID plus the address inline. The
 * proxy answers with datagram frames that reuse the ID, which is how replies
 * are routed back to the caller's flow.
 *
 * hy2_udp_send() returns the Session ID the payload was sent under (>= 0), or
 * -1 on failure. The first call for a target allocates the session; later calls
 * reuse it, so a QUIC session keeps its NAT binding until hy2_udp_close() or the
 * proxy's idle timer expires it. */
int hy2_udp_send(hy2_handle_t handle, const char *host, uint16_t port, const uint8_t *data, size_t len);

/* Read one buffered reply. Returns the payload length (> 0), 0 when the timeout
 * expired with nothing queued, or -1 on a hard error. `*out_session` receives
 * the Session ID of the flow the reply belongs to. */
int hy2_udp_recv(hy2_handle_t handle, uint32_t *out_session, uint8_t *buf, size_t capacity, int timeout_ms);

/* Forget a session ID. There is no teardown frame in the protocol; the proxy
 * expires the binding itself, this only frees the local slot. */
int hy2_udp_close(hy2_handle_t handle, uint32_t session_id);

/* Close the entire client, teardown QUIC and poll thread, free everything.
 * Safe to call on an already-closed handle. Frees the handle slot. */
int hy2_close(hy2_handle_t handle);

/* Return current client state (thread-safe snapshot). */
hy2_state_t hy2_state(hy2_handle_t handle);

/* Thread-local error buffer — last error from any hy2_* call.
 * Always NUL terminated; empty string = no error. */
const char *hy2_get_last_error(void);

#ifdef __cplusplus
}
#endif

#endif /* HY2_CLIENT_H */

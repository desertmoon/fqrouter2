/*
 * DNS-over-HTTPS (RFC 8484) over an existing tunnel byte stream.
 *
 * The relay already owns a `Stream` that carries raw bytes through the proxy
 * node, but ArkTS has no TLS stack it can drive by hand: the platform TLS socket
 * only wraps a real TCPSocket, and @ohos.net.http goes through the system network
 * stack instead of the tunnel. So the TLS 1.3 record layer lives here, on top of
 * the vendored picotls, and ArkTS only pumps bytes between the stream and this
 * engine.
 *
 * Everything is synchronous and never touches a socket, so the JS thread drives
 * it directly: feed what the stream returned with doh_push(), send back whatever
 * bytes come out, and poll doh_done()/doh_body_take() for the answer.
 */
#ifndef FQROUTER_DOH_CLIENT_H
#define FQROUTER_DOH_CLIENT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Create a client for `host` (used as SNI and as the HTTP Host header). Returns a
 * handle >= 0, or -1 when the client could not be created. No I/O happens here:
 * the ClientHello is only produced by the first doh_push(). */
int32_t doh_create(const char *host);

/* Feed bytes received from the stream.
 *
 * `in` may be NULL with `in_len` 0, which is what emits the ClientHello. The
 * return value is the number of bytes written into `out` that must be sent on the
 * stream, or -1 on failure (see doh_error()). A single call per pump iteration is
 * enough; calling it again with no input simply yields nothing.
 */
int32_t doh_push(int32_t handle, const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap);

/* Start one request once the handshake is up. Returns the number of bytes to send
 * (> 0), 0 when the connection is not ready yet or a response is still pending, or
 * -1 on failure. */
int32_t doh_request(int32_t handle, const uint8_t *body, size_t body_len, uint8_t *out, size_t out_cap);

/* Number of decrypted response-body bytes available for the current request. */
int32_t doh_body_available(int32_t handle);

/* Copy up to `out_cap` response-body bytes out and consume them. Returns the
 * number copied, or -1 on failure. */
int32_t doh_body_take(int32_t handle, uint8_t *out, size_t out_cap);

/* 1 once the whole response body of the current request has arrived. */
int32_t doh_done(int32_t handle);

/* 1 once the TLS handshake has completed. Lets a caller prime a connection
 * without spending a query on it: every connection only answers one query, so
 * burning that query on a probe would defeat the point of warming up. */
int32_t doh_ready(int32_t handle);

/* "" while the connection is healthy, otherwise a description of what broke. */
const char *doh_error(int32_t handle);

/* Release the handle. Safe to call from anywhere, including after a failure. */
void doh_close(int32_t handle);

#ifdef __cplusplus
}
#endif

#endif /* FQROUTER_DOH_CLIENT_H */

/*
 * REALITY client core: a TLS 1.3 handshake that authenticates itself through the
 * ClientHello's legacy_session_id field, exactly the way Xray's REALITY does.
 *
 * The crypto happens inside picotls; we only hook the moment the ClientHello has
 * been encoded but not yet hashed, overwrite the session id, and hand back a
 * verify-certificate callback that checks the server with HMAC-SHA512.
 */
#ifndef FQROUTER_REALITY_CORE_H
#define FQROUTER_REALITY_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Hysteria2 needs a QUIC stack; REALITY needs a TLS stack. Both are wired up in
 * this module so ArkTS has a single native entry point per protocol. */
typedef struct reality_client reality_client_t;

/* Configuration for one REALITY connection. All strings are NUL terminated. */
typedef struct reality_config {
    const char *host;        /* server address, used for TCP connect */
    int port;
    const char *server_name; /* SNI, must be in the server's serverNames list */
    const char *public_key;  /* base64url X25519 public key */
    const char *short_id;    /* hex, up to 16 chars (8 bytes) */
    const char *flow;        /* "xtls-rprx-vision" or NULL/"" for plain VLESS */
    const char *uuid;        /* VLESS user id, needed to frame Vision blocks */
} reality_config_t;

/* Create a client. Returns NULL and fills `error` on failure. */
reality_client_t *reality_client_new(const reality_config_t *config, char *error, size_t error_size);

/* Resolve the host and create the TCP socket without connecting it yet. The VPN
 * has to protect() the fd before connect(), otherwise the proxy's own packets are
 * captured by the TUN and the tunnel loops. Returns the fd, or -1 on failure.
 * reality_client_handshake() calls this itself when it has not been called. */
int reality_client_open_socket(reality_client_t *client, char *error, size_t error_size);

/* Perform the TCP connect + TLS 1.3 handshake with REALITY auth.
 * Returns 0 on success, -1 on failure (error filled in). */
int reality_client_handshake(reality_client_t *client, int timeout_ms, char *error, size_t error_size);

/* Send plaintext through the tunnel. Returns bytes written or -1. */
int reality_client_write(reality_client_t *client, const uint8_t *data, size_t length, char *error, size_t error_size);

/* Switch the tunnel to XTLS Vision framing ("xtls-rprx-vision"). Call it after the
 * VLESS request header has been written and before any payload: it emits the
 * initial empty block whose long padding hides that header, and from then on
 * writes are padded and reads are unpadded. */
int reality_client_begin_vision(reality_client_t *client, char *error, size_t error_size);

/* Read decrypted plaintext. Returns bytes read, 0 on clean EOF, -1 on error.
 * Blocks up to timeout_ms for the first byte. */
int reality_client_read(reality_client_t *client, uint8_t *buffer, size_t capacity, int timeout_ms, char *error,
                        size_t error_size);

/* The fd of the underlying TCP socket, so the VPN can protect() it and avoid
 * routing the proxy's own traffic back into the TUN. */
int reality_client_fd(reality_client_t *client);

/* Whether the peer already closed the stream. A read returning 0 because its
 * timeout expired is indistinguishable from a clean end of stream otherwise, and
 * the relay has to keep polling in the first case but tear the flow down in the
 * second. */
int reality_client_eof(reality_client_t *client);

void reality_client_free(reality_client_t *client);

#ifdef __cplusplus
}
#endif

#endif /* FQROUTER_REALITY_CORE_H */

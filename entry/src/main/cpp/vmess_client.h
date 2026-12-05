/*
 * VMess (AEAD) client codec.
 *
 * The wire format is taken from v2ray-core's proxy/vmess/encoding and
 * proxy/vmess/aead packages. Only what a TCP proxy needs is implemented:
 * AEAD request header, AEAD response header, and the chunked body in
 * "chunk stream" mode. UDP (packet transfer) is deliberately left out --
 * Hysteria2 is the only node type here that carries UDP, and the VMess
 * nodes this was written for are all TCP.
 *
 * Crypto comes from cifra, which picotls already links, so this file adds no
 * new dependency.
 */

#ifndef VMESS_CLIENT_H
#define VMESS_CLIENT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VMESS_UUID_LEN 16
/* A single chunk payload never exceeds this; v2ray's writer caps at buf.Size. */
#define VMESS_MAX_CHUNK 16384

/* Bytes written by vmess_build_request_header for the largest header we emit. */
#define VMESS_MAX_HEADER 512

typedef struct {
    uint8_t uuid[VMESS_UUID_LEN];
    /* Body keys and IVs, generated per connection and exchanged in the header. */
    uint8_t request_key[16];
    uint8_t request_iv[16];
    uint8_t response_key[16];
    uint8_t response_iv[16];
    /* Random byte the server must echo at the start of its response header. */
    uint8_t response_header;
    /* Chunk counters drive the AES-GCM nonce, which is IV with the last two
     * bytes replaced by a big endian counter. Each direction counts on its own. */
    uint16_t request_chunk;
    uint16_t response_chunk;
    int header_sent;
    int response_header_done;
} vmess_session_t;

/* Fills in a fresh session for the given UUID string (8-4-4-4-12). Returns 0
 * on success, -1 if the UUID cannot be parsed. */
int vmess_session_init(vmess_session_t *session, const char *uuid);

/*
 * Builds the complete AEAD request header into `out` (at least
 * VMESS_MAX_HEADER bytes) for a CONNECT to `host`:`port`, and returns its
 * length, or -1 on error.
 */
int vmess_build_request_header(vmess_session_t *session, const char *host, uint16_t port,
                               uint8_t *out, size_t capacity);

/* Encodes one chunk of request payload. `out` must hold len + 2 + 16 bytes.
 * Returns the encoded length. */
int vmess_encode_chunk(vmess_session_t *session, const uint8_t *data, size_t len,
                       uint8_t *out, size_t capacity);

/* Encodes the zero length chunk that marks end of stream. Returns its length. */
int vmess_encode_terminator(vmess_session_t *session, uint8_t *out, size_t capacity);

/*
 * Decodes the response header that the server sends before any payload. The
 * caller feeds bytes with vmess_feed_response(); once enough have arrived this
 * returns 1 and sets *consumed to the number of bytes the header occupied.
 * Returns 0 when more bytes are needed, -1 on a protocol error.
 */
int vmess_parse_response_header(vmess_session_t *session, const uint8_t *data, size_t len,
                                size_t *consumed);

/*
 * Decodes one response chunk from `data`. On success returns 1 and writes the
 * plaintext into `out` (at most `capacity` bytes), setting *payload_len and
 * *consumed. Returns 0 if the buffer does not yet hold a whole chunk, -1 on a
 * decryption error. A decoded chunk of length 0 means end of stream.
 */
int vmess_decode_chunk(vmess_session_t *session, const uint8_t *data, size_t len,
                       uint8_t *out, size_t capacity, size_t *payload_len, size_t *consumed);

#ifdef __cplusplus
}
#endif

#endif /* VMESS_CLIENT_H */

/*
 * hy2_h3.h - minimal HTTP/3 + QPACK (static-table only) helpers for the
 *            Hysteria2 client.  Pure C, no quicly/picotls dependency so the
 *            code can be unit-tested on the host.
 */
#ifndef HY2_H3_H
#define HY2_H3_H

#include <stddef.h>
#include <stdint.h>

/* ---------- growable byte buffer ---------- */

typedef struct hy2_buf {
    uint8_t *base;
    size_t len;
    size_t cap;
} hy2_buf_t;

void hy2_buf_init(hy2_buf_t *b);
void hy2_buf_free(hy2_buf_t *b);
void hy2_buf_reset(hy2_buf_t *b);
int hy2_buf_reserve(hy2_buf_t *b, size_t extra);
int hy2_buf_put(hy2_buf_t *b, const void *p, size_t n);
int hy2_buf_putc(hy2_buf_t *b, uint8_t v);
/* drop the first n bytes, keeping the remainder */
void hy2_buf_consume(hy2_buf_t *b, size_t n);

/* ---------- QUIC / QPACK integers ---------- */

int hy2_buf_put_quicint(hy2_buf_t *b, uint64_t v);
int hy2_decode_quicint(const uint8_t **src, const uint8_t *end, uint64_t *out);
/* HPACK / QPACK prefixed integer (RFC 7541 5.1).  `high_bits` are supplied by
 * the caller on encode; on decode the caller has already peeled the pattern. */
int hy2_buf_put_prefixed_int(hy2_buf_t *b, uint8_t high_bits, unsigned prefix_bits, uint64_t v);
int hy2_decode_prefixed_int(const uint8_t **src, const uint8_t *end, unsigned prefix_bits, uint64_t *out);

/* ---------- HPACK Huffman (RFC 7541 appendix B) ---------- */

int hy2_huffman_decode(hy2_buf_t *out, const uint8_t *src, size_t len);

/* ---------- QPACK (static table only, no dynamic table) ---------- */

int hy2_qpack_encode_prefix(hy2_buf_t *b);
/* "Literal Field Line with Literal Name", N=0, H=0 */
int hy2_qpack_encode_literal(hy2_buf_t *b, const char *name, const char *value);

typedef int (*hy2_field_cb)(void *ctx, const char *name, size_t name_len,
                            const char *value, size_t value_len);
int hy2_qpack_decode_field_section(const uint8_t *src, size_t len, hy2_field_cb cb, void *ctx);

/* ---------- HTTP/3 constants ---------- */

#define HY2_H3_STREAM_CONTROL 0x00
#define HY2_H3_STREAM_PUSH 0x01
#define HY2_H3_STREAM_QPACK_ENCODER 0x02
#define HY2_H3_STREAM_QPACK_DECODER 0x03

#define HY2_H3_FRAME_DATA 0x00
#define HY2_H3_FRAME_HEADERS 0x01
#define HY2_H3_FRAME_CANCEL_PUSH 0x03
#define HY2_H3_FRAME_SETTINGS 0x04
#define HY2_H3_FRAME_PUSH_PROMISE 0x05
#define HY2_H3_FRAME_GOAWAY 0x07
#define HY2_H3_FRAME_MAX_PUSH_ID 0x0d

#define HY2_H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY 0x01
#define HY2_H3_SETTINGS_MAX_FIELD_SECTION_SIZE 0x06
#define HY2_H3_SETTINGS_QPACK_BLOCKED_STREAMS 0x07

#define HY2_QPACK_MAX_TABLE_CAPACITY 0
#define HY2_QPACK_BLOCKED_STREAMS 0
#define HY2_H3_MAX_FIELD_SECTION_SIZE 65536

/* HTTP/3 application error codes we may need */
#define HY2_H3_ERR_QPACK_DECOMPRESSION_FAILED 0x0200
#define HY2_H3_ERR_QPACK_ENCODER_STREAM_ERROR 0x0201
#define HY2_H3_ERR_QPACK_DECODER_STREAM_ERROR 0x0202

int hy2_h3_frame_header(hy2_buf_t *b, uint64_t type, uint64_t len);

/* runs the built-in QPACK/Huffman self test; returns 0 when everything matches */
int hy2_h3_selftest(void);

#endif /* HY2_H3_H */

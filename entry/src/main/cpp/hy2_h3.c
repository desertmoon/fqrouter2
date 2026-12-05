/*
 * hy2_h3.c - minimal HTTP/3 framing + QPACK (static table only) for the
 *            Hysteria2 client.  Deliberately free of quicly/picotls so it can
 *            be compiled and self-tested on the host.
 */
#include "hy2_h3.h"
#include "hy2_h3_tables.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------ buffer */

void hy2_buf_init(hy2_buf_t *b)
{
    b->base = NULL;
    b->len = 0;
    b->cap = 0;
}

void hy2_buf_free(hy2_buf_t *b)
{
    free(b->base);
    b->base = NULL;
    b->len = 0;
    b->cap = 0;
}

void hy2_buf_reset(hy2_buf_t *b)
{
    b->len = 0;
}

int hy2_buf_reserve(hy2_buf_t *b, size_t extra)
{
    size_t need = b->len + extra;
    size_t cap;
    uint8_t *nb;

    if (need <= b->cap)
        return 0;
    cap = b->cap ? b->cap : 256;
    while (cap < need) {
        if (cap > (size_t)1 << 24) { /* 16 MiB ceiling, guards against corruption */
            cap = need;
            break;
        }
        cap *= 2;
    }
    nb = (uint8_t *)realloc(b->base, cap);
    if (nb == NULL)
        return -1;
    b->base = nb;
    b->cap = cap;
    return 0;
}

int hy2_buf_put(hy2_buf_t *b, const void *p, size_t n)
{
    if (n == 0)
        return 0;
    if (hy2_buf_reserve(b, n) != 0)
        return -1;
    memcpy(b->base + b->len, p, n);
    b->len += n;
    return 0;
}

int hy2_buf_putc(hy2_buf_t *b, uint8_t v)
{
    if (hy2_buf_reserve(b, 1) != 0)
        return -1;
    b->base[b->len++] = v;
    return 0;
}

void hy2_buf_consume(hy2_buf_t *b, size_t n)
{
    if (n >= b->len) {
        b->len = 0;
        return;
    }
    memmove(b->base, b->base + n, b->len - n);
    b->len -= n;
}

/* ----------------------------------------------------------------- integers */

int hy2_buf_put_quicint(hy2_buf_t *b, uint64_t v)
{
    if (v < 0x40) {
        return hy2_buf_putc(b, (uint8_t)v);
    } else if (v < 0x4000) {
        if (hy2_buf_putc(b, (uint8_t)(0x40 | (v >> 8))) != 0)
            return -1;
        return hy2_buf_putc(b, (uint8_t)(v & 0xff));
    } else if (v < 0x40000000ULL) {
        if (hy2_buf_putc(b, (uint8_t)(0x80 | (v >> 24))) != 0)
            return -1;
        if (hy2_buf_putc(b, (uint8_t)((v >> 16) & 0xff)) != 0)
            return -1;
        if (hy2_buf_putc(b, (uint8_t)((v >> 8) & 0xff)) != 0)
            return -1;
        return hy2_buf_putc(b, (uint8_t)(v & 0xff));
    } else {
        if (hy2_buf_putc(b, (uint8_t)(0xc0 | (v >> 56))) != 0)
            return -1;
        if (hy2_buf_putc(b, (uint8_t)((v >> 48) & 0xff)) != 0)
            return -1;
        if (hy2_buf_putc(b, (uint8_t)((v >> 40) & 0xff)) != 0)
            return -1;
        if (hy2_buf_putc(b, (uint8_t)((v >> 32) & 0xff)) != 0)
            return -1;
        if (hy2_buf_putc(b, (uint8_t)((v >> 24) & 0xff)) != 0)
            return -1;
        if (hy2_buf_putc(b, (uint8_t)((v >> 16) & 0xff)) != 0)
            return -1;
        if (hy2_buf_putc(b, (uint8_t)((v >> 8) & 0xff)) != 0)
            return -1;
        return hy2_buf_putc(b, (uint8_t)(v & 0xff));
    }
}

int hy2_decode_quicint(const uint8_t **src, const uint8_t *end, uint64_t *out)
{
    const uint8_t *p = *src;
    uint64_t v;
    unsigned len;
    unsigned i;

    if (p >= end)
        return -1;
    len = 1u << (*p >> 6);
    if ((size_t)(end - p) < len)
        return -1;
    v = (uint64_t)(*p & 0x3f);
    for (i = 1; i < len; i++)
        v = (v << 8) | p[i];
    *src = p + len;
    *out = v;
    return 0;
}

int hy2_buf_put_prefixed_int(hy2_buf_t *b, uint8_t high_bits, unsigned prefix_bits, uint64_t v)
{
    uint64_t mask = ((uint64_t)1 << prefix_bits) - 1;

    if (v < mask)
        return hy2_buf_putc(b, (uint8_t)(high_bits | (uint8_t)v));
    if (hy2_buf_putc(b, (uint8_t)(high_bits | (uint8_t)mask)) != 0)
        return -1;
    v -= mask;
    while (v >= 128) {
        if (hy2_buf_putc(b, (uint8_t)((v & 0x7f) | 0x80)) != 0)
            return -1;
        v >>= 7;
    }
    return hy2_buf_putc(b, (uint8_t)v);
}

int hy2_decode_prefixed_int(const uint8_t **src, const uint8_t *end, unsigned prefix_bits, uint64_t *out)
{
    const uint8_t *p = *src;
    uint64_t mask = ((uint64_t)1 << prefix_bits) - 1;
    uint64_t v;
    unsigned shift = 0;

    if (p >= end)
        return -1;
    v = (uint64_t)(*p++) & mask;
    if (v < mask) {
        *src = p;
        *out = v;
        return 0;
    }
    for (;;) {
        uint8_t byte;
        if (p >= end)
            return -1;
        byte = *p++;
        if (shift > 62)
            return -1;
        v += (uint64_t)(byte & 0x7f) << shift;
        shift += 7;
        if ((byte & 0x80) == 0)
            break;
    }
    *src = p;
    *out = v;
    return 0;
}

/* ------------------------------------------------------------------ Huffman */

#define HY2_HUFFMAN_NODES 600

struct hnode {
    int16_t child[2];
    int16_t sym;
};

/* Decodes an HPACK Huffman string (RFC 7541 appendix B).  Padding must be the
 * most significant bits of EOS (all ones) and shorter than 8 bits. */
int hy2_huffman_decode(hy2_buf_t *out, const uint8_t *src, size_t len)
{
    struct hnode nodes[HY2_HUFFMAN_NODES];
    int nnodes = 1;
    size_t i;
    size_t bitpos;
    int cur = 0;
    unsigned since_sym = 0;
    int since_all_ones = 1;

    nodes[0].child[0] = -1;
    nodes[0].child[1] = -1;
    nodes[0].sym = -1;

    for (i = 0; i < HY2_HUFFMAN_SYM_COUNT; i++) {
        uint32_t code = hy2_huffman_table[i].code;
        unsigned bits = hy2_huffman_table[i].bits;
        unsigned b;
        int node = 0;

        if (bits == 0 || bits > 30)
            return -1;
        for (b = bits; b > 0; b--) {
            int bit = (int)((code >> (b - 1)) & 1u);
            int next = nodes[node].child[bit];
            if (next < 0) {
                if (nnodes >= HY2_HUFFMAN_NODES)
                    return -1;
                next = nnodes++;
                nodes[next].child[0] = -1;
                nodes[next].child[1] = -1;
                nodes[next].sym = -1;
                nodes[node].child[bit] = (int16_t)next;
            }
            node = next;
        }
        nodes[node].sym = (int16_t)i;
    }

    for (i = 0; i < len; i++) {
        for (bitpos = 0; bitpos < 8; bitpos++) {
            int bit = (int)((src[i] >> (7 - bitpos)) & 1u);
            int next = nodes[cur].child[bit];

            if (next < 0)
                return -1; /* not a prefix code of the table */
            cur = next;
            since_sym++;
            if (bit == 0)
                since_all_ones = 0;
            if (nodes[cur].sym >= 0) {
                int sym = nodes[cur].sym;
                if (sym == 256)
                    return -1; /* EOS must not appear in a string */
                if (hy2_buf_putc(out, (uint8_t)sym) != 0)
                    return -1;
                cur = 0;
                since_sym = 0;
                since_all_ones = 1;
            }
        }
    }
    if (cur != 0) {
        if (since_sym > 7 || !since_all_ones)
            return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------- QPACK */

int hy2_qpack_encode_prefix(hy2_buf_t *b)
{
    /* Required Insert Count = 0 (8 bit prefix), Delta Base = 0 (7 bit prefix) */
    if (hy2_buf_putc(b, 0x00) != 0)
        return -1;
    return hy2_buf_putc(b, 0x00);
}

int hy2_qpack_encode_literal(hy2_buf_t *b, const char *name, const char *value)
{
    size_t nlen = strlen(name);
    size_t vlen = strlen(value);

    /* 0 0 1 N H | NameLen (3+)  -- N=0 (not never indexed), H=0 (no huffman) */
    if (nlen < 7) {
        if (hy2_buf_putc(b, (uint8_t)(0x20 | nlen)) != 0)
            return -1;
    } else {
        if (hy2_buf_put_prefixed_int(b, 0x27, 3, (uint64_t)nlen) != 0)
            return -1;
    }
    if (hy2_buf_put(b, name, nlen) != 0)
        return -1;
    /* value: H=0, 7 bit prefix length */
    if (hy2_buf_put_prefixed_int(b, 0x00, 7, (uint64_t)vlen) != 0)
        return -1;
    return hy2_buf_put(b, value, vlen);
}

static int decode_string(const uint8_t **src, const uint8_t *end, unsigned prefix_bits, hy2_buf_t *out)
{
    const uint8_t *p = *src;
    uint64_t len;
    int huffman;

    if (p >= end)
        return -1;
    huffman = (*p & ((uint8_t)1 << prefix_bits)) != 0;
    if (hy2_decode_prefixed_int(&p, end, prefix_bits, &len) != 0)
        return -1;
    if (len > (uint64_t)(end - p))
        return -1;
    if (huffman) {
        if (hy2_huffman_decode(out, p, (size_t)len) != 0)
            return -1;
    } else {
        if (hy2_buf_put(out, p, (size_t)len) != 0)
            return -1;
    }
    *src = p + len;
    return 0;
}

int hy2_qpack_decode_field_section(const uint8_t *src, size_t len, hy2_field_cb cb, void *ctx)
{
    const uint8_t *p = src;
    const uint8_t *end = src + len;
    uint64_t req_insert_count;
    uint64_t delta_base;
    int have_rep;
    hy2_buf_t name;
    hy2_buf_t value;
    int ret = -1;

    hy2_buf_init(&name);
    hy2_buf_init(&value);

    if (hy2_decode_prefixed_int(&p, end, 8, &req_insert_count) != 0)
        goto Exit;
    if (p >= end)
        goto Exit;
    have_rep = (*p & 0x80) != 0;
    if (hy2_decode_prefixed_int(&p, end, 7, &delta_base) != 0)
        goto Exit;
    (void)have_rep;
    (void)delta_base;
    if (req_insert_count != 0)
        goto Exit; /* dynamic table references are never produced by us */

    while (p < end) {
        uint8_t first = *p;
        const char *sname = NULL;
        size_t sname_len = 0;
        uint64_t idx;

        hy2_buf_reset(&name);
        hy2_buf_reset(&value);

        if (first & 0x80) {
            /* Indexed Field Line: 1 T Index(6+) */
            int is_static = (first & 0x40) != 0;
            if (hy2_decode_prefixed_int(&p, end, 6, &idx) != 0)
                goto Exit;
            if (!is_static)
                goto Exit;
            if (idx >= HY2_QPACK_STATIC_COUNT)
                goto Exit;
            if (cb(ctx, hy2_qpack_static_table[idx].name,
                   strlen(hy2_qpack_static_table[idx].name),
                   hy2_qpack_static_table[idx].value,
                   strlen(hy2_qpack_static_table[idx].value)) != 0)
                goto Exit;
            continue;
        }
        if (first & 0x40) {
            /* Literal Field Line with Name Reference: 0 1 N T NameIdx(4+) */
            int is_static = (first & 0x10) != 0;
            if (hy2_decode_prefixed_int(&p, end, 4, &idx) != 0)
                goto Exit;
            if (!is_static)
                goto Exit;
            if (idx >= HY2_QPACK_STATIC_COUNT)
                goto Exit;
            sname = hy2_qpack_static_table[idx].name;
            sname_len = strlen(sname);
            if (hy2_buf_put(&name, sname, sname_len) != 0)
                goto Exit;
            if (decode_string(&p, end, 7, &value) != 0)
                goto Exit;
        } else if (first & 0x20) {
            /* Literal Field Line with Literal Name: 0 0 1 N H NameLen(3+) */
            if (decode_string(&p, end, 3, &name) != 0)
                goto Exit;
            if (decode_string(&p, end, 7, &value) != 0)
                goto Exit;
        } else if (first & 0x10) {
            /* Indexed Field Line with Post-Base Index: 0 0 0 1 Index(4+) */
            goto Exit;
        } else {
            /* Literal Field Line with Post-Base Name Reference: 0 0 0 0 N Idx(3+) */
            goto Exit;
        }
        if (hy2_buf_putc(&name, 0) != 0 || hy2_buf_putc(&value, 0) != 0)
            goto Exit;
        name.len--;
        value.len--;
        if (cb(ctx, (const char *)name.base, name.len, (const char *)value.base, value.len) != 0)
            goto Exit;
    }
    ret = 0;

Exit:
    hy2_buf_free(&name);
    hy2_buf_free(&value);
    return ret;
}

/* --------------------------------------------------------------- HTTP/3 bits */

int hy2_h3_frame_header(hy2_buf_t *b, uint64_t type, uint64_t len)
{
    if (hy2_buf_put_quicint(b, type) != 0)
        return -1;
    return hy2_buf_put_quicint(b, len);
}

/* ----------------------------------------------------------------- self test */

#ifdef HY2_H3_TRACE
#include <stdio.h>
#define HY2_STEP(n) fprintf(stderr, "selftest step %d\n", (n))
#else
#define HY2_STEP(n) ((void)0)
#endif

struct selftest_ctx {
    char fields[8][2][512];
    int n;
    int status;
};

static int selftest_cb(void *ctx, const char *name, size_t name_len, const char *value, size_t value_len)
{
    struct selftest_ctx *s = (struct selftest_ctx *)ctx;

    if (s->n >= 8)
        return -1;
    if (name_len >= sizeof(s->fields[0][0]) || value_len >= sizeof(s->fields[0][1]))
        return -1;
    memcpy(s->fields[s->n][0], name, name_len);
    s->fields[s->n][0][name_len] = '\0';
    memcpy(s->fields[s->n][1], value, value_len);
    s->fields[s->n][1][value_len] = '\0';
    if (strcmp(s->fields[s->n][0], ":status") == 0) {
        s->status = atoi(s->fields[s->n][1]);
    }
    s->n++;
    return 0;
}

static int selftest_hex(hy2_buf_t *out, const char *hex)
{
    size_t n = strlen(hex) / 2;
    size_t i;

    hy2_buf_reset(out);
    if (hy2_buf_reserve(out, n) != 0)
        return -1;
    for (i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(hex + i * 2, "%2x", &v) != 1)
            return -1;
        out->base[out->len++] = (uint8_t)v;
    }
    return 0;
}

int hy2_h3_selftest(void)
{
    static const struct {
        const char *hex;
        const char *plain;
    } huff[] = {
        /* RFC 7541 C.4.1: "www.example.com" */
        { "f1e3c2e5f23a6ba0ab90f4ff", "www.example.com" },
        /* RFC 7541 C.4.2: "no-cache" */
        { "a8eb10649cbf", "no-cache" },
        /* RFC 7541 C.6.1 first header value "302" */
        { "6402", "302" },
        /* RFC 7541 C.6.1 "private" */
        { "aec3771a4b", "private" },
        /* RFC 7541 C.6.1 "Mon, 21 Oct 2013 20:13:21 GMT" */
        { "d07abe941054d444a8200595040b8166e082a62d1bff", "Mon, 21 Oct 2013 20:13:21 GMT" },
        /* RFC 7541 C.6.1 "https://www.example.com" */
        { "9d29ad171863c78f0b97c8e9ae82ae43d3", "https://www.example.com" },
    };
    hy2_buf_t bin;
    hy2_buf_t out;
    size_t i;
    int rc = -1;

    hy2_buf_init(&bin);
    hy2_buf_init(&out);

    HY2_STEP(1);    /* 1. quicint round trip */
    {
        static const uint64_t vals[] = { 0, 1, 63, 64, 16383, 16384, 1073741823ULL, 1073741824ULL, 0x401ULL };
        for (i = 0; i < sizeof(vals) / sizeof(vals[0]); i++) {
            const uint8_t *p;
            uint64_t got;
            hy2_buf_reset(&bin);
            if (hy2_buf_put_quicint(&bin, vals[i]) != 0)
                goto Exit;
            p = bin.base;
            if (hy2_decode_quicint(&p, bin.base + bin.len, &got) != 0)
                goto Exit;
            if (got != vals[i] || p != bin.base + bin.len)
                goto Exit;
        }
    }

    HY2_STEP(2);    /* 2. prefixed integer round trip */
    {
        static const uint64_t vals[] = { 0, 1, 6, 7, 8, 126, 127, 128, 1000, 100000 };
        for (i = 0; i < sizeof(vals) / sizeof(vals[0]); i++) {
            const uint8_t *p;
            uint64_t got;
            hy2_buf_reset(&bin);
            if (hy2_buf_put_prefixed_int(&bin, 0x20, 3, vals[i]) != 0)
                goto Exit;
            p = bin.base;
            if (hy2_decode_prefixed_int(&p, bin.base + bin.len, 3, &got) != 0)
                goto Exit;
            if (got != vals[i])
                goto Exit;
        }
    }

    HY2_STEP(3);    /* 3. huffman vectors */
    for (i = 0; i < sizeof(huff) / sizeof(huff[0]); i++) {
        hy2_buf_reset(&out);
        if (selftest_hex(&bin, huff[i].hex) != 0)
            goto Exit;
        if (hy2_huffman_decode(&out, bin.base, bin.len) != 0)
            goto Exit;
        if (out.len != strlen(huff[i].plain))
            goto Exit;
        if (memcmp(out.base, huff[i].plain, out.len) != 0)
            goto Exit;
    }

    HY2_STEP(4);    /* 4. QPACK: RFC 9204 B.1  "0000 510b 2f69 6e64 6578 2e68 746d 6c" */
    {
        struct selftest_ctx sc;
        hy2_buf_reset(&bin);
        if (selftest_hex(&bin, "0000510b2f696e6465782e68746d6c") != 0)
            goto Exit;
        memset(&sc, 0, sizeof(sc));
        sc.status = -1;
        if (hy2_qpack_decode_field_section(bin.base, bin.len, selftest_cb, &sc) != 0)
            goto Exit;
        if (sc.n != 1)
            goto Exit;
        if (strcmp(sc.fields[0][0], ":path") != 0 || strcmp(sc.fields[0][1], "/index.html") != 0)
            goto Exit;
    }

    HY2_STEP(5);    /* 5. QPACK: indexed static :status 200  ("00 00 d9") */
    {
        struct selftest_ctx sc;
        hy2_buf_reset(&bin);
        if (selftest_hex(&bin, "0000d9") != 0)
            goto Exit;
        memset(&sc, 0, sizeof(sc));
        sc.status = -1;
        if (hy2_qpack_decode_field_section(bin.base, bin.len, selftest_cb, &sc) != 0)
            goto Exit;
        if (sc.status != 200)
            goto Exit;
    }

    HY2_STEP(6);    /* 6. QPACK: literal with literal name, huffman value "www.example.com" */
    {
        struct selftest_ctx sc;
        hy2_buf_reset(&bin);
        if (selftest_hex(&bin, "0000233132338cf1e3c2e5f23a6ba0ab90f4ff") != 0)
            goto Exit;
        memset(&sc, 0, sizeof(sc));
        sc.status = -1;
        if (hy2_qpack_decode_field_section(bin.base, bin.len, selftest_cb, &sc) != 0)
            goto Exit;
        if (sc.n != 1)
            goto Exit;
        if (strcmp(sc.fields[0][0], "123") != 0 || strcmp(sc.fields[0][1], "www.example.com") != 0)
            goto Exit;
    }

    HY2_STEP(7);    /* 7. QPACK encoder round trip through the decoder */
    {
        struct selftest_ctx sc;
        hy2_buf_reset(&bin);
        if (hy2_qpack_encode_prefix(&bin) != 0)
            goto Exit;
        if (hy2_qpack_encode_literal(&bin, ":status", "233") != 0)
            goto Exit;
        if (hy2_qpack_encode_literal(&bin, "hysteria-auth", "hunter2") != 0)
            goto Exit;
        memset(&sc, 0, sizeof(sc));
        sc.status = -1;
        if (hy2_qpack_decode_field_section(bin.base, bin.len, selftest_cb, &sc) != 0)
            goto Exit;
        if (sc.status != 233)
            goto Exit;
        if (sc.n != 2 || strcmp(sc.fields[1][0], "hysteria-auth") != 0 || strcmp(sc.fields[1][1], "hunter2") != 0)
            goto Exit;
    }

    HY2_STEP(8);    /* 8. QPACK: literal with name reference (static index 1 = :path) */
    {
        struct selftest_ctx sc;
        hy2_buf_reset(&bin);
        if (selftest_hex(&bin, "000051062f6162636465") != 0) /* 01 N=0 T=1 idx=1 len=6 "/abcde" */
            goto Exit;
        memset(&sc, 0, sizeof(sc));
        sc.status = -1;
        if (hy2_qpack_decode_field_section(bin.base, bin.len, selftest_cb, &sc) != 0)
            goto Exit;
        if (sc.n != 1 || strcmp(sc.fields[0][0], ":path") != 0 || strcmp(sc.fields[0][1], "/abcde") != 0)
            goto Exit;
    }

    /* 9. long name (>6, exercises the 3 bit prefix continuation) + long value */
    {
        struct selftest_ctx sc;
        char longname[32];
        char longvalue[300];
        size_t k;
        for (k = 0; k < sizeof(longname) - 1; k++)
            longname[k] = (char)('a' + (k % 26));
        longname[sizeof(longname) - 1] = '\0';
        for (k = 0; k < sizeof(longvalue) - 1; k++)
            longvalue[k] = (char)('A' + (k % 26));
        longvalue[sizeof(longvalue) - 1] = '\0';
        hy2_buf_reset(&bin);
        if (hy2_qpack_encode_prefix(&bin) != 0)
            goto Exit;
        if (hy2_qpack_encode_literal(&bin, longname, longvalue) != 0)
            goto Exit;
        memset(&sc, 0, sizeof(sc));
        sc.status = -1;
        if (hy2_qpack_decode_field_section(bin.base, bin.len, selftest_cb, &sc) != 0)
            goto Exit;
        if (sc.n != 1 || strcmp(sc.fields[0][0], longname) != 0 || strcmp(sc.fields[0][1], longvalue) != 0)
            goto Exit;
    }

    rc = 0;

Exit:
    hy2_buf_free(&bin);
    hy2_buf_free(&out);
    return rc;
}

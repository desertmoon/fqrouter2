/*
 * VMess AEAD client codec -- see vmess_client.h for the interface.
 *
 * Follows v2ray-core master:
 *   proxy/vmess/aead/encrypt.go    SealVMessAEADHeader
 *   proxy/vmess/aead/authid.go     CreateAuthID
 *   proxy/vmess/aead/kdf.go        KDF / KDF16
 *   proxy/vmess/encoding/client.go EncodeRequestHeader / DecodeResponseHeader
 *   common/crypto/auth.go          AuthenticationWriter / AuthenticationReader
 *
 * Request header plaintext, in order:
 *   [1]  version
 *   [16] request body IV
 *   [16] request body key
 *   [1]  response verification byte
 *   [1]  option bitmask
 *   [1]  (padding length << 4) | security type
 *   [1]  reserved, always 0
 *   [1]  command
 *   [n]  address + port  (family byte, then address, then 2 byte port)
 *   [n]  padding
 *   [4]  fnv1a-32 of everything above
 */

#include "vmess_client.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "aes.h"
#include "hmac.h"
#include "modes.h"
#include "sha2.h"

#include <hilog/log.h>

#define VMESS_TAG "vmess"
#ifndef VMESS_DOMAIN
#define VMESS_DOMAIN 0xF000
#endif

#define VMESS_LOG(fmt, ...) \
    OH_LOG_Print(LOG_APP, LOG_INFO, VMESS_DOMAIN, VMESS_TAG, fmt, ##__VA_ARGS__)

/* KDF salts, verbatim from proxy/vmess/aead/consts.go. */
static const char KDF_SALT_VMESS_AEAD_KDF[] = "VMess AEAD KDF";
static const char KDF_SALT_AUTH_ID_KEY[] = "AES Auth ID Encryption";
static const char KDF_SALT_HEADER_LEN_KEY[] = "VMess Header AEAD Key_Length";
static const char KDF_SALT_HEADER_LEN_IV[] = "VMess Header AEAD Nonce_Length";
static const char KDF_SALT_HEADER_KEY[] = "VMess Header AEAD Key";
static const char KDF_SALT_HEADER_IV[] = "VMess Header AEAD Nonce";
static const char KDF_SALT_RESP_LEN_KEY[] = "AEAD Resp Header Len Key";
static const char KDF_SALT_RESP_LEN_IV[] = "AEAD Resp Header Len IV";
static const char KDF_SALT_RESP_KEY[] = "AEAD Resp Header Key";
static const char KDF_SALT_RESP_IV[] = "AEAD Resp Header IV";

/* protocol.RequestOption* (common/protocol/headers.go).
 *
 * ChunkMasking is deliberately not set: it XORs the two length bytes with a
 * SHAKE-128 stream, and cifra ships SHA3 but not SHAKE. The bit is a client
 * choice that the server honours when parsing our body, so leaving it clear
 * gives us a plain 2 byte length field on both directions. */
#define OPT_CHUNK_STREAM 0x01

/* protocol.SecurityType.AES128_GCM. AUTO (0) is rejected outright by the
 * server ("unknown security type"), so the header always names a real one. */
#define SECURITY_AES128_GCM 3

/* protocol.RequestCommandTCP. */
#define COMMAND_TCP 0x01

/* Address type bytes as they appear on the wire, from
 * common/protocol/address.go (protocol.AddressType*): IPv4 = 1, Domain = 2,
 * IPv6 = 3. These are *not* net.AddressFamily, which numbers IPv4 as 0; the
 * header carries the AddressType values. */
#define ADDR_FAMILY_IPV4 1
#define ADDR_FAMILY_DOMAIN 2

/* AEAD tag length appended by AES-GCM. */
#define GCM_TAG 16

#define FNV_OFFSET_BASIS 2166136261u
#define FNV_PRIME 16777619u

/* ------------------------------------------------------------------ helpers */

static uint32_t fnv1a(const uint8_t *data, size_t len)
{
    uint32_t hash = FNV_OFFSET_BASIS;
    for (size_t i = 0; i < len; i++) {
        hash ^= data[i];
        hash *= FNV_PRIME;
    }
    return hash;
}

static void put_be16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

static void put_be32(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
}

static void put_be64(uint8_t *out, uint64_t value)
{
    for (int i = 0; i < 8; i++) {
        out[i] = (uint8_t)(value >> (56 - 8 * i));
    }
}

static uint32_t get_be32(const uint8_t *in)
{
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) | ((uint32_t)in[2] << 8) | (uint32_t)in[3];
}

static uint16_t get_be16(const uint8_t *in)
{
    return (uint16_t)(((uint16_t)in[0] << 8) | (uint16_t)in[1]);
}

/* v2ray's KDF is not a plain HMAC chain. aead/kdf.go builds a chain of
 * hmac.New calls where each layer becomes the *hash function* of the next:
 *
 *   F_0(m)   = HMAC-SHA256(key = "VMess AEAD KDF", m)
 *   F_i(m)   = F_{i-1}( opad_i || F_{i-1}( ipad_i || m ) )
 *
 * with opad_i/ipad_i being the usual 0x5c/0x36 blocks XORed with path[i-1].
 * So the padded key blocks are themselves absorbed through the inner HMAC,
 * which is why a sequential "layer = HMAC(path, layer)" produces different
 * bytes and gets the connection rejected. */

#define KDF_BLOCK 64

static void kdf_hmac_salt(const uint8_t *const chunks[], const size_t lens[], int count,
                          uint8_t out[32])
{
    cf_hmac_ctx ctx;
    cf_hmac_init(&ctx, &cf_sha256, (const uint8_t *)KDF_SALT_VMESS_AEAD_KDF,
                 strlen(KDF_SALT_VMESS_AEAD_KDF));
    for (int i = 0; i < count; i++) {
        if (lens[i] > 0 && chunks[i] != NULL) {
            cf_hmac_update(&ctx, chunks[i], lens[i]);
        }
    }
    cf_hmac_finish(&ctx, out);
}

static void kdf_level(const uint8_t *const *path, const size_t *path_lens, int level,
                      const uint8_t *const chunks[], const size_t lens[], int count, uint8_t out[32])
{
    if (level <= 0) {
        kdf_hmac_salt(chunks, lens, count, out);
        return;
    }

    const uint8_t *element = path[level - 1];
    size_t element_len = path_lens[level - 1];
    if (element_len > KDF_BLOCK) {
        /* None of v2ray's salts come close; refuse rather than silently
         * producing a different derivation. */
        memset(out, 0, 32);
        return;
    }

    uint8_t ipad[KDF_BLOCK];
    uint8_t opad[KDF_BLOCK];
    memset(ipad, 0x36, sizeof(ipad));
    memset(opad, 0x5c, sizeof(opad));
    for (size_t i = 0; i < element_len; i++) {
        ipad[i] ^= element[i];
        opad[i] ^= element[i];
    }

    /* Inner: F_{level-1}(ipad || message). */
    const uint8_t *inner_chunks[16];
    size_t inner_lens[16];
    int inner_count = 0;
    inner_chunks[inner_count] = ipad;
    inner_lens[inner_count] = sizeof(ipad);
    inner_count++;
    for (int i = 0; i < count && inner_count < 15; i++) {
        inner_chunks[inner_count] = chunks[i];
        inner_lens[inner_count] = lens[i];
        inner_count++;
    }
    uint8_t inner[32];
    kdf_level(path, path_lens, level - 1, inner_chunks, inner_lens, inner_count, inner);

    /* Outer: F_{level-1}(opad || inner). */
    const uint8_t *outer_chunks[2] = { opad, inner };
    size_t outer_lens[2] = { sizeof(opad), sizeof(inner) };
    kdf_level(path, path_lens, level - 1, outer_chunks, outer_lens, 2, out);
}

/* Path elements are raw bytes, not C strings: authID and the connection nonce
 * are binary and routinely contain a NUL, so taking their length from strlen()
 * would truncate the derivation and produce keys the server cannot match. */
static void vmess_kdf_raw(const uint8_t key[16], const uint8_t *const *path,
                          const size_t *path_lens, int path_len, uint8_t out[32])
{
    const uint8_t *chunks[1] = { key };
    size_t lens[1] = { 16 };
    kdf_level(path, path_lens, path_len, chunks, lens, 1, out);
}

static void vmess_kdf(const uint8_t key[16], const char *const *path, int path_len, uint8_t out[32])
{
    const uint8_t *raw[8];
    size_t raw_lens[8];
    if (path_len > 8) {
        memset(out, 0, 32);
        return;
    }
    for (int i = 0; i < path_len; i++) {
        raw[i] = (const uint8_t *)path[i];
        raw_lens[i] = strlen(path[i]);
    }
    vmess_kdf_raw(key, raw, raw_lens, path_len, out);
}

static void vmess_kdf16(const uint8_t key[16], const char *const *path, int path_len, uint8_t out[16])
{
    uint8_t full[32];
    vmess_kdf(key, path, path_len, full);
    memcpy(out, full, 16);
}

static void vmess_kdf12(const uint8_t key[16], const char *const *path, int path_len, uint8_t out[12])
{
    uint8_t full[32];
    vmess_kdf(key, path, path_len, full);
    memcpy(out, full, 12);
}

static void vmess_kdf_raw16(const uint8_t key[16], const uint8_t *const *path,
                            const size_t *path_lens, int path_len, uint8_t out[16])
{
    uint8_t full[32];
    vmess_kdf_raw(key, path, path_lens, path_len, full);
    memcpy(out, full, 16);
}

static void vmess_kdf_raw12(const uint8_t key[16], const uint8_t *const *path,
                            const size_t *path_lens, int path_len, uint8_t out[12])
{
    uint8_t full[32];
    vmess_kdf_raw(key, path, path_lens, path_len, full);
    memcpy(out, full, 12);
}

/* Minimal MD5, needed only for ID.CmdKey().
 *
 * cifra ships SHA-1/2/3 but no MD5, and pulling in a whole extra dependency for
 * 16 bytes of key derivation is not worth it. This is the reference algorithm
 * from RFC 1321. */
typedef struct {
    uint32_t state[4];
    uint64_t length;
    uint8_t buffer[64];
    size_t used;
} md5_ctx;

static const uint32_t MD5_K[64] = {
    0xd76aa478u, 0xe8c7b756u, 0x242070dbu, 0xc1bdceeeu, 0xf57c0fafu, 0x4787c62au, 0xa8304613u,
    0xfd469501u, 0x698098d8u, 0x8b44f7afu, 0xffff5bb1u, 0x895cd7beu, 0x6b901122u, 0xfd987193u,
    0xa679438eu, 0x49b40821u, 0xf61e2562u, 0xc040b340u, 0x265e5a51u, 0xe9b6c7aau, 0xd62f105du,
    0x02441453u, 0xd8a1e681u, 0xe7d3fbc8u, 0x21e1cde6u, 0xc33707d6u, 0xf4d50d87u, 0x455a14edu,
    0xa9e3e905u, 0xfcefa3f8u, 0x676f02d9u, 0x8d2a4c8au, 0xfffa3942u, 0x8771f681u, 0x6d9d6122u,
    0xfde5380cu, 0xa4beea44u, 0x4bdecfa9u, 0xf6bb4b60u, 0xbebfbc70u, 0x289b7ec6u, 0xeaa127fau,
    0xd4ef3085u, 0x04881d05u, 0xd9d4d039u, 0xe6db99e5u, 0x1fa27cf8u, 0xc4ac5665u, 0xf4292244u,
    0x432aff97u, 0xab9423a7u, 0xfc93a039u, 0x655b59c3u, 0x8f0ccc92u, 0xffeff47du, 0x85845dd1u,
    0x6fa87e4fu, 0xfe2ce6e0u, 0xa3014314u, 0x4e0811a1u, 0xf7537e82u, 0xbd3af235u, 0x2ad7d2bbu,
    0xeb86d391u,
};

static const uint8_t MD5_S[64] = {
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
};

static uint32_t rotl32(uint32_t v, int n)
{
    return (v << n) | (v >> (32 - n));
}

static void md5_block(md5_ctx *ctx, const uint8_t block[64])
{
    uint32_t m[16];
    /* MD5 reads each 32 bit message word little-endian. */
    for (int i = 0; i < 16; i++) {
        const uint8_t *p = block + i * 4;
        m[i] = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    }
    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    for (int i = 0; i < 64; i++) {
        uint32_t f;
        int g;
        if (i < 16) {
            f = (b & c) | (~b & d);
            g = i;
        } else if (i < 32) {
            f = (d & b) | (~d & c);
            g = (5 * i + 1) % 16;
        } else if (i < 48) {
            f = b ^ c ^ d;
            g = (3 * i + 5) % 16;
        } else {
            f = c ^ (b | ~d);
            g = (7 * i) % 16;
        }
        uint32_t tmp = d;
        d = c;
        c = b;
        b = b + rotl32(a + f + MD5_K[i] + m[g], MD5_S[i]);
        a = tmp;
    }
    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
}

static void md5_init(md5_ctx *ctx)
{
    ctx->state[0] = 0x67452301u;
    ctx->state[1] = 0xefcdab89u;
    ctx->state[2] = 0x98badcfeu;
    ctx->state[3] = 0x10325476u;
    ctx->length = 0;
    ctx->used = 0;
}

static void md5_update(md5_ctx *ctx, const uint8_t *data, size_t len)
{
    ctx->length += len;
    while (len > 0) {
        size_t room = sizeof(ctx->buffer) - ctx->used;
        size_t take = len < room ? len : room;
        memcpy(ctx->buffer + ctx->used, data, take);
        ctx->used += take;
        data += take;
        len -= take;
        if (ctx->used == sizeof(ctx->buffer)) {
            md5_block(ctx, ctx->buffer);
            ctx->used = 0;
        }
    }
}

static void md5_final(md5_ctx *ctx, uint8_t out[16])
{
    uint64_t bits = ctx->length * 8;
    uint8_t pad = 0x80;
    md5_update(ctx, &pad, 1);
    uint8_t zero = 0;
    while (ctx->used != 56) {
        md5_update(ctx, &zero, 1);
    }
    uint8_t len_be[8];
    /* MD5 appends the bit count as a little-endian 64 bit value. */
    for (int i = 0; i < 8; i++) {
        len_be[i] = (uint8_t)((bits >> (i * 8)) & 0xffu);
    }
    md5_update(ctx, len_be, sizeof(len_be));
    /* MD5 serialises its state words little-endian; every other field this file
     * writes is big-endian, so the digest needs its own writer. */
    for (int i = 0; i < 4; i++) {
        uint32_t v = ctx->state[i];
        out[i * 4 + 0] = (uint8_t)(v & 0xffu);
        out[i * 4 + 1] = (uint8_t)((v >> 8) & 0xffu);
        out[i * 4 + 2] = (uint8_t)((v >> 16) & 0xffu);
        out[i * 4 + 3] = (uint8_t)((v >> 24) & 0xffu);
    }
}

/* ID.CmdKey() (common/protocol/id.go NewID):
 *
 *   md5hash.Write(uuid.Bytes())
 *   md5hash.Write([]byte("c48619fe-8f02-49e0-b9e9-edf763e17e21"))
 *   md5hash.Sum(id.cmdKey[:0])
 *
 * Plain MD5 over uuid||salt -- *not* an HMAC, and getting that wrong makes the
 * server silently drop every connection because the authID decrypts to garbage.
 * (The 16 byte value is the whole digest, not a truncation of a longer one.) */
static void vmess_cmd_key(const uint8_t uuid[VMESS_UUID_LEN], uint8_t out[16])
{
    md5_ctx ctx;
    md5_init(&ctx);
    md5_update(&ctx, uuid, VMESS_UUID_LEN);
    md5_update(&ctx, (const uint8_t *)"c48619fe-8f02-49e0-b9e9-edf763e17e21", 36);
    md5_final(&ctx, out);
}

static void random_bytes(uint8_t *out, size_t len)
{
    FILE *f = fopen("/dev/urandom", "rb");
    if (f != NULL) {
        size_t got = fread(out, 1, len, f);
        fclose(f);
        if (got == len) {
            return;
        }
    }
    for (size_t i = 0; i < len; i++) {
        out[i] = (uint8_t)(rand() & 0xff);
    }
}

/* AES-128-GCM seal, writing ciphertext||tag. */
static void gcm_seal(const uint8_t key[16], const uint8_t *iv, size_t iv_len,
                     const uint8_t *aad, size_t aad_len, const uint8_t *plain, size_t plain_len,
                     uint8_t *out)
{
    cf_aes_context aes;
    uint8_t tag[GCM_TAG];
    cf_aes_init(&aes, key, 16);
    cf_gcm_encrypt(&cf_aes, &aes, plain, plain_len, aad, aad_len, iv, iv_len, out, tag, sizeof(tag));
    memcpy(out + plain_len, tag, sizeof(tag));
}

/* AES-128-GCM open; `cipher_len` includes the trailing tag. */
static int gcm_open(const uint8_t key[16], const uint8_t *iv, size_t iv_len,
                    const uint8_t *aad, size_t aad_len, const uint8_t *cipher, size_t cipher_len,
                    uint8_t *out)
{
    if (cipher_len < GCM_TAG) {
        return -1;
    }
    cf_aes_context aes;
    cf_aes_init(&aes, key, 16);
    size_t plain_len = cipher_len - GCM_TAG;
    int rc = cf_gcm_decrypt(&cf_aes, &aes, cipher, plain_len, aad, aad_len, iv, iv_len,
                            cipher + plain_len, GCM_TAG, out);
    return rc == 0 ? 0 : -1;
}

/* authID = AES-ECB(KDF16(cmd_key, "AES Auth ID Encryption"),
 *                  [unix time 8B BE][random 4B][crc32-IEEE(first 12B) 4B]) */
static void vmess_auth_id(const uint8_t cmd_key[16], uint8_t out[16])
{
    uint8_t plain[16];
    uint8_t key[16];
    const char *path[1] = { KDF_SALT_AUTH_ID_KEY };
    vmess_kdf16(cmd_key, path, 1, key);

    put_be64(plain, (uint64_t)time(NULL));
    random_bytes(plain + 8, 4);

    /* crc32.ChecksumIEEE over the first 12 bytes. cifra has no CRC, so run the
     * standard reflected 0xEDB88320 loop here. */
    uint32_t crc = 0xFFFFFFFFu;
    for (int i = 0; i < 12; i++) {
        crc ^= plain[i];
        for (int bit = 0; bit < 8; bit++) {
            crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(crc & 1)));
        }
    }
    crc ^= 0xFFFFFFFFu;
    put_be32(plain + 12, crc);

    cf_aes_context aes;
    cf_aes_init(&aes, key, 16);
    cf_aes_encrypt(&aes, plain, out);
}

/* GenerateChunkNonce (encoding/client.go): copy the body IV and overwrite its
 * *first* two bytes with a big endian counter, then take the first 12 bytes.
 * Putting the counter at the end instead is a classic VMess interop bug. */
static void chunk_nonce(const uint8_t iv[16], uint16_t counter, uint8_t out[12])
{
    memcpy(out, iv, 12);
    put_be16(out, counter);
}

/* ------------------------------------------------------------------- public */

int vmess_session_init(vmess_session_t *session, const char *uuid)
{
    if (session == NULL || uuid == NULL) {
        return -1;
    }
    memset(session, 0, sizeof(*session));

    /* Accept 8-4-4-4-12 with or without hyphens. */
    uint8_t raw[16];
    int filled = 0;
    int high = -1;
    for (const char *p = uuid; *p != '\0' && filled < 16; p++) {
        int digit;
        char c = *p;
        if (c == '-') {
            continue;
        }
        if (c >= '0' && c <= '9') {
            digit = c - '0';
        } else if (c >= 'a' && c <= 'f') {
            digit = c - 'a' + 10;
        } else if (c >= 'A' && c <= 'F') {
            digit = c - 'A' + 10;
        } else {
            return -1;
        }
        if (high < 0) {
            high = digit;
        } else {
            raw[filled++] = (uint8_t)((high << 4) | digit);
            high = -1;
        }
    }
    if (filled != 16 || high >= 0) {
        return -1;
    }
    memcpy(session->uuid, raw, sizeof(raw));

    /* 33 random bytes: body key, body IV, response verification byte. */
    uint8_t seed[33];
    random_bytes(seed, sizeof(seed));
    memcpy(session->request_key, seed, 16);
    memcpy(session->request_iv, seed + 16, 16);
    session->response_header = seed[32];

    /* Response key/IV are the first 16 bytes of SHA-256 over the request
     * counterparts (NewClientSession, AEAD branch). */
    cf_sha256_context sha;
    uint8_t digest[32];
    cf_sha256_init(&sha);
    cf_sha256_update(&sha, session->request_key, 16);
    cf_sha256_digest_final(&sha, digest);
    memcpy(session->response_key, digest, 16);

    cf_sha256_init(&sha);
    cf_sha256_update(&sha, session->request_iv, 16);
    cf_sha256_digest_final(&sha, digest);
    memcpy(session->response_iv, digest, 16);

    return 0;
}

int vmess_build_request_header(vmess_session_t *session, const char *host, uint16_t port,
                               uint8_t *out, size_t capacity)
{
    if (session == NULL || host == NULL || out == NULL) {
        return -1;
    }

    uint8_t body[256];
    size_t n = 0;

    body[n++] = 1; /* version */

    /* paddingLen = dice.RollWith(16); it shares a byte with the security type. */
    uint8_t pad_seed = 0;
    random_bytes(&pad_seed, 1);
    uint8_t padding_len = (uint8_t)(pad_seed & 0x0F);

    memcpy(body + n, session->request_iv, 16);
    n += 16;
    memcpy(body + n, session->request_key, 16);
    n += 16;

    body[n++] = session->response_header;
    body[n++] = (uint8_t)OPT_CHUNK_STREAM;
    body[n++] = (uint8_t)((padding_len << 4) | SECURITY_AES128_GCM);
    body[n++] = 0; /* reserved */
    body[n++] = COMMAND_TCP;

    /* Address and port. encoding/encoding.go builds its parser with
     * protocol.PortThenAddress(), so the port comes first and the typed
     * address follows -- the opposite of the VLESS header, and a silent
     * interop killer if reversed. */
    put_be16(body + n, port);
    n += 2;

    unsigned a = 0, b = 0, c = 0, d = 0;
    char tail = 0;
    int is_ipv4 = sscanf(host, "%u.%u.%u.%u%c", &a, &b, &c, &d, &tail) == 4 && a <= 255 &&
                  b <= 255 && c <= 255 && d <= 255;
    if (is_ipv4) {
        body[n++] = ADDR_FAMILY_IPV4;
        body[n++] = (uint8_t)a;
        body[n++] = (uint8_t)b;
        body[n++] = (uint8_t)c;
        body[n++] = (uint8_t)d;
    } else {
        size_t host_len = strlen(host);
        if (host_len == 0 || host_len > 255 || n + 2 + host_len + padding_len + 4 > sizeof(body)) {
            VMESS_LOG("request header does not fit: host_len=%zu", host_len);
            return -1;
        }
        body[n++] = ADDR_FAMILY_DOMAIN;
        body[n++] = (uint8_t)host_len;
        memcpy(body + n, host, host_len);
        n += host_len;
    }

    if (padding_len > 0) {
        random_bytes(body + n, padding_len);
        n += padding_len;
    }

    put_be32(body + n, fnv1a(body, n));
    n += 4;

    /* Seal: [authID 16][AEAD(len) 18][nonce 8][AEAD(payload) n+16]. */
    uint8_t cmd_key[16];
    vmess_cmd_key(session->uuid, cmd_key);

    uint8_t auth_id[16];
    vmess_auth_id(cmd_key, auth_id);

    uint8_t nonce[8];
    random_bytes(nonce, sizeof(nonce));

    uint8_t len_key[16];
    uint8_t len_iv[12];
    /* The key and IV salts differ in length ("...Key_Length" is 28 bytes,
     * "...Nonce_Length" is 30), so each path needs its own length array. Sharing
     * one silently truncates the IV salt and produces a key/IV pair whose tag
     * never verifies, which the server answers with silence. */
    const uint8_t *len_key_path[3] = { (const uint8_t *)KDF_SALT_HEADER_LEN_KEY, auth_id, nonce };
    const uint8_t *len_iv_path[3] = { (const uint8_t *)KDF_SALT_HEADER_LEN_IV, auth_id, nonce };
    size_t len_key_lens[3] = { strlen(KDF_SALT_HEADER_LEN_KEY), sizeof(auth_id), sizeof(nonce) };
    size_t len_iv_lens[3] = { strlen(KDF_SALT_HEADER_LEN_IV), sizeof(auth_id), sizeof(nonce) };
    vmess_kdf_raw16(cmd_key, len_key_path, len_key_lens, 3, len_key);
    vmess_kdf_raw12(cmd_key, len_iv_path, len_iv_lens, 3, len_iv);

    uint8_t len_plain[2];
    put_be16(len_plain, (uint16_t)n);
    uint8_t len_sealed[2 + GCM_TAG];
    /* The length block authenticates the authID as associated data. */
    gcm_seal(len_key, len_iv, sizeof(len_iv), auth_id, sizeof(auth_id), len_plain, sizeof(len_plain),
             len_sealed);

    uint8_t payload_key[16];
    uint8_t payload_iv[12];
    const uint8_t *payload_key_path[3] = { (const uint8_t *)KDF_SALT_HEADER_KEY, auth_id, nonce };
    const uint8_t *payload_iv_path[3] = { (const uint8_t *)KDF_SALT_HEADER_IV, auth_id, nonce };
    size_t payload_key_lens[3] = { strlen(KDF_SALT_HEADER_KEY), sizeof(auth_id), sizeof(nonce) };
    size_t payload_iv_lens[3] = { strlen(KDF_SALT_HEADER_IV), sizeof(auth_id), sizeof(nonce) };
    vmess_kdf_raw16(cmd_key, payload_key_path, payload_key_lens, 3, payload_key);
    vmess_kdf_raw12(cmd_key, payload_iv_path, payload_iv_lens, 3, payload_iv);

    size_t total = sizeof(auth_id) + sizeof(len_sealed) + sizeof(nonce) + n + GCM_TAG;
    if (capacity < total) {
        return -1;
    }

    size_t written = 0;
    memcpy(out + written, auth_id, sizeof(auth_id));
    written += sizeof(auth_id);
    memcpy(out + written, len_sealed, sizeof(len_sealed));
    written += sizeof(len_sealed);
    memcpy(out + written, nonce, sizeof(nonce));
    written += sizeof(nonce);
    gcm_seal(payload_key, payload_iv, sizeof(payload_iv), auth_id, sizeof(auth_id), body, n,
             out + written);
    written += n + GCM_TAG;

    session->header_sent = 1;
    return (int)written;
}

int vmess_encode_chunk(vmess_session_t *session, const uint8_t *data, size_t len,
                       uint8_t *out, size_t capacity)
{
    if (session == NULL || out == NULL || len > VMESS_MAX_CHUNK) {
        return -1;
    }
    if (capacity < len + 2 + GCM_TAG) {
        return -1;
    }
    /* The length field counts ciphertext plus tag, i.e. plaintext + 16. With
     * ChunkMasking off it goes out in the clear. */
    put_be16(out, (uint16_t)(len + GCM_TAG));
    uint8_t nonce[12];
    chunk_nonce(session->request_iv, session->request_chunk, nonce);
    gcm_seal(session->request_key, nonce, sizeof(nonce), NULL, 0, data, len, out + 2);
    session->request_chunk++;
    return (int)(len + 2 + GCM_TAG);
}

int vmess_encode_terminator(vmess_session_t *session, uint8_t *out, size_t capacity)
{
    /* An empty payload still carries the 16 byte tag, so the length is 16. The
     * reader recognises that as end of stream. */
    return vmess_encode_chunk(session, (const uint8_t *)"", 0, out, capacity);
}

int vmess_parse_response_header(vmess_session_t *session, const uint8_t *data, size_t len,
                                size_t *consumed)
{
    if (session == NULL || data == NULL || consumed == NULL) {
        return -1;
    }
    /* 18 bytes of sealed length, then that many bytes of sealed header plus its
     * own 16 byte tag. */
    if (len < 18) {
        return 0;
    }

    uint8_t len_key[16];
    uint8_t len_iv[12];
    const char *len_key_path[1] = { KDF_SALT_RESP_LEN_KEY };
    const char *len_iv_path[1] = { KDF_SALT_RESP_LEN_IV };
    vmess_kdf16(session->response_key, len_key_path, 1, len_key);
    vmess_kdf12(session->response_iv, len_iv_path, 1, len_iv);

    uint8_t len_plain[2];
    /* The response side authenticates nothing (upstream passes a nil AAD). */
    if (gcm_open(len_key, len_iv, sizeof(len_iv), NULL, 0, data, 18, len_plain) != 0) {
        VMESS_LOG("response header length failed to decrypt");
        return -1;
    }
    size_t header_len = get_be16(len_plain);
    if (header_len < 4 || header_len > 512) {
        VMESS_LOG("response header length out of range: %zu", header_len);
        return -1;
    }
    if (len < 18 + header_len + GCM_TAG) {
        return 0;
    }

    uint8_t payload_key[16];
    uint8_t payload_iv[12];
    const char *payload_key_path[1] = { KDF_SALT_RESP_KEY };
    const char *payload_iv_path[1] = { KDF_SALT_RESP_IV };
    vmess_kdf16(session->response_key, payload_key_path, 1, payload_key);
    vmess_kdf12(session->response_iv, payload_iv_path, 1, payload_iv);

    uint8_t header[512];
    if (gcm_open(payload_key, payload_iv, sizeof(payload_iv), NULL, 0, data + 18,
                 header_len + GCM_TAG, header) != 0) {
        VMESS_LOG("response header payload failed to decrypt");
        return -1;
    }

    /* [0] echoes our verification byte, [1] is the response option bitmask,
     * [2] a command id (0 = none) and [3] its length. Switch-account commands
     * only matter for detour chains, so they are logged and ignored. */
    if (header[0] != session->response_header) {
        VMESS_LOG("response verification mismatch: got %u want %u", header[0],
                  session->response_header);
        return -1;
    }
    if (header[2] != 0) {
        VMESS_LOG("response carries command 0x%02x, ignored", header[2]);
    }

    session->response_header_done = 1;
    *consumed = 18 + header_len + GCM_TAG;
    return 1;
}

int vmess_decode_chunk(vmess_session_t *session, const uint8_t *data, size_t len,
                       uint8_t *out, size_t capacity, size_t *payload_len, size_t *consumed)
{
    if (session == NULL || data == NULL || payload_len == NULL || consumed == NULL) {
        return -1;
    }
    if (!session->response_header_done) {
        return -1;
    }
    if (len < 2) {
        return 0;
    }
    uint16_t cipher_len = get_be16(data);
    if (cipher_len == 0) {
        VMESS_LOG("response chunk length decoded to zero");
        return -1;
    }
    if (cipher_len < GCM_TAG) {
        VMESS_LOG("response chunk length %u is below the AEAD overhead", cipher_len);
        return -1;
    }
    if (len < (size_t)2 + cipher_len) {
        return 0;
    }
    size_t plain_len = (size_t)cipher_len - GCM_TAG;
    if (plain_len > capacity) {
        VMESS_LOG("response chunk of %zu bytes exceeds the %zu byte buffer", plain_len, capacity);
        return -1;
    }
    uint8_t nonce[12];
    chunk_nonce(session->response_iv, session->response_chunk, nonce);
    if (gcm_open(session->response_key, nonce, sizeof(nonce), NULL, 0, data + 2, cipher_len, out) != 0) {
        VMESS_LOG("response chunk failed to decrypt");
        return -1;
    }
    session->response_chunk++;
    *payload_len = plain_len;
    *consumed = (size_t)2 + cipher_len;
    return 1;
}

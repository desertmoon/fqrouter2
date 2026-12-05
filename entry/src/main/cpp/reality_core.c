/*
 * REALITY client core for fqrouter2.
 *
 * This is the same handshake that was validated against a real Xray server on the
 * host (see /tmp/reality/realityclient.c): picotls builds the ClientHello, our
 * client_hello_hook overwrites its legacy_session_id with the REALITY
 * authenticator, and the server proves itself back with HMAC-SHA512 in the
 * certificate signature.
 */
#include "reality_core.h"

#include <errno.h>
#include <stdarg.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "picotls.h"
#include "picotls/minicrypto.h"

#define REALITY_VERSION_X 26
#define REALITY_VERSION_Y 3
#define REALITY_VERSION_Z 27

/* The auth key lives outside the client struct because the hello hook and the
 * certificate verifier both need it, and the hook runs before `client` is
 * reachable from the TLS object. */
typedef struct reality_auth {
    uint8_t server_public_key[32];
    uint8_t short_id[8];
    uint8_t auth_key[32];
    int have_auth_key;
} reality_auth_t;

typedef struct st_reality_verify {
    ptls_verify_certificate_t super;
    reality_auth_t *auth;
} reality_verify_t;

struct reality_client {
    reality_config_t config;
    int fd;
    int connected;
    struct addrinfo *addrs;
    ptls_t *tls;
    ptls_context_t tlsctx;
    ptls_handshake_properties_t props;
    int handshake_done;
    /* Decrypted bytes that did not fit into the caller's buffer. TLS records are
     * decrypted as a whole, so a read must never drop the tail. */
    uint8_t pending[65536];
    size_t pending_len;
    /* VLESS replies with version + addon length + addons before any payload. */
    int response_header_done;
    /* XTLS Vision ("xtls-rprx-vision") framing state. The server only speaks plain
     * VLESS when the client leaves flow empty, but every node in the wild sets it,
     * so we have to pad writes and strip padding on reads ourselves. */
    int vision;
    int vision_uuid_sent;   /* the first block carries the user id, the rest do not */
    uint8_t vision_uuid[16];
    /* read-side unpadding state, mirroring Xray's XtlsUnpadding state machine */
    int unpadding_active;
    int remaining_command;
    int remaining_content;
    int remaining_padding;
    int current_command;
    /* Bytes that unpadding could not consume yet (a block split across reads). */
    uint8_t vision_in[131072];
    size_t vision_in_len;
    /* picotls keeps raw pointers to these for the lifetime of the connection, so
     * they cannot be locals of reality_client_handshake(). */
    reality_auth_t auth;
    reality_verify_t verifier;
};

static reality_auth_t *g_auth; /* one REALITY connection is handshaking at a time */

static int b64url_decode(const char *in, uint8_t *out, size_t out_cap, size_t *out_len)
{
    static const char *alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    uint32_t buf = 0;
    unsigned bits = 0;
    size_t n = 0;
    for (const char *p = in; *p != '\0'; ++p) {
        const char *q = strchr(alphabet, *p);
        if (q == NULL)
            return -1;
        buf = (buf << 6) | (uint32_t)(q - alphabet);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (n >= out_cap)
                return -1;
            out[n++] = (uint8_t)(buf >> bits);
        }
    }
    *out_len = n;
    return 0;
}

static int hex_decode(const char *in, uint8_t *out, size_t out_cap, size_t *out_len)
{
    size_t len = strlen(in);
    if (len == 0 || len % 2 != 0 || len / 2 > out_cap)
        return -1;
    for (size_t i = 0; i < len / 2; ++i) {
        unsigned v;
        if (sscanf(in + i * 2, "%2x", &v) != 1)
            return -1;
        out[i] = (uint8_t)v;
    }
    *out_len = len / 2;
    return 0;
}

static uint64_t now_ms(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000 + (uint64_t)tv.tv_usec / 1000;
}

static void set_error(char *error, size_t error_size, const char *format, ...)
{
    if (error == NULL || error_size == 0)
        return;
    va_list args;
    va_start(args, format);
    vsnprintf(error, error_size, format, args);
    va_end(args);
}

/* HKDF-SHA256(ikm=shared, salt=random[:20], info="REALITY") -> 32 bytes */
static int reality_derive_auth_key(ptls_iovec_t shared, const uint8_t *salt20, uint8_t *out32)
{
    ptls_hash_algorithm_t *sha256 = &ptls_minicrypto_sha256;
    uint8_t prk[PTLS_SHA256_DIGEST_SIZE];
    if (ptls_hkdf_extract(sha256, prk, ptls_iovec_init(salt20, 20), shared) != 0)
        return -1;
    if (ptls_hkdf_expand(sha256, out32, 32, ptls_iovec_init(prk, sizeof(prk)), ptls_iovec_init("REALITY", 7)) != 0)
        return -1;
    return 0;
}

static int reality_hello_hook(ptls_t *tls, ptls_iovec_t message, ptls_key_exchange_context_t *key_share_ctx, void *data)
{
    reality_auth_t *auth = (reality_auth_t *)data;
    (void)tls;
    const size_t hdr = 4, sid_off = hdr + 2 + 32;
    if (message.len < sid_off + 1 + 32)
        return PTLS_ALERT_DECODE_ERROR;
    uint8_t *sid_len_p = message.base + sid_off;
    if (*sid_len_p != 32)
        return PTLS_ALERT_DECODE_ERROR;
    uint8_t *sid = sid_len_p + 1;
    const uint8_t *random = message.base + hdr + 2;

    ptls_iovec_t secret = {NULL, 0};
    ptls_key_exchange_context_t *kc = key_share_ctx;
    if (kc == NULL)
        return PTLS_ALERT_INTERNAL_ERROR;
    /* release=0 keeps picotls' own key schedule intact */
    if (kc->on_exchange(&kc, 0, &secret, ptls_iovec_init(auth->server_public_key, 32)) != 0)
        return PTLS_ALERT_ILLEGAL_PARAMETER;
    if (secret.base == NULL)
        return PTLS_ALERT_INTERNAL_ERROR;
    int ret = reality_derive_auth_key(secret, random, auth->auth_key);
    ptls_clear_memory(secret.base, secret.len);
    free(secret.base);
    if (ret != 0)
        return PTLS_ALERT_INTERNAL_ERROR;
    auth->have_auth_key = 1;

    uint8_t plain[32] = {0};
    plain[0] = REALITY_VERSION_X;
    plain[1] = REALITY_VERSION_Y;
    plain[2] = REALITY_VERSION_Z;
    plain[3] = 0;
    uint32_t t = (uint32_t)time(NULL);
    plain[4] = (uint8_t)(t >> 24);
    plain[5] = (uint8_t)(t >> 16);
    plain[6] = (uint8_t)(t >> 8);
    plain[7] = (uint8_t)t;
    memcpy(plain + 8, auth->short_id, 8);

    /* AAD is the whole ClientHello message with the session id zeroed out */
    uint8_t *aad = (uint8_t *)malloc(message.len);
    if (aad == NULL)
        return PTLS_ALERT_INTERNAL_ERROR;
    memcpy(aad, message.base, message.len);
    memset(aad + sid_off + 1, 0, 32);

    ptls_aead_context_t *aead = ptls_aead_new_direct(&ptls_minicrypto_aes256gcm, 1, auth->auth_key, random + 20);
    if (aead == NULL) {
        free(aad);
        return PTLS_ALERT_INTERNAL_ERROR;
    }
    size_t clen = ptls_aead_encrypt(aead, sid, plain, 16, 0, aad, message.len);
    ptls_aead_free(aead);
    free(aad);
    return clen == 32 ? 0 : PTLS_ALERT_INTERNAL_ERROR;
}

static const uint16_t reality_signature_algorithms[] = {PTLS_SIGNATURE_ED25519,
                                                        PTLS_SIGNATURE_ECDSA_SECP256R1_SHA256,
                                                        PTLS_SIGNATURE_RSA_PSS_RSAE_SHA256,
                                                        PTLS_SIGNATURE_RSA_PKCS1_SHA256,
                                                        UINT16_MAX};

/*
 * The REALITY server replaces the certificate signature with
 * HMAC-SHA512(authKey, ed25519_pubkey). Recomputing it proves the peer really is
 * the REALITY server and not the fallback destination behind it: a fallback would
 * present a normally signed certificate whose signature cannot match.
 *
 * The certificate is a fixed-layout DER blob generated by xtls/reality
 * (handshake_server_tls13.go: signedCert), so instead of pulling in a full ASN.1
 * parser we locate the two fields structurally:
 *   - the 32-byte ed25519 public key sits inside the SPKI BIT STRING
 *   - the 64-byte signature is the last field, in a BIT STRING
 * Any deviation from that shape is treated as a failed verification.
 */
/* Read one DER TLV at `p`, bounded by `end`. Returns the content start and length. */
static int reality_der_tlv(const uint8_t *p, const uint8_t *end, uint8_t *tag, const uint8_t **content, size_t *length)
{
    if (p + 2 > end)
        return -1;
    *tag = p[0];
    size_t len = p[1];
    const uint8_t *cursor = p + 2;
    if ((len & 0x80) != 0) {
        size_t count = len & 0x7f;
        if (count == 0 || count > 3 || cursor + count > end)
            return -1;
        len = 0;
        for (size_t i = 0; i < count; ++i)
            len = (len << 8) | cursor[i];
        cursor += count;
    }
    if (cursor + len > end)
        return -1;
    *content = cursor;
    *length = len;
    return (int)(cursor + len - p);
}

static int reality_extract_cert_fields(ptls_iovec_t cert, ptls_iovec_t *pubkey, ptls_iovec_t *signature)
{
    const uint8_t *p = cert.base, *end = cert.base + cert.len;
    uint8_t tag;
    const uint8_t *content;
    size_t length;

    /* Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue } */
    if (reality_der_tlv(p, end, &tag, &content, &length) < 0 || tag != 0x30)
        return -1;
    const uint8_t *tbs_end = content + length;

    /* TBSCertificate ::= SEQUENCE { version, serial, sigalg, issuer, validity, subject, spki, ... } */
    const uint8_t *tbs = content;
    if (reality_der_tlv(tbs, tbs_end, &tag, &content, &length) < 0 || tag != 0x30)
        return -1;
    tbs_end = content + length;

    /* walk to the subjectPublicKeyInfo, the 7th field */
    const uint8_t *cursor = content;
    for (int field = 0; field < 7; ++field) {
        int consumed = reality_der_tlv(cursor, tbs_end, &tag, &content, &length);
        if (consumed < 0)
            return -1;
        if (field == 6) {
            /* subjectPublicKeyInfo ::= SEQUENCE { AlgorithmIdentifier, BIT STRING } */
            if (tag != 0x30)
                return -1;
            const uint8_t *spki_end = content + length;
            if (reality_der_tlv(content, spki_end, &tag, &content, &length) < 0 || tag != 0x30)
                return -1;
            const uint8_t *after_alg = content + length;
            if (reality_der_tlv(after_alg, spki_end, &tag, &content, &length) < 0 || tag != 0x03)
                return -1;
            /* the first byte of a BIT STRING is the number of unused bits */
            if (length != 33 || content[0] != 0)
                return -1;
            *pubkey = ptls_iovec_init(content + 1, 32);
            break;
        }
        cursor += consumed;
    }
    if (pubkey->base == NULL)
        return -1;

    /* signatureValue is the last field: BIT STRING { 0x00, 64-byte HMAC } */
    cursor = tbs_end;
    if (reality_der_tlv(cursor, end, &tag, &content, &length) < 0 || tag != 0x30)
        return -1;
    cursor = content + length;
    if (reality_der_tlv(cursor, end, &tag, &content, &length) < 0 || tag != 0x03)
        return -1;
    if (length != 65 || content[0] != 0)
        return -1;
    *signature = ptls_iovec_init(content + 1, 64);
    return 0;
}

static int reality_verify_cb(ptls_verify_certificate_t *_self, ptls_t *tls, const char *server_name,
                             int (**verifier)(void *, uint16_t, ptls_iovec_t, ptls_iovec_t), void **verify_data,
                             ptls_iovec_t *certs, size_t num_certs)
{
    reality_verify_t *self = (reality_verify_t *)_self;
    (void)tls;
    (void)server_name;
    (void)verifier;
    (void)verify_data;
    if (num_certs == 0)
        return PTLS_ALERT_CERTIFICATE_REQUIRED;
    if (self->auth == NULL || !self->auth->have_auth_key)
        return PTLS_ALERT_CERTIFICATE_UNKNOWN;

    ptls_iovec_t pubkey = {NULL, 0}, signature = {NULL, 0};
    if (reality_extract_cert_fields(certs[0], &pubkey, &signature) != 0)
        return PTLS_ALERT_BAD_CERTIFICATE;

    ptls_hash_context_t *h = ptls_hmac_create(&ptls_minicrypto_sha512, self->auth->auth_key, 32);
    if (h == NULL)
        return PTLS_ALERT_INTERNAL_ERROR;
    uint8_t digest[PTLS_SHA512_DIGEST_SIZE];
    h->update(h, pubkey.base, pubkey.len);
    h->final(h, digest, PTLS_HASH_FINAL_MODE_FREE);
    int ok = ptls_mem_equal(digest, signature.base, signature.len);
    ptls_clear_memory(digest, sizeof(digest));
    return ok ? 0 : PTLS_ALERT_BAD_CERTIFICATE;
}

/*
 * Resolve the server and create the socket, but do NOT connect yet: the VPN has to
 * protect() the fd first, otherwise the proxy's own traffic is routed back into the
 * TUN and the tunnel loops on itself.
 */
int reality_client_open_socket(reality_client_t *client, char *error, size_t error_size)
{
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    char portstr[16];
    snprintf(portstr, sizeof(portstr), "%d", client->config.port);
    if (client->addrs != NULL) {
        freeaddrinfo(client->addrs);
        client->addrs = NULL;
    }
    if (getaddrinfo(client->config.host, portstr, &hints, &client->addrs) != 0) {
        set_error(error, error_size, "resolve %s failed", client->config.host);
        return -1;
    }
    for (struct addrinfo *ai = client->addrs; ai != NULL; ai = ai->ai_next) {
        int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0)
            continue;
        client->fd = fd;
        return fd;
    }
    set_error(error, error_size, "socket() failed for %s", client->config.host);
    return -1;
}

static int tcp_connect(reality_client_t *client, int timeout_ms, char *error, size_t error_size)
{
    if (client->fd < 0) {
        if (reality_client_open_socket(client, error, error_size) < 0)
            return -1;
    }
    struct timeval tv = {.tv_sec = timeout_ms / 1000, .tv_usec = (timeout_ms % 1000) * 1000};
    setsockopt(client->fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    setsockopt(client->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    for (struct addrinfo *ai = client->addrs; ai != NULL; ai = ai->ai_next) {
        if (connect(client->fd, ai->ai_addr, ai->ai_addrlen) == 0) {
            int one = 1;
            setsockopt(client->fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            client->connected = 1;
            return 0;
        }
        /* a failed connect leaves the socket unusable, so rebuild it for the next address */
        if (ai->ai_next != NULL) {
            close(client->fd);
            int fd = socket(ai->ai_next->ai_family, ai->ai_next->ai_socktype, ai->ai_next->ai_protocol);
            if (fd < 0) {
                client->fd = -1;
                break;
            }
            client->fd = fd;
        }
    }
    set_error(error, error_size, "connect %s:%d failed", client->config.host, client->config.port);
    return -1;
}

static int send_all(int fd, const uint8_t *data, size_t length)
{
    size_t written = 0;
    while (written < length) {
        ssize_t n = send(fd, data + written, length - written, 0);
        if (n <= 0)
            return -1;
        written += (size_t)n;
    }
    return 0;
}

static char *dup_string(const char *text)
{
    if (text == NULL)
        return NULL;
    size_t length = strlen(text);
    char *copy = (char *)malloc(length + 1);
    if (copy != NULL)
        memcpy(copy, text, length + 1);
    return copy;
}

reality_client_t *reality_client_new(const reality_config_t *config, char *error, size_t error_size)
{
    reality_client_t *client = (reality_client_t *)calloc(1, sizeof(reality_client_t));
    if (client == NULL) {
        set_error(error, error_size, "out of memory");
        return NULL;
    }
    client->fd = -1;
    /* the caller is free to release its strings right after this call */
    client->config.host = dup_string(config->host);
    client->config.server_name = dup_string(config->server_name);
    client->config.public_key = dup_string(config->public_key);
    client->config.short_id = dup_string(config->short_id);
    client->config.flow = dup_string(config->flow);
    client->config.uuid = dup_string(config->uuid);
    client->config.port = config->port;
    if (client->config.host == NULL || client->config.server_name == NULL || client->config.public_key == NULL ||
        client->config.short_id == NULL) {
        reality_client_free(client);
        set_error(error, error_size, "out of memory");
        return NULL;
    }
    return client;
}

int reality_client_handshake(reality_client_t *client, int timeout_ms, char *error, size_t error_size)
{
    reality_auth_t *auth = &client->auth;
    memset(auth, 0, sizeof(*auth));
    size_t pklen = 0, sidlen = 0;
    if (b64url_decode(client->config.public_key, auth->server_public_key, sizeof(auth->server_public_key), &pklen) != 0 ||
        pklen != 32) {
        set_error(error, error_size, "bad REALITY public key");
        return -1;
    }
    if (hex_decode(client->config.short_id, auth->short_id, sizeof(auth->short_id), &sidlen) != 0 || sidlen > 8) {
        set_error(error, error_size, "bad REALITY short id");
        return -1;
    }

    memset(&client->tlsctx, 0, sizeof(client->tlsctx));
    client->tlsctx.random_bytes = ptls_minicrypto_random_bytes;
    client->tlsctx.get_time = &ptls_get_time;
    /* minicrypto's default key-exchange list only has secp256r1, but REALITY needs X25519 */
    static ptls_key_exchange_algorithm_t *reality_key_exchanges[] = {&ptls_minicrypto_x25519, NULL};
    client->tlsctx.key_exchanges = reality_key_exchanges;
    client->tlsctx.cipher_suites = ptls_minicrypto_cipher_suites;
    /* gives us the 32-byte legacy_session_id slot the hook overwrites */
    client->tlsctx.send_change_cipher_spec = 1;

    reality_verify_t *verifier = &client->verifier;
    memset(verifier, 0, sizeof(*verifier));
    verifier->super.cb = reality_verify_cb;
    /* a NULL algos list makes picotls dereference NULL while building the ClientHello */
    verifier->super.algos = reality_signature_algorithms;
    verifier->auth = auth;
    client->tlsctx.verify_certificate = &verifier->super;

    if (tcp_connect(client, timeout_ms, error, error_size) != 0)
        return -1;

    g_auth = auth;
    client->tls = ptls_client_new(&client->tlsctx);
    if (client->tls == NULL) {
        g_auth = NULL;
        set_error(error, error_size, "ptls_client_new failed");
        return -1;
    }
    ptls_set_client_hello_hook(client->tls, reality_hello_hook, auth);
    if (ptls_set_server_name(client->tls, client->config.server_name, strlen(client->config.server_name)) != 0) {
        g_auth = NULL;
        set_error(error, error_size, "set server name failed");
        return -1;
    }
    memset(&client->props, 0, sizeof(client->props));

    ptls_buffer_t sendbuf, recvbuf;
    ptls_buffer_init(&sendbuf, "", 0);
    ptls_buffer_init(&recvbuf, "", 0);

    size_t inlen = 0;
    int ret = ptls_handshake(client->tls, &sendbuf, NULL, &inlen, &client->props);
    if (ret != PTLS_ERROR_IN_PROGRESS) {
        g_auth = NULL;
        set_error(error, error_size, "handshake step 1 failed: %d", ret);
        ptls_buffer_dispose(&sendbuf);
        ptls_buffer_dispose(&recvbuf);
        return -1;
    }

    uint64_t deadline = now_ms() + (uint64_t)timeout_ms;
    while (!client->handshake_done && now_ms() < deadline) {
        if (sendbuf.off > 0) {
            if (send_all(client->fd, sendbuf.base, sendbuf.off) != 0) {
                g_auth = NULL;
                set_error(error, error_size, "send failed during handshake");
                ptls_buffer_dispose(&sendbuf);
                ptls_buffer_dispose(&recvbuf);
                return -1;
            }
            sendbuf.off = 0;
        }
        uint8_t in[16384];
        ssize_t n = recv(client->fd, in, sizeof(in), 0);
        if (n <= 0) {
            g_auth = NULL;
            set_error(error, error_size, "recv failed during handshake (%zd)", n);
            ptls_buffer_dispose(&sendbuf);
            ptls_buffer_dispose(&recvbuf);
            return -1;
        }
        size_t off = 0;
        while (off < (size_t)n) {
            size_t avail = (size_t)n - off;
            ret = ptls_handshake(client->tls, &sendbuf, in + off, &avail, &client->props);
            off += avail;
            if (ret == 0) {
                client->handshake_done = 1;
                break;
            }
            if (ret != PTLS_ERROR_IN_PROGRESS) {
                g_auth = NULL;
                set_error(error, error_size, "handshake failed: %d", ret);
                ptls_buffer_dispose(&sendbuf);
                ptls_buffer_dispose(&recvbuf);
                return -1;
            }
            if (avail == 0)
                break;
        }
    }
    if (!client->handshake_done) {
        g_auth = NULL;
        set_error(error, error_size, "handshake timed out");
        ptls_buffer_dispose(&sendbuf);
        ptls_buffer_dispose(&recvbuf);
        return -1;
    }
    if (sendbuf.off > 0)
        send_all(client->fd, sendbuf.base, sendbuf.off);
    ptls_buffer_dispose(&sendbuf);
    ptls_buffer_dispose(&recvbuf);

    if (!auth->have_auth_key) {
        g_auth = NULL;
        set_error(error, error_size, "REALITY auth key was never derived");
        return -1;
    }
    g_auth = NULL;
    return 0;
}

/* ---------------------------------------------------------------- XTLS Vision
 *
 * The Vision framing exists so that a VLESS header and its first payload bytes do
 * not look like a fixed-size record on the wire. Each block is
 *
 *   [16-byte user id, first block only]
 *   [command][contentLen hi][contentLen lo][paddingLen hi][paddingLen lo]
 *   [content][padding]
 *
 * where command is 0 for "another block follows" and 1 for "the tunnel is done".
 * Xray's defaults are testseed = {900, 500, 900, 256}: a small content block is
 * padded up to 900..1399 bytes, a large one gets 0..255 bytes of noise.
 */
#define VISION_COMMAND_CONTINUE 0x00
#define VISION_COMMAND_END 0x01
#define VISION_TESTSEED_LONG_CONTENT 900
#define VISION_TESTSEED_LONG_RAND 500
#define VISION_TESTSEED_LONG_BASE 900
#define VISION_TESTSEED_SHORT_RAND 256
#define VISION_MAX_BLOCK (65536 - 21)

static uint32_t vision_random_below(uint32_t limit)
{
    if (limit == 0)
        return 0;
    uint32_t value = 0;
    ptls_minicrypto_random_bytes(&value, sizeof(value));
    return value % limit;
}

/* Emit one Vision block. `content` may be NULL when only the user id and padding
 * have to be sent, which is what hides the VLESS request header. */
static int vision_write_block(reality_client_t *client, const uint8_t *content, size_t content_len, int last,
                              char *error, size_t error_size)
{
    size_t padding_len;
    if (content_len < VISION_TESTSEED_LONG_CONTENT) {
        padding_len = (size_t)vision_random_below(VISION_TESTSEED_LONG_RAND) + VISION_TESTSEED_LONG_BASE - content_len;
    } else {
        padding_len = (size_t)vision_random_below(VISION_TESTSEED_SHORT_RAND);
    }
    if (padding_len > VISION_MAX_BLOCK - content_len)
        padding_len = VISION_MAX_BLOCK - content_len;

    size_t head = (client->vision_uuid_sent ? 0 : 16) + 5;
    size_t total = head + content_len + padding_len;
    uint8_t *block = (uint8_t *)malloc(total);
    if (block == NULL) {
        set_error(error, error_size, "out of memory");
        return -1;
    }
    size_t offset = 0;
    if (!client->vision_uuid_sent) {
        memcpy(block, client->vision_uuid, 16);
        offset = 16;
        client->vision_uuid_sent = 1;
    }
    block[offset++] = (uint8_t)(last ? VISION_COMMAND_END : VISION_COMMAND_CONTINUE);
    block[offset++] = (uint8_t)((content_len >> 8) & 0xff);
    block[offset++] = (uint8_t)(content_len & 0xff);
    block[offset++] = (uint8_t)((padding_len >> 8) & 0xff);
    block[offset++] = (uint8_t)(padding_len & 0xff);
    if (content_len > 0)
        memcpy(block + offset, content, content_len);
    offset += content_len;
    memset(block + offset, 0, padding_len);

    int result = 0;
    ptls_buffer_t sendbuf;
    ptls_buffer_init(&sendbuf, "", 0);
    int ret = ptls_send(client->tls, &sendbuf, block, total);
    if (ret != 0) {
        set_error(error, error_size, "ptls_send failed: %d", ret);
        result = -1;
    } else if (send_all(client->fd, sendbuf.base, sendbuf.off) != 0) {
        set_error(error, error_size, "send failed");
        result = -1;
    }
    ptls_buffer_dispose(&sendbuf);
    free(block);
    return result;
}

/* Parse a canonical UUID ("xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx") into 16 bytes. */
static int uuid_from_string(const char *text, uint8_t *out, size_t *out_len)
{
    size_t n = 0;
    int high = -1;
    for (const char *p = text; *p != '\0'; ++p) {
        if (*p == '-')
            continue;
        int digit;
        if (*p >= '0' && *p <= '9')
            digit = *p - '0';
        else if (*p >= 'a' && *p <= 'f')
            digit = *p - 'a' + 10;
        else if (*p >= 'A' && *p <= 'F')
            digit = *p - 'A' + 10;
        else
            return -1;
        if (high < 0) {
            high = digit;
        } else {
            if (n >= 16)
                return -1;
            out[n++] = (uint8_t)((high << 4) | digit);
            high = -1;
        }
    }
    if (high >= 0 || n != 16)
        return -1;
    if (out_len != NULL)
        *out_len = n;
    return 0;
}

int reality_client_begin_vision(reality_client_t *client, char *error, size_t error_size)
{
    if (client->tls == NULL || !client->handshake_done) {
        set_error(error, error_size, "not connected");
        return -1;
    }
    if (client->config.uuid == NULL) {
        set_error(error, error_size, "bad VLESS user id for vision");
        return -1;
    }
    size_t uuid_len = 0;
    if (uuid_from_string(client->config.uuid, client->vision_uuid, &uuid_len) != 0 || uuid_len != 16) {
        set_error(error, error_size, "bad VLESS user id for vision");
        return -1;
    }
    client->vision = 1;
    client->vision_uuid_sent = 0;
    /* the first block is the only one that carries the user id */
    client->unpadding_active = 0;
    client->remaining_command = -1;
    client->remaining_content = -1;
    client->remaining_padding = -1;
    client->current_command = 0;
    client->vision_in_len = 0;
    /* The empty block with long padding is what hides the VLESS header that was
     * just written; the server waits for it before treating the stream as data. */
    return vision_write_block(client, NULL, 0, 0, error, error_size);
}

int reality_client_write(reality_client_t *client, const uint8_t *data, size_t length, char *error, size_t error_size)
{
    if (client->tls == NULL || !client->handshake_done) {
        set_error(error, error_size, "not connected");
        return -1;
    }
    if (client->vision) {
        /* Frame the payload the way Xray's VisionWriter does, one block per write
         * (splitting when a write exceeds the 16-bit content length). */
        size_t written = 0;
        do {
            size_t chunk = length - written;
            /* content + padding must fit the 16-bit lengths and the block size */
            if (chunk > VISION_MAX_BLOCK)
                chunk = VISION_MAX_BLOCK;
            if (vision_write_block(client, data + written, chunk, 0, error, error_size) != 0)
                return -1;
            written += chunk;
        } while (written < length);
        return (int)length;
    }
    ptls_buffer_t sendbuf;
    ptls_buffer_init(&sendbuf, "", 0);
    int ret = ptls_send(client->tls, &sendbuf, data, length);
    if (ret != 0) {
        set_error(error, error_size, "ptls_send failed: %d", ret);
        ptls_buffer_dispose(&sendbuf);
        return -1;
    }
    int ok = send_all(client->fd, sendbuf.base, sendbuf.off);
    ptls_buffer_dispose(&sendbuf);
    if (ok != 0) {
        set_error(error, error_size, "send failed");
        return -1;
    }
    return (int)length;
}

/* Append bytes to the pending buffer that read() serves from. */
static int pending_append(reality_client_t *client, const uint8_t *data, size_t length, char *error, size_t error_size)
{
    if (client->pending_len + length > sizeof(client->pending)) {
        set_error(error, error_size, "vision payload overflow (%zu + %zu)", client->pending_len, length);
        return -1;
    }
    memcpy(client->pending + client->pending_len, data, length);
    client->pending_len += length;
    return 0;
}

/* Run Xray's XtlsUnpadding state machine over whatever plaintext has accumulated
 * in vision_in, appending the recovered payload to pending. Blocks may be split
 * across TLS records, so unconsumed bytes are kept at the front of vision_in. */
static int vision_drain(reality_client_t *client, char *error, size_t error_size)
{
    size_t pos = 0;
    if (!client->unpadding_active) {
        if (client->vision_in_len < 21)
            return 0; /* need the whole first block header before deciding */
        if (memcmp(client->vision_in, client->vision_uuid, 16) != 0) {
            /* not Vision framing after all; hand the bytes through untouched */
            if (pending_append(client, client->vision_in, client->vision_in_len, error, error_size) != 0)
                return -1;
            client->vision_in_len = 0;
            return 0;
        }
        pos = 16;
        client->remaining_command = 5;
        client->unpadding_active = 1;
    }

    while (pos < client->vision_in_len) {
        if (client->remaining_command > 0) {
            uint8_t byte = client->vision_in[pos++];
            switch (client->remaining_command) {
            case 5:
                client->current_command = byte;
                break;
            case 4:
                client->remaining_content = (int)byte << 8;
                break;
            case 3:
                client->remaining_content |= (int)byte;
                break;
            case 2:
                client->remaining_padding = (int)byte << 8;
                break;
            default:
                client->remaining_padding |= (int)byte;
                break;
            }
            client->remaining_command--;
        } else if (client->remaining_content > 0) {
            size_t take = (size_t)client->remaining_content;
            if (take > client->vision_in_len - pos)
                take = client->vision_in_len - pos;
            if (pending_append(client, client->vision_in + pos, take, error, error_size) != 0)
                return -1;
            pos += take;
            client->remaining_content -= (int)take;
        } else if (client->remaining_padding > 0) {
            size_t skip = (size_t)client->remaining_padding;
            if (skip > client->vision_in_len - pos)
                skip = client->vision_in_len - pos;
            pos += skip;
            client->remaining_padding -= (int)skip;
        }
        if (client->remaining_command <= 0 && client->remaining_content <= 0 && client->remaining_padding <= 0) {
            if (client->current_command == VISION_COMMAND_CONTINUE) {
                client->remaining_command = 5;
            } else {
                /* End (or Direct): the rest of the stream is raw bytes again */
                client->remaining_command = -1;
                client->remaining_content = -1;
                client->remaining_padding = -1;
                client->unpadding_active = 0;
                if (pos < client->vision_in_len) {
                    if (pending_append(client, client->vision_in + pos, client->vision_in_len - pos, error,
                                       error_size) != 0)
                        return -1;
                    pos = client->vision_in_len;
                }
            }
        }
    }
    if (pos > 0 && pos < client->vision_in_len)
        memmove(client->vision_in, client->vision_in + pos, client->vision_in_len - pos);
    client->vision_in_len -= pos;
    return 0;
}

/* Feed freshly decrypted plaintext through Vision unpadding (or straight into
 * pending when the tunnel is not using Vision). */
static int vision_feed(reality_client_t *client, const uint8_t *data, size_t length, char *error, size_t error_size)
{
    if (!client->vision)
        return pending_append(client, data, length, error, error_size);
    if (client->vision_in_len + length > sizeof(client->vision_in)) {
        set_error(error, error_size, "vision input overflow");
        return -1;
    }
    memcpy(client->vision_in + client->vision_in_len, data, length);
    client->vision_in_len += length;
    return vision_drain(client, error, error_size);
}

/* Strip the VLESS response header (version, addon length, addons) from the front
 * of the decrypted stream. Returns how many bytes to skip, or -1 if more data is
 * needed to know the header length. */
static int vless_response_header_size(const uint8_t *data, size_t length)
{
    if (length < 2)
        return -1;
    if (data[0] != 0x00)
        return 0; /* not a VLESS reply, pass the bytes through untouched */
    size_t header = 2 + (size_t)data[1];
    if (length < header)
        return -1;
    return (int)header;
}

int reality_client_read(reality_client_t *client, uint8_t *buffer, size_t capacity, int timeout_ms, char *error,
                        size_t error_size)
{
    if (client->tls == NULL || !client->handshake_done) {
        set_error(error, error_size, "not connected");
        return -1;
    }
    if (capacity == 0)
        return 0;

    /* Serve whatever is left over from the previous read first. */
    if (client->pending_len > 0) {
        size_t take = client->pending_len < capacity ? client->pending_len : capacity;
        memcpy(buffer, client->pending, take);
        memmove(client->pending, client->pending + take, client->pending_len - take);
        client->pending_len -= take;
        return (int)take;
    }

    struct timeval tv = {.tv_sec = timeout_ms / 1000, .tv_usec = (timeout_ms % 1000) * 1000};
    setsockopt(client->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    uint64_t deadline = now_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : 1);

    /* Vision pads every block, so one TLS record can easily carry no payload at
     * all (the first block only hides the request header). Keep pulling records
     * until something reaches pending or the peer closes. */
    for (;;) {
        ptls_buffer_t recvbuf;
        ptls_buffer_init(&recvbuf, "", 0);
        uint8_t in[16384];
        ssize_t n = recv(client->fd, in, sizeof(in), 0);
        if (n < 0) {
            set_error(error, error_size, "recv failed (%zd)", n);
            ptls_buffer_dispose(&recvbuf);
            return -1;
        }
        if (n == 0) {
            ptls_buffer_dispose(&recvbuf);
            return 0; /* clean EOF */
        }
        size_t off = 0;
        int closed = 0;
        while (off < (size_t)n) {
            size_t avail = (size_t)n - off;
            int ret = ptls_receive(client->tls, &recvbuf, in + off, &avail);
            off += avail;
            if (ret != 0 && ret != PTLS_ERROR_IN_PROGRESS) {
                if (ret != (PTLS_ERROR_CLASS_PEER_ALERT + PTLS_ALERT_CLOSE_NOTIFY)) {
                    set_error(error, error_size, "ptls_receive failed: %d", ret);
                    ptls_buffer_dispose(&recvbuf);
                    return -1;
                }
                /* close_notify is a normal end of stream once the data is in */
                closed = 1;
                break;
            }
            if (avail == 0)
                break;
        }
        int failed = 0;
        if (recvbuf.off > 0) {
            /* The VLESS reply header sits outside the Vision framing (the first
             * padded block is what hides it), so strip it before unpadding. */
            size_t consumed = 0;
            if (!client->response_header_done) {
                int header = vless_response_header_size(recvbuf.base, recvbuf.off);
                if (header < 0) {
                    if (recvbuf.off > sizeof(client->pending)) {
                        set_error(error, error_size, "vless header too large");
                        ptls_buffer_dispose(&recvbuf);
                        return -1;
                    }
                    memcpy(client->pending, recvbuf.base, recvbuf.off);
                    client->pending_len = recvbuf.off;
                    ptls_buffer_dispose(&recvbuf);
                    continue; /* need more bytes to know the header length */
                }
                consumed = (size_t)header;
                client->response_header_done = 1;
            }
            if (vision_feed(client, recvbuf.base + consumed, recvbuf.off - consumed, error, error_size) != 0)
                failed = 1;
        }
        ptls_buffer_dispose(&recvbuf);
        if (failed)
            return -1;
        if (client->pending_len > 0)
            break;
        if (closed || now_ms() >= deadline)
            return 0;
    }

    size_t take = client->pending_len < capacity ? client->pending_len : capacity;
    memcpy(buffer, client->pending, take);
    memmove(client->pending, client->pending + take, client->pending_len - take);
    client->pending_len -= take;
    return (int)take;
}

int reality_client_fd(reality_client_t *client)
{
    return client->fd;
}

void reality_client_free(reality_client_t *client)
{
    if (client == NULL)
        return;
    if (client->tls != NULL)
        ptls_free(client->tls);
    if (client->fd >= 0)
        close(client->fd);
    if (client->addrs != NULL)
        freeaddrinfo(client->addrs);
    free((void *)client->config.host);
    free((void *)client->config.server_name);
    free((void *)client->config.public_key);
    free((void *)client->config.short_id);
    free((void *)client->config.flow);
    free((void *)client->config.uuid);
    free(client);
}

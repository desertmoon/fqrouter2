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
#include <pthread.h>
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

#include <hilog/log.h>

/* Provided by the patched picotls build: on an authentication failure it probes
 * the neighbouring record sequence numbers, and adopts a neighbouring counter
 * when exactly that one authenticates the record. */
extern __thread int ptls_debug_seq_probe[17];
extern __thread uint64_t ptls_debug_seq_value;
extern __thread unsigned ptls_debug_resyncs;
extern __thread uint64_t ptls_debug_last_seq;
extern __thread int ptls_debug_resync_hit;

/* Which epoch the receive key belongs to, how often it was installed, and how
 * many KeyUpdate messages the peer sent: a record that fails to authenticate
 * with every neighbouring counter is almost always a key from another epoch. */
extern int ptls_debug_dec_epoch;
extern unsigned ptls_debug_key_setups;
extern unsigned ptls_debug_keyupdates;

/* Read-path tracing. The record sequence number is the only state that can make
 * a perfectly framed record fail to decrypt, so every recv is logged with what
 * the decoder actually consumed. */
static void rc_log(const char *fmt, ...)
{
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    OH_LOG_Print(LOG_APP, LOG_INFO, 0xF000, "reality", "%{public}s", buf);
}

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
    /* Bytes that arrived in the same read() as the end of the handshake but that
     * picotls did not consume. ptls_handshake() reports them through *inlen and
     * they are already encrypted with the application traffic key, so dropping
     * them shifts the read record sequence number by one and every later record
     * fails to decrypt (alert 20). They are prepended to the next read instead. */
    uint8_t prefetch[16384];
    size_t prefetch_len;
    /* Decrypted bytes that did not fit into the caller's buffer. TLS records are
     * decrypted as a whole, so a read must never drop the tail. */
    uint8_t pending[65536];
    size_t pending_len;
    /* VLESS replies with version + addon length + addons before any payload. The
     * header can straddle two TLS records, so the raw plaintext is accumulated
     * here until its length is known; pending must stay payload-only, otherwise
     * the second record would overwrite the bytes the first one contributed. */
    int response_header_done;
    uint8_t header_buf[512];
    size_t header_len;
    /* Set once the peer closed the connection or the TLS stream ended, so a read
     * that returns 0 can be told apart from a read that simply timed out. */
    int eof;
    /* How many readers are inside reality_client_read() right now. The mutex is
     * dropped around recv(), so a second reader can slip in and steal half a
     * TLS record; this counter is what makes that visible in the log. */
    int readers;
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
    /* Set when either side ended the padded phase with CommandPaddingDirect.
     * XTLS keeps one such flag per direction (UplinkWriterDirectCopy vs
     * DownlinkReaderDirectCopy in Xray's TrafficState) because announcing Direct
     * only ends the padded phase for what *we* send: the peer keeps padding its
     * own replies until it decides to switch too. A single shared flag made a
     * write that switched to direct copy also send unread inbound bytes down the
     * bypass path, and vice versa.
     *
     * Reads that bypass ptls_receive and writes that bypass ptls_send are what
     * keeps alert 20 (bad_record_mac) away from REALITY nodes with
     * flow=xtls-rprx-vision: once direct copy starts the bytes are the inner TLS
     * stream verbatim and picotls must not see them. */
    int direct_write;
    int direct_read;
    /* Xray only announces CommandPaddingDirect once XtlsFilterTls has parsed the
     * inner TLS 1.3 ServerHello and set trafficState.EnableXtls. Announcing it
     * earlier makes the peer switch its reader to raw copy while we are still
     * mid-handshake, and every following record then fails to authenticate (the
     * browser reports ERR_SSL_BAD_RECORD_MAC_ALERT). The filter therefore runs on
     * the payload we hand upwards, and this flag is what the write path consults
     * before it is allowed to end the padded phase. */
    int enable_xtls;
    /* Set once CommandPaddingEnd has gone out. The peer drops its unpadding
     * state machine at that point, so every later write must be a plain TLS
     * record with no Vision framing — sending more padded blocks would hand it
     * bytes it no longer unframes (ERR_SSL_BAD_RECORD_MAC_ALERT under load). */
    int padding_done;
    /* XtlsFilterTls state: how many more uplink records are worth scanning, and
     * what the ServerHello told us. Xray stops filtering once it has seen a TLS
     * 1.2+ ServerHello, because the decision (EnableXtls) is final at that point. */
    int packets_to_filter;
    int is_tls;
    int is_tls12_or_above;
    uint16_t tls_cipher;
    int32_t remaining_server_hello;
    /* Set together with direct_read. Xray calls SuppressOuterCloseNotify at that
     * point: closing the outer TLS instance would emit a close_notify that the
     * peer, now in raw copy mode, would read as part of the inner TLS stream and
     * reject with BAD_RECORD_MAC. Nothing here sends outer alerts after the
     * handshake, so this only documents (and guards) that invariant. */
    int suppress_outer_close;
    /* picotls keeps raw pointers to these for the lifetime of the connection, so
     * they cannot be locals of reality_client_handshake(). */
    reality_auth_t auth;
    reality_verify_t verifier;
    /* Every napi entry point runs on its own libuv worker thread, so a read and a
     * write of the same relay connection really can overlap. ptls_t is not thread
     * safe (and both directions touch pending/vision state), so serialise them. */
    pthread_mutex_t lock;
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
        if (n < 0) {
            /* On Android the socket can be interrupted by a signal at any point,
             * or briefly report EAGAIN even though we set SO_SNDTIMEO above.
             * Either way this is not a fatal error - just retry. */
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            return -1;
        }
        if (n == 0)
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
    pthread_mutex_init(&client->lock, NULL);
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
        if (n < 0 && errno == EINTR)
            continue; /* a signal, not the peer: keep waiting */
        if (n <= 0) {
            g_auth = NULL;
            set_error(error, error_size, "recv failed during handshake (%zd) errno %d", n, errno);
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
                /* Everything picotls did not swallow is application data that
                 * arrived in the same segment (typically the server's first
                 * response). It is already protected with the application key,
                 * so it has to go through the normal read path; losing it would
                 * desynchronise the read sequence number. */
                size_t leftover = (size_t)n - off;
                if (leftover > 0 && leftover <= sizeof(client->prefetch)) {
                    memcpy(client->prefetch, in + off, leftover);
                    client->prefetch_len = leftover;
                }
                rc_log("hs done: n=%zd off=%zu leftover=%zu first=[%02x %02x %02x]", n, off, leftover,
                       leftover > 0 ? in[off] : 0, leftover > 1 ? in[off + 1] : 0, leftover > 2 ? in[off + 2] : 0);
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
/* Direct is what a TLS 1.3 peer sends instead of End once XTLS is enabled: the
 * padded framing stops *and* the outer TLS layer stops with it. Everything the
 * peer writes after this block is the inner TLS stream verbatim, so it must not
 * be handed to ptls_receive any more. */
#define VISION_COMMAND_DIRECT 0x02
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

/* Xray's IsCompleteRecord: true only when the buffer holds whole TLS records and
 * nothing else. Announcing CommandPaddingDirect on a partial record would tell
 * the peer to stop decoding at a boundary it has not reached yet. */
static int vision_is_complete_record(const uint8_t *data, size_t length)
{
    size_t off = 0;
    if (length == 0)
        return 0;
    while (off < length) {
        if (off + 5 > length)
            return 0;
        if (data[off] != 0x17 || data[off + 1] != 0x03 || data[off + 2] != 0x03)
            return 0;
        size_t record = ((size_t)data[off + 3] << 8) | data[off + 4];
        if (off + 5 + record > length)
            return 0;
        off += 5 + record;
    }
    return off == length;
}

/* Xray's XtlsFilterTls, run on the payload travelling upwards. It looks for the
 * inner TLS ServerHello, records the negotiated cipher suite, and turns on
 * EnableXtls only when the peer selected TLS 1.3 with a suite that supports the
 * direct copy mode. Everything here is a heuristic on purpose: it mirrors what
 * the server does, so both ends agree on when the padded phase may end. */
static void vision_filter_tls(reality_client_t *client, const uint8_t *data, size_t length)
{
    static const uint8_t tls13_supported_versions[6] = {0x00, 0x2b, 0x00, 0x02, 0x03, 0x04};
    if (client->packets_to_filter <= 0 || length < 6)
        return;
    --client->packets_to_filter;

    if (data[0] == 0x16 && data[1] == 0x03 && data[2] == 0x03 && data[5] == 0x02) {
        /* ServerHello: the record length is a good enough bound for the handshake
         * message we still have to scan. */
        client->remaining_server_hello = (int32_t)(((size_t)data[3] << 8) | data[4]) + 5;
        client->is_tls12_or_above = 1;
        client->is_tls = 1;
        if (length >= 79 && client->remaining_server_hello >= 79) {
            size_t session_id_len = data[43];
            if (43 + session_id_len + 3 <= length)
                client->tls_cipher = (uint16_t)(((uint16_t)data[43 + session_id_len + 1] << 8) |
                                                data[43 + session_id_len + 2]);
        }
    } else if (data[0] == 0x16 && data[1] == 0x03 && length >= 6 && data[5] == 0x01) {
        client->is_tls = 1;
    }

    if (client->remaining_server_hello > 0) {
        size_t end = (size_t)client->remaining_server_hello;
        if (end > length)
            end = length;
        client->remaining_server_hello -= (int32_t)length;
        int found = 0;
        for (size_t i = 0; i + sizeof(tls13_supported_versions) <= end; ++i) {
            if (memcmp(data + i, tls13_supported_versions, sizeof(tls13_supported_versions)) == 0) {
                found = 1;
                break;
            }
        }
        if (found) {
            /* TLS_AES_128_CCM_8_SHA256 cannot be used with direct copy: it has no
             * room for the record overhead the switch relies on. */
            if (client->tls_cipher != 0x1305)
                client->enable_xtls = 1;
            client->packets_to_filter = 0;
            rc_log("xtls filter c=%p tls13 cipher=0x%04x enable=%d", (void *)client, client->tls_cipher,
                   client->enable_xtls);
            return;
        }
        if (client->remaining_server_hello <= 0) {
            client->packets_to_filter = 0;
            rc_log("xtls filter c=%p tls12, padded phase stays", (void *)client);
            return;
        }
    }
}


/* Emit one Vision block. `content` may be NULL when only the user id and padding
 * have to be sent, which is what hides the VLESS request header. `command` is
 * one of VISION_COMMAND_*. */
static int vision_write_block(reality_client_t *client, const uint8_t *content, size_t content_len, uint8_t command,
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
    block[offset++] = command;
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
    pthread_mutex_lock(&client->lock);
    client->vision = 1;
    client->vision_uuid_sent = 0;
    /* the first block is the only one that carries the user id */
    client->unpadding_active = 0;
    client->remaining_command = -1;
    client->remaining_content = -1;
    client->remaining_padding = -1;
    client->current_command = 0;
    client->vision_in_len = 0;
    client->direct_write = 0;
    client->direct_read = 0;
    client->suppress_outer_close = 0;
    client->enable_xtls = 0;
    client->padding_done = 0;
    client->packets_to_filter = 8;
    client->is_tls = 0;
    client->is_tls12_or_above = 0;
    client->tls_cipher = 0;
    client->remaining_server_hello = -1;
    /* Nothing is written here on purpose. Xray's VisionWriter turns the very first
     * WriteMultiBuffer into the padded block that carries both the user id and the
     * payload, and for a VLESS client that first payload *is* the request header.
     * Emitting an empty block first put the header into the second block, which the
     * server answered by dropping the connection right after the handshake. Leaving
     * the block to the first real write reproduces Xray's framing. */
    pthread_mutex_unlock(&client->lock);
    return 0;
}

static int reality_client_write_locked(reality_client_t *client, const uint8_t *data, size_t length, char *error,
                                       size_t error_size);

int reality_client_write(reality_client_t *client, const uint8_t *data, size_t length, char *error, size_t error_size)
{
    if (client->tls == NULL || !client->handshake_done) {
        set_error(error, error_size, "not connected");
        return -1;
    }
    pthread_mutex_lock(&client->lock);
    int written_result = reality_client_write_locked(client, data, length, error, error_size);
    pthread_mutex_unlock(&client->lock);
    return written_result;
}

static int reality_client_write_locked(reality_client_t *client, const uint8_t *data, size_t length, char *error,
                                       size_t error_size)
{
    if (client->tls == NULL || !client->handshake_done) {
        set_error(error, error_size, "not connected");
        return -1;
    }
    if (client->direct_write) {
        /* We already told the peer that direct copy started, so the outer TLS
         * layer is gone and the inner TLS stream goes out exactly as it came in. */
        if (send_all(client->fd, data, length) != 0) {
            set_error(error, error_size, "send failed");
            return -1;
        }
        return (int)length;
    }
    if (client->vision && !client->padding_done) {
        /* Frame the payload the way Xray's VisionWriter does, one block per write
         * (splitting when a write exceeds the 16-bit content length).
         *
         * CommandPaddingDirect is only announced once the peer has committed to
         * TLS 1.3 with a suite that supports direct copy (client->enable_xtls,
         * set by vision_filter_tls from the inner ServerHello) *and* the bytes we
         * are about to send form whole TLS records. Announcing it earlier — or on
         * a partial record — makes the server switch its reader to raw copy while
         * we are still mid-handshake, and every following record then fails to
         * authenticate (the browser reports ERR_SSL_BAD_RECORD_MAC_ALERT). */
        /* Xray's VisionWriter ends the padded phase with CommandPaddingEnd as
         * soon as (a) the inner ServerHello proved TLS 1.3 (enable_xtls) and
         * (b) the bytes at hand form whole TLS records. It does *not* keep
         * padding for the life of the connection: once the peer has seen End it
         * drops its unpadding state machine and reads plain records, so a
         * client that keeps sending padded blocks afterwards is framing data
         * the server no longer unframes. That mismatch shows up as
         * ERR_SSL_BAD_RECORD_MAC_ALERT under sustained traffic (video), while
         * small pages survive because they never reach the point of divergence.
         *
         * CommandPaddingDirect is deliberately not used: announcing it makes the
         * peer switch to raw copy while our writes still go through the outer
         * TLS layer, which collapses the inner handshake about a second later
         * (ERR_SSL_VERSION_OR_CIPHER_MISMATCH). End stops the padding without
         * touching the outer layer, which is what we can honour. */
        int announce_end = client->enable_xtls && vision_is_complete_record(data, length);
        size_t written = 0;
        do {
            size_t chunk = length - written;
            /* content + padding must fit the 16-bit lengths and the block size */
            if (chunk > VISION_MAX_BLOCK)
                chunk = VISION_MAX_BLOCK;
            uint8_t command = VISION_COMMAND_CONTINUE;
            if (announce_end && written + chunk >= length)
                command = VISION_COMMAND_END;
            if (vision_write_block(client, data + written, chunk, command, error, error_size) != 0)
                return -1;
            written += chunk;
        } while (written < length);
        if (announce_end) {
            client->padding_done = 1;
            rc_log("vision padding end c=%p after=%zu", (void *)client, length);
        }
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

/* Hand raw bytes to the pending buffer once direct copy has started.
 *
 * The socket carries the inner TLS stream verbatim, so almost everything here
 * belongs to the browser. The one exception is an outer TLS alert: after the
 * peer switches us to raw copy its own TLS stack can still emit a plaintext
 * close_notify, and those 31 bytes ("15 03 03 00 1a" plus 26 bytes of body) are
 * not part of the inner stream. Passing them on makes the browser read a
 * cleartext record in the middle of an encrypted one and abort the connection.
 * Xray avoids this by suppressing the alert at the source (SuppressOuterCloseNotify);
 * we cannot, because the alert is produced by the peer's stack, so it is dropped
 * here instead. Only a record at the front of the buffer is considered: an inner
 * TLS stream cannot start a record with the alert content type, so this cannot
 * eat payload. */
static int direct_deliver(reality_client_t *client, const uint8_t *data, size_t length, char *error,
                          size_t error_size)
{
    size_t off = 0;
    while (length - off >= 5 && data[off] == 0x15 && data[off + 1] == 0x03) {
        size_t record = ((size_t)data[off + 3] << 8) | (size_t)data[off + 4];
        if (record + 5 > length - off)
            break; /* truncated: leave it for the next read */
        rc_log("direct: dropped outer alert c=%p level=%u description=%u (%zu bytes)", (void *)client,
               (unsigned)data[off + 5], record > 1 ? (unsigned)data[off + 6] : 0, record + 5);
        off += record + 5;
    }
    if (off >= length)
        return 0;
    return pending_append(client, data + off, length - off, error, error_size);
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
            /* This is the inner TLS stream, i.e. exactly what Xray hands to
             * XtlsFilterTls: the padding and the five byte block header are gone.
             * Running the filter on the padded plaintext instead never sees a TLS
             * record header, so EnableXtls would stay off forever. */
            vision_filter_tls(client, client->vision_in + pos, take);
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
                /* End (or Direct): the padded framing is over and the rest of
                 * what we already hold is payload. Direct additionally ends the
                 * outer TLS layer, so remember it for the socket read path. */
                int was_direct = client->current_command == VISION_COMMAND_DIRECT;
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
                if (was_direct) {
                    client->direct_read = 1;
                    /* Xray calls SuppressOuterCloseNotify here for the same
                     * reason: once the peer is in raw copy mode, any outer TLS
                     * alert we emit would be read by it as part of the inner TLS
                     * stream and rejected with BAD_RECORD_MAC. Nothing in this
                     * file sends outer alerts after the handshake, so the flag
                     * guards the invariant rather than changing behaviour. */
                    client->suppress_outer_close = 1;
                }
                rc_log("vision %s c=%p at=%zu left=%zu pending=%zu", was_direct ? "direct" : "end", (void *)client,
                       pos, client->vision_in_len - pos, client->pending_len);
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

static int vless_response_header_size(const uint8_t *data, size_t length);

/* Hand one batch of freshly decrypted plaintext to the unpadder, stripping the
 * VLESS reply header first. Called once per record rather than once per recv so
 * that a CommandPaddingDirect inside a record takes effect before the bytes that
 * follow it on the same recv are decoded: past that command the socket carries
 * the inner TLS stream raw, and handing those bytes to picotls makes it read a
 * record header out of the middle of that stream and fail every MAC check. */
static int process_plaintext(reality_client_t *client, const uint8_t *payload, size_t payload_len, char *error,
                             size_t error_size)
{
    if (!client->response_header_done) {
        /* Only the header itself is worth buffering: a record can carry a full
         * 16 KiB of payload, and copying that into header_buf would overflow it.
         * Two bytes tell us the total length. */
        size_t want = sizeof(client->header_buf);
        while (payload_len > 0 && client->header_len < want) {
            size_t need = client->header_len < 2 ? 2 - client->header_len : 0;
            if (need == 0) {
                size_t total = 2 + (size_t)client->header_buf[1];
                if (client->header_len >= total)
                    break;
                need = total - client->header_len;
            }
            size_t take = payload_len < need ? payload_len : need;
            memcpy(client->header_buf + client->header_len, payload, take);
            client->header_len += take;
            payload += take;
            payload_len -= take;
        }
        int header = vless_response_header_size(client->header_buf, client->header_len);
        if (header < 0)
            return 0; /* need more bytes to know the header length */
        client->response_header_done = 1;
        if (header == 0) {
            /* Not a VLESS reply after all: the bytes we buffered are payload, so
             * hand them back instead of dropping them. */
            if (vision_feed(client, client->header_buf, client->header_len, error, error_size) != 0)
                return -1;
        }
        /* Otherwise header_buf holds exactly the header (the loop above stopped
         * at its total length), so the rest of payload is data. */
    }
    if (payload_len > 0) {
        if (vision_feed(client, payload, payload_len, error, error_size) != 0)
            return -1;
    }
    return 0;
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

static int reality_client_read_locked(reality_client_t *client, uint8_t *buffer, size_t capacity, int timeout_ms,
                                      char *error, size_t error_size);

int reality_client_read(reality_client_t *client, uint8_t *buffer, size_t capacity, int timeout_ms, char *error,
                        size_t error_size)
{
    if (client->tls == NULL || !client->handshake_done) {
        set_error(error, error_size, "not connected");
        return -1;
    }
    pthread_mutex_lock(&client->lock);
    client->readers++;
    if (client->readers > 1)
        rc_log("concurrent readers on c=%p: %d", (void *)client, client->readers);
    int result = reality_client_read_locked(client, buffer, capacity, timeout_ms, error, error_size);
    client->readers--;
    pthread_mutex_unlock(&client->lock);
    return result;
}

static int reality_client_read_locked(reality_client_t *client, uint8_t *buffer, size_t capacity, int timeout_ms,
                                      char *error, size_t error_size)
{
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

    /* A read may wait for minutes while the peer is idle, but a write has to get
     * through in the meantime. The socket wait therefore happens outside the lock:
     * the recv timeout is capped so the lock is only ever held for the decode. */
    uint64_t deadline = now_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : 1);
    int wait_ms = timeout_ms > 200 ? 200 : timeout_ms;
    if (wait_ms <= 0)
        wait_ms = 1;
    struct timeval tv = {.tv_sec = wait_ms / 1000, .tv_usec = (wait_ms % 1000) * 1000};
    setsockopt(client->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    /* Vision pads every block, so one TLS record can easily carry no payload at
     * all (the first block only hides the request header). Keep pulling records
     * until something reaches pending or the peer closes. */
    for (;;) {
        ptls_buffer_t recvbuf;
        ptls_buffer_init(&recvbuf, "", 0);
        uint8_t in[16384];
        ssize_t n;
        int recv_errno;
        if (client->prefetch_len > 0) {
            /* The tail of the handshake segment has to be fed to ptls_receive
             * before touching the socket, otherwise its record sequence number
             * would not match what the peer used. */
            n = (ssize_t)client->prefetch_len;
            memcpy(in, client->prefetch, client->prefetch_len);
            client->prefetch_len = 0;
            recv_errno = 0;
        } else {
            pthread_mutex_unlock(&client->lock);
            n = recv(client->fd, in, sizeof(in), 0);
            recv_errno = errno;
            pthread_mutex_lock(&client->lock);
        }
        if (n < 0) {
            ptls_buffer_dispose(&recvbuf);
            /* A signal (the runtime installs plenty) interrupts recv with EINTR.
             * That says nothing about the tunnel, so just go round again. */
            if (recv_errno == EINTR)
                continue;
            /* SO_RCVTIMEO expiry is not a fatal condition: the caller polls and
             * treats 0 as "nothing yet". Reporting it as an error tears down a
             * perfectly healthy tunnel whenever the peer is briefly silent. */
            if (recv_errno == EAGAIN || recv_errno == EWOULDBLOCK) {
                if (now_ms() >= deadline)
                    return 0;
                continue;
            }
            /* EBADF means close() won the race against this read: the handle is
             * already gone, so report a clean end of stream instead of an error. */
            if (recv_errno == EBADF) {
                client->eof = 1;
                return 0;
            }
            set_error(error, error_size, "recv failed (%zd) errno %d", n, recv_errno);
            return -1;
        }
        if (n == 0) {
            ptls_buffer_dispose(&recvbuf);
            client->eof = 1;
            return 0; /* clean EOF */
        }
        if (client->direct_read) {
            /* Past CommandPaddingDirect the socket carries the inner TLS stream
             * as plain bytes; there is no record layer left to decode. Hand them
             * over as they are, otherwise picotls would read a TLS record header
             * out of the middle of that stream and fail every MAC check.
             * Outer alerts are the exception, see direct_deliver(). */
            if (direct_deliver(client, in, (size_t)n, error, error_size) != 0) {
                ptls_buffer_dispose(&recvbuf);
                return -1;
            }
            ptls_buffer_dispose(&recvbuf);
            break;
        }
        size_t off = 0;
        int closed = 0;
        int failed = 0;
        while (off < (size_t)n) {
            size_t avail = (size_t)n - off;
            size_t rec_off = off;
            int ret = ptls_receive(client->tls, &recvbuf, in + off, &avail);
            rc_log("recv c=%p n=%zd off=%zu used=%zu ret=%d recvbuf=%zu prefetch=%zu readers=%d resyncs=%u last=%llu hit=%d epoch=%d setups=%u ku=%u hdr=[%02x %02x %02x %02x %02x]",
                   (void *)client, n, off, avail, ret, recvbuf.off, client->prefetch_len, client->readers, ptls_debug_resyncs,
                   (unsigned long long)ptls_debug_last_seq, ptls_debug_resync_hit, ptls_debug_dec_epoch, ptls_debug_key_setups,
                   ptls_debug_keyupdates,
                   in[off], off + 1 < (size_t)n ? in[off + 1] : 0, off + 2 < (size_t)n ? in[off + 2] : 0,
                   off + 3 < (size_t)n ? in[off + 3] : 0, off + 4 < (size_t)n ? in[off + 4] : 0);
            off += avail;
            if (ret != 0 && ret != PTLS_ERROR_IN_PROGRESS) {
                if (ret != (PTLS_ERROR_CLASS_PEER_ALERT + PTLS_ALERT_CLOSE_NOTIFY)) {
                    if (ret == PTLS_ALERT_BAD_RECORD_MAC) {
                        /* Dump the record the decoder refused plus the tail of what
                         * it just accepted: a genuine record that fails to decrypt
                         * means the sequence number or the key moved, and the bytes
                         * are the only way to tell which. */
                        char hex[256];
                        size_t used = avail, i;
                        int pos = 0;
                        for (i = 0; i < used && i < 40 && pos < (int)sizeof(hex) - 4; ++i)
                            pos += snprintf(hex + pos, sizeof(hex) - pos, "%02x", in[rec_off + i]);
                        hex[pos] = '\0';
                        size_t tailpos = 0;
                        char tail[96];
                        size_t base = recvbuf.off > 16 ? recvbuf.off - 16 : 0;
                        for (i = base; i < recvbuf.off && tailpos < sizeof(tail) - 4; ++i)
                            tailpos += snprintf(tail + tailpos, sizeof(tail) - tailpos, "%02x", recvbuf.base[i]);
                        tail[tailpos] = '\0';
                        rc_log("alert20 c=%p off=%zu used=%zu reclen=%zu rec=%s plain_tail=%s", (void *)client, rec_off,
                               used, used >= 5 ? (((size_t)in[rec_off + 3] << 8) | in[rec_off + 4]) : 0, hex, tail);
                        rc_log("alert20 seq=%llu probes[-8..8]=%d%d%d%d%d%d%d%d%d%d%d%d%d%d%d%d",
                               (unsigned long long)ptls_debug_seq_value, ptls_debug_seq_probe[0], ptls_debug_seq_probe[1],
                               ptls_debug_seq_probe[2], ptls_debug_seq_probe[3], ptls_debug_seq_probe[4],
                               ptls_debug_seq_probe[5], ptls_debug_seq_probe[6], ptls_debug_seq_probe[7],
                               ptls_debug_seq_probe[8], ptls_debug_seq_probe[9], ptls_debug_seq_probe[10],
                               ptls_debug_seq_probe[11], ptls_debug_seq_probe[12], ptls_debug_seq_probe[13],
                               ptls_debug_seq_probe[14], ptls_debug_seq_probe[15], ptls_debug_seq_probe[16]);
                    }
                    set_error(error, error_size, "ptls_receive failed: %d", ret);
                    ptls_buffer_dispose(&recvbuf);
                    return -1;
                }
                /* close_notify is a normal end of stream once the data is in */
                closed = 1;
                client->eof = 1;
                break;
            }
            /* Unpad each record as soon as it is decrypted rather than once per
             * recv: a CommandPaddingDirect can arrive inside a record, and the
             * bytes after it on the same recv are no longer TLS records at all.
             * Deferring the unpadding to the end of the loop would feed them to
             * picotls and fail every MAC check after the switch. */
            if (recvbuf.off > 0) {
                if (process_plaintext(client, recvbuf.base, recvbuf.off, error, error_size) != 0)
                    failed = 1;
                ptls_buffer_dispose(&recvbuf);
                ptls_buffer_init(&recvbuf, "", 0);
                if (failed)
                    break;
                if (client->direct_read)
                    break; /* the rest of `in` is raw; it goes to prefetch */
            }
            if (avail == 0)
                break;
        }
        /* One recv() can carry more than the decoder was willing to swallow: it
         * stops as soon as a record produced plaintext, and a record that is only
         * half here stays buffered inside picotls. Whatever is left in `in` has
         * already been taken off the socket, so it has to be carried over to the
         * next call. Dropping it desynchronises the read record sequence number
         * and every later record then fails to decrypt (alert 20). */
        if (off < (size_t)n) {
            size_t tail = (size_t)n - off;
            if (client->prefetch_len + tail > sizeof(client->prefetch)) {
                set_error(error, error_size, "prefetch overflow (%zu + %zu)", client->prefetch_len, tail);
                ptls_buffer_dispose(&recvbuf);
                return -1;
            }
            memcpy(client->prefetch + client->prefetch_len, in + off, tail);
            client->prefetch_len += tail;
        }
        /* Records are unpadded as they are decrypted, so nothing should be left
         * here; dispose whatever picotls may still hold and loop for more. */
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

/* Whether the peer already closed the stream. A read that returns 0 because the
 * SO_RCVTIMEO expired looks exactly like an end of stream to the caller, and the
 * difference decides whether the relay keeps the flow or tears it down. */
int reality_client_eof(reality_client_t *client)
{
    if (client == NULL)
        return 1;
    pthread_mutex_lock(&client->lock);
    int eof = client->eof;
    pthread_mutex_unlock(&client->lock);
    return eof;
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
    pthread_mutex_destroy(&client->lock);
    free(client);
}

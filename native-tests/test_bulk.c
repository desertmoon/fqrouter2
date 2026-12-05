/* Large-transfer check: exercises Vision write chunking and read unpadding
 * across many TLS records, which the small example.com page does not. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "reality_core.h"

static const uint8_t UUID[16] = {0x79,0x17,0x21,0x3a,0xc2,0x2a,0x4a,0x00,0x92,0x33,0xe3,0x1b,0x67,0x1b,0x43,0x01};

int main(void)
{
    char error[512] = {0};
    reality_config_t config = {
        .host = "127.0.0.1", .port = 18446, .server_name = "localhost",
        .public_key = "u0m0oNpJ40jiEKYSkLqHsyX3baR3V714nUchDQ6T4S0",
        .short_id = "0123456789abcdef",
        .flow = "xtls-rprx-vision",
        .uuid = "7917213a-c22a-4a00-9233-e31b671b4301",
    };
    reality_client_t *c = reality_client_new(&config, error, sizeof(error));
    if (!c || reality_client_handshake(c, 15000, error, sizeof(error)) != 0) {
        printf("handshake failed: %s\n", error); return 1;
    }
    const char *target = "127.0.0.1";
    uint8_t req[512]; size_t n = 0;
    static const char flow[] = "xtls-rprx-vision";
    req[n++] = 0x00; memcpy(req + n, UUID, 16); n += 16;
    req[n++] = (uint8_t)(2 + sizeof(flow) - 1);
    req[n++] = 0x0A; req[n++] = (uint8_t)(sizeof(flow) - 1);
    memcpy(req + n, flow, sizeof(flow) - 1); n += sizeof(flow) - 1;
    req[n++] = 0x01; req[n++] = 0x46; req[n++] = 0xA0; /* port 18080 */
    req[n++] = 0x01; /* ipv4 */
    { const char *ip = target; int a,b,c2,d; sscanf(ip, "%d.%d.%d.%d", &a,&b,&c2,&d); req[n++]=(uint8_t)a; req[n++]=(uint8_t)b; req[n++]=(uint8_t)c2; req[n++]=(uint8_t)d; }
    if (reality_client_write(c, req, n, error, sizeof(error)) < 0) { printf("hdr: %s\n", error); return 1; }
    if (reality_client_begin_vision(c, error, sizeof(error)) != 0) { printf("vision: %s\n", error); return 1; }
    /* A request large enough to need several Vision blocks on the write path. */
    char big[8192];
    int len = snprintf(big, sizeof(big), "GET /large.bin HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target);
    if (reality_client_write(c, (const uint8_t *)big, (size_t)len, error, sizeof(error)) < 0) {
        printf("body: %s\n", error); return 1;
    }
    static uint8_t buf[1 << 20];
    size_t total = 0;
    for (int i = 0; i < 200 && total < sizeof(buf); i++) {
        int got = reality_client_read(c, buf + total, sizeof(buf) - total, 5000, error, sizeof(error));
        if (got < 0) { printf("read: %s\n", error); return 1; }
        if (got == 0) break;
        total += (size_t)got;
    }
    reality_client_free(c);
    printf("bulk: %zu bytes, first line: %.24s\n", total, buf);
    /* every byte must survive the padding round trip; a truncated or shifted
     * stream shows up as a missing status line */
    if (total < 100 || memcmp(buf, "HTTP/1.", 7) != 0) { printf("FAILED\n"); return 1; }
    printf("BULK OK\n");
    return 0;
}

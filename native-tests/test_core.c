/*
 * Exercises the ported reality_core.c against the local Xray REALITY server.
 * Verifies the real HMAC-SHA512 certificate check accepts a genuine server and
 * rejects a wrong public key, then reads an HTTP response through the tunnel.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "reality_core.h"

static int run(const char *pubkey, const char *short_id, int expect_ok, const char *label, const char *expect_error)
{
    char error[512] = {0};
    reality_config_t config = {
        .host = "127.0.0.1",
        .port = 18444,
        .server_name = "localhost",
        .public_key = pubkey,
        .short_id = short_id,
    };
    reality_client_t *client = reality_client_new(&config, error, sizeof(error));
    if (client == NULL) {
        printf("%s: new failed: %s\n", label, error);
        return -1;
    }
    if (reality_client_handshake(client, 15000, error, sizeof(error)) != 0) {
        if (expect_ok) {
            printf("%s: handshake failed: %s\n", label, error);
            reality_client_free(client);
            return -1;
        }
        /* a rejected handshake must fail for the reason we expect, otherwise the
         * test would pass on an unrelated bug */
        if (expect_error != NULL && strstr(error, expect_error) == NULL) {
            printf("%s: failed with %s, expected %s\n", label, error, expect_error);
            reality_client_free(client);
            return -1;
        }
        printf("%s: rejected as expected (%s)\n", label, error);
        reality_client_free(client);
        return 0;
    }
    if (!expect_ok) {
        printf("%s: handshake unexpectedly succeeded\n", label);
        reality_client_free(client);
        return -1;
    }
    printf("%s: handshake ok, fd=%d\n", label, reality_client_fd(client));

    /* VLESS request: version, uuid, addon length, command=1 (tcp), port, atyp=2, host */
    const char *target = "example.com";
    uint8_t request[512];
    size_t n = 0;
    request[n++] = 0x00;
    const uint8_t uuid[16] = {0x79, 0x17, 0x21, 0x3a, 0xc2, 0x2a, 0x4a, 0x00,
                              0x92, 0x33, 0xe3, 0x1b, 0x67, 0x1b, 0x43, 0x01};
    memcpy(request + n, uuid, 16);
    n += 16;
    request[n++] = 0x00;
    request[n++] = 0x01;
    request[n++] = 0x00;
    request[n++] = 0x50;
    request[n++] = 0x02;
    request[n++] = (uint8_t)strlen(target);
    memcpy(request + n, target, strlen(target));
    n += strlen(target);
    const char *http = "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
    memcpy(request + n, http, strlen(http));
    n += strlen(http);

    if (reality_client_write(client, request, n, error, sizeof(error)) < 0) {
        printf("%s: write failed: %s\n", label, error);
        reality_client_free(client);
        return -1;
    }

    static uint8_t buffer[65536];
    size_t total = 0;
    for (int attempt = 0; attempt < 40 && total < sizeof(buffer); ++attempt) {
        int got = reality_client_read(client, buffer + total, sizeof(buffer) - total, 5000, error, sizeof(error));
        if (got < 0) {
            printf("%s: read failed: %s\n", label, error);
            reality_client_free(client);
            return -1;
        }
        if (got == 0)
            break;
        total += (size_t)got;
    }
    reality_client_free(client);

    if (total < 12 || memcmp(buffer, "HTTP/1.1 200", 12) != 0) {
        printf("%s: unexpected response (%zu bytes): ", label, total);
        size_t shown = total < 48 ? total : 48;
        for (size_t i = 0; i < shown; i++) printf("%02x", buffer[i]);
        printf(" | ");
        for (size_t i = 0; i < shown; i++) printf("%c", (buffer[i] >= 32 && buffer[i] < 127) ? buffer[i] : '.');
        printf("\n");
        return -1;
    }
    printf("%s: %zu bytes, %.15s\n", label, total, buffer);
    return 0;
}

int main(void)
{
    const char *pubkey = "u0m0oNpJ40jiEKYSkLqHsyX3baR3V714nUchDQ6T4S0";
    int failures = 0;
    /* a genuine server must be accepted, a wrong key must be rejected by the HMAC check */
    if (run(pubkey, "0123456789abcdef", 1, "genuine", NULL) != 0)
        failures++;
    if (run("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "0123456789abcdef", 0, "wrong-key", "47") != 0)
        failures++;
    /* a bad short id makes the server fall back to its destination, so the TLS
     * handshake succeeds against the fallback and only our HMAC check catches it */
    if (run(pubkey, "ffffffffffffffff", 0, "wrong-shortid", "42") != 0)
        failures++;
    printf(failures == 0 ? "ALL TESTS PASSED\n" : "FAILURES: %d\n", failures);
    return failures == 0 ? 0 : 1;
}

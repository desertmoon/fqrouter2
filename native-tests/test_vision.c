/*
 * Exercises the XTLS Vision layer of reality_core.c against a local Xray REALITY
 * server that has `flow: xtls-rprx-vision` configured. A server with that account
 * setting rejects clients that do not declare the flow, so a successful HTTP
 * response proves both the request-header addons and the padding framing.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "reality_core.h"

static const uint8_t UUID[16] = {0x79, 0x17, 0x21, 0x3a, 0xc2, 0x2a, 0x4a, 0x00,
                                 0x92, 0x33, 0xe3, 0x1b, 0x67, 0x1b, 0x43, 0x01};

static size_t build_request(uint8_t *out, const char *target, int vision)
{
    size_t n = 0;
    out[n++] = 0x00; /* version */
    memcpy(out + n, UUID, 16);
    n += 16;
    if (vision) {
        /* addons: protobuf field 1 (Flow) = "xtls-rprx-vision" */
        static const char flow[] = "xtls-rprx-vision";
        out[n++] = (uint8_t)(2 + sizeof(flow) - 1);
        out[n++] = 0x0A;
        out[n++] = (uint8_t)(sizeof(flow) - 1);
        memcpy(out + n, flow, sizeof(flow) - 1);
        n += sizeof(flow) - 1;
    } else {
        out[n++] = 0x00; /* empty addons */
    }
    out[n++] = 0x01; /* command: tcp */
    out[n++] = 0x00; /* port high */
    out[n++] = 0x50; /* port low: 80 */
    out[n++] = 0x02; /* address type: domain */
    out[n++] = (uint8_t)strlen(target);
    memcpy(out + n, target, strlen(target));
    n += strlen(target);
    return n;
}

static int run(int vision, int expect_ok, const char *label)
{
    char error[512] = {0};
    reality_config_t config = {
        .host = "127.0.0.1",
        .port = 18446,
        .server_name = "localhost",
        .public_key = "u0m0oNpJ40jiEKYSkLqHsyX3baR3V714nUchDQ6T4S0",
        .short_id = "0123456789abcdef",
        .flow = vision ? "xtls-rprx-vision" : NULL,
        .uuid = "7917213a-c22a-4a00-9233-e31b671b4301",
    };
    reality_client_t *client = reality_client_new(&config, error, sizeof(error));
    if (client == NULL) {
        printf("%s: new failed: %s\n", label, error);
        return -1;
    }
    if (reality_client_handshake(client, 15000, error, sizeof(error)) != 0) {
        printf("%s: handshake failed: %s\n", label, error);
        reality_client_free(client);
        return -1;
    }

    const char *target = "example.com";
    uint8_t request[512];
    size_t n = build_request(request, target, vision);
    if (reality_client_write(client, request, n, error, sizeof(error)) < 0) {
        printf("%s: write header failed: %s\n", label, error);
        reality_client_free(client);
        return -1;
    }
    if (vision) {
        if (reality_client_begin_vision(client, error, sizeof(error)) != 0) {
            printf("%s: begin vision failed: %s\n", label, error);
            reality_client_free(client);
            return -1;
        }
    }
    const char *http = "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
    if (reality_client_write(client, (const uint8_t *)http, strlen(http), error, sizeof(error)) < 0) {
        printf("%s: write body failed: %s\n", label, error);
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

    if (!expect_ok) {
        /* the server rejects an empty flow before any data flows back */
        if (total == 0) {
            printf("%s: rejected as expected (no payload)\n", label);
            return 0;
        }
        printf("%s: unexpectedly got %zu bytes\n", label, total);
        return -1;
    }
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
    int failures = 0;
    /* The flow is mandatory for this account, so it must work. */
    if (run(1, 1, "vision") != 0)
        failures++;
    /* Without the flow the server refuses the account, which is exactly the bug
     * the Vision layer exists to fix - assert it stays broken. */
    if (run(0, 0, "no-flow") != 0)
        failures++;
    printf(failures == 0 ? "ALL TESTS PASSED\n" : "FAILURES: %d\n", failures);
    return failures == 0 ? 0 : 1;
}

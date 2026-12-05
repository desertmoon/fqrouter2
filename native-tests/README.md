# Native transport tests

The REALITY and Hysteria2 transports live in `entry/src/main/cpp` because neither
protocol can be expressed through the ArkTS network APIs. Their logic is ordinary
portable C, so it is tested on the host against a local Xray server instead of
only on a device — a broken handshake on a phone is otherwise just a page that
never loads.

## Prerequisites

picotls (patched with `ptls_set_client_hello_hook`) built for the host, and an
Xray binary. The tests expect these paths; adjust the `P=` variables if yours
differ:

```
P=/tmp/qs/picotls          # picotls source with the REALITY hook
/tmp/qs/hostobj/libpicotls.a
/Users/huangliang/Documents/ADB/.build/xray
```

Two REALITY servers are needed, both fronted by a TLS "dest" so the server has a
fallback target:

```sh
# destination the REALITY server forwards invalid clients to
openssl s_server -accept 18443 \
  -cert /Users/huangliang/Documents/ADB/.build/t/cert.pem \
  -key  /Users/huangliang/Documents/ADB/.build/t/key.pem -tls1_3 -www

# plain VLESS-over-REALITY on :18444
xray run -c server.json

# the same server with flow: xtls-rprx-vision on :18446
xray run -c server-vision.json
```

## Running

```sh
P=/tmp/qs/picotls
INC=/Users/huangliang/Documents/ADB/fqrouter2/entry/src/main/cpp
cc -g -O1 -Wall -o test_core test_core.c $INC/reality_core.c \
   -I$INC -I$P/include -I$P/deps/cifra/src -I$P/deps/micro-ecc \
   /tmp/qs/hostobj/libpicotls.a -lm

./test_core     # REALITY handshake + HMAC certificate check
./test_vision   # XTLS Vision framing
./test_bulk     # multi-record transfer through Vision padding
```

`test_core` and `test_vision` are the important ones:

- `test_core` accepts a genuine server and asserts that a wrong public key and a
  wrong short id are **rejected for the right reason** (47 = illegal parameter,
  42 = bad certificate). A wrong short id is the interesting case: the server
  falls back to `dest`, so the TLS handshake succeeds against a stranger and only
  the HMAC-SHA512 check catches it.
- `test_vision` asserts the flow is honoured and that an empty flow is refused,
  which is what a `flow: xtls-rprx-vision` account does.
- `test_bulk` pulls a 512 KB file through the tunnel so padding and unpadding are
  exercised across many TLS records rather than on one small page.

`test_bulk` needs a local HTTP server with a large file:

```sh
mkdir -p big && head -c 524288 /dev/urandom > big/large.bin
(cd big && python3 -m http.server 18080 --bind 127.0.0.1 &)
```

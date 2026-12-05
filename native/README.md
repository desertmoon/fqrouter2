# native/ — 原生传输层

`libfqreality.so` 里装的是 ArkTS 无法表达的三件事：REALITY 握手（要在 ClientHello
编码完成之后、参与 transcript hash 之前改写 session id）、Hysteria2（需要 QUIC）、
以及隧道内 DoH（需要在已建立的 TLS 连接上手工泵字节）。其余协议都在 `entry/src/main/ets`。

## 目录

```
build-native.sh      macOS：交叉编译 libfqreality.so（picotls + quicly + cpp/*.c）
build-native.ps1     Windows：同上
build-all.sh         macOS：上面那个 + hvigor assembleHap
build-all.ps1        Windows：同上
dl.js                下载器：系统 HTTPS 走 schannel 时可能整体不可用，这个走 Node 的 OpenSSL
patches/             上游源码的两处本地补丁（见下）
third_party/         picotls / quicly 的上游源码，未经修改
  picotls/           include/ lib/ deps/cifra/src/ deps/micro-ecc/
  quicly/            include/ lib/ deps/klib/
```

`.sh` 与 `.ps1` 做同样的事，改动时要成对更新。

## 为什么 third_party 是干净的

`third_party/` 里的文件与上游发布包逐字节一致，所有本地改动都在 `patches/` 里。
`build-native.ps1` / `build-native.sh` 每次把 `third_party/` 拷到 `native/build/src/` 再打补丁，
编译的是那份副本。这样升级上游只需要替换 `third_party/`，补丁打不上会直接报错而不是悄悄漂移。

构建产物 `native/build/` 与 `entry/libs/` 都不入库。

## 两处补丁

### `picotls-client-hello-hook*.patch`

上游 picotls 没有「ClientHello 编码完成后改写它」的钩子，而 REALITY 正需要这个时机：
伪装站点的 session id 必须在消息进入 transcript hash 之前填进去，晚一步握手就失败。
补丁在 `send_client_hello()` 里、`encode_client_hello` 之后、`update_ch_hash_and_binder`
之前调用钩子，并同步 picotls 自己保存的 `client.legacy_session_id` 副本——`ServerHello`
回显会跟它比对，不同步就是 `illegal_parameter`。

补丁还带了一组 `__thread` 诊断量（`ptls_debug_seq_probe` 等），用于在 `aead_decrypt`
解密失败时探测相邻的 record 序号。AEAD 认证是 128 位校验，能有一个相邻序号验证通过
就说明记录是真的、只是计数器漂移，可以直接采纳而不是断连。这组量是排查
`bad_record_mac` 时留下的，保留成本很低。

### `quicly-keepalive*.patch`

quicly 没有应用层 keepalive API，但 QUIC 的空闲超时取双方宣告值的**最小值**，服务端
通常只给 30 秒。隧道静默 30 秒就会被拆掉，而 HTTP/2 的连接复用很容易静默这么久。
补丁加了 `quicly_request_keepalive()`，下一轮 1-RTT 发送时带一个 PING 帧。

关键的一行是发送路径的提前返回：`if (!conn->egress.keepalive_requested && conn->stash.now <
quicly_get_first_timeout(conn))` —— 少了前半句，空闲连接永远不会走到消费 keepalive 的地方。

## 构建

macOS：

```bash
./native/build-all.sh              # 增量
./native/build-all.sh --clean      # 连原生库一起重编
```

Windows：

```powershell
$env:OHOS_NDK = 'C:\tools\command-line-tools\sdk\default\openharmony\native'  # 可选
$env:DEVECO_HOME = 'C:\tools\command-line-tools'                              # 可选
.\native\build-all.ps1
```

`build-all.*` 需要 JDK 17（hvigor 会 `spawn java`），找不到会直接报错而不是中途失败。
`HVIGOR_USER_HOME` 与 `npm_config_cache` 默认指向仓库的上级目录，因为 `$HOME` 不一定可写。

macOS 上 SDK、node、ohpm、hvigor 都在 DevEco Studio 的 app bundle 里，`DEVECO_HOME` 默认
`/Applications/DevEco-Studio.app/Contents`。`JAVA_HOME` 未设时依次探测 Homebrew 的
`openjdk@17`（keg-only，不在默认 PATH 上）和 bundle 自带的 `jbr`。SDK 位置可以用
`OHOS_NDK` 单独覆盖。

### 交叉编译的两个坑

OHOS 的 `aarch64-unknown-linux-ohos-clang` 是个 shell 脚本，PowerShell 调不动它，
所以 Windows 脚本里用的是 `clang.exe` 加 `-target aarch64-linux-ohos`；macOS 直接调
`llvm/bin/clang` 加同样的 `-target`。另外 picotls 的 `fusion.c` 是 x86 SIMD 实现，
交叉编译要排除。

链接顺序是 `libquicly.a` 在 `libpicotls.a` 之前，日志库是 `-lhilog_ndk.z`（没有 `-llog`）。

还有一处不明显的：picotls 自己的 `lib/cifra/chacha20.c` 和 `deps/cifra/src/chacha20.c`
会产出同名 object，后者静默覆盖前者，链接时 `ptls_minicrypto_chacha20poly1305sha256`
就变成未定义。两个脚本都按来源目录给 object 名加了前缀来避开。

## 升级上游

1. 用 `dl.js` 拉 `https://github.com/h2o/picotls/archive/refs/heads/master.tar.gz`（quicly 同理）
2. 只保留构建用得到的子集：`include/`、`lib/`、`deps/cifra/src/`、`deps/micro-ecc/`（quicly 是 `deps/klib/`）
3. `git apply --check` 四个补丁，冲突就按新代码调整补丁
4. `build-native.sh --clean`（Windows 是 `build-native.ps1 -Clean`），然后
   `llvm-nm -D -u entry/libs/arm64-v8a/libfqreality.so | grep -E 'ptls_|cf_|quicly_'` 必须没有输出
   （Windows 用 `Select-String 'ptls_|cf_|quicly_'`）

最后那步是必须的：picotls/quicly 是静态链进 `.so` 的，漏一个源文件不会在链接期报错，
而是让整个 `.so` 在 `dlopen` 时失败，运行时只看到 `Cannot read property xxxCreate of undefined`。

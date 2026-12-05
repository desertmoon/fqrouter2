# fqrouter2 (HarmonyOS)

翻墙路由器（fqrouter）的 HarmonyOS 原生重写版。用 ArkTS + Stage 模型 + `VpnExtensionAbility`
实现，不依赖 Python 运行时，也不复用 Android 端代码。

## 与 Android 版的区别

Android 版（`../fqrouter3`）把整套 Python 2/3 运行时（fqsocks + manager + fqdns + fqlan）打进
APK，靠 `VpnService` + `fdsock2` 抽象层工作。HarmonyOS 没有 Python，也没有 fdsock2 这类
fd 传递机制，因此这里改成：

- **TUN 由系统创建**：`vpnExtension.createVpnConnection(context).create(config)` 返回 TUN 的
  文件描述符（`@ohos.net.vpnExtension`），等价于 Android 的 `VpnService.Builder.establish()`。
- **协议栈自己实现**：`proxy/` 目录里有 IPv4/IPv6 与 TCP/UDP 报文解析、TCP 状态机、
  VLESS / VMess / HTTP CONNECT / SOCKS5 出站握手，以及 WebSocket 帧编解码。
- **REALITY、Hysteria2、VMess、DoH 走原生模块**：这几个协议无法用 ArkTS 的网络 API 表达 ——
  REALITY 要在 ClientHello 编码完成后、参与 transcript hash 之前改写 session id，Hysteria2
  需要 QUIC，VMess 的 AEAD 头需要 MD5 与嵌套 HMAC KDF，隧道内 DoH 要在已建立的 TLS 连接上
  手工泵字节。它们在 `entry/src/main/cpp` 里用 C 实现，编译成 `libfqreality.so`，通过 NAPI
  暴露给 ArkTS（见下文「原生模块」）。
- **TUN 内 socket 必须 protect**：原生传输会先建 socket、调用
  `VpnConnection.protect(fd)`、再 connect。不这样做的话代理自己的流量会被 TUN 抓回来，
  隧道自环。

## 目录

```
AppScope/                     应用级配置与图标
entry/src/main/
  module.json5                ability / extensionAbility 声明
  ets/
    entryability/             主 UIAbility
    vpnextension/             VpnExtensionAbility，创建 TUN 并启动转发
    pages/Index.ets           单页 UI：连接开关、节点列表、订阅管理
    model/
      Types.ets               ProxyNode / Subscription / AppConfig
      Store.ets               持久化（filesDir/fqrouter2.json，原子写）
      Subscription.ets        Clash YAML 与分享链接解析
      SubscriptionService.ets 订阅下载、合并、刷新、删除
    proxy/
      Packet.ets              IP/TCP/UDP 报文解析与构造（含校验和）
      Stream.ets              基于 @ohos.net.socket 的字节流 + TLS + WebSocket 帧
      Dialer.ets              VLESS / VMess / HTTP CONNECT / SOCKS5 出站
      RealityStream.ets       REALITY 隧道的 Stream 封装（调用原生模块）
      Hy2Stream.ets           Hysteria2 隧道（含 QUIC 连接池）
      DohClient.ets           隧道内 DoH 的 ArkTS 侧泵
      TunRelay.ets            TUN 读写与 TCP/UDP 连接状态机、DNS 分发
  cpp/
    reality_core.c/.h         REALITY 握手 + XTLS Vision 编解码（picotls）
    hy2_client.c/.h           Hysteria2 客户端（quicly）
    hy2_h3.c/.h               HTTP/3 认证与 QPACK（含生成的静态表）
    vmess_client.c/.h         VMess AEAD 编解码
    doh_client.c/.h           隧道内 DoH 的 TLS + HTTP/1.1 实现
    napi_reality.c            NAPI 封装，阻塞调用全部走 async work
  resources/                  字符串、颜色、图标、页面路由
```

## 构建

```bash
./native/build-all.sh          # macOS
```

```powershell
.\native\build-all.ps1         # Windows
```

产物：`entry/build/default/outputs/default/entry-default-unsigned.hap`（配好签名时是
`entry-default-signed.hap`）。两个脚本做的是同一件事：先编原生库，再调 hvigor 打包。
`--clean`（PowerShell 是 `-CleanNative`）会把原生库整个重编。工具链位置见 `native/README.md`。

### 签名

`build-profile.json5` 里的 `signingConfigs` 需要 IDE 加密过的口令（32 位以上的十六进制密文），
手写明文会被 `DecipherUtil` 当成密文解密并报错。仓库里这个字段是空的 —— 自动签名会往里面写
证书路径与口令，那属于本机配置，所以 `build-profile.local.json5` 已被 `.gitignore` 忽略：
在 Studio 里配好自动签名后，把生成的内容另存为该文件，需要命令行签名时再拷回
`build-profile.json5`（用完记得 `git checkout -- build-profile.json5`）。

没有签名配置时，命令行构建产出未签名包，再手工签：

```bash
LIB="$DEVECO/sdk/default/openharmony/toolchains/lib"
java -jar "$LIB/hap-sign-tool.jar" sign-app -mode localSign \
  -keyAlias fqrouter2-key -keyPwd "$PW" \
  -appCertFile fqrouter2-app.cer -profileFile fqrouter2-profile.p7b \
  -inFile entry-default-unsigned.hap -signAlg SHA256withECDSA \
  -keystoreFile fqrouter2.p12 -keystorePwd "$PW" \
  -outFile fqrouter2-signed.hap
```

**已知限制**：华为设备（HarmonyOS 正式版）只信任华为 CA 签发的 provision profile。
用 SDK 自带的 `OpenHarmony.p12` 自签的 profile 在本机 `hap-sign-tool verify-app` 能通过，
但 `hdc install` 会被系统拒绝：

```
error: failed to install bundle. code:9568257 error: fail to verify pkcs7 file.
```

要在华为真机上安装，需要在 DevEco Studio 里登录华为开发者账号，用
**Project Structure → Signing Configs → Automatically generate signature** 重新签名
（该流程会向华为申请绑定本机 UDID 的调试 profile）。OpenHarmony 设备不受此限制。

## 原生模块

REALITY 与 Hysteria2 的协议实现放在 `entry/src/main/cpp`，编译成
`entry/libs/arm64-v8a/libfqreality.so`。hvigor 会自动打包 `entry/libs/<abi>/*.so`，
不需要在 `build-profile.json5` 里加 native 配置。

### 为什么不能用 Go

原本最省事的做法是复用 `../fqrouter/proxy-tools` 的 Go sidecar（xray-core 提供全部协议），
但这条路在 HarmonyOS 上走不通，三条加载方式都试过：

- `-buildmode=c-shared` + `dlopen` → `initial-exec TLS resolves to dynamic definition`
  （Go runtime 的 `runtime.tls_g`/`runtime.tlsg` 与 musl 的 ld 冲突；纯 C 的 `__thread`
  dlopen 正常，所以不是系统禁止 .so TLS）
- 作为 `DT_NEEDED` 静态链接 → `Signal 11`
- `-buildmode=c-archive` → 交叉编译产出 96 字节空归档（同命令在 host 上产出 7 MB / 14 个成员）

静态 Go 二进制能在模拟器上跑，但 HarmonyOS 手机不允许普通应用 fork/exec。所以协议实现
只能是原生 C。

### 依赖

- **picotls**（打了 `ptls_set_client_hello_hook` 补丁）
- **quicly**（Hysteria2 的 QUIC 栈，打了 `quicly_request_keepalive` 补丁）

两者的源码都在 `native/third_party`，补丁在 `native/patches`，都用
`clang.exe -target aarch64-linux-ohos` 交叉编译成静态库再链接进 `.so`。
详见 `native/README.md`。

### 构建

```bash
./native/build-all.sh          # macOS
```

```powershell
.\native\build-all.ps1         # Windows
```

`build-native.sh` / `build-native.ps1` 负责原生模块（把 `third_party` 拷到 `native/build/src`
打补丁后编译），`build-all.*` 再调 hvigor 打包。SDK 位置从 `OHOS_NDK` / `DEVECO_HOME` 读。

macOS 上这些工具都在 DevEco Studio 的 app bundle 里，所以 `DEVECO_HOME` 默认是
`/Applications/DevEco-Studio.app/Contents`，脚本从中取 `sdk`、`tools/node`、`tools/ohpm`、
`tools/hvigor`。`JAVA_HOME` 未设时按顺序探测 Homebrew 的 `openjdk@17`（keg-only，默认不在
PATH 上）和 bundle 自带的 `jbr`。

注意 OHOS 的日志库是 `-lhilog_ndk.z`（没有 `-llog`）。

### 测试

协议逻辑是普通 C，所以在 host 上对着本地 Xray 服务器测，不必每次都上机。见
`native-tests/README.md`。

## 支持范围

| 能力 | 状态 |
| --- | --- |
| VLESS（tcp / tls / ws） | 已实现 |
| VLESS + REALITY | 已实现（原生 picotls + HMAC-SHA512 证书校验） |
| REALITY + `xtls-rprx-vision` | 已实现（请求头 addons + 双向 padding） |
| Hysteria2 | 已实现（quicly + 自写 HTTP/3 与 QPACK，含 UDP 转发） |
| Shadowsocks（AEAD） | 未实现（`Socks5Dialer` 目前只做出站 SOCKS5，不是 SS 协议） |
| HTTP CONNECT | 已实现 |
| VMess（AEAD，ws） | 已实现（`vmess_client.c`，含 MD5 与嵌套 HMAC KDF） |
| Clash YAML 订阅 | 已实现（含 `reality-opts`/`ws-opts`/`grpc-opts` 映射） |
| 分享链接订阅 | 已实现（vless:// hysteria2:// ss://，ss 目前只解析不连接） |
| 订阅刷新 / 删除 | 已实现（按 `subscriptionId` 精确替换） |
| 订阅跨进程持久化 | 已实现（写入按字段合并，见「设计取舍」） |
| 账号信息条目过滤 | 已实现（"剩余流量/套餐到期"等条目不会变成节点） |
| 每节点流量与速率 | 已实现（列表每行显示上下行速率与累计，见下） |
| 每节点延迟 | 已实现（未连接时探测，TCP 节点测握手、Hysteria2 走真实拨号） |
| IPv4 | 已实现 |
| IPv6 | 报文解析支持，路由未下发（`isIPv6Accepted: false`） |

## 设计取舍

- **DNS 由系统解析**：`Stream.connectTcp` 直接把主机名交给 `@ohos.net.socket`，没有像 Android 版
  那样自带 `fqdns` 解析器。代价是无法规避污染，好处是实现简单、且 VPN 起停时不会出现
  "解析器先于 VPN 就绪" 的死锁（Android 版踩过这个坑）。
- **不做 TCP 重组**：TUN 里读到的是完整 IP 包，`TunRelay` 按序转发到出站流，ACK 立即回。
  没有实现拥塞控制，靠系统 TCP 栈的对端自适应；简单场景够用，高丢包链路会退化。
- **流量计数走文件，不走 AppStorage**：VPN extension 跑在 `fq.router2.app:vpn` 进程里，
  `AppStorage` 不跨进程，所以每节点计数写进 `filesDir/traffic.json`，页面每秒读一次。
  读取做了 memo（文件没变就返回同一个数组实例），否则 `@State` 每秒都会触发整表重渲染。
  速度是**衰减平均**而不是窗口求和：Android 版按 10 分钟窗口算，手机上每秒刷一次，
  传输结束后还会挂着 "12 KB/s"；这里每秒把平均值往零拉，静止后约 5 秒归零。
- **节点信息条目在解析阶段丢弃**，而不是显示成永远连不上的假节点（Android 版修过这个 bug）。
- **延迟分两种探法**：TCP 类节点（VLESS/VMess/HTTP/Shadowsocks）直接对端口做一次 TCP 握手，
  只测一个 RTT，反映的是距离；这些必须**串行**，同一进程里并发建 TCPSocket 会让 `connect()`
  直接返回 115（EINPROGRESS）而不是等待，于是所有能连的节点都变成"超时"。
  Hysteria2 的端口讲 QUIC over UDP，TCP 握手永远失败，所以改用真实拨号（QUIC 握手 + HTTP/3
  认证 + TCPRequest），代价是数值明显更大（实测 2.6–4.0 s），但那是页面首字节真正要等的时间；
  这些可以三路并发，每个最多用满 15 s。
- **探测只在未连接时跑**：UI 进程虽然拥有 VPN，却拿不到 `VpnConnection` 句柄来 protect 一个
  socket，连接态下的 `connect()` 会被自己的 TUN 抓走，relay 再去拨同一个节点，就是那个让隧道
  看起来挂死的递归。所以连接后保留上一次的数值，不再刷新。
- **探测不能中途放弃拨号**：Hysteria2 的拨号持有一条池化 QUIC 连接，原生层上限 32 条，超时后
  撒手不管会泄漏句柄 —— 实测几轮之后所有探测都报 `too many hy2 clients`。现在无论探测是否还在
  等，拨号最终产出的连接都会被关掉。
- **两个进程同时持 Store，写入必须声明字段**：页面在 `fq.router2.app` 里改节点与订阅，
  VPN extension 在 `fq.router2.app:vpn` 里数流量，各自有一份 `Store` 单例。extension 那份是
  隧道启动时读的，如果它在退出时整份写回，就会把页面这期间导入的订阅覆盖掉 —— 订阅"重启后
  消失"就是这么来的。所以 `save()` 接受一组 `StoreField`：先重读磁盘，只覆盖自己拥有的字段，
  流量按"本次累计 − 上次落盘"的差值合并。extension 关闭时用 `StoreField.None`，只落流量。

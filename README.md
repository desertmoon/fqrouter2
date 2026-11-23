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
  VLESS / HTTP CONNECT / SOCKS5 三种出站握手。没有 QUIC，所以 Hysteria2 节点当前不支持。
- **不需要 protect 循环**：HarmonyOS 由系统保证扩展进程的出站流量不进 TUN；`protect(fd)`
  只在需要时对额外 socket 生效。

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
      Stream.ets              基于 @ohos.net.socket 的字节流 + TLS
      Dialer.ets              VLESS / HTTP CONNECT / SOCKS5 出站
      TunRelay.ets            TUN 读写与 TCP 连接状态机
  resources/                  字符串、颜色、图标、页面路由
```

## 构建

DevEco Studio 26 自带工具链，命令行构建需要显式指定 SDK 路径：

```bash
export DEVECO=/Applications/DevEco-Studio.app/Contents
export DEVECO_SDK_HOME="$DEVECO/sdk"
export PATH="$DEVECO/tools/node/bin:$DEVECO/tools/ohpm/bin:$PATH"
export NODE_HOME="$DEVECO/tools/node"

"$DEVECO/tools/hvigor/bin/hvigorw" assembleHap --mode module -p product=default --no-daemon
```

产物：`entry/build/default/outputs/default/entry-default-unsigned.hap`。

### 签名

`build-profile.json5` 里的 `signingConfigs` 需要 IDE 加密过的口令（32 位以上的十六进制密文），
手写明文会被 `DecipherUtil` 当成密文解密并报错，所以命令行构建先产出未签名包，再手工签：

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

## 支持范围

| 能力 | 状态 |
| --- | --- |
| VLESS（tcp / tls / ws） | 已实现 |
| VLESS + REALITY | 未实现（需要自定义 TLS ClientHello，ArkTS 的 socket 不暴露该层） |
| Hysteria2 | 未实现（需要 QUIC） |
| Shadowsocks（AEAD） | 未实现（`Socks5Dialer` 目前只做出站 SOCKS5，不是 SS 协议） |
| HTTP CONNECT | 已实现 |
| Clash YAML 订阅 | 已实现（含 `reality-opts`/`ws-opts`/`grpc-opts` 映射） |
| 分享链接订阅 | 已实现（vless:// hysteria2:// ss://，ss 目前只解析不连接） |
| 订阅刷新 / 删除 | 已实现（按 `subscriptionId` 精确替换） |
| 账号信息条目过滤 | 已实现（"剩余流量/套餐到期"等条目不会变成节点） |
| IPv4 | 已实现 |
| IPv6 | 报文解析支持，路由未下发（`isIPv6Accepted: false`） |

## 设计取舍

- **DNS 由系统解析**：`Stream.connectTcp` 直接把主机名交给 `@ohos.net.socket`，没有像 Android 版
  那样自带 `fqdns` 解析器。代价是无法规避污染，好处是实现简单、且 VPN 起停时不会出现
  "解析器先于 VPN 就绪" 的死锁（Android 版踩过这个坑）。
- **不做 TCP 重组**：TUN 里读到的是完整 IP 包，`TunRelay` 按序转发到出站流，ACK 立即回。
  没有实现拥塞控制，靠系统 TCP 栈的对端自适应；简单场景够用，高丢包链路会退化。
- **节点信息条目在解析阶段丢弃**，而不是显示成永远连不上的假节点（Android 版修过这个 bug）。

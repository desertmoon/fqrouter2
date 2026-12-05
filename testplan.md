# fqrouter2 手机测试计划

> 版本：2.0.0（versionCode 2000000）
> 包名：`fq.router2.app`
> 文档生成：2026-11-24
> 适用对象：HarmonyOS 真机（phone / tablet）为主，模拟器仅作辅助

---

## 1. 目的与范围

本计划覆盖 fqrouter2 在**手机/平板真机**上的功能、协议、异常与回归测试，并把
测试所需的真实节点数据合入本文档，使测试可以脱离开发者的本地环境独立执行。

范围外：上架审核、多语言、无障碍、性能压测（另立计划）。

---

## 2. 被测版本与环境

### 2.1 构建产物

| 项 | 值 |
| --- | --- |
| HAP | `fqrouter2-2.0.0-arm64.hap`（598 KB） |
| SHA-256 | `0196ebf03d426174393767b607d44ab2d0bb23641b8b67b4b72333eefe623a87` |
| 源码包 | `fqrouter2-source-20261124.zip`（371 KB，50 文件） |
| bundleName | `fq.router2.app` |
| minAPIVersion / targetAPIVersion | 260000026（API 26） |
| deviceTypes | `phone`, `tablet` |
| 原生库 | `libs/arm64-v8a/libfqreality.so`（strip 后 186,520 B） |
| 签名 | debug profile，`hap-sign-tool.jar verify-app` → `Verify success` |

### 2.2 签名限制（会直接卡住测试）

现有 HAP 的 debug profile **只绑定 2 台设备的 UDID**：

```
<udid-device-1>
<udid-device-2>
```

装到其它设备会报 `MSG_ERR_INSTALL_FAILED_VERIFY_APP_PKCS7_FAIL`（`code:9568257`）。
**换设备测试前，必须用华为账号在 DevEco Studio 里重新自动签名**，否则后面的用例
一条都跑不了。profile 有效期至 2027-11-23。

### 2.3 环境矩阵

| 环境 | 标识 | 系统 | 网络能力 | 可测范围 |
| --- | --- | --- | --- | --- |
| 真机 MatePad 11.5 | `TXZ-W20` / `5WLUN26119G01135` | HarmonyOS 6.x | IPv4 + IPv6 | 全量（含 VPN 起停） |
| 模拟器 Mate X7 | `127.0.0.1:5555` | 7.0.0.107(SP8DEVC00E999R4P11)，API 26 | **仅 IPv4**（`ifconfig` 无任何 inet6） | 订阅、WS/TLS、本地 REALITY |
| 香港 VPS | `hk`（`www.hwangliam.top`，root） | Linux x86_64 | 双栈，全局 IPv6 `2400:8a20:124:124::49/48` | 节点端点连通性对照 |

**模拟器的两个硬限制（决定了用例怎么分派）：**

1. **VPN 不可用**。netmanager 判定链：`E query datebase fail.` → `W forbid setup,
   CheckSystemCall` → `start failed: {"code":202,"message":"Non-system applications
   use system APIs"}`。华为官方论坛确认模拟器不支持 VPN 开发。所有 VPN 起停相关
   用例（TP-40 起）**只能在真机执行**。
2. **无 IPv6**。`sg.hwangliam.top` / `us.hwangliam.top` 只有 AAAA 记录，模拟器上
   `ping sg.hwangliam.top` → `Name does not resolve`。所以 #1/#2/#3/#4 等 v6-only
   的 REALITY 节点在模拟器上必然失败，属环境限制而非缺陷。

### 2.4 模拟器 DNS 陷阱（会伪装成"节点坏了"）

模拟器 `/etc/resolv.conf` 是 `114.114.114.114` + `8.8.8.8`，但实际解析结果被上游
污染成 fake-ip：

| 域名 | 模拟器解析 | 真实 IP（`dig @223.5.5.5`） | 模拟器可达性 |
| --- | --- | --- | --- |
| `hk2.hwangliam.work` | `198.18.0.121`（fake-ip） | `104.21.84.188` / `172.67.196.21` | fake-ip 100% 丢包；真实 IP ping 通 |
| `hk.hwangliam.work` | `198.18.0.147`（fake-ip） | 同上 | 同上 |

结论：**测 WS 节点（#9/#10/#11）与 #8 之前，必须先把域名指到真实 IP**，否则用例
会以"连接超时"失败而误导排查方向。注意模拟器到真实 Cloudflare IP 的 RTT 实测
高达 **44 秒**（`ping -c 2 104.21.84.188` → `min/avg/max = 43999/44508/45017 ms`），
超时阈值要放宽到 60 s 以上。

---

## 3. 测试节点数据

来源：模拟器应用私有目录
`/data/app/el2/100/base/fq.router2.app/haps/entry/files/fqrouter2.json`
（副本 `/tmp/fqrouter2-store.json`）。共 19 个节点，1 个订阅
`sub-1795475292381`（`http://10.0.2.2:18080/sub.yaml`），`selectedNode: 9`。

### 3.1 节点总表

| # | 名称 | 类型 | 主机 | 端口 | 安全 | flow | SNI |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | HKG-WARP | VLESS | `2400:8a20:124:124::49` | 20856 | reality | xtls-rprx-vision | www.microsoft.com |
| 1 | US-WARP | VLESS | `us.hwangliam.top` | 20856 | reality | xtls-rprx-vision | www.microsoft.com |
| 2 | SG-WARP | VLESS | `sg.hwangliam.top` | 20856 | reality | xtls-rprx-vision | www.microsoft.com |
| 3 | US-VLESS | VLESS | `us.hwangliam.top` | 20853 | reality | xtls-rprx-vision | www.microsoft.com |
| 4 | SG-VLESS | VLESS | `sg.hwangliam.top` | 20853 | reality | xtls-rprx-vision | www.microsoft.com |
| 5 | US-Direct | Hysteria2 | `us.hwangliam.top` | 20854 | — | — | us.hwangliam.top |
| 6 | SG-Direct | Hysteria2 | `sg.hwangliam.top` | 20854 | — | — | sg.hwangliam.top |
| 7 | HKG-Reality | VLESS | `2400:8a20:124:124::49` | 20553 | reality | xtls-rprx-vision | www.microsoft.com |
| 8 | HKG-Reality-HK | VLESS | `hk.hwangliam.work` | 20553 | reality | xtls-rprx-vision | www.microsoft.com |
| 9 | HKG-WS-Tunnel | VLESS | `hk2.hwangliam.work` | 443 | tls | — | hk2.hwangliam.work |
| 10 | US-WS-Tunnel | VLESS | `us2.hwangliam.work` | 443 | tls | — | us2.hwangliam.work |
| 11 | SG-WS-Tunnel | VLESS | `sg2.hwangliam.work` | 443 | tls | — | sg2.hwangliam.work |
| 12 | HKG-Hysteria2 | Hysteria2 | `2400:8a20:124:124::49` | 20443 | — | — | www.hwangliam.top |
| 13 | HKG-US | VLESS | `2400:8a20:124:124::49` | 20653 | reality | xtls-rprx-vision | www.microsoft.com |
| 14 | HKG-SG | VLESS | `2400:8a20:124:124::49` | 20654 | reality | xtls-rprx-vision | www.microsoft.com |
| 15 | US-SG | Hysteria2 | `us.hwangliam.top` | 20963 | — | — | us.hwangliam.top |
| 16 | US-HKG | Hysteria2 | `us.hwangliam.top` | 20964 | — | — | us.hwangliam.top |
| 17 | SG-US | Hysteria2 | `sg.hwangliam.top` | 20963 | — | — | sg.hwangliam.top |
| 18 | SG-HKG | Hysteria2 | `sg.hwangliam.top` | 20964 | — | — | sg.hwangliam.top |

全部 REALITY 节点的 `fingerprint` 均为 `chrome`；#9/#10/#11 的
`wsPath` 均为 `/ws-<random>`，`wsHost` 同主机名。

### 3.2 凭据与密钥

| # | 名称 | UUID / 密码 | publicKey | shortId |
| --- | --- | --- | --- | --- |
| 0 | HKG-WARP | `<uuid-warp>` | `<public-key-warp-hkg>` | `<short-id-warp-hkg>` |
| 1 | US-WARP | `<uuid-warp>` | `<public-key-warp-us>` | `<short-id-warp-us>` |
| 2 | SG-WARP | `<uuid-warp>` | `<public-key-warp-sg>` | `<short-id-warp-sg>` |
| 3 | US-VLESS | `<uuid-us-vless>` | `<public-key-us-vless>` | `<short-id-us-vless>` |
| 4 | SG-VLESS | `<uuid-sg-vless>` | `<public-key-sg-vless>` | `<short-id-sg-vless>` |
| 5 | US-Direct | `<password-us-direct>`（password） | — | — |
| 6 | SG-Direct | `<password-sg-direct>`（password） | — | — |
| 7 | HKG-Reality | `<uuid-hkg-reality>` | `<public-key-hkg-reality>` | `<short-id-hkg-reality>` |
| 8 | HKG-Reality-HK | `<uuid-hkg-reality>` | `<public-key-hkg-reality>` | `<short-id-hkg-reality>` |
| 9 | HKG-WS-Tunnel | `<uuid-hkg-reality>` | — | — |
| 10 | US-WS-Tunnel | `<uuid-hkg-reality>` | — | — |
| 11 | SG-WS-Tunnel | `<uuid-hkg-reality>` | — | — |
| 12 | HKG-Hysteria2 | `<password-hkg-hysteria2>`（password） | — | — |
| 13 | HKG-US | `<uuid-hkg-us>` | `<public-key-hkg-reality>` | `<short-id-hkg-reality>` |
| 14 | HKG-SG | `<uuid-hkg-sg>` | `<public-key-hkg-reality>` | `<short-id-hkg-reality>` |
| 15 | US-SG | `<password-us-sg>`（password） | — | — |
| 16 | US-HKG | `<password-us-hkg>`（password） | — | — |
| 17 | SG-US | `<password-sg-us>`（password） | — | — |
| 18 | SG-HKG | `<password-sg-hkg>`（password） | — | — |

> 上表的值已替换为占位符：真实凭据**不入库**，测试前从订阅链接重新导入，
> 或由测试负责人单独提供。节点名称、主机名、端口、协议与 flow 保持真实，
> 以便对照订阅内容核对字段映射是否正确。

### 3.3 端点连通性实测（2026-11-24，从 hk VPS 发起）

| 节点组 | 端口 | TCP 探测结果 |
| --- | --- | --- |
| #0/#7/#13/#14（HKG IPv6 字面量） | 20553 / 20856 / 20653 / 20654 | 全部 **OPEN，0 ms** |
| #8（`hk.hwangliam.work`） | 20553 | OPEN，0 ms |
| #1/#3（US） | 20856 / 20853 | OPEN，157–207 ms |
| #2/#4（SG） | 20856 / 20853 | OPEN，33–34 ms |
| #9/#10/#11（WS） | 443 | OPEN，1 ms；`HTTP/1.1 101 Switching Protocols` 已验证 |
| #5/#6/#15/#16/#17/#18（Hysteria2） | 20854 / 20963 / 20964 | TCP `ConnectionRefused`（正常：QUIC 走 UDP）；UDP 探测全部 silent |
| #12（Hysteria2） | 20443 | 同上 |

UDP "silent" 表示没有 ICMP port-unreachable，即端口开放或被防火墙静默丢弃——不能
据此判断服务是否健康，Hysteria2 节点的真实健康度只能靠客户端握手验证。

---

## 4. 协议支持矩阵（决定用例的预期结果）

| 能力 | 代码状态 | 测试预期 |
| --- | --- | --- |
| VLESS over TCP + REALITY | 已实现（picotls + HMAC-SHA512 证书校验） | 通过 |
| REALITY + `xtls-rprx-vision` | 已实现（请求头 addons + 双向 padding） | 通过 |
| VLESS over TLS + WebSocket | 已实现 | 通过 |
| VLESS 明文 TCP | 已实现 | 通过 |
| HTTP CONNECT | 已实现 | 通过 |
| Shadowsocks AEAD | **未实现**（`Socks5Dialer` 只是出站 SOCKS5） | 不测 |
| **Hysteria2** | **未实现** — `createDialer()` 直接抛 `Hysteria2 需要 QUIC，当前 ArkTS 运行时未提供` | **预期失败**，只验证错误提示友好 |
| Clash YAML 订阅 | 已实现 | 通过 |
| 分享链接订阅（vless:// hysteria2:// ss://） | 已实现（ss 只解析不连接） | 通过 |
| 账号信息条目过滤 | 已实现 | 通过 |
| IPv4 路由 | 已实现 | 通过 |
| **IPv6 路由** | **未下发** — `buildConfig()` 里 `isIPv6Accepted: false` | v6-only 节点在 VPN 下**必然失败** |
| **UDP（含 DNS over UDP）** | **丢弃** — `TunRelay.handleUdp()` 只记日志 | VPN 下 UDP 应用全部失败 |

TUN 参数（`FqVpnExtension.ets`）：地址 `10.25.1.2/24`，DNS 也是 `10.25.1.2`，MTU 1500，
默认路由 `interface: ''`（由系统绑定到 `multitun-vpnN`）。

---

## 5. 测试环境准备

### 5.1 真机准备

```sh
export PATH="/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/toolchains:$PATH"
hdc list targets                      # 确认真机在线
hdc install -r fqrouter2-2.0.0-arm64.hap
hdc shell aa start -a EntryAbility -b fq.router2.app
hdc shell hilog | grep -E "fqrouter2"  # 关键日志域 0xF000
```

启动成功的基线日志（干净启动，无探针输出）：

```
fqreality module loaded
loaded 19 node(s)
```

### 5.2 本地协议测试服务（脱离公网节点做协议级验证）

REALITY 需要一个 TLS "dest" 作为非法客户端的回落目标：

```sh
# dest：REALITY 服务端把鉴权失败的连接转发到这里
openssl s_server -accept 18443 \
  -cert /Users/huangliang/Documents/ADB/.build/t/cert.pem \
  -key  /Users/huangliang/Documents/ADB/.build/t/key.pem -tls1_3 -www

# 供模拟器访问的 REALITY 服务端（0.0.0.0，模拟器走 10.0.2.2:28444）
xray run -c server-emu.json     # vless + reality，listen 0.0.0.0:28444
```

`server-emu.json` 的关键参数：

| 项 | 值 |
| --- | --- |
| 端口 | `0.0.0.0:28444` |
| dest | `127.0.0.1:18443` |
| serverNames | `["localhost"]` |
| privateKey | `6PvtEguhOm-UGo9aSq1wIL-dAApTB05mO5mDCU8T_3E` |
| **publicKey（客户端用）** | `u0m0oNpJ40jiEKYSkLqHsyX3baR3V714nUchDQ6T4S0` |
| shortIds | `["0123456789abcdef"]` |
| UUID | `7917213a-c22a-4a00-9233-e31b671b4301` |

> publicKey 由 `xray x25519 -i <privateKey>` 反推得到，与 privateKey 必须成对使用。

### 5.3 订阅测试服务

`/tmp/subserve.yaml`（10,224 B，37 个 `name:` 条目，含 19 个节点 + 若干"剩余流量/
套餐到期"类账号信息条目，用于验证过滤逻辑）。用任意静态服务器挂在
`http://10.0.2.2:18080/sub.yaml`（模拟器视角）或 `http://<host-lan-ip>:18080/sub.yaml`
（真机视角）。**注意：该服务当前未运行，测订阅用例前需先起。**

### 5.4 原生层单元测试（改代码后必跑）

```sh
P=/tmp/qs/picotls
INC=/Users/huangliang/Documents/ADB/fqrouter2/entry/src/main/cpp
cd /Users/huangliang/Documents/ADB/fqrouter2/native-tests
cc -g -O1 -Wall -o test_core test_core.c $INC/reality_core.c \
   -I$INC -I$P/include -I$P/deps/cifra/src -I$P/deps/micro-ecc \
   /tmp/qs/hostobj/libpicotls.a -lm
./test_core     # 期望：ALL TESTS PASSED
./test_vision   # 期望：ALL TESTS PASSED
./test_bulk     # 期望：BULK OK
```

`test_core` 的基线输出：

```
genuine: 932 bytes, HTTP/1.1 200 OK
wrong-key: rejected as expected (handshake step 1 failed: 47)
wrong-shortid: rejected as expected (handshake failed: 42)
ALL TESTS PASSED
```

47 = `PTLS_ALERT_ILLEGAL_PARAMETER`，42 = `PTLS_ALERT_BAD_CERTIFICATE`。**错 shortId
必须由 HMAC 校验拦住**——此时服务端会回落 dest，TLS 握手本身是成功的。

---

## 6. 测试用例

判定约定：**PASS** = 与预期一致；**FAIL** = 与预期不符（缺陷）；**BLOCKED** = 环境
不具备（如模拟器测 VPN）；**N/A** = 当前版本不支持，仅验证错误处理。

### A. 安装与启动

| ID | 用例 | 步骤 | 预期 |
| --- | --- | --- | --- |
| TP-01 | 全新安装 | 卸载后 `hdc install -r` | `install bundle successfully` |
| TP-02 | 冷启动 | `aa start -a EntryAbility -b fq.router2.app` | 进入主页，状态"未连接" |
| TP-03 | 原生库加载 | 启动后看 hilog | `fqreality module loaded`，无 `dlopen` 失败 |
| TP-04 | 节点恢复 | 启动后看节点数 | `loaded 19 node(s)`，列表 19 行 |
| TP-05 | 签名设备绑定 | 装到未绑定 UDID 的设备 | 预期失败 `code:9568257`，换账号重签后通过 |

### B. 订阅导入

| ID | 用例 | 步骤 | 预期 |
| --- | --- | --- | --- |
| TP-10 | Clash YAML 导入 | 填订阅 URL → 导入 | 19 个节点入库；"剩余流量/套餐到期"类条目不出现 |
| TP-11 | 重复导入去重 | 同 URL 再导入一次 | 节点数不变（按 endpoint 去重） |
| TP-12 | 刷新 | 点"刷新全部" | 按 `subscriptionId` 精确替换，不产生重复 |
| TP-13 | 删除订阅 | 点"删除" | 该订阅的节点全部移除，其它节点保留 |
| TP-14 | 分享链接导入 | 粘贴 `vless://...` | 解析出 1 个节点，字段（uuid/sni/pbk/sid/flow）正确 |
| TP-15 | 非法 URL | 填不可达地址 | 明确报错，不崩溃、不写入脏数据 |

### C. REALITY + XTLS Vision（核心）

| ID | 用例 | 前置 | 步骤 | 预期 |
| --- | --- | --- | --- | --- |
| TP-20 | 本地 REALITY 握手 | `server-emu.json` + dest 已起 | 选本地节点（`10.0.2.2:28444`，flow=vision）→ 连接 → 打开 `example.com` | 页面正常返回；hilog `dial ok` |
| TP-21 | 缺 flow 被拒 | `server-vision.json`（client 配了 flow） | 用不带 flow 的节点连 | 服务端日志 `is rejected since the client flow is empty`；客户端明确失败 |
| TP-22 | 错误 publicKey | 改一位 publicKey | 连接 | 握手失败 47，UI 报错，不卡死 |
| TP-23 | 错误 shortId | shortId 改 `ffffffffffffffff` | 连接 | 握手失败 42（HMAC 拦住回落），UI 报错 |
| TP-24 | 缺公钥校验 | 清空 publicKey | 保存/连接 | 提示 `REALITY 缺少公钥` |
| TP-25 | 缺 shortId 校验 | 清空 shortId | 保存/连接 | 提示 `REALITY 缺少 shortId` |
| TP-26 | 真实节点 #4 SG-VLESS | 真机 + IPv6 可用 | 连接 → 访问 `https://www.google.com` | 正常打开 |
| TP-27 | 真实节点 #7 HKG-Reality | 真机 | 同上 | 正常打开 |
| TP-28 | 大流量完整性 | TP-20 环境 | 下载 ≥512 KB 文件 | 字节数完全一致（对应 `test_bulk`） |

> TP-20 的协议路径已在模拟器验证通过（走的是 `RealityProbe.ets` 入口，该入口现已从
> `Index.ets` 摘除、仅保留文件供手动调试）：`REALITY PROBE HTTP/1.1 200 OK (931 bytes)`，
> 服务端日志 `firstLen = 52`、`Xtls Unpadding new block, content 0 padding 1012
> command 0`、`content 56 padding 1208 command 0`、`XtlsPadding 931 54 0`。
> **通过 UI 选节点再连接的完整链路尚未跑过**，TP-20 仍需按 UI 步骤执行一次。
> （`test_core` 里同一响应记为 932 bytes，是计数起点差 1，非缺陷。）

### D. WebSocket over TLS

| ID | 用例 | 前置 | 预期 |
| --- | --- | --- | --- |
| TP-30 | WS 握手 | 域名已指向真实 IP（见 2.4） | `HTTP/1.1 101 Switching Protocols`，随后正常出网 |
| TP-31 | 错误 wsPath | 改 `wsPath` | 明确报 `websocket upgrade rejected: ...`，不静默超时 |
| TP-32 | 节点 #9/#10/#11 | 真机 | 三个都可用 |

### E. Hysteria2（当前不支持，只验错误处理）

| ID | 用例 | 预期 |
| --- | --- | --- |
| TP-35 | 选 Hysteria2 节点连接 | 抛 `Hysteria2 需要 QUIC，当前 ArkTS 运行时未提供`，UI 显示可读错误，**不崩溃** |
| TP-36 | 导入含 HY2 的订阅 | 能入库、能显示，仅连接失败（不得影响其它节点） |
| TP-37 | HY2 端口 UDP 可达性 | 仅记录，不作判定（UDP 探测无法证明服务健康） |

### F. VPN 起停与路由（仅真机）

| ID | 用例 | 步骤 | 预期 |
| --- | --- | --- | --- |
| TP-40 | 建立 VPN | 选可用节点 → 连接 | 系统 VPN 图标出现；hilog `tun fd is <n>`；出现 `multitun-vpnN 10.25.1.2/24` |
| TP-41 | **默认路由** | 连接后 `ip route` / 访问外网 | **有默认路由指向 tun**（历史缺陷：`interface` 曾写成 `'vpn-tun'` 导致无默认路由，已改为 `''`，**此项尚未在真机验证**） |
| TP-42 | 流量走代理 | 连接后访问 `https://ip.sb` | 出口 IP = 节点所在地 |
| TP-43 | 断开 | 点"断开" | VPN 图标消失，流量恢复直连 |
| TP-44 | 切换节点 | 连接中换节点 | 旧连接关闭、新连接建立，不残留 |
| TP-45 | 流量计数 | 连接后传数据 | UI "流量" 递增 |
| TP-46 | 异常退出 | 连接中强杀应用 | 系统回收 VPN，网络恢复 |

### G. 网络能力边界（已知缺陷，作为回归基线记录）

| ID | 用例 | 预期（当前版本） |
| --- | --- | --- |
| TP-50 | VPN 下访问 IPv6 站点 | 失败（`isIPv6Accepted: false`，v6 路由未下发） |
| TP-51 | v6-only 节点（#1/#2/#3/#4）在 VPN 下 | 失败（同上） |
| TP-52 | VPN 下 UDP 应用（如 DNS over UDP、QUIC 站点） | 失败（`handleUdp` 丢弃） |
| TP-53 | VPN 下 HTTPS 站点 | 通过（TCP 走代理） |

### H. 稳定性与回归

| ID | 用例 | 预期 |
| --- | --- | --- |
| TP-60 | 连续起停 10 次 | 无 fd 泄漏、无崩溃、每次都能连上 |
| TP-61 | 弱网（飞行模式切换） | 自动重连或明确报错，不 ANR |
| TP-62 | 后台 30 分钟后回前台 | 连接状态与 UI 一致（注意：UI 靠 1 s 轮询 `AppStorage`，不读持久化的 `config.enabled`） |
| TP-63 | 原生层单测 | `test_core` / `test_vision` / `test_bulk` 全 PASS |

---

## 7. 缺陷判定与记录

记录模板：

```
ID:            TP-xx
环境:          真机 TXZ-W20 / 模拟器 Mate X7 / hk VPS
节点:          #n 名称（host:port）
步骤:
实际结果:
预期结果:
日志:          hdc shell hilog | grep fqrouter2   （域 0xF000）
               服务端: xray 日志 / openssl s_server 输出
附件:          截图（hdc shell "snapshot_display -f /data/local/tmp/x.jpeg"，仅支持 JPEG）
```

关键日志 TAG：`fqrouter2`（启动）、`fqrouter2-reality`、`fqrouter2-realityprobe`、
`fqrouter2-stream`、`fqrouter2-relay`、`fqrouter2-vpn`、`fqrouter2-store`、
`fqrouter2-subs`、`fqrouter2-ui`。

---

## 8. 已知阻塞与风险

| # | 风险 | 影响 | 处置 |
| --- | --- | --- | --- |
| 1 | HAP 的 debug profile 只绑 2 台设备 | 换机无法安装 | 用华为账号在 DevEco 重新自动签名 |
| 2 | 模拟器不支持 VPN（`code:202`） | VPN 用例只能真机 | 真机执行 TP-40 起 |
| 3 | 模拟器无 IPv6 | v6-only 节点全失败 | 环境限制，不作缺陷 |
| 4 | 模拟器 DNS 返回 fake-ip | WS 用例假失败 | 先把域名指到真实 IP |
| 5 | 模拟器到真实 IP RTT 44 s | 超时误判 | 超时阈值 ≥60 s |
| 6 | Hysteria2 未实现 | 6 个节点不可用 | 已在 README 与 UI 明示；后续用 NAPI + picoquic 实现 |
| 7 | IPv6 路由未下发 | v6 站点不可用 | 已知限制，`isIPv6Accepted: false` |
| 8 | UDP 全丢弃 | QUIC/UDP 应用不可用 | 已知限制 |
| 9 | 蜂窝 IPv6 入站被运营商 ACL 拦截 | 无法用蜂窝 IPv6 直连 hdc 调试 | 从 hk VPS 实测：`240e:471:ac0::/48` 属 AS140486（浙江金华 5G 核心网），traceroute 第 15 跳起全丢；改用 EasyTier 组网或远程桌面方案 |

---

## 9. 测试记录表

| 用例 | 环境 | 结果 | 备注 |
| --- | --- | --- | --- |
| TP-01 |  |  |  |
| TP-02 |  |  |  |
| TP-03 |  |  |  |
| TP-04 |  |  |  |
| TP-05 |  |  |  |
| TP-10 |  |  |  |
| TP-11 |  |  |  |
| TP-12 |  |  |  |
| TP-13 |  |  |  |
| TP-14 |  |  |  |
| TP-15 |  |  |  |
| TP-20 |  |  |  |
| TP-21 |  |  |  |
| TP-22 |  |  |  |
| TP-23 |  |  |  |
| TP-24 |  |  |  |
| TP-25 |  |  |  |
| TP-26 |  |  |  |
| TP-27 |  |  |  |
| TP-28 |  |  |  |
| TP-30 |  |  |  |
| TP-31 |  |  |  |
| TP-32 |  |  |  |
| TP-35 |  |  |  |
| TP-36 |  |  |  |
| TP-37 |  |  |  |
| TP-40 |  |  |  |
| TP-41 |  |  |  |
| TP-42 |  |  |  |
| TP-43 |  |  |  |
| TP-44 |  |  |  |
| TP-45 |  |  |  |
| TP-46 |  |  |  |
| TP-50 |  |  |  |
| TP-51 |  |  |  |
| TP-52 |  |  |  |
| TP-53 |  |  |  |
| TP-60 |  |  |  |
| TP-61 |  |  |  |
| TP-62 |  |  |  |
| TP-63 |  |  |  |

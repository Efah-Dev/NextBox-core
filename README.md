<p align="center">
  <img src="nextbox/logo.png" width="120" alt="NextBox logo">
</p>

<h1 align="center">NextBox-core</h1>

<p align="center">
  NextBox 的代理内核：在 sing-box 的基础上，补上 NextBox 需要的协议
</p>

<p align="center">
  <img src="https://img.shields.io/badge/NextBox--core-1.0.7-f472b6" alt="NextBox-core 版本">
  <img src="https://img.shields.io/badge/基于-sing--box%201.15.0--beta.8-5B6678" alt="基于 sing-box 1.15.0-beta.8">
  <img src="https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white" alt="Go">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0-blue" alt="License"></a>
</p>

<p align="center">
  <b>简体中文</b> · <a href="README_EN.md">English</a> · <a href="https://github.com/Efah-Dev/NextBox">NextBox for Windows</a> · <a href="https://github.com/Efah-Dev/NextBox-Android">NextBox for Android</a> · <a href="https://nextbox.efah.dev">官网</a> · <a href="https://t.me/nextboxofficial">Telegram 频道</a>
</p>

NextBox-core 是 [NextBox](https://github.com/Efah-Dev/NextBox) 从 3.0 开始使用的代理内核。
它是 [sing-box](https://github.com/SagerNet/sing-box) 的修改版：源码导入自 sing-box v1.15.0-beta.8，
只改动 NextBox 需要的部分，配置格式和 sing-box 完全一样。sing-box 是 nekohasekai 和 sing-box
贡献者们开发的通用代理平台。

> **NextBox-core 不是 sing-box。** 它和 sing-box 项目没有隶属关系，也没有得到 sing-box 项目的认可或支持。
> 使用 NextBox-core 遇到的问题请在本仓库反馈，不要提交给 sing-box。

## 比 sing-box 多了什么

| 功能 | 配置里的写法 | 说明 | 验证情况 |
| --- | --- | --- | --- |
| VLESS 加密 | VLESS 出站的 `encryption` | Xray-core 的 VLESS 加密（`mlkem768x25519plus…`） | 和 Xray-core 服务端互通测试通过 |
| XHTTP 传输 | `transport.type: "xhttp"` | Xray-core 的 XHTTP（SplitHTTP）客户端，支持 `packet-up`、`stream-up`、`stream-one`，可走 HTTP/1.1、HTTP/2、HTTP/3 | 和 Xray-core 服务端互通测试通过 |
| mieru | 出站 `mieru` | [mieru](https://github.com/enfein/mieru) 客户端，支持 TCP 和 UDP 两种传输，可转发 UDP | 和 mieru 自己的服务端（mita）互通测试通过 |
| Juicity | 出站 `juicity` | [Juicity](https://github.com/juicity/juicity) 客户端，基于 QUIC，可转发 UDP | 和 Juicity 自己的服务端互通测试通过 |
| TrustTunnel | 出站 `trusttunnel` | [TrustTunnel](https://github.com/TrustTunnel/TrustTunnel)（AdGuard VPN 的协议）客户端，走 HTTP/2 或 HTTP/3 | **还没有和真实服务端测试过**，只对照了协议文档和服务端源码里的样本 |
| WARP over MASQUE | 端点 `masque-client` 的 `cloudflare` | 用 MASQUE 连接 Cloudflare WARP | HTTP/2 已用注册设备实测通过；**HTTP/3 还没有实测** |
| 解析失败不断开连接 | 路由动作 `resolve` 的 `ignore_failure` | 路由前的域名解析失败时，连接按域名继续，由出站自己解析；没有回答的 DNS 服务器会暂停一段时间不再询问 | 用编译出的内核做端到端测试通过（NextBox 的测试） |
| 备用 DNS 服务器 | DNS 选项里的 `backup` | 一个 DNS 服务器没有回答时，同一个查询改问为它指定的备用服务器 | 用编译出的内核做端到端测试通过（NextBox 的测试） |
| HTTPS 代理的心跳 | HTTP 出站的 `keep_alive_period`、`idle_timeout` | 走 TLS 的 HTTP 代理把所有连接合并在一条 HTTP/2 连接上；现在默认每空闲 15 秒探测一次，10 秒没有回应就换一条新连接。`keep_alive_period` 写负值可关闭 | 用编译出的内核做断流测试通过：25 秒恢复，关闭后不恢复 |
| 只重置代理连接 | Clash API `DELETE /connections?scope=proxy` | 关闭经过代理的连接，并让各出站丢掉到服务器的旧连接；直连的连接不受影响。再加上 `&outbound=<标签>` 就只重置这一个出站：只关经过它的连接，只让它丢掉旧连接 | 用编译出的内核做断流测试通过 |
| 测速看状态码 | 不用配置 | 测试地址回答 5xx（502、503 之类）算测速失败；原来只要有回答就算通，自动选择的分组会把这样的节点当成可用 | 单元测试通过 |
| AmneziaWG | WireGuard 端点的 `amnezia` | 让 WireGuard 端点按 [AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go) 的方式收发：消息类型换成别的数字（H1–H4），消息前加随机字节（S1–S4），握手前先发垃圾包和特征包（Jc、I1–I5）；AmneziaWG 3 的头部保护、随机尾部、内容填充和中继路径也支持 | 和 amneziawg-go 3.1 的互通测试通过 |

另外有两处和协议无关的改动：

- 程序自称 NextBox-core，有自己的版本号（`nextbox/VERSION`），同时报告它所基于的 sing-box 版本。
- 去掉了 sing-box 仓库里会在 GitHub 上自动运行的东西（工作流、Issue 模板、赞助文件、依赖机器人的设置），它们属于 sing-box 项目。

互通测试的脚本和说明在 [`nextbox/interop`](nextbox/interop)，每个协议一个目录，可以自己重跑。

## 配置

配置格式就是 sing-box 的，文档见 https://sing-box.sagernet.org 。下面只列 NextBox-core 多出来的部分，点开查看。

<details>
<summary><b>VLESS 加密</b>（<code>encryption</code>）</summary>

在 VLESS 出站里加上 `encryption`，值就是 Xray-core 的 VLESS 加密字符串（`mlkem768x25519plus…`），
和服务端 `decryption` 配对的那一个。

`common/vlessenc` 里的代码取自 Xray-core，仍然按 Mozilla Public License 2.0 授权（`common/vlessenc/LICENSE`）。

</details>

<details>
<summary><b>XHTTP 传输</b>（<code>xhttp</code>）</summary>

只有客户端（用于出站）。`transport/v2rayxhttp` 是按照 Xray-core 实际使用的协议为 sing-box 重新写的，
支持下载走另一台服务器（`download`，对应 Xray-core 的 `downloadSettings`），也支持 Xray-core 里
调整请求构造方式的那些选项。

```json
"transport": {
  "type": "xhttp",
  "host": "cdn.example.com",
  "path": "/path",
  "mode": "auto",
  "headers": {},
  "no_grpc_header": false,
  "x_padding_bytes": "100-1000",
  "sc_max_each_post_bytes": 1000000,
  "sc_min_posts_interval_ms": 30,
  "xmux": {
    "max_concurrency": 0,
    "max_connections": 3,
    "c_max_reuse_times": 0,
    "h_max_request_times": "600-900",
    "h_max_reusable_secs": "1800-3000"
  },
  "idle_timeout": "45s",
  "ping_timeout": "0s",

  "uplink_http_method": "POST",
  "session_placement": "path",
  "session_key": "",
  "seq_placement": "path",
  "seq_key": "",
  "session_id_table": "",
  "session_id_length": 0,
  "uplink_data_placement": "body",
  "uplink_data_key": "",
  "uplink_chunk_size": 0,
  "x_padding_obfs_mode": false,
  "x_padding_placement": "queryInHeader",
  "x_padding_key": "x_padding",
  "x_padding_header": "X-Padding",
  "x_padding_method": "repeat-x",

  "download": {
    "server": "",
    "server_port": 443,
    "tls": {},
    "host": "",
    "path": "",
    "xmux": {}
  }
}
```

- 只有 `type` 是必填的，上面写的都是默认值。数字也可以写成范围 `"起-止"`。
- 一旦写了 `xmux`，其中没写的项就表示不限制。
- `mode` 为 `auto` 时：配合 REALITY 用 `stream-one`，其他情况用 `packet-up`。
- HTTP 版本由 TLS 决定：没有 TLS，或 `alpn` 只有 `http/1.1` 时用 HTTP/1.1；`alpn` 只有 `h3` 时用 HTTP/3；其余用 HTTP/2。
- 第二组字段决定请求怎么构造，含义和 Xray-core 的同名字段一致（`uplinkHTTPMethod`、`sessionIDPlacement`、
  `seqPlacement`、`uplinkDataPlacement`、`xPaddingObfsMode` 等），服务端必须设成一样。
  位置可以是 `path`、`query`、`header` 或 `cookie`。
- 写了 `download` 后，承载下载的那个请求发往这台服务器（用它自己的 TLS），其余请求仍发往出站本身的服务器；
  `host` 和 `path` 不写就沿用上传的；这时不能用 `stream-one`。

</details>

<details>
<summary><b>mieru 出站</b></summary>

协议部分用的是 mieru 自己的代码（`github.com/enfein/mieru/v3`，GPL-3.0），通过它提供给其他程序的 API 调用；
`protocol/mieru` 负责把它接进 sing-box。

```json
{
  "type": "mieru",
  "server": "mieru.example.com",
  "server_port": 2012,
  "transport": "tcp",
  "port_bindings": [
    { "port": 2012, "transport": "tcp" },
    { "port_range": "2090-2099", "transport": "udp" }
  ],
  "username": "",
  "password": "",
  "multiplexing": "low",
  "handshake_mode": "standard",
  "mtu": 1400,
  "traffic_pattern": ""
}
```

- `transport` 是 `tcp` 或 `udp`，即服务端那个端口用的传输。
- `port_bindings` 用于服务端开了多个端口的情况：写了它就不再使用 `server_port` 和 `transport`，每条到服务端的连接会用其中一个端口。
- `multiplexing` 可以是 `off`、`low`、`middle`、`high`；`handshake_mode` 可以是 `standard` 或 `no_wait`。
- `traffic_pattern` 是 mieru 分享链接里那串编码后的流量模式。
- 其他出站通用的拨号字段（`detour`、`domain_resolver`、`bind_interface` 等）同样可用。
- mieru 的密钥和时间有关：两端的时钟不能相差几分钟。

</details>

<details>
<summary><b>Juicity 出站</b></summary>

`protocol/juicity` 是按照协议规范为 sing-box 写的，使用 sing-box 自己的 QUIC，构建时需要 `with_quic`。

```json
{
  "type": "juicity",
  "server": "juicity.example.com",
  "server_port": 443,
  "uuid": "00000000-0000-0000-0000-000000000000",
  "password": "",
  "congestion_control": "bbr",
  "pinned_certchain_sha256": "",
  "tls": { "enabled": true, "server_name": "juicity.example.com" }
}
```

- `tls` 必填；ALPN 固定是 `h3`。
- `congestion_control` 可以是 `bbr`、`cubic` 或 `new_reno`。
- `pinned_certchain_sha256` 是 Juicity 对服务端证书链的固定值，写法和它的分享链接一样（base64 或十六进制）。
  写了它就只把证书链和这个值比对，不再做其他校验。
- sing-box 的 TUIC、Hysteria 2 出站里的 QUIC 字段（`idle_timeout`、`keep_alive_period`、`initial_packet_size` 等）
  和拨号字段同样可用。
- 一条连接上的流数量达到服务端上限时，会再开新的连接。

</details>

<details>
<summary><b>TrustTunnel 出站</b></summary>

TCP 是 HTTP/2 或 HTTP/3 上带 Basic 认证的 CONNECT 请求，所有目的地的 UDP 都走同一条 `_udp2` 流。
`protocol/trusttunnel` 是按照协议规范以及服务端、客户端的源码为 sing-box 写的。

**它还没有和真实的服务端跑过。** 真实服务端只有 Linux 和 macOS 版本。目前的验证是：和服务端源码里的字节样本逐字节比对，
以及和一个按同样资料写的替身服务端（`nextbox/interop/trusttunnel`）联调。

```json
{
  "type": "trusttunnel",
  "server": "vpn.example.com",
  "server_port": 443,
  "username": "",
  "password": "",
  "upstream_protocol": "http2",
  "tls": { "enabled": true, "server_name": "vpn.example.com" }
}
```

- `tls` 必填。
- `upstream_protocol` 可以是 `http2`、`http3` 或 `auto`。`http3` 需要 `with_quic` 构建，并可使用 sing-box 的 QUIC 字段；
  浏览器 TLS 指纹（`utls`）只对 `http2` 有效。
- `auto` 会先试 HTTP/3，如果一秒内没连上或失败了，就同时试 HTTP/2，之后一直用先连通的那个。
- UDP 包里带的是地址，所以用域名指定的 UDP 目的地由 sing-box 的 DNS 解析。
- 没有实现的部分：ICMP（`_icmp`），以及 TrustTunnel 规则里的 client random 前缀和密钥。

</details>

<details>
<summary><b>WARP over MASQUE</b>（<code>masque-client</code> 的 <code>cloudflare</code>）</summary>

sing-box 的 MASQUE 客户端是 RFC 定义的 CONNECT-IP，而 WARP 有几处不一样，`cloudflare` 选项把这些差异补上
（`protocol/masque/cloudflare.go`，参考了对接 WARP 的开源客户端 usque 和 mihomo）：

- 设备出示一张用注册时登记的密钥生成的证书；
- 请求的是 `cloudflareaccess.com` 上的 `cf-connect-ip`；
- 走 HTTP/3 时，即使服务端没有声明支持 Extended CONNECT，也照样打开隧道。

服务端的身份按注册信息里给的公钥确认，否则按常规方式校验证书是否对服务器名有效——Cloudflare 的服务器两种情况都有。
连到 Cloudflare 地址的连接里，有相当一部分会碰到不提供 MASQUE 的服务器（返回 `400 Bad Request`），
所以一次失败会丢弃这条连接并很快重试，期间发起的连接会等隧道建好。

**验证情况**（2026 年 12 月）：用注册设备走 HTTP/2 实测，Cloudflare 报告 `warp=on`，20 MB 下载完整，
IPv6 和 UDP 可用，空闲几分钟后隧道仍然可用，没有注册过的密钥会被拒绝。
**HTTP/3 还没有实测**：开发用的机器发不出 QUIC。包内的测试用的是替身服务端。

```json
{
  "type": "masque-client",
  "server": "162.159.198.1",
  "server_port": 443,
  "cloudflare": {
    "private_key": "",
    "public_key": ""
  },
  "address": ["172.16.0.2/32", "2606:4700:110:8a36:df92:102a:9602:fa18/128"]
}
```

- `private_key` 是设备的 ECDSA P-256 私钥，`public_key` 是服务端的公钥，都来自注册结果（DER 的 Base64，或 PEM）。
- `address` 必填：注册时分到的地址。
- 配置里没写的项会按 WARP 的要求自动填好：`tls`（服务器名 `consumer-masque.cloudflareclient.com`，并固定服务端公钥）、
  `protocol`、`path`、`Host` 头。
- `version` 是 `3`（默认，不会回落）或 `2`。用 `2` 时请求是普通的 CONNECT（`http2_connect_mode: plain`），
  capsule 不带 context ID，Cloudflare 在另一个地址（`162.159.198.2`）提供这种方式。
- 设备证书每次握手都重新生成，需要使用 Go 的 TLS 实现。

</details>

<details>
<summary><b>解析失败不断开连接</b>（<code>resolve</code> 的 <code>ignore_failure</code>）</summary>

sing-box 的路由动作 `resolve` 在解析失败时会直接关闭这条连接。如果它问的 DNS 要经过代理才能到达，
而代理服务器自己连不上那个 DNS（比如连不上 `1.1.1.1`），所有需要解析的网站就都打不开了，
尽管代理服务器本来可以自己解析这些域名。

```json
{
  "action": "resolve",
  "server": "dns-remote",
  "timeout": "5s",
  "ignore_failure": true
}
```

- 加上 `ignore_failure` 后，解析失败的连接按域名继续匹配后面的规则：按地址判断的规则对它不生效，
  域名交给出站，由出站（代理服务器）自己解析。
- 被 DNS 规则拒绝（`reject`）的域名仍然拒绝；发起方已经断开的连接不再继续。
- 没有回答这类查询的 DNS 服务器会被暂停询问：第一次 30 秒，之后每次仍然没有回答就加倍，最长 2 分钟。
  暂停期间这类查询立即失败，所以只有最开始的连接会等到超时。只要该服务器回答了任何一次查询（包括回答
  「域名不存在」），暂停就结束。其它查询（程序自己发来的 DNS 请求）不受影响，照常发送。
- 开始暂停时日志里有一行 `DNS server <tag> did not answer` 的警告。
- 建议同时设置 `timeout`，默认的 10 秒对一条等待中的连接来说太长。

</details>

<details>
<summary><b>备用 DNS 服务器</b>（DNS 选项里的 <code>backup</code>）</summary>

sing-box 的一个 DNS 服务器没有回答时，查询就失败了，没有别的服务器可问。经代理访问的 DNS 在代理服务器连不上它时，
程序自己发来的 DNS 请求（TUN 不用 FakeIP 时）全部得不到回答。

```json
{
  "dns": {
    "servers": [
      { "type": "https", "tag": "remote", "server": "1.1.1.1", "detour": "proxy" },
      { "type": "https", "tag": "remote-backup", "server": "8.8.8.8", "detour": "proxy" }
    ],
    "backup": { "remote": "remote-backup" }
  }
}
```

- `backup` 的每一项是「服务器的标签：它的备用服务器的标签」，两个都必须是 `servers` 里有的。备用服务器还可以有自己的备用（最多 4 层）。
- 服务器没有回答（超时、连接失败）时，同一个查询改问备用服务器。有备用的服务器最多等 4 秒，且不超过这个查询剩余时间的一半。
- 有回答就不再问别处：回答「域名不存在」或「服务器失败」也算回答。
- 没有回答的服务器会被暂停询问（30 秒起，仍不回答就加倍，最长 2 分钟），期间查询直接去问备用服务器；它一旦回答，暂停就结束。
- 日志：开始改问备用时有一行 `DNS server <tag> did not answer (…): its backup <tag> is asked for 30s`；
  备用也没有回答时有一行 `DNS server <tag> did not answer, nor did its backup <tag>`（30 秒内最多一次）。
- 回答按原来那个服务器的名义缓存。

</details>

<details>
<summary><b>AmneziaWG</b>（WireGuard 端点的 <code>amnezia</code>）</summary>

AmneziaWG 是伪装过的 WireGuard：密钥、握手和加密都不变，只是每个包的样子变了，让它不容易被认出是 WireGuard。
服务端必须是 AmneziaWG，并且 S1–S4、H1–H4 两边要一致。

```json
{
  "endpoints": [
    {
      "type": "wireguard",
      "tag": "awg",
      "address": ["10.8.1.2/32"],
      "private_key": "…",
      "peers": [{ "address": "example.com", "port": 51820, "public_key": "…" }],
      "amnezia": {
        "jc": 4, "jmin": 40, "jmax": 70,
        "s1": 15, "s2": 68, "s3": 0, "s4": 0,
        "h1": "1020325451", "h2": "3288052141-3288052200", "h3": "1766607858", "h4": "2528465083",
        "i1": "<b 0x0d0a0d0a><r 32><t>"
      }
    }
  ]
}
```

- `jc`、`jmin`、`jmax`：每次握手前先发 `jc` 个垃圾包，每个 `jmin` 到 `jmax` 字节的随机内容。只和本端有关，服务端不需要相同。
- `s1`–`s4`：握手发起、握手应答、Cookie 应答、数据包前面各加多少字节随机内容。
- `h1`–`h4`：这四种消息的类型号。写成文本：一个数字（`"1234"`），或一个范围（`"起-止"`，每个包在范围里随机取一个）。四个不能重叠；不写就是 WireGuard 自己的 1、2、3、4。
- `i1`–`i5`：握手前、垃圾包之前依次发出的特征包，用标签拼成：`<b 0x…>` 固定字节，`<r n>` n 个随机字节，`<rc n>` n 个随机字母，`<rd n>` n 个随机数字，`<t>` 当前时间（4 字节），`<c>` 已发出的包数（8 字节）。只和本端有关。
- `header_protection_key`（AmneziaWG 3 的 HeaderProtectionKey）：头部保护的密钥，32 字节，写成十六进制或 base64 都可以。每个包的头部用它再加密一次，两边必须相同；用它时 `s1`–`s4` 每个都至少是 12。
- `random_trailers`（RandomTrailers）：握手消息后面加一段随机长度的随机字节，收到的握手消息后面多出的字节会被去掉；数据包则在加密内容里补零到随机长度。服务端开了，这里也要开。
- `content_padding_addition`（ContentPaddingAddition）：每个数据包的加密内容后面补多少个零，写成文本：一个数字（`"40"`）或一个范围（`"0-120"`）。只和本端有关；对数据包它优先于 `random_trailers`。
- `relay_key`、`relay_path`：给途中的中继用。路径（十六进制，最多 64 字节）用密钥（32 字节，十六进制或 base64）加密后放在每个握手发起包的末尾；服务端要开 `random_trailers` 才接受这样的包。对这个端点的每个对端都生效。
- 补的零不会让包超过已经发过或收过的最长的包，也不会超过 MTU，所以这几项都不占 MTU。保活包（空包）不补零。
- 不能和 `listen_port` 同时使用。对端的 `reserved` 只能和垃圾包、特征包同时使用（比如带垃圾包的 WARP 节点）；用了 `s1`–`s4`、`h1`–`h4` 或上面这几项 AmneziaWG 3 的选项就不能再有 `reserved`。
- 没有指定 `mtu` 时，默认的 MTU 会为 `s4` 让出位置（最低到 1280）。
- 特征包的写法和 AmneziaWG 自己一样宽松：标签之间的文字、标签里多余的值会被跳过，`<d>`、`<ds>` 不产生内容，`<dz n>` 是 n 个零字节。
- 握手消息的洪水挡在 WireGuard 之前：对端的握手应答和 Cookie 应答只有对应本端刚发出的握手才放行，对端发起的握手按正常的节奏放行（一次最多 6 个，之后每秒 2 个），校验不对的直接丢弃。所以即使有人知道本端的公钥、不停地发握手消息，本端发起的握手照样能完成；洪水期间对端发起的握手可能排不上，本端会自己重新发起。本端从不发 Cookie 应答（相当于 AmneziaWG 的 DisableCookies）。
- AmneziaWG 3 的计时选项（RekeyAfterTime 等）不支持。
- 所有值都是 WireGuard 自己的默认值时，这个端点就是普通的 WireGuard。

</details>

## 构建

需要 `go.mod` 里写明的 Go 版本。NextBox for Windows 用的是下面这组构建标签：

```
go build -trimpath -tags "with_quic,with_dhcp,with_wireguard,with_utls,with_clash_api,with_naive_outbound,with_openvpn,with_purego,badlinkname,tfogo_checklinkname0,grpcnotrace" -ldflags "-X github.com/sagernet/sing-box/constant.Version=1.15.0-beta.8 -X github.com/sagernet/sing-box/constant.NextBoxVersion=$(cat nextbox/VERSION) -X runtime.godebugDefault=multipathtcp=0,tlssha1=1 -checklinkname=0 -s -w" ./cmd/sing-box
```

- `with_quic` 是 Juicity、TrustTunnel 的 HTTP/3 和 XHTTP 的 HTTP/3 所需要的；`with_utls` 是 REALITY 和 TLS 指纹所需要的。
- 两个 `-X` 分别写入所基于的 sing-box 版本（`nextbox/UPSTREAM`）和 NextBox-core 自己的版本（`nextbox/VERSION`）；后者由命令里的 `$(cat nextbox/VERSION)` 直接从文件读出，Git Bash 和 PowerShell 都认这个写法。
- 模块路径仍然是 `github.com/sagernet/sing-box`，这样导入的源码不用改动。
- Windows 上的 TUN 需要 `wintun.dll` 放在程序旁边（sing-box 1.15.0-beta.7 起不再内置在程序里，并且会核对它的校验值）：
  `go run ./cmd/internal/stage_wintun amd64 <输出目录>` 会把它和它的许可文件放过去。

构建出来的程序会这样报告版本：

```
NextBox-core version 1.0.7 (sing-box 1.15.0-beta.8)
```

## 致谢

- [sing-box](https://github.com/SagerNet/sing-box)：NextBox-core 的全部基础。
- [Xray-core](https://github.com/XTLS/Xray-core)：VLESS 加密的代码，以及 XHTTP 协议。
- [mieru](https://github.com/enfein/mieru)、[Juicity](https://github.com/juicity/juicity)、[TrustTunnel](https://github.com/TrustTunnel/TrustTunnel)：各自的协议。
- [usque](https://github.com/Diniboy1123/usque)、[mihomo](https://github.com/MetaCubeX/mihomo)：对接 WARP MASQUE 的参考。

## 许可

NextBox-core 按照和 sing-box 相同的条款发布。下面是 sing-box 作者的声明原文，未作改动：

```
Copyright (C) 2022 by nekohasekai <contact-sagernet@sekai.icu>

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <http://www.gnu.org/licenses/>.

In addition, no derivative work may use the name or imply association
with this application without prior consent.
```

GNU 通用公共许可证的全文在 [LICENSE](LICENSE)。为 NextBox 所做的改动采用同一许可证。

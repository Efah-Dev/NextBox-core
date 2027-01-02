<p align="center">
  <img src="nextbox/logo.png" width="120" alt="NextBox logo">
</p>

<h1 align="center">NextBox-core</h1>

<p align="center">
  The proxy core of NextBox: sing-box, plus the protocols NextBox needs
</p>

<p align="center">
  <img src="https://img.shields.io/badge/NextBox--core-1.0.7-f472b6" alt="NextBox-core version">
  <img src="https://img.shields.io/badge/based%20on-sing--box%201.15.0--beta.8-5B6678" alt="Based on sing-box 1.15.0-beta.8">
  <img src="https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white" alt="Go">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0-blue" alt="License"></a>
</p>

<p align="center">
  <a href="README.md">简体中文</a> · <b>English</b> · <a href="https://github.com/Efah-Dev/NextBox">NextBox for Windows</a> · <a href="https://github.com/Efah-Dev/NextBox-Android">NextBox for Android</a> · <a href="https://nextbox.efah.dev">Website</a> · <a href="https://t.me/nextboxofficial">Telegram channel</a>
</p>

NextBox-core is the proxy core [NextBox](https://github.com/Efah-Dev/NextBox) uses from version 3.0 on.
It is a modified version of [sing-box](https://github.com/SagerNet/sing-box), the universal proxy
platform by nekohasekai and the sing-box contributors. Its source was imported from sing-box
v1.15.0-beta.8 and is changed only for what NextBox needs; the configuration format is sing-box's.

> **NextBox-core is not sing-box.** It is not affiliated with, endorsed by or supported by the
> sing-box project. Please report problems with NextBox-core in this repository, not there.

## What it adds to sing-box

| Feature | In the configuration | What it is | How far it is verified |
| --- | --- | --- | --- |
| VLESS encryption | `encryption` of the VLESS outbound | The VLESS encryption of Xray-core (`mlkem768x25519plus…`) | Interoperability tests against Xray-core's server pass |
| XHTTP transport | `transport.type: "xhttp"` | The client side of Xray-core's XHTTP (SplitHTTP): `packet-up`, `stream-up` and `stream-one`, over HTTP/1.1, HTTP/2 and HTTP/3 | Interoperability tests against Xray-core's server pass |
| mieru | Outbound `mieru` | A client for [mieru](https://github.com/enfein/mieru), over its TCP and UDP transports, with UDP through the node | Interoperability tests against mieru's own server (mita) pass |
| Juicity | Outbound `juicity` | A client for [Juicity](https://github.com/juicity/juicity), a proxy protocol on QUIC, with UDP through the node | Interoperability tests against Juicity's own server pass |
| TrustTunnel | Outbound `trusttunnel` | A client for [TrustTunnel](https://github.com/TrustTunnel/TrustTunnel), the protocol of AdGuard VPN, over HTTP/2 or HTTP/3 | **Not run against the real endpoint yet**: checked against the specification and the byte samples in the endpoint's source |
| WARP over MASQUE | Option `cloudflare` of the `masque-client` endpoint | Cloudflare WARP over MASQUE | Run over HTTP/2 with a registered device; **not run over HTTP/3 yet** |
| Lookups that may fail | Option `ignore_failure` of the route action `resolve` | When the lookup before routing fails, the connection goes on by its name and the outbound resolves it; a DNS server that does not answer is left alone for a while | End-to-end tests with the built core pass (NextBox's tests) |
| Backup DNS servers | `backup` in the DNS options | When a DNS server gives no answer, the same query is sent to the server named as its backup | End-to-end tests with the built core pass (NextBox's tests) |
| Ping for HTTPS proxies | `keep_alive_period` and `idle_timeout` of the HTTP outbound | An HTTP proxy over TLS carries every connection on one HTTP/2 connection; it is now pinged after 15 seconds of silence and replaced when no answer comes within 10. A negative `keep_alive_period` turns the ping off | Stall tests with the built core pass: back after 25 seconds, never with the ping off |
| Reset of proxied connections only | Clash API `DELETE /connections?scope=proxy` | Closes the connections that leave through a proxy and has the outbounds drop the connections they keep to their servers; direct connections stay. With `&outbound=<tag>` as well, only that outbound is reset: only the connections through it are closed, only it drops its old connections | Stall tests with the built core pass |
| URL test reads the status | nothing to configure | A test address that answers 5xx (502, 503 and the like) is a failed test; before, any answer counted, and an automatic group took such a node for usable | Unit test passes |
| AmneziaWG | `amnezia` of the WireGuard endpoint | Makes a WireGuard endpoint send and receive as [AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go) does: other numbers for the message types (H1–H4), random bytes in front of the messages (S1–S4), junk and signature packets before a handshake (Jc, I1–I5); header protection, random trailers, content padding and a relay's path of AmneziaWG 3 as well | Interop tests against amneziawg-go 3.1 pass |

Two changes that are not about protocols:

- The program reports itself as NextBox-core, with its own version (`nextbox/VERSION`) and the
  version of the sing-box source it is based on.
- What acts on GitHub by itself in sing-box's repository (workflows, issue templates, the funding
  file, the dependency bot's settings) is removed: it belongs to the sing-box project.

The scripts of the interoperability tests are in [`nextbox/interop`](nextbox/interop), one folder
for each protocol, with what is needed to run them again.

## Configuration

The configuration is sing-box's: https://sing-box.sagernet.org. Only what NextBox-core adds is
described here; open a section to read it.

<details>
<summary><b>VLESS encryption</b> (<code>encryption</code>)</summary>

Add `encryption` to a VLESS outbound. Its value is the VLESS encryption string of Xray-core
(`mlkem768x25519plus…`), the one that belongs to the server's `decryption`.

The code in `common/vlessenc` is taken from Xray-core and stays under the Mozilla Public License
2.0 (`common/vlessenc/LICENSE`).

</details>

<details>
<summary><b>XHTTP transport</b> (<code>xhttp</code>)</summary>

The client side only, for outbounds. The code in `transport/v2rayxhttp` is written for sing-box
after the protocol as Xray-core speaks it, with a separate server for the download (`download`,
Xray-core's `downloadSettings`) and Xray-core's options for how the requests are made up.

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

- Only `type` is needed; the values shown are the defaults. A number may also be a range,
  `"from-to"`.
- Once `xmux` is given, what it leaves out is no limit.
- `auto` is `stream-one` with REALITY and `packet-up` otherwise.
- The HTTP version follows from TLS: HTTP/1.1 without TLS or with `alpn` of only `http/1.1`,
  HTTP/3 with `alpn` of only `h3`, HTTP/2 otherwise.
- The second group of fields says how the requests are made up and has the meaning of
  Xray-core's fields of the same names (`uplinkHTTPMethod`, `sessionIDPlacement`, `seqPlacement`,
  `uplinkDataPlacement`, `xPaddingObfsMode` and so on); the server must be set up the same way.
  Placements are `path`, `query`, `header` or `cookie`.
- With `download` the request whose response is a connection's download goes to that server,
  with its own TLS, and everything else to the outbound's; host and path are the upload's when
  left out, and `stream-one` cannot be used.

</details>

<details>
<summary><b>Outbound mieru</b></summary>

The protocol is mieru's own code (`github.com/enfein/mieru/v3`, GPL-3.0), used through the API it
has for other programs; `protocol/mieru` joins it to sing-box.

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

- `transport` is `tcp` or `udp`, what the server's port speaks.
- `port_bindings` is for a server with more ports than one: when it is given, `server_port` and
  `transport` are not used, and each connection to the server goes to one of the ports.
- `multiplexing` is `off`, `low`, `middle` or `high`; `handshake_mode` is `standard` or `no_wait`.
- `traffic_pattern` is the encoded pattern of mieru's share links.
- The dial fields of other outbounds (`detour`, `domain_resolver`, `bind_interface` and so on)
  apply.
- mieru's keys follow the clock: the two ends must not be minutes apart.

</details>

<details>
<summary><b>Outbound juicity</b></summary>

`protocol/juicity` is written for sing-box after the protocol's specification, on sing-box's own
QUIC; it needs a build with `with_quic`.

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

- `tls` is needed; ALPN is always `h3`.
- `congestion_control` is `bbr`, `cubic` or `new_reno`.
- `pinned_certchain_sha256` is juicity's pin of the server's certificate chain, in base64 or hex
  as in its share links: with it the chain is compared to the pin and not checked in any other
  way.
- The QUIC fields of sing-box's TUIC and Hysteria 2 outbounds (`idle_timeout`,
  `keep_alive_period`, `initial_packet_size` and so on) and the dial fields apply.
- When the server's limit of streams on a connection is reached, further connections are opened.

</details>

<details>
<summary><b>Outbound trusttunnel</b></summary>

TCP as CONNECT requests over HTTP/2 or HTTP/3 with Basic credentials, and UDP of all destinations
over the one `_udp2` stream. `protocol/trusttunnel` is written for sing-box after the protocol's
specification and the endpoint's and client's source.

**It has not been run against the real endpoint yet**, which exists for Linux and macOS only: it
is checked against the endpoint's own byte samples and against a stand-in written after the same
sources (`nextbox/interop/trusttunnel`).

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

- `tls` is needed.
- `upstream_protocol` is `http2`, `http3` or `auto`; `http3` needs a build with `with_quic` and
  takes sing-box's QUIC fields, and a browser's TLS fingerprint (`utls`) applies to `http2` only.
- With `auto`, HTTP/3 is tried and HTTP/2 as well once that took a second or failed; what gets
  through first is used from then on.
- UDP packets carry addresses, so a UDP destination given by name is looked up by sing-box's DNS.
- Not there: ICMP (`_icmp`), and the client random prefix and key of TrustTunnel's rules.

</details>

<details>
<summary><b>WARP over MASQUE</b> (option <code>cloudflare</code> of <code>masque-client</code>)</summary>

sing-box's MASQUE client is CONNECT-IP as the RFC has it; WARP's differs in a few places, and
`cloudflare` fills them in (`protocol/masque/cloudflare.go`, after the open clients written
against WARP, usque and mihomo):

- the device shows a certificate made from the key that was enrolled for it;
- the request is for `cf-connect-ip` at `cloudflareaccess.com`;
- over HTTP/3 the tunnel is opened although the server does not announce Extended CONNECT.

The endpoint is taken for the key the registration named, or else for a certificate that is good
for the server name in the usual way: Cloudflare's servers show one or the other. A good part of
the connections to Cloudflare's addresses reach servers that do not serve MASQUE (they answer
`400 Bad Request`), so a failed attempt drops the connection and is repeated soon, and
connections asked for meanwhile wait for the tunnel.

**How far it is verified** (December 2026): run with a registered device over HTTP/2, Cloudflare
reports `warp=on`, a 20 MB download arrives whole, IPv6 and UDP work, the tunnel still carries
after minutes of idling, and a key that was never enrolled is turned away. **Over HTTP/3 it has
not been run**: the machine it is developed on lets no QUIC out. The package's tests use a
stand-in endpoint.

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

- `private_key` is the device's ECDSA P-256 key and `public_key` the endpoint's, as the
  registration gives them (Base64 of the DER, or PEM).
- `address` is needed: the addresses of the registration.
- What the configuration leaves out is set for WARP: `tls` (server name
  `consumer-masque.cloudflareclient.com`, the endpoint's key pinned), `protocol`, `path`, the
  `Host` header.
- `version` is `3` (default, without falling back) or `2`; with `2` the request is an ordinary
  CONNECT (`http2_connect_mode: plain`) with capsules without a context ID, and Cloudflare serves
  it at another address (`162.159.198.2`).
- The device certificate is made anew for each handshake and needs the Go TLS engine.

</details>

<details>
<summary><b>Lookups that may fail</b> (option <code>ignore_failure</code> of <code>resolve</code>)</summary>

sing-box's route action `resolve` closes the connection when the lookup fails. If the DNS server it asks is
reached through a proxy, and the proxy server does not get to that DNS server (to `1.1.1.1`, say), every site
that needs a lookup stops working, although the proxy server could have resolved those names itself.

```json
{
  "action": "resolve",
  "server": "dns-remote",
  "timeout": "5s",
  "ignore_failure": true
}
```

- With `ignore_failure`, a connection whose lookup failed goes on to the following rules by its name: rules that
  compare addresses do not match it, and the name is handed to the outbound, which resolves it (a proxy server does).
- A name that the DNS rules reject stays rejected; a connection whose client is gone is not continued.
- A DNS server that did not answer such a query is left alone: for 30 seconds at first, twice as long each time
  it still does not answer, up to 2 minutes. Such queries fail at once meanwhile, so only the first connections
  wait for the timeout. Any answer of that server (also one saying that the name does not exist) ends the pause.
  Other queries (DNS requests of the programs themselves) are not affected and are sent as ever.
- When a pause starts, the log has a warning `DNS server <tag> did not answer`.
- Set `timeout` as well: the default of 10 seconds is long for a connection that is waiting.

</details>

<details>
<summary><b>Backup DNS servers</b> (<code>backup</code> in the DNS options)</summary>

When a DNS server of sing-box gives no answer, the query fails: there is nobody else to ask. With a DNS server reached
through a proxy server that does not get to it, the programs' own DNS requests (a TUN without FakeIP) all go unanswered.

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

- Each entry of `backup` is "tag of a server: tag of its backup"; both must be in `servers`. A backup may have a backup of
  its own (up to 4 in a row).
- When a server gives no answer (a timeout, a failed connection), the same query goes to its backup. A server with a backup
  has 4 seconds at most, and not more than half of the time the query has left.
- An answer is not asked again elsewhere: one saying that the name does not exist, or that the server failed, is an answer.
- A server that did not answer is left alone (30 seconds at first, twice as long each time it still does not answer, up to
  2 minutes); queries go straight to the backup meanwhile. Any answer of the server ends that.
- The log: `DNS server <tag> did not answer (…): its backup <tag> is asked for 30s` when the backup takes over, and
  `DNS server <tag> did not answer, nor did its backup <tag>` when the backup gives no answer either (once in 30 seconds).
- Answers are cached under the server that was asked first.

</details>

<details>
<summary><b>AmneziaWG</b> (<code>amnezia</code> of the WireGuard endpoint)</summary>

AmneziaWG is WireGuard in disguise: keys, handshake and encryption stay as they are, only the look of every packet
changes, so that it is not easily told to be WireGuard. The server must be AmneziaWG, and S1–S4 and H1–H4 must be the
same on both sides.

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

- `jc`, `jmin`, `jmax`: before every handshake `jc` junk packets go out, each of `jmin` to `jmax` random bytes. They
  concern this side only; the server need not have the same.
- `s1`–`s4`: how many random bytes go in front of a handshake initiation, a handshake response, a cookie reply and a
  transport packet.
- `h1`–`h4`: the numbers that stand for these four kinds of message. Written as text: one number (`"1234"`) or a range (`"from-to"`, out of
  which every packet takes one). The four must not overlap; left out they are WireGuard's own 1, 2, 3, 4.
- `i1`–`i5`: signature packets sent before a handshake, ahead of the junk, each a row of tags: `<b 0x…>` given bytes,
  `<r n>` n random bytes, `<rc n>` n random letters, `<rd n>` n random digits, `<t>` the time (4 bytes), `<c>` the
  number of packets sent so far (8 bytes). They concern this side only.
- `header_protection_key` (HeaderProtectionKey of AmneziaWG 3): the key of header protection, 32 bytes, written in
  hexadecimal or in base64. The header of every packet is encrypted once more with it; it must be the same on both
  sides, and with it every one of `s1`–`s4` must be 12 at least.
- `random_trailers` (RandomTrailers): a random number of random bytes goes behind every handshake message, and what
  is behind the handshake messages that arrive is taken off; transport packets are filled with zeros inside their
  encrypted content, up to a random length. When the server has it, this side needs it too.
- `content_padding_addition` (ContentPaddingAddition): how many zeros go behind the encrypted content of every
  transport packet, written as text: one number (`"40"`) or a range (`"0-120"`). It concerns this side only, and for
  transport packets it comes before `random_trailers`.
- `relay_key`, `relay_path`: for a relay on the way. The path (hexadecimal, up to 64 bytes) goes at the end of every
  handshake initiation, encrypted with the key (32 bytes, hexadecimal or base64); the server accepts such a packet
  only with `random_trailers`. They hold for every peer of the endpoint.
- The zeros never make a packet longer than the longest one sent or received so far, nor longer than the MTU, so
  none of these options takes anything from the MTU. Keepalives (empty packets) get no zeros.
- Not together with `listen_port`. A peer's `reserved` goes only with junk and signature packets (a WARP node
  with junk, say); with `s1`–`s4`, `h1`–`h4` or these options of AmneziaWG 3 there can be no `reserved`.
- Without an `mtu` of its own, the default MTU makes room for `s4` (down to 1280).
- Signature packets are read as loosely as AmneziaWG reads them: what is between the tags and a tag's further
  values are passed over, `<d>` and `<ds>` make nothing, `<dz n>` is n bytes of zero.
- A flood of handshake messages is stopped in front of WireGuard: a handshake response or a cookie reply passes
  only if it answers a handshake this side has just started, handshakes the other side starts pass at their usual
  pace (six at once, then two a second), and those with a wrong checksum are dropped. So someone who knows this
  side's public key and keeps sending handshake messages cannot keep this side's handshakes from completing; while
  such a flood lasts a handshake started by the other side may not get its turn, and this side starts the next one
  itself. This side never sends cookie replies (as with DisableCookies of AmneziaWG).
- The timing options of AmneziaWG 3 (RekeyAfterTime and the like) are not supported.
- With every value at WireGuard's own, the endpoint is plain WireGuard.

</details>

## Building

The Go version named in `go.mod` is needed. NextBox for Windows is built with these tags:

```
go build -trimpath -tags "with_quic,with_dhcp,with_wireguard,with_utls,with_clash_api,with_naive_outbound,with_openvpn,with_purego,badlinkname,tfogo_checklinkname0,grpcnotrace" -ldflags "-X github.com/sagernet/sing-box/constant.Version=1.15.0-beta.8 -X github.com/sagernet/sing-box/constant.NextBoxVersion=$(cat nextbox/VERSION) -X runtime.godebugDefault=multipathtcp=0,tlssha1=1 -checklinkname=0 -s -w" ./cmd/sing-box
```

- `with_quic` is what Juicity, TrustTunnel over HTTP/3 and XHTTP over HTTP/3 need; `with_utls` is
  what REALITY and TLS fingerprints need.
- The two `-X` values are the sing-box version it is based on (`nextbox/UPSTREAM`) and
  NextBox-core's own version (`nextbox/VERSION`); the command reads the latter from the file with
  `$(cat nextbox/VERSION)`, which Git Bash and PowerShell both expand.
- The module path is still `github.com/sagernet/sing-box`, so that the imported source stays as
  it is.
- On Windows the TUN needs `wintun.dll` next to the program (since sing-box 1.15.0-beta.7 it is no longer
  inside the program, and its checksum is verified): `go run ./cmd/internal/stage_wintun amd64 <output directory>`
  puts it there with its licence.

The program built this way reports:

```
NextBox-core version 1.0.7 (sing-box 1.15.0-beta.8)
```

## Credits

- [sing-box](https://github.com/SagerNet/sing-box): everything NextBox-core is built on.
- [Xray-core](https://github.com/XTLS/Xray-core): the code of the VLESS encryption, and the XHTTP
  protocol.
- [mieru](https://github.com/enfein/mieru), [Juicity](https://github.com/juicity/juicity),
  [TrustTunnel](https://github.com/TrustTunnel/TrustTunnel): their protocols.
- [usque](https://github.com/Diniboy1123/usque), [mihomo](https://github.com/MetaCubeX/mihomo):
  what the WARP MASQUE client was written after.

## License

NextBox-core is distributed under the same terms as sing-box. The notice of sing-box's author
follows, unchanged:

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

The full text of the GNU General Public License is in [LICENSE](LICENSE). The changes made for
NextBox are under the same license.

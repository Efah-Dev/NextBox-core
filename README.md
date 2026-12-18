# NextBox-core

The proxy core of [NextBox](https://github.com/Efah-Dev/NextBox).

NextBox-core is a modified version of [sing-box](https://github.com/SagerNet/sing-box),
the universal proxy platform by nekohasekai and the sing-box contributors. Its source
was imported from sing-box v1.15.0-beta.1 and is changed only for what NextBox needs.

NextBox-core is not sing-box. It is not affiliated with, endorsed by or supported by
the sing-box project: please do not report problems with it there.

## Changes from sing-box

- What acts on GitHub by itself (workflows, issue templates, the funding file, the
  dependency bot's settings) is removed: it belongs to the sing-box project.

- The program reports itself as NextBox-core, with its own version (`nextbox/VERSION`)
  and the version of the sing-box source it is based on.
- VLESS outbound: `encryption`, the VLESS encryption of Xray-core
  (`mlkem768x25519plus…`). The code in `common/vlessenc` is taken from Xray-core
  and stays under the Mozilla Public License 2.0 (`common/vlessenc/LICENSE`).
- V2Ray transport `xhttp`, for outbounds: the client side of Xray-core's XHTTP
  (SplitHTTP), in the modes `packet-up`, `stream-up` and `stream-one`, over
  HTTP/1.1, HTTP/2 (TLS, uTLS, REALITY) and HTTP/3. The code in
  `transport/v2rayxhttp` is written for sing-box after the protocol as Xray-core
  speaks it, with a separate server for the download (`download`, Xray-core's
  `downloadSettings`) and Xray-core's options for how the requests are made
  up.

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

  Only `type` is needed; the values shown are the defaults. A number may also be
  a range, `"from-to"`. Once `xmux` is given, what it leaves out is no limit. `auto` is `stream-one` with REALITY and `packet-up`
  otherwise. The HTTP version follows from TLS: HTTP/1.1 without TLS or with
  `alpn` of only `http/1.1`, HTTP/3 with `alpn` of only `h3`, HTTP/2 otherwise.

  The second group of fields says how the requests are made up and has the
  meaning of Xray-core's fields of the same names (`uplinkHTTPMethod`,
  `sessionIDPlacement`, `seqPlacement`, `uplinkDataPlacement`,
  `xPaddingObfsMode` and so on); the server must be set up the same way.
  Placements are `path`, `query`, `header` or `cookie`. With `download` the
  request whose response is a connection's download goes to that server, with
  its own TLS, and everything else to the outbound's; host and path are the
  upload's when left out, and `stream-one` cannot be used.
- Outbound `mieru`: a client for [mieru](https://github.com/enfein/mieru), over its
  TCP and UDP transports, with UDP through the node. The protocol is mieru's own
  code (`github.com/enfein/mieru/v3`, GPL-3.0), used through the API it has for
  other programs; `protocol/mieru` joins it to sing-box.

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

  `transport` is `tcp` or `udp`, what the server's port speaks. `port_bindings` is
  for a server with more ports than one: when it is given, `server_port` and
  `transport` are not used, and each connection to the server goes to one of the
  ports. `multiplexing` is `off`, `low`, `middle` or `high`; `handshake_mode` is
  `standard` or `no_wait`; `traffic_pattern` is the encoded pattern of mieru's
  share links. The dial fields of other outbounds (`detour`, `domain_resolver`,
  `bind_interface` and so on) apply. mieru's keys follow the clock: the two
  ends must not be minutes apart.
- Outbound `juicity`: a client for [Juicity](https://github.com/juicity/juicity),
  a proxy protocol on QUIC, with UDP through the node. `protocol/juicity` is
  written for sing-box after the protocol's specification, on sing-box's own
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

  `tls` is needed; ALPN is always `h3`. `congestion_control` is `bbr`,
  `cubic` or `new_reno`. `pinned_certchain_sha256` is juicity's pin of the
  server's certificate chain, in base64 or hex as in its share links: with it
  the chain is compared to the pin and not checked in any other way. The QUIC
  fields of sing-box's TUIC and Hysteria 2 outbounds (`idle_timeout`,
  `keep_alive_period`, `initial_packet_size` and so on) and the dial fields
  apply. When the server's limit of streams on a connection is reached,
  further connections are opened.
- Outbound `trusttunnel`: a client for
  [TrustTunnel](https://github.com/TrustTunnel/TrustTunnel), the protocol of
  AdGuard VPN: TCP as CONNECT requests over HTTP/2 or HTTP/3 with Basic
  credentials, and UDP of all destinations over the one `_udp2` stream.
  `protocol/trusttunnel` is written for sing-box after the protocol's
  specification and the endpoint's and client's source. **It has not been run
  against the real endpoint yet**, which exists for Linux and macOS only: it
  is checked against the endpoint's own byte samples and against a stand-in
  written after the same sources (`nextbox/interop/trusttunnel`).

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

  `tls` is needed. `upstream_protocol` is `http2`, `http3` or `auto`; `http3`
  needs a build with `with_quic` and takes sing-box's QUIC fields, and a
  browser's TLS fingerprint (`utls`) applies to `http2` only. UDP packets
  carry addresses, so a UDP destination given by name is looked up by
  sing-box's DNS. With `auto`, HTTP/3 is tried and HTTP/2 as well once that
  took a second or failed; what gets through first is used from then on. Not
  there: ICMP (`_icmp`), and the client random prefix and key of TrustTunnel's
  rules.

- Endpoint `masque-client`, option `cloudflare`: Cloudflare WARP over MASQUE.
  sing-box's MASQUE client is CONNECT-IP as the RFC has it; WARP's differs in
  a few places, and `cloudflare` fills them in (`protocol/masque/cloudflare.go`,
  after the open clients written against WARP, usque and mihomo): the device
  shows a certificate made from the key that was enrolled for it, the
  request is for `cf-connect-ip` at `cloudflareaccess.com`, and over HTTP/3
  the tunnel is opened although the server does not announce Extended
  CONNECT. The endpoint is taken for the key the registration named, or else
  for a certificate that is good for the server name in the usual way:
  Cloudflare's servers show one or the other. A good part of the connections
  to Cloudflare's addresses reach servers that do not serve MASQUE (they
  answer `400 Bad Request`), so a failed attempt drops the connection and is
  repeated soon, and connections asked for meanwhile wait for the tunnel.

  Run with a registered device over HTTP/2 (December 2026): Cloudflare
  reports `warp=on`, a 20 MB download arrives whole, IPv6 and UDP work, the
  tunnel still carries after minutes of idling, and a key that was never
  enrolled is turned away. **Over HTTP/3 it has not been run**: the machine
  it is developed on lets no QUIC out. The package's tests use a stand-in
  endpoint.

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

  `private_key` is the device's ECDSA P-256 key and `public_key` the
  endpoint's, as the registration gives them (Base64 of the DER, or PEM).
  `address` is needed: the addresses of the registration. What the
  configuration leaves out is set for WARP: `tls` (server name
  `consumer-masque.cloudflareclient.com`, the endpoint's key pinned),
  `protocol`, `path`, the `Host` header. `version` is `3` (default, without
  falling back) or `2`; with `2` the request is an ordinary CONNECT
  (`http2_connect_mode: plain`) with capsules without a context ID, and
  Cloudflare serves it at another address (`162.159.198.2`). The device
  certificate is made anew for each handshake and needs the Go TLS engine.

Later changes are added to this list as they are made.

## Documentation

The configuration is sing-box's: https://sing-box.sagernet.org

## License

NextBox-core is distributed under the same terms as sing-box. The notice of
sing-box's author follows, unchanged:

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

The full text of the GNU General Public License is in [LICENSE](LICENSE). The
changes made for NextBox are under the same license.

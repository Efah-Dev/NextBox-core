# TrustTunnel: end to end against a stand-in endpoint

The real TrustTunnel endpoint is released for Linux and macOS only, so where
these tests were written (Windows, without WSL or Docker) it could not run.
What is here instead:

- `endpoint.go`: a stand-in endpoint, written after the protocol's
  specification (`PROTOCOL.md` of TrustTunnel v1.3.1) and the real endpoint's
  source (`lib/src/http_downstream.rs`, `http_udp_codec.rs`): Basic
  credentials or 407, `_check`, the UDP multiplexer `_udp2` with a socket for
  each pair of source and destination, and CONNECT tunnels, over HTTP/2 and
  HTTP/3.
- `run.sh`: the built core with the `trusttunnel` outbound against it.

**This shows that the outbound works in the core and agrees with one reading
of the specification. It does not show that it agrees with the real
endpoint**: both ends were written by the same hand. What ties the outbound
to the real thing is in the package's own tests
(`go test -tags with_quic ./protocol/trusttunnel/`): the UDP packet towards
the endpoint is compared byte for byte with the one the endpoint's own decoder
test builds, the packet from the endpoint follows its encoder, and the
request headers are the ones the real client's source writes.

To check against a real endpoint, on a machine that can run one: install it
as its README says, export a client configuration, put its host, port, user
name and password into an outbound, and run the same fetches and
`udpcheck` through it. The endpoint refuses destinations in private networks
unless `allow_private_network_connections` is set.

Put next to the scripts:

- `sing-box.exe`: built from this repository, with `with_quic`
- `ttendpoint.exe`: `go build -o ttendpoint.exe nextbox/interop/trusttunnel/endpoint.go`
  in the repository

Then:

    bash run.sh             # everything
    bash run.sh "http3"     # only the cases whose name contains this

For each of HTTP/2 and HTTP/3 a case downloads 300 KB three times and 6 MB
once, uploads 500 KB and 3.5 MB, fetches a page by a name only the endpoint
knows, runs eight downloads and an upload at once, fetches a page over HTTPS,
and sends UDP packets of 1 to 9000 bytes through the node to an echo server,
to its address, to a name (which the client looks up, since the packets carry
addresses) and from two connections at once. Then what must give nothing — a
wrong password, a wrong user, a certificate that is not trusted, another
server name, a stopped endpoint — and configurations the core must turn down.

The scripts need bash, curl, node, Go and openssl.

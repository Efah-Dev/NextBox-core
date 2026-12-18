# Juicity: interop with juicity's own server

Checks NextBox-core's `juicity` outbound against the server of
[Juicity](https://github.com/juicity/juicity), on the loopback. Nothing here
touches the system proxy.

Put next to the scripts:

- `sing-box.exe`: built from this repository, with `with_quic`
- `juicity-server.exe`: built from juicity's source
  (`go build -o juicity-server.exe ./cmd/server`)

Then:

    bash run.sh             # everything
    bash run.sh "pinned"    # only the cases whose name contains this

A case downloads 300 KB three times and 6 MB once, uploads 500 KB and 3.5 MB,
fetches a page by name (the server resolves it), runs eight downloads and an
upload at once, fetches a page over HTTPS, and sends UDP packets through the
node to an echo server, to its address and to its name (`udpcheck.go`,
through the SOCKS5 inbound). The cases: the server's certificate not checked,
checked against the certificate, and pinned as juicity pins a chain (in
base64 and in hex); each congestion control on the client, and another on
the server; an ALPN in the options, which must not get in the way; QUIC
options.

Then what must give nothing — a wrong password, a wrong UUID, a certificate
that is not trusted, another pin, another server name, a stopped server — and
configurations the core must turn down.

The scripts need bash, curl, node, Go and openssl (for the certificate, which
carries its name so that it can be checked).

About juicity's server in such a test: it carries at most 2048 bytes of a UDP
packet and cuts off the rest, so the UDP check leaves out its two longest
packets here; and it answers nothing to a client it does not know, it ends
the QUIC connection.

The package has tests of its own that need no juicity
(`go test -tags with_quic ./protocol/juicity/`): a server written after the
specification runs in the test, with a limit of streams to a connection,
dropped connections and a wrong password.

# mieru: interop with mieru's own server

Checks NextBox-core's `mieru` outbound against mita, the server of
[mieru](https://github.com/enfein/mieru), on the loopback. Nothing here
touches the system proxy.

Put next to the scripts:

- `sing-box.exe`: built from this repository
- `mita.exe`: built from mieru's source (`go build -o mita.exe ./cmd/mita`);
  it runs on Windows too, in the foreground, with its configuration and its
  control socket given by environment variables as `run.sh` does

Then:

    bash run.sh           # everything
    bash run.sh "udp"     # only the cases whose name contains this

A case downloads 300 KB three times and 6 MB once, uploads 500 KB and 3.5 MB,
fetches a page by a name that only the server knows, runs four downloads and
an upload at once, fetches a page over HTTPS, and sends sixteen UDP packets of
1 to 9000 bytes through the node to an echo server, to its address and to its
name (`udpcheck.go`, through the SOCKS5 inbound). The cases: the TCP and the
UDP transport, each multiplexing level on both, both handshake modes, port
ranges, TCP and UDP ports together, the server given by name over both
transports, and a traffic pattern (`pattern.go` prints one; from the
repository it is run by the script, elsewhere put its output in
`pattern.txt`).

Then what must give nothing — a wrong password, a wrong user, the wrong
transport for a port, a server name nobody knows, a stopped server — and
configurations the core must turn down.

The scripts need bash, curl, node, Go and openssl (for the local HTTPS
server's certificate).

Two things about mita in such a test: its users reach loopback and private
addresses only with `allowLoopbackIP` and `allowPrivateIP`, and a client with
a wrong password gets no answer at all, it just waits.

The package has tests of its own that need no mita
(`go test ./protocol/mieru/`): mieru's server runs in the test, and the UDP
packet format is checked against mieru's own reader and writer.

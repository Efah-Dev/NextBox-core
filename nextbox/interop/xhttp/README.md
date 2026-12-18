# XHTTP: interop with Xray-core

Checks NextBox-core's `xhttp` transport against Xray-core's XHTTP inbound, on
the loopback. Nothing here touches the system proxy.

Put next to the scripts:

- `sing-box.exe`: built from this repository (with `with_quic` and `with_utls`)
- `xray.exe`: built from Xray-core's source (`go build -o xray.exe ./main`)

Then:

    bash run.sh             # everything
    bash run.sh "tls-h3"    # only the cases whose name contains this

`run.sh` goes through no TLS, TLS (HTTP/2), TLS with only `http/1.1`, TLS with
only `h3` (HTTP/3) and REALITY, each in the modes auto, packet-up, stream-up
and stream-one. A case downloads 300 KB three times and 6 MB once, uploads
500 KB and 3.5 MB, runs four downloads and an upload at once, and fetches a
page over HTTPS, all compared by checksum. Then come the options (small upload
pieces, padding, host and query in the path, own headers, connection limits),
how the requests are made up (the session id and the packet number in the
query, in headers and in cookies; the upload by PUT and GET, in headers and in
cookies; the padding in its other places and of the other kind; session ids of
a given kind), the download by another way (`forward.mjs` passes a second
port on to the server and counts what came through it), XHTTP together with
VLESS encryption, and cases that must give nothing: a
wrong path, a wrong host, a mode the server does not take, padding the server
finds too short, and TLS towards a server without it.

    bash e2e.sh <path of the NextBox repository>

`e2e.sh` gives share links of such servers to NextBox's own importer and
configuration builder (`internal/config`, `TestXHTTPEndToEnd`) and fetches a
page through the core that runs the result. Its last case has a wrong path and
must fail.

The scripts need bash, curl, node and openssl (for the local HTTPS server's
certificate); `e2e.sh` also needs Go.

What made earlier versions of such tests pass without testing anything, and is
handled in the scripts:

- curl skips the proxy for 127.0.0.1 when `NO_PROXY` lists it: `--noproxy ''`
- Xray's `freedom` outbound refuses loopback targets unless a `finalRules`
  entry allows them
- NextBox sends private addresses straight out, so `e2e.sh` asks for the page
  by a name that only the Xray side resolves

The package also has tests of its own that need no Xray-core
(`go test ./transport/v2rayxhttp/`): a small server that speaks the server
side, all modes over HTTP/1.1 and HTTP/2, many connections at once, connections
that retire after a number of requests, and a check for leftover goroutines.

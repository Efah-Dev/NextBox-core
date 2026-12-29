# AmneziaWG: interop with AmneziaWG's own implementation

Checks NextBox-core's WireGuard endpoint with `amnezia` options against
[amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go) (v3.1, built from
source by the script), on the loopback. Nothing here touches the system
proxy, and the keys in the script are test keys made for it.

Put next to the scripts:

- `NextBoxCore.exe`: built from this repository, with `with_wireguard`
  (or point `CORE` at one)

Then:

    bash run.sh             # everything
    bash run.sh "ranges"    # only the cases whose name contains this

`server/` is the other side: amneziawg-go with a network stack in user space
and, inside the tunnel, an HTTP server and a UDP echo. It is a module of its
own, so the core does not take amneziawg-go in.

A case fetches a page three times, downloads 3 MB, uploads 500 KB, runs six
downloads and an upload at once, and sends UDP packets through the tunnel.
The cases: plain WireGuard; AmneziaWG 1 (junk, S1 S2, H1-H4); AmneziaWG 2 (S3
S4, ranges of numbers, signature packets); junk and signature packets on the
client only; numbers only; the same padding before every kind of message.

Then what must give nothing — another H1, another H4, another S1, a plain
client against an AmneziaWG server and the other way round — and
configurations the core must turn down.

Not covered here: a server under load (its cookie reply), which
`transport/amneziawg`'s own test covers, and the options of AmneziaWG 3 that
need the server's part (header protection, random trailers), which the core
does not have.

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

`relay.go` stands between the two in some cases, on the loopback: it passes
the packets on and notes their lengths (that is how the test sees what
content padding does), and with a key it is a relay as AmneziaWG means it,
which passes a client on only once it has read the way from the end of a
handshake initiation.

A case fetches a page three times, downloads 3 MB, uploads 500 KB, runs six
downloads and an upload at once, and sends UDP packets through the tunnel.
The cases: plain WireGuard; AmneziaWG 1 (junk, S1 S2, H1-H4); AmneziaWG 2 (S3
S4, ranges of numbers, signature packets); junk and signature packets on the
client only; numbers only; the same padding before every kind of message.

Then what must give nothing — another H1, another H4, another S1, a plain
client against an AmneziaWG server and the other way round — and
configurations the core must turn down.

Then AmneziaWG 3, the server set through its own interface
(`header_protection_key`, `random_trailers`, `content_padding_addition`):

- header protection, with single numbers and with ranges and signature
  packets; nothing with another key, and nothing with the key on one side only;
- random trailers, with the same padding before every kind of message, with
  paddings that differ, and with nothing else set; the client's packets are
  seen to have any length;
- content padding on both sides and on the client only, the client's packets
  seen to have any length (and, for comparison, a link without it, whose
  lengths are WireGuard's multiples of 16);
- everything at once;
- a relay that reads the path (`relay_key`, `relay_path`), also with header
  protection and junk in front; nothing through a relay with another key, or
  with another path, and nothing with a path when the server has no random
  trailers (a packet that is longer than its message is none to it).

Two things have no case that must give nothing. Content padding cannot be
wrong: each side pads its own packets, and the other cuts the zeros off by the
length the packet inside states. And a side without random trailers ignores
the other's handshake only when the trailer has a length, which it has by
chance (one time in a few hundred it has none): the case with a relay's path
is the one that never passes. `transport/amneziawg`'s own test covers the rest.

Not covered here: a server under load (its cookie reply) and a flood of
handshake messages at the client, both of which `transport/amneziawg`'s own
tests cover (the flood with the device the endpoint runs), and AmneziaWG 3's
timing options, which the core does not have.

package wireguard

import (
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/amneziawg"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

// newAmneziaCodec reads the endpoint's AmneziaWG options (NextBox-core). It
// returns nil when there are none, or when they change nothing.
func newAmneziaCodec(options option.WireGuardEndpointOptions, privateKey [32]byte, peers []peerConfig) (*amneziawg.Codec, error) {
	amnezia := options.Amnezia
	if amnezia == nil {
		return nil, nil
	}
	publicKeys := make([][32]byte, len(peers))
	var reserved bool
	for i, peer := range peers {
		publicKeys[i] = peer.options.PublicKey
		reserved = reserved || peer.reserved != [3]byte{}
	}
	mtu := options.MTU
	if mtu == 0 {
		// (the endpoint's default, see NewEndpoint)
		mtu = 1408 - amneziaOverhead(amnezia)
	}
	codec, err := amneziawg.NewCodec(amneziawg.Options{
		JunkPacketCount:   amnezia.JunkPacketCount,
		JunkPacketMinSize: amnezia.JunkPacketMinSize,
		JunkPacketMaxSize: amnezia.JunkPacketMaxSize,
		Padding: [4]int{
			amnezia.InitiationPadding, amnezia.ResponsePadding, amnezia.CookiePadding, amnezia.TransportPadding,
		},
		Header: [4]string{
			amnezia.InitiationHeader, amnezia.ResponseHeader, amnezia.CookieHeader, amnezia.TransportHeader,
		},
		SignaturePackets: [5]string{
			amnezia.SignaturePacket1, amnezia.SignaturePacket2, amnezia.SignaturePacket3, amnezia.SignaturePacket4, amnezia.SignaturePacket5,
		},
		HeaderProtectionKey: amnezia.HeaderProtectionKey,
		RandomTrailers:      amnezia.RandomTrailers,
		ContentPadding:      amnezia.ContentPaddingAddition,
		RelayKey:            amnezia.RelayKey,
		RelayPath:           amnezia.RelayPath,
		MTU:                 int(mtu),
		Reserved:            reserved,
	}, privateKey, publicKeys)
	if err != nil {
		return nil, E.Cause(err, "parse amnezia options")
	}
	if codec.Plain() {
		return nil, nil
	}
	// The packets go through sockets of the endpoint's dialer (see newLink):
	// a port of its own to listen on is not among them.
	if options.ListenPort != 0 {
		return nil, E.New("`listen_port` is conflict with `amnezia`")
	}
	for _, peer := range peers {
		// The reserved bytes are written over the message type, which
		// AmneziaWG's numbers (h1-h4) replace; with padding (s1-s4) they
		// would not even be where the peer looks for them. Junk and
		// signature packets alone leave the messages as they are (a WARP
		// node with junk): the two go together then.
		// The options of AmneziaWG 3 change the messages as well, or the
		// packets they travel in.
		if peer.reserved != [3]byte{} && !codec.PrefaceOnly() {
			if amnezia.HeaderProtectionKey != "" || amnezia.RandomTrailers || amnezia.ContentPaddingAddition != "" || amnezia.RelayKey != "" {
				return nil, E.New("`reserved` is conflict with `header_protection_key`, `random_trailers`, `content_padding_addition` and `relay_key` of `amnezia`")
			}
			return nil, E.New("`reserved` is conflict with `h1`-`h4` and `s1`-`s4` of `amnezia`")
		}
	}
	return codec, nil
}

// amneziaDeviceOptions prepares the WireGuard device for a link that fills
// its transport packets with zeros (AmneziaWG's content padding and random
// trailers). The zeros belong inside the encryption, so they are put behind
// every IP packet on its way into the device, which is asked for the room.
// The device is told no MTU: it rounds a packet up to a multiple of 16 only
// as far as the MTU allows (sing-wireguard, keypair.seal), and with none it
// leaves the length as it was made here, which is what AmneziaWG sends. (The
// tunnel's own MTU, the device's in sing-box, stays as it is.) The device's
// keepalives are made inside it and stay empty.
func amneziaDeviceOptions(codec *amneziawg.Codec, options *wireguard.Options[struct{}]) {
	if codec == nil || !codec.PadsContent() {
		return
	}
	options.MTU = 0
	options.RearHeadroom = codec.ContentRoom()
	options.PrepareOutbound = func(_ *wireguard.Peer[struct{}], packet *buf.Buffer, _ bool) wireguard.Verdict {
		codec.PadContent(packet, wireguard.Tailroom)
		return wireguard.Send
	}
}

// amneziaOverhead is how much the endpoint's default MTU gives up for the
// padding in front of transport packets: the packets are sent with "do not
// fragment", so a full one made longer by s4 would not get through a path of
// 1500 bytes. The default (1408) has 12 bytes to spare over IPv6; what s4
// takes beyond that comes off, down to an MTU of 1280. (An MTU that is set
// is the user's own.) Nothing else of AmneziaWG makes a transport packet
// longer than that: header protection changes bytes that are there, and the
// zeros of content padding and random trailers stop at a full packet.
func amneziaOverhead(amnezia *option.AmneziaWGOptions) uint32 {
	if amnezia == nil || amnezia.TransportPadding <= 12 {
		return 0
	}
	return uint32(min(amnezia.TransportPadding-12, 1408-1280))
}

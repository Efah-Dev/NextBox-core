package wireguard

import (
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/amneziawg"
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
	for i, peer := range peers {
		publicKeys[i] = peer.options.PublicKey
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
		if peer.reserved != [3]byte{} && !codec.PrefaceOnly() {
			return nil, E.New("`reserved` is conflict with `h1`-`h4` and `s1`-`s4` of `amnezia`")
		}
	}
	return codec, nil
}

// amneziaOverhead is how much the endpoint's default MTU gives up for the
// padding in front of transport packets: the packets are sent with "do not
// fragment", so a full one made longer by s4 would not get through a path of
// 1500 bytes. The default (1408) has 12 bytes to spare over IPv6; what s4
// takes beyond that comes off, down to an MTU of 1280. (An MTU that is set
// is the user's own.)
func amneziaOverhead(amnezia *option.AmneziaWGOptions) uint32 {
	if amnezia == nil || amnezia.TransportPadding <= 12 {
		return 0
	}
	return uint32(min(amnezia.TransportPadding-12, 1408-1280))
}

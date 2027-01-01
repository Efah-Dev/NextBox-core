// Package amneziawg makes a WireGuard link speak AmneziaWG (NextBox-core).
//
// AmneziaWG is WireGuard with its packets disguised: the message type at the
// start of every packet is replaced by other numbers (H1-H4), random bytes are
// put in front of the messages (S1-S4), and before every handshake a few
// packets that mean nothing are sent (Jc packets of Jmin-Jmax bytes, and the
// signature packets I1-I5).
//
// The WireGuard device itself is left as it is. Its packets pass through a
// Codec on their way to and from the UDP socket (see PacketConn), which
// rewrites them. The one thing a rewrite cannot leave alone is the handshake's
// first checksum (mac1): it covers the type field, so it is made again with the
// keys the endpoint has anyway. The cookie of a server under load covers it as
// well, which is why the Codec keeps the cookie itself instead of the device.
//
// AmneziaWG 3 added more: the header of every message encrypted with a key of
// its own (header protection), random bytes behind the handshake's messages
// (random trailers), a relay's path behind the initiation, and zeros inside
// the transport packets that make their lengths say nothing (content padding).
// The last is not the Codec's to do, since it has no session keys: the
// endpoint hands the device its packets already padded (see PadContent).
//
// A rewrite also hides from the device what its cookies would be made of, so
// the device must never come to ask for them: a guard in front of it lets
// through no more handshake messages than a device takes without (see guard).
package amneziawg

import (
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
)

// Options are the AmneziaWG settings of a link, as its configuration names them.
type Options struct {
	// JunkPacketCount packets of JunkPacketMinSize to JunkPacketMaxSize random
	// bytes are sent before every handshake initiation.
	JunkPacketCount   int
	JunkPacketMinSize int
	JunkPacketMaxSize int
	// Padding is how many random bytes go in front of a handshake initiation,
	// a handshake response, a cookie reply and a transport packet (S1-S4).
	Padding [4]int
	// Header are the numbers that stand for the four message types (H1-H4):
	// one number, or a range "from-to" out of which every packet takes one.
	// An empty one is WireGuard's own (1, 2, 3, 4).
	Header [4]string
	// SignaturePackets are sent before the junk packets, in their order
	// (I1-I5); see ParseSignature. Empty ones are left out.
	SignaturePackets [5]string
	// HeaderProtectionKey encrypts the header of every message (AmneziaWG 3):
	// 32 bytes, in hexadecimal or in base64. The padding in front of a
	// message is its nonce, so every one of S1-S4 must be 12 at least.
	HeaderProtectionKey string
	// RandomTrailers puts random bytes behind the handshake's messages and
	// takes them off the messages that arrive, and fills the transport
	// packets with zeros up to a random length (see PadContent).
	RandomTrailers bool
	// ContentPadding is how many zeros are put behind the content of a
	// transport packet: one number, or a range "from-to" out of which every
	// packet takes one. It comes before RandomTrailers for these packets.
	ContentPadding string
	// RelayKey (32 bytes, in hexadecimal or in base64) and RelayPath (up to
	// 64 bytes, in hexadecimal) are for a relay on the way: the path goes at
	// the end of every handshake initiation, encrypted with the key.
	RelayKey  string
	RelayPath string
	// MTU is the tunnel's: nothing is padded beyond a full packet. Not
	// given, it is taken to be 1280.
	MTU int
	// Reserved says that a peer's reserved bytes stand in the three bytes
	// after a message's first, on the wire: they are not part of what the
	// message's checksum was made of.
	Reserved bool
}

const (
	kindInitiation = iota
	kindResponse
	kindCookie
	kindTransport
	kindCount
)

const (
	initiationSize = 148
	responseSize   = 92
	cookieSize     = 64
	transportSize  = 32 // header and the tag of an empty packet
	// the part of a transport packet that is not encrypted: type, receiver, counter
	transportHeaderSize = 16
	macSize             = 16

	// what a packet in front of a handshake may weigh at most: more would not
	// pass a path of 1500 bytes in one piece
	maxPrefacePacket = 1280
	maxJunkPackets   = 128
	maxPadding       = 1024

	// the nonce of header protection and of a relay's path: the first bytes
	// of a packet
	nonceSize = 12
	// what a relay's path may weigh, as in AmneziaWG
	maxRelayPath = 64
	// zeros behind the content of a transport packet: no packet carries more
	maxContentPadding = 65535
	// The largest packet sent or received so far bounds the random lengths.
	// Before any was seen it is taken to be this, as in AmneziaWG.
	initialWindow = 500
	minimumMTU    = 1280
)

var messageSize = [kindCount]int{initiationSize, responseSize, cookieSize, transportSize}

// headerRange is one of H1-H4.
type headerRange struct {
	low, high uint32
}

func (r headerRange) contains(value uint32) bool {
	return r.low <= value && value <= r.high
}

func (r headerRange) overlaps(other headerRange) bool {
	return r.low <= other.high && other.low <= r.high
}

func parseHeader(value string, standard uint32) (headerRange, error) {
	value = strings.TrimSpace(value)
	if value == "" || value == "0" {
		return headerRange{standard, standard}, nil
	}
	low, high, isRange := strings.Cut(value, "-")
	first, err := strconv.ParseUint(strings.TrimSpace(low), 10, 32)
	if err != nil {
		return headerRange{}, E.New("not a number: ", value)
	}
	last := first
	if isRange {
		last, err = strconv.ParseUint(strings.TrimSpace(high), 10, 32)
		if err != nil {
			return headerRange{}, E.New("not a range: ", value)
		}
	}
	if last < first {
		return headerRange{}, E.New("range the wrong way round: ", value)
	}
	return headerRange{uint32(first), uint32(last)}, nil
}

// settings are Options checked and ready for use.
type settings struct {
	junkCount, junkMin, junkMax int
	padding                     [kindCount]int
	header                      [kindCount]headerRange
	signatures                  []*signature
	// protection is the key of header protection, nil for none
	protection []byte
	// trailers: random bytes behind handshake messages, in and out
	trailers bool
	// contentPadding is the range the zeros behind a transport packet's
	// content are taken from; padContent says that there is one
	contentPadding headerRange
	padContent     bool
	// relayKey and relayPath: what goes at the end of an initiation
	relayKey, relayPath []byte
	mtu                 int
	reserved            bool
	// plain: nothing is changed at all (every value is WireGuard's own)
	plain bool
	// prefaceOnly: the messages themselves stay WireGuard's (its numbers, no
	// padding); only packets are sent before a handshake. Such a link's
	// packets are passed on untouched, which also leaves the first bytes of
	// a message to whoever else writes there (a peer's reserved bytes).
	prefaceOnly bool
}

func newSettings(options Options) (*settings, error) {
	s := &settings{
		junkCount: options.JunkPacketCount,
		junkMin:   options.JunkPacketMinSize,
		junkMax:   options.JunkPacketMaxSize,
		padding:   options.Padding,
	}
	switch {
	case s.junkCount < 0 || s.junkCount > maxJunkPackets:
		return nil, E.New("jc out of range (0-", maxJunkPackets, "): ", s.junkCount)
	case s.junkCount == 0 || s.junkMax == 0:
		// no junk is sent: its sizes say nothing
		s.junkCount, s.junkMin, s.junkMax = 0, 0, 0
	case s.junkMin < 0 || s.junkMax < 0:
		return nil, E.New("jmin and jmax must not be negative")
	case s.junkMin > s.junkMax:
		return nil, E.New("jmin (", s.junkMin, ") must not be greater than jmax (", s.junkMax, ")")
	case s.junkMax > maxPrefacePacket:
		return nil, E.New("jmax out of range (0-", maxPrefacePacket, "): ", s.junkMax)
	}
	for i, padding := range s.padding {
		if padding < 0 || padding > maxPadding {
			return nil, E.New("s", i+1, " out of range (0-", maxPadding, "): ", padding)
		}
	}
	for i, value := range options.Header {
		header, err := parseHeader(value, uint32(i+1))
		if err != nil {
			return nil, E.Cause(err, "h", i+1)
		}
		s.header[i] = header
	}
	for i := range s.header {
		for j := i + 1; j < len(s.header); j++ {
			if s.header[i].overlaps(s.header[j]) {
				return nil, E.New("h", i+1, " and h", j+1, " must not overlap")
			}
		}
	}
	// (Two kinds of message can have one length on the wire, with paddings
	// that differ: the number is then looked for in the wrong place for one
	// of them, among random bytes, and may seem to fit. A handshake message
	// taken for another kind fails its checksum, and the next kind is tried:
	// see PacketConn.ReadPacket.)
	for i, spec := range options.SignaturePackets {
		packet, err := ParseSignature(spec)
		if err != nil {
			return nil, E.Cause(err, "i", i+1)
		}
		if packet != nil {
			s.signatures = append(s.signatures, packet)
		}
	}
	var err error
	s.protection, err = parseKey(options.HeaderProtectionKey)
	if err != nil {
		return nil, E.Cause(err, "header_protection_key")
	}
	if s.protection != nil {
		// (the nonce is read from the first bytes of a packet whatever its
		// kind: each padding must hold it)
		for i, padding := range s.padding {
			if padding < nonceSize {
				return nil, E.New("s", i+1, " must be at least ", nonceSize, " with header_protection_key, got ", padding)
			}
		}
	}
	s.trailers = options.RandomTrailers
	if value := strings.TrimSpace(options.ContentPadding); value != "" {
		s.contentPadding, err = parseHeader(value, 0)
		if err != nil {
			return nil, E.Cause(err, "content_padding_addition")
		}
		if s.contentPadding.high > maxContentPadding {
			return nil, E.New("content_padding_addition out of range (0-", maxContentPadding, "): ", value)
		}
		s.padContent = s.contentPadding.high > 0
	}
	s.relayKey, err = parseKey(options.RelayKey)
	if err != nil {
		return nil, E.Cause(err, "relay_key")
	}
	if path := strings.TrimSpace(options.RelayPath); path != "" {
		s.relayPath, err = hex.DecodeString(path)
		if err != nil {
			return nil, E.New("relay_path wants bytes written in hexadecimal")
		}
		if len(s.relayPath) > maxRelayPath {
			return nil, E.New("relay_path is longer than ", maxRelayPath, " bytes: ", len(s.relayPath))
		}
	}
	switch {
	case s.relayKey == nil && len(s.relayPath) > 0:
		return nil, E.New("relay_path needs relay_key")
	case s.relayKey != nil && len(s.relayPath) == 0:
		return nil, E.New("relay_key needs relay_path")
	}
	s.mtu = options.MTU
	if s.mtu <= 0 {
		s.mtu = minimumMTU
	}
	s.reserved = options.Reserved
	s.prefaceOnly = s.padding == [kindCount]int{} && s.protection == nil && !s.trailers && !s.padContent && s.relayKey == nil
	for i, header := range s.header {
		if header != (headerRange{uint32(i + 1), uint32(i + 1)}) {
			s.prefaceOnly = false
		}
	}
	s.plain = s.prefaceOnly && s.junkCount == 0 && len(s.signatures) == 0
	return s, nil
}

func (s *settings) maxPadding() int {
	return max(s.padding[0], s.padding[1], s.padding[2], s.padding[3])
}

// parseKey reads a key of 32 bytes as AmneziaWG's own tools write it, in
// hexadecimal (its interface for settings) or in base64 (its configuration
// files). A key that is left out, or all zeros as AmneziaWG writes "none",
// is no key (nil).
func parseKey(value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, nil
	}
	var key []byte
	var err error
	if len(value) == 64 {
		key, err = hex.DecodeString(value)
	} else {
		key, err = base64.StdEncoding.DecodeString(value)
		if err != nil {
			key, err = base64.RawStdEncoding.DecodeString(value)
		}
	}
	if err != nil || len(key) != 32 {
		return nil, E.New("wants a key of 32 bytes, in hexadecimal or in base64")
	}
	if [32]byte(key) == [32]byte{} {
		return nil, nil
	}
	return key, nil
}

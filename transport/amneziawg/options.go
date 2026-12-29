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
// What this does not do: the options AmneziaWG 3 added that need the server's
// part (header protection, random trailers, relays).
package amneziawg

import (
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
	macSize        = 16

	// what a packet in front of a handshake may weigh at most: more would not
	// pass a path of 1500 bytes in one piece
	maxPrefacePacket = 1280
	maxJunkPackets   = 128
	maxPadding       = 1024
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
	s.prefaceOnly = s.padding == [kindCount]int{}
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

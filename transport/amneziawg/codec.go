package amneziawg

import (
	"crypto/cipher"
	"crypto/hmac"
	crand "crypto/rand"
	"encoding/binary"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

// how long a cookie may be used, as in WireGuard
const cookieLifetime = 2 * time.Minute

// Codec turns the packets of a WireGuard device into AmneziaWG's and back.
// One Codec serves every socket of a link; it is safe for use by several
// goroutines.
type Codec struct {
	*settings
	// local authenticates the handshake messages sent to this device
	local [blake2s.Size]byte
	peers []*peer
	// sent counts the packets sent in front of handshakes (the <c> tag)
	sent atomic.Uint64
}

// peer is what the Codec keeps for one peer of the device.
type peer struct {
	mac1   [blake2s.Size]byte
	cookie cipher.AEAD

	access sync.Mutex
	// lastMAC1 is the first checksum of the handshake message sent last, as
	// it went over the wire: a cookie reply is sealed to it
	lastMAC1 [macSize]byte
	waiting  bool
	secret   [macSize]byte
	expires  time.Time
}

func labelled(label string, key [32]byte) [blake2s.Size]byte {
	return blake2s.Sum256(append([]byte(label), key[:]...))
}

func mac(key, data []byte) (result [macSize]byte) {
	hash := common.Must1(blake2s.New128(key))
	hash.Write(data)
	hash.Sum(result[:0])
	return
}

// NewCodec makes the Codec of a device with this private key and these peers.
func NewCodec(options Options, privateKey [32]byte, peerPublicKeys [][32]byte) (*Codec, error) {
	checked, err := newSettings(options)
	if err != nil {
		return nil, err
	}
	public, err := curve25519.X25519(privateKey[:], curve25519.Basepoint)
	if err != nil {
		return nil, E.Cause(err, "derive the public key")
	}
	codec := &Codec{settings: checked, local: labelled("mac1----", [32]byte(public))}
	for _, publicKey := range peerPublicKeys {
		secret := labelled("cookie--", publicKey)
		codec.peers = append(codec.peers, &peer{
			mac1:   labelled("mac1----", publicKey),
			cookie: common.Must1(chacha20poly1305.NewX(secret[:])),
		})
	}
	return codec, nil
}

// Plain reports whether the settings change nothing: such a link is plain
// WireGuard and needs no Codec.
func (c *Codec) Plain() bool {
	return c.plain
}

// PrefaceOnly reports whether the messages stay as WireGuard's and only
// packets are sent before a handshake (junk, signature packets).
func (c *Codec) PrefaceOnly() bool {
	return c.prefaceOnly
}

// deviceKind tells what a packet of the device is, -1 for none of the four.
func deviceKind(packet []byte) int {
	if len(packet) < 4 {
		return -1
	}
	kind := int(binary.LittleEndian.Uint32(packet)) - 1
	switch kind {
	case kindInitiation, kindResponse, kindCookie:
		if len(packet) == messageSize[kind] {
			return kind
		}
	case kindTransport:
		if len(packet) >= transportSize {
			return kind
		}
	}
	return -1
}

func (c *Codec) pickHeader(kind int) uint32 {
	header := c.header[kind]
	if header.low == header.high {
		return header.low
	}
	return header.low + uint32(rand.Uint64N(uint64(header.high-header.low)+1))
}

// seal gives a message of the device its AmneziaWG form (the padding in
// front of it is the caller's).
func (c *Codec) seal(kind int, message []byte) {
	header := c.pickHeader(kind)
	if kind == kindTransport {
		binary.LittleEndian.PutUint32(message, header)
		return
	}
	first, second := len(message)-2*macSize, len(message)-macSize
	// whom it is for: the peer whose key made its checksum
	var target *peer
	for _, candidate := range c.peers {
		sum := mac(candidate.mac1[:], message[:first])
		if hmac.Equal(sum[:], message[first:second]) {
			target = candidate
			break
		}
	}
	binary.LittleEndian.PutUint32(message, header)
	if target == nil {
		// (not made by this device's keys: nothing here could mend it)
		return
	}
	sum := mac(target.mac1[:], message[:first])
	copy(message[first:second], sum[:])
	target.access.Lock()
	target.lastMAC1, target.waiting = sum, true
	if time.Now().Before(target.expires) {
		second2 := mac(target.secret[:], message[:second])
		copy(message[second:], second2[:])
	} else {
		clear(message[second:])
	}
	target.access.Unlock()
}

// preface makes the packets that go out before a handshake initiation, the
// signature packets and then the junk; send is given each one's length and
// what fills it.
func (c *Codec) preface(send func(size int, fill func(packet []byte))) {
	for _, packet := range c.signatures {
		c.sent.Add(1)
		send(packet.size, func(destination []byte) { packet.write(destination, &c.sent) })
	}
	for range c.junkCount {
		size := c.junkMin
		if c.junkMax > c.junkMin {
			size += rand.IntN(c.junkMax - c.junkMin + 1)
		}
		if size == 0 {
			continue
		}
		c.sent.Add(1)
		send(size, func(destination []byte) { crand.Read(destination) })
	}
}

// classify tells what a packet from the network is and how much padding is in
// front of it, trying the kinds in AmneziaWG's order from the kind first on;
// -1 for a packet that is none of them (junk).
func (c *Codec) classify(packet []byte, first int) (kind, padding int) {
	size := len(packet)
	for kind = first; kind <= kindCookie; kind++ {
		padding = c.padding[kind]
		if size == padding+messageSize[kind] && c.header[kind].contains(binary.LittleEndian.Uint32(packet[padding:])) {
			return kind, padding
		}
	}
	padding = c.padding[kindTransport]
	if first <= kindTransport && size >= padding+transportSize && c.header[kindTransport].contains(binary.LittleEndian.Uint32(packet[padding:])) {
		return kindTransport, padding
	}
	return -1, 0
}

// open gives a message from the network (its padding already taken off) the
// form the device knows. It reports false for one the device must not get: a
// cookie reply, which is kept here, and a handshake message whose checksum
// is not for this device.
func (c *Codec) open(kind int, message []byte) bool {
	switch kind {
	case kindTransport:
		binary.LittleEndian.PutUint32(message, uint32(kindTransport+1))
		return true
	case kindCookie:
		c.takeCookie(message)
		return false
	}
	first, second := len(message)-2*macSize, len(message)-macSize
	sum := mac(c.local[:], message[:first])
	if !hmac.Equal(sum[:], message[first:second]) {
		return false
	}
	binary.LittleEndian.PutUint32(message, uint32(kind+1))
	sum = mac(c.local[:], message[:first])
	copy(message[first:second], sum[:])
	// (a second checksum would be made with a cookie of this device, and
	// this device sends none, see PacketConn.WritePacket)
	clear(message[second:])
	return true
}

// takeCookie keeps the cookie of a reply for the peer that sent it.
func (c *Codec) takeCookie(message []byte) {
	for _, candidate := range c.peers {
		candidate.access.Lock()
		if candidate.waiting {
			secret, err := candidate.cookie.Open(nil, message[8:32], message[32:], candidate.lastMAC1[:])
			if err == nil {
				candidate.secret = [macSize]byte(secret)
				candidate.expires = time.Now().Add(cookieLifetime)
				candidate.waiting = false
				candidate.access.Unlock()
				return
			}
		}
		candidate.access.Unlock()
	}
}

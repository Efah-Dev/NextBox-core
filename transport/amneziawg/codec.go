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
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20"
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
	// guard decides which handshake messages the device gets (nil: all)
	guard *guard
	// window is the length of the longest transport packet seen so far, in
	// either direction: the random lengths stay below it, so that nothing
	// is made longer than what this path has carried already
	window atomic.Int32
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
	codec := &Codec{settings: checked, local: labelled("mac1----", [32]byte(public)), guard: newGuard(len(peerPublicKeys))}
	codec.window.Store(initialWindow)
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
	index := binary.LittleEndian.Uint32(message[4:])
	binary.LittleEndian.PutUint32(message, header)
	if target == nil {
		// (not made by this device's keys: nothing here could mend it)
		if kind == kindInitiation {
			c.guard.initiated(index, [macSize]byte(message[first:second]), time.Now())
		}
		return
	}
	sum := mac(target.mac1[:], message[:first])
	copy(message[first:second], sum[:])
	if kind == kindInitiation {
		c.guard.initiated(index, sum, time.Now())
	}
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

// mask encrypts, or decrypts, the header of a message with the key of header
// protection (nothing without one): the whole of a handshake message, the
// first 16 bytes of a transport packet. The nonce is the first bytes of the
// packet the message travels in, which are its padding.
func (c *Codec) mask(nonce, header []byte) {
	if c.protection == nil {
		return
	}
	common.Must1(chacha20.NewUnauthenticatedCipher(c.protection, nonce[:nonceSize])).XORKeyStream(header, header)
}

// typeMask is what the number of a message in this packet is to be combined
// with to read it: the first four bytes header protection hides it with,
// nothing without one.
func (c *Codec) typeMask(packet []byte) uint32 {
	var hidden [4]byte
	c.mask(packet, hidden[:])
	return binary.LittleEndian.Uint32(hidden[:])
}

// trailer tells how many bytes go behind a message of this kind that is size
// bytes long with its padding: the path for a relay behind an initiation,
// and with random trailers a random number more, which leaves the packet
// shorter than the longest transport packet seen. (A transport packet has
// nothing behind it: its random length is made of zeros inside, see
// PadContent.)
func (c *Codec) trailer(kind, size int) int {
	if kind == kindTransport {
		return 0
	}
	var tail int
	if kind == kindInitiation {
		tail = len(c.relayPath)
	}
	if !c.trailers {
		return tail
	}
	if room := int(c.window.Load()) - size - tail; room > 0 {
		tail += rand.IntN(room)
	}
	return tail
}

// route writes the path for a relay over the last bytes of an initiation's
// packet, encrypted with the relay's key; the packet's first bytes are the
// nonce, as for header protection.
func (c *Codec) route(packet []byte) {
	if len(c.relayPath) == 0 {
		return
	}
	cipher := common.Must1(chacha20.NewUnauthenticatedCipher(c.relayKey, packet[:nonceSize]))
	cipher.XORKeyStream(packet[len(packet)-len(c.relayPath):], c.relayPath)
}

// observe takes note of a transport packet of size bytes, its padding in
// front included. None counts for more than a full packet of this tunnel:
// the other side's may be longer than what this side may send.
func (c *Codec) observe(size int) {
	if !c.trailers && !c.padContent {
		return
	}
	size = min(size, c.padding[kindTransport]+transportSize+c.mtu)
	for {
		window := c.window.Load()
		if int32(size) <= window || c.window.CompareAndSwap(window, int32(size)) {
			return
		}
	}
}

// PadsContent reports whether the transport packets of this link are to be
// filled up with zeros (content padding, random trailers). That happens
// inside the encryption, where the Codec does not reach: the endpoint has to
// call PadContent for every packet on its way into the device, with
// ContentRoom bytes free behind it, and has to keep the device from rounding
// the length up to a multiple of 16 afterwards.
func (c *Codec) PadsContent() bool {
	return c.trailers || c.padContent
}

// ContentRoom is the most that PadContent appends to a packet.
func (c *Codec) ContentRoom() int {
	if c.padContent {
		return min(int(c.contentPadding.high), c.mtu)
	}
	if c.trailers {
		return c.mtu
	}
	return 0
}

// PadContent appends zeros to an IP packet that is about to be encrypted, as
// AmneziaWG does: a number out of the range of content padding, or with
// random trailers alone a random number, and in both cases no more than
// leaves the packet as long as the longest one seen (and the tunnel's MTU).
// The other side cuts them off by the length the IP packet itself states.
// reserve bytes of the buffer are left free behind them.
func (c *Codec) PadContent(packet *buf.Buffer, reserve int) {
	if !c.PadsContent() {
		return
	}
	size := packet.Len()
	wire := c.padding[kindTransport] + transportSize + size
	c.observe(wire)
	room := int(c.window.Load()) - wire
	var addition int
	if c.padContent {
		addition = int(c.contentPadding.low)
		if spread := int(c.contentPadding.high - c.contentPadding.low); spread > 0 {
			addition += rand.IntN(spread + 1)
		}
		addition = min(addition, room)
	} else if room > 0 {
		addition = rand.IntN(room)
	}
	addition = min(addition, c.mtu-size, packet.FreeLen()-reserve)
	if addition > 0 {
		clear(packet.Extend(addition))
	}
}

// classify tells what a packet from the network is and how much padding is in
// front of it, trying the kinds in AmneziaWG's order from the kind first on;
// -1 for a packet that is none of them (junk). typeMask is the packet's (see
// there). With random trailers a handshake message may have any number of
// bytes behind it.
func (c *Codec) classify(packet []byte, typeMask uint32, first int) (kind, padding int) {
	size := len(packet)
	for kind = first; kind <= kindCookie; kind++ {
		padding = c.padding[kind]
		whole := padding + messageSize[kind]
		if (size == whole || c.trailers && size > whole) && c.header[kind].contains(binary.LittleEndian.Uint32(packet[padding:])^typeMask) {
			return kind, padding
		}
	}
	padding = c.padding[kindTransport]
	if first <= kindTransport && size >= padding+transportSize && c.header[kindTransport].contains(binary.LittleEndian.Uint32(packet[padding:])^typeMask) {
		return kindTransport, padding
	}
	return -1, 0
}

// what open makes of a message
const (
	// the device gets it
	forDevice = iota
	// it is of this kind, and the device must not get it: a cookie reply,
	// which is kept here, and a handshake message the guard holds back
	notForDevice
	// it is not of this kind after all (a handshake message whose checksum
	// is not for this device, a cookie reply that does not open): it is left
	// as it came, and may be of another kind
	notThisKind
)

// open gives a message from the network (its padding and trailer already
// taken off) the form the device knows. nonce is the start of the packet it
// came in.
func (c *Codec) open(kind int, nonce, message []byte) int {
	if kind == kindTransport {
		c.mask(nonce, message[:transportHeaderSize])
		binary.LittleEndian.PutUint32(message, uint32(kindTransport+1))
		return forDevice
	}
	c.mask(nonce, message)
	if kind == kindCookie {
		if c.takeCookie(message) {
			return notForDevice
		}
		c.mask(nonce, message)
		return notThisKind
	}
	first, second := len(message)-2*macSize, len(message)-macSize
	sum := mac(c.local[:], message[:first])
	if !hmac.Equal(sum[:], message[first:second]) {
		c.mask(nonce, message)
		return notThisKind
	}
	switch kind {
	case kindInitiation:
		if !c.guard.initiation(time.Now()) {
			return notForDevice
		}
	case kindResponse:
		if !c.guard.response(binary.LittleEndian.Uint32(message[8:]), time.Now()) {
			return notForDevice
		}
	}
	binary.LittleEndian.PutUint32(message, uint32(kind+1))
	sum = mac(c.local[:], message[:first])
	copy(message[first:second], sum[:])
	// (a second checksum would be made with a cookie of this device, and
	// this device sends none, see PacketConn.WritePacket)
	clear(message[second:])
	return forDevice
}

// initiated takes note of an initiation the device sends on a link whose
// messages stay WireGuard's own: its answer is let through (see admit).
func (c *Codec) initiated(message []byte) {
	first, second := len(message)-2*macSize, len(message)-macSize
	c.guard.initiated(binary.LittleEndian.Uint32(message[4:]), [macSize]byte(message[first:second]), time.Now())
}

// admit reports whether the device may get a packet of a link whose messages
// stay WireGuard's own (prefaceOnly). The packet is not changed, and whatever
// is not a handshake message passes; those are told by their first byte
// alone, since the three after it may be a peer's reserved bytes. What the
// guard holds back of them is what it holds back on every link: initiations
// with a wrong checksum or beyond their pace, and responses and cookie
// replies that answer no initiation of this side. (The device's own cookies
// still work on such a link, its messages being what the other side sees:
// the guard is what keeps it from needing them.)
func (c *Codec) admit(packet []byte) bool {
	if c.guard == nil || len(packet) < 4 {
		return true
	}
	switch int(packet[0]) - 1 {
	case kindInitiation:
		return c.checked(packet) && c.guard.initiation(time.Now())
	case kindResponse:
		return c.checked(packet) && c.guard.response(binary.LittleEndian.Uint32(packet[8:]), time.Now())
	case kindCookie:
		if len(packet) != cookieSize {
			return false
		}
		return c.guard.cookie(binary.LittleEndian.Uint32(packet[4:]), time.Now(), func(mac1 []byte) bool {
			for _, candidate := range c.peers {
				if _, err := candidate.cookie.Open(nil, packet[8:32], packet[32:], mac1); err == nil {
					return true
				}
			}
			return false
		})
	}
	return true
}

// checked reports whether a handshake message as the device would see it
// carries the first checksum for this device. (The device sees zeros where a
// peer's reserved bytes stand on the wire.)
func (c *Codec) checked(message []byte) bool {
	if len(message) < 12+2*macSize {
		return false
	}
	first, second := len(message)-2*macSize, len(message)-macSize
	hash := common.Must1(blake2s.New128(c.local[:]))
	if c.reserved {
		hash.Write([]byte{message[0], 0, 0, 0})
		hash.Write(message[4:first])
	} else {
		hash.Write(message[:first])
	}
	var sum [macSize]byte
	hash.Sum(sum[:0])
	return hmac.Equal(sum[:], message[first:second])
}

// takeCookie keeps the cookie of a reply for the peer that sent it, and
// reports whether it was one.
func (c *Codec) takeCookie(message []byte) bool {
	for _, candidate := range c.peers {
		candidate.access.Lock()
		if candidate.waiting {
			secret, err := candidate.cookie.Open(nil, message[8:32], message[32:], candidate.lastMAC1[:])
			if err == nil {
				candidate.secret = [macSize]byte(secret)
				candidate.expires = time.Now().Add(cookieLifetime)
				candidate.waiting = false
				candidate.access.Unlock()
				return true
			}
		}
		candidate.access.Unlock()
	}
	return false
}

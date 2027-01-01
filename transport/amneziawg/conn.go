package amneziawg

import (
	"context"
	crand "crypto/rand"
	"net"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Dialer opens the UDP sockets of a WireGuard link through a Codec.
type Dialer struct {
	N.Dialer
	codec *Codec
}

// NewDialer wraps the dialer a link sends its packets with.
func NewDialer(dialer N.Dialer, codec *Codec) *Dialer {
	return &Dialer{Dialer: dialer, codec: codec}
}

func (d *Dialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, err := d.Dialer.ListenPacket(ctx, destination)
	if err != nil {
		return nil, err
	}
	return NewPacketConn(conn, d.codec), nil
}

// PacketConn is a UDP socket that carries a WireGuard device's packets as
// AmneziaWG: what is written is disguised, what is read is restored, and what
// is not a message at all (the other side's junk) is not passed on.
type PacketConn struct {
	conn  N.NetPacketConn
	codec *Codec
	// what the connection underneath wants around a packet
	front, rear, overhead int
}

var _ N.NetPacketConn = (*PacketConn)(nil)

func NewPacketConn(conn net.PacketConn, codec *Codec) *PacketConn {
	extended := bufio.NewPacketConn(conn)
	return &PacketConn{
		conn:     extended,
		codec:    codec,
		front:    N.CalculateFrontHeadroom(extended),
		rear:     N.CalculateRearHeadroom(extended),
		overhead: N.CalculateReaderOverhead(extended),
	}
}

func (c *PacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	codec := c.codec
	origin := buffer.Start()
	for {
		source, err := c.conn.ReadPacket(buffer)
		if err != nil {
			return M.Socksaddr{}, err
		}
		if codec.prefaceOnly {
			if codec.admit(buffer.Bytes()) {
				return source, nil
			}
			buffer.Resize(origin, 0)
			continue
		}
		// What a packet is, is told by its length and its number. Where two
		// kinds share a length the number of the first may seem to be there
		// by chance: a kind that does not hold (its checksum fails) makes
		// way for the next one.
		start, size := buffer.Start(), buffer.Len()
		packet := buffer.Bytes()
		if codec.protection != nil && size < nonceSize {
			buffer.Resize(origin, 0)
			continue
		}
		typeMask := codec.typeMask(packet)
		for first := kindInitiation; ; {
			kind, padding := codec.classify(packet, typeMask, first)
			if kind < 0 {
				break
			}
			buffer.Advance(padding)
			if kind != kindTransport {
				buffer.Truncate(messageSize[kind])
			}
			verdict := codec.open(kind, packet, buffer.Bytes())
			if verdict == forDevice {
				if kind == kindTransport {
					codec.observe(size - macSize)
				}
				return source, nil
			}
			if verdict == notForDevice {
				break
			}
			buffer.Resize(start, size)
			first = kind + 1
		}
		// junk, or a message that is not for the device: the next one
		buffer.Resize(origin, 0)
	}
}

func (c *PacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	codec := c.codec
	if codec.prefaceOnly {
		// An initiation is told by its length and its first byte alone: the
		// three bytes after it may be a peer's reserved bytes by now.
		if buffer.Len() >= initiationSize && buffer.Byte(0) == kindInitiation+1 {
			codec.initiated(buffer.Bytes())
			if buffer.Len() == initiationSize {
				c.writePreface(destination)
			}
		}
		return c.conn.WritePacket(buffer, destination)
	}
	kind := deviceKind(buffer.Bytes())
	switch kind {
	case -1:
		return c.conn.WritePacket(buffer, destination)
	case kindCookie:
		// A cookie reply of this device is sealed to the checksum the device
		// saw, not to the one on the wire: the other side could not open it.
		// The guard keeps the device from ever being under load (see there),
		// so there is none to send; one that comes all the same is not sent.
		buffer.Release()
		return nil
	case kindInitiation:
		c.writePreface(destination)
	case kindTransport:
		codec.observe(codec.padding[kind] + buffer.Len())
	}
	padding := codec.padding[kind]
	trailer := codec.trailer(kind, padding+buffer.Len())
	if padding > 0 || trailer > 0 {
		if buffer.Start() < c.front+padding || buffer.FreeLen() < trailer+c.rear {
			roomy := c.newBuffer(padding + buffer.Len() + trailer)
			roomy.Resize(c.front+padding, 0)
			roomy.Write(buffer.Bytes())
			buffer.Release()
			buffer = roomy
		}
	}
	message := buffer.Bytes()
	codec.seal(kind, message)
	if padding > 0 {
		front := buffer.ExtendHeader(padding)
		crand.Read(front)
		if kind == kindTransport {
			message = message[:transportHeaderSize]
		}
		// (with header protection every padding is long enough to be the
		// nonce: the settings are refused otherwise)
		codec.mask(front, message)
	}
	if trailer > 0 {
		crand.Read(buffer.Extend(trailer))
		if kind == kindInitiation {
			codec.route(buffer.Bytes())
		}
	}
	return c.conn.WritePacket(buffer, destination)
}

// writePreface sends the packets that go before a handshake, as well as it
// goes: one of them that does not get out (too long for this path, say) must
// not keep the handshake itself from being sent.
func (c *PacketConn) writePreface(destination M.Socksaddr) {
	c.codec.preface(func(size int, fill func(packet []byte)) {
		packet := c.newBuffer(size)
		fill(packet.Extend(size))
		_ = c.conn.WritePacket(packet, destination)
	})
}

// newBuffer makes a buffer for size bytes with the room the connection
// underneath wants around them.
func (c *PacketConn) newBuffer(size int) *buf.Buffer {
	buffer := buf.NewSize(c.front + size + c.rear)
	buffer.Resize(c.front, 0)
	return buffer
}

func (c *PacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	buffer := buf.NewSize(len(p) + c.codec.maxPadding() + c.overhead)
	defer buffer.Release()
	source, err := c.ReadPacket(buffer)
	if err != nil {
		return 0, nil, err
	}
	return copy(p, buffer.Bytes()), source.UDPAddr(), nil
}

func (c *PacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	buffer := c.newBuffer(c.codec.padding[kindTransport] + len(p))
	buffer.Resize(c.front+c.codec.padding[kindTransport], 0)
	buffer.Write(p)
	err = c.WritePacket(buffer, M.SocksaddrFromNet(addr))
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

// FrontHeadroom is the room a transport packet needs in front of it. (The
// handshake's messages are few; the room for them is made when they come.)
func (c *PacketConn) FrontHeadroom() int {
	return c.front + c.codec.padding[kindTransport]
}

// RearHeadroom is the room a transport packet needs behind it: none of its
// own. (AmneziaWG's zeros are inside the packet, put there before the device
// encrypts it, see Codec.PadContent; what goes behind a handshake message
// gets its room when it comes.)
func (c *PacketConn) RearHeadroom() int {
	return c.rear
}

// ReaderOverhead is how much longer than a WireGuard packet a packet read
// here can be. (A handshake message with a random trailer is no longer than
// the other side's longest transport packet, which is read anyway. A link
// that pads content has a device that is told no MTU, see PadsContent, and
// whoever reads for it then reckons with packets of 1500 bytes: what the
// real MTU has beyond that is asked for here.)
func (c *PacketConn) ReaderOverhead() int {
	overhead := c.overhead + c.codec.maxPadding()
	if c.codec.PadsContent() {
		overhead += max(0, c.codec.mtu-1500)
	}
	return overhead
}

func (c *PacketConn) Close() error                       { return c.conn.Close() }
func (c *PacketConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *PacketConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *PacketConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *PacketConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

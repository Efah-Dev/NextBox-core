package mieru

import (
	"encoding/binary"
	"io"
	"net"
	"sync"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// packetConn carries UDP packets in a mieru connection, as mieru does: each
// packet is a SOCKS5 UDP datagram (two zero bytes, the fragment number zero,
// the address of the other end, the payload) between a zero byte with the
// length in two bytes before it and a 0xff byte after it.
type packetConn struct {
	net.Conn
	readAccess  sync.Mutex
	writeAccess sync.Mutex
}

const (
	packetStart = 0x00
	packetEnd   = 0xff
	// before the address: the start byte, the length, the datagram's three
	// header bytes
	packetFront = 6
)

var _ N.NetPacketConn = (*packetConn)(nil)

func newPacketConn(conn net.Conn) *packetConn {
	return &packetConn{Conn: conn}
}

func (c *packetConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	c.readAccess.Lock()
	defer c.readAccess.Unlock()
	var head [3]byte
	_, err := io.ReadFull(c.Conn, head[:])
	if err != nil {
		return M.Socksaddr{}, err
	}
	if head[0] != packetStart {
		return M.Socksaddr{}, E.New("mieru: a packet does not start as expected")
	}
	length := int(binary.BigEndian.Uint16(head[1:]))
	if length > buffer.FreeLen() {
		// Take it off the connection all the same, or everything after it
		// would be read from the middle of a packet.
		_, err = io.CopyN(io.Discard, c.Conn, int64(length)+1)
		if err != nil {
			return M.Socksaddr{}, err
		}
		return M.Socksaddr{}, io.ErrShortBuffer
	}
	_, err = buffer.ReadFullFrom(c.Conn, length)
	if err != nil {
		return M.Socksaddr{}, err
	}
	var tail [1]byte
	_, err = io.ReadFull(c.Conn, tail[:])
	if err != nil {
		return M.Socksaddr{}, err
	}
	if tail[0] != packetEnd {
		return M.Socksaddr{}, E.New("mieru: a packet does not end as expected")
	}
	if buffer.Len() < 3 || buffer.Byte(0) != 0 || buffer.Byte(1) != 0 {
		return M.Socksaddr{}, E.New("mieru: a packet has no datagram header")
	}
	if buffer.Byte(2) != 0 {
		return M.Socksaddr{}, E.New("mieru: fragmented packets are not supported")
	}
	buffer.Advance(3)
	source, err := M.SocksaddrSerializer.ReadAddrPort(buffer)
	if err != nil {
		return M.Socksaddr{}, E.Cause(err, "mieru: read the address of a packet")
	}
	return source.Unwrap(), nil
}

func (c *packetConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	destination = destination.Unwrap()
	addressLen := M.SocksaddrSerializer.AddrPortLen(destination)
	datagramLen := 3 + addressLen + buffer.Len()
	if datagramLen > 65535 {
		return E.New("mieru: a packet of ", buffer.Len(), " bytes is too long")
	}
	packet := buffer
	if buffer.Start() < packetFront+addressLen || buffer.FreeLen() < 1 {
		// not the room that FrontHeadroom and RearHeadroom ask for
		packet = buf.NewSize(packetFront + addressLen + buffer.Len() + 1)
		defer packet.Release()
		packet.Resize(packetFront+addressLen, 0)
		packet.Write(buffer.Bytes())
	}
	header := buf.With(packet.ExtendHeader(packetFront + addressLen))
	header.WriteByte(packetStart)
	binary.Write(header, binary.BigEndian, uint16(datagramLen))
	header.Write([]byte{0, 0, 0})
	err := M.SocksaddrSerializer.WriteAddrPort(header, destination)
	if err != nil {
		return err
	}
	packet.WriteByte(packetEnd)
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	_, err = c.Conn.Write(packet.Bytes())
	return err
}

func (c *packetConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	buffer := buf.With(p)
	source, err := c.ReadPacket(buffer)
	if err != nil {
		return 0, nil, err
	}
	n = copy(p, buffer.Bytes())
	if source.IsFqdn() {
		return n, source, nil
	}
	return n, source.UDPAddr(), nil
}

func (c *packetConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	destination := M.SocksaddrFromNet(addr)
	buffer := buf.NewSize(packetFront + M.MaxSocksaddrLength + len(p) + 1)
	buffer.Resize(packetFront+M.MaxSocksaddrLength, 0)
	buffer.Write(p)
	err = c.WritePacket(buffer, destination)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *packetConn) FrontHeadroom() int {
	return packetFront + M.MaxSocksaddrLength
}

func (c *packetConn) RearHeadroom() int {
	return 1
}

func (c *packetConn) Upstream() any {
	return c.Conn
}

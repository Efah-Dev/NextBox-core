//go:build with_quic

package juicity

import (
	"encoding/binary"
	"io"
	"net"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// streamConn is a proxied TCP connection: the stream, after a header that
// goes out with the first write.
type streamConn struct {
	*quic.Stream
	parent      *quicConnection
	destination M.Socksaddr
	keepSession bool

	writeAccess    sync.Mutex
	requestWritten bool
	closeOnce      sync.Once
}

var (
	_ N.EarlyConn   = (*streamConn)(nil)
	_ N.WriteCloser = (*streamConn)(nil)
)

// NeedHandshake says that the request is still to be sent: sing-box then
// sends it with the first data, or alone when the other end speaks first.
func (c *streamConn) NeedHandshake() bool {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	return !c.requestWritten
}

func (c *streamConn) Read(b []byte) (n int, err error) {
	n, err = c.Stream.Read(b)
	return n, c.parent.failure(err)
}

func (c *streamConn) Write(b []byte) (n int, err error) {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	if !c.requestWritten {
		request := buf.NewSize(1 + M.SocksaddrSerializer.AddrPortLen(c.destination) + len(b))
		defer request.Release()
		request.WriteByte(networkTCP)
		err = M.SocksaddrSerializer.WriteAddrPort(request, c.destination)
		if err != nil {
			return 0, err
		}
		request.Write(b)
		_, err = c.Stream.Write(request.Bytes())
		if err != nil {
			return 0, c.parent.failure(err)
		}
		c.requestWritten = true
		return len(b), nil
	}
	n, err = c.Stream.Write(b)
	return n, c.parent.failure(err)
}

// CloseWrite ends the sending side; the other end may go on sending.
func (c *streamConn) CloseWrite() error {
	if c.NeedHandshake() {
		_, err := c.Write(nil)
		if err != nil {
			return err
		}
	}
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	return c.Stream.Close()
}

func (c *streamConn) Close() error {
	c.Stream.CancelRead(0)
	// quic-go's Close must not run while a Write does, and does not end a
	// Write that waits for flow control; a write deadline in the past does.
	// What is buffered still goes out.
	c.Stream.SetWriteDeadline(time.Now())
	c.writeAccess.Lock()
	err := c.Stream.Close()
	c.writeAccess.Unlock()
	c.closeOnce.Do(func() { c.parent.release(c.keepSession) })
	return err
}

func (c *streamConn) LocalAddr() net.Addr {
	return M.Socksaddr{}
}

func (c *streamConn) RemoteAddr() net.Addr {
	return c.destination
}

func (c *streamConn) Upstream() any {
	return c.Stream
}

// packetConn carries UDP packets on a stream: after a header as for TCP,
// naming UDP and the first destination, each packet is its address, its
// length in two bytes and its payload, in both directions.
type packetConn struct {
	*quic.Stream
	parent      *quicConnection
	destination M.Socksaddr
	keepSession bool

	readAccess     sync.Mutex
	writeAccess    sync.Mutex
	requestWritten bool
	closeOnce      sync.Once
}

var _ N.NetPacketConn = (*packetConn)(nil)

func (c *packetConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	c.readAccess.Lock()
	defer c.readAccess.Unlock()
	source, err := M.SocksaddrSerializer.ReadAddrPort(c.Stream)
	if err != nil {
		return M.Socksaddr{}, c.parent.failure(err)
	}
	var lengthBytes [2]byte
	_, err = io.ReadFull(c.Stream, lengthBytes[:])
	if err != nil {
		return M.Socksaddr{}, c.parent.failure(err)
	}
	length := int(binary.BigEndian.Uint16(lengthBytes[:]))
	if length > buffer.FreeLen() {
		// Take it off the stream all the same, or what follows would be read
		// from the middle of a packet.
		_, err = io.CopyN(io.Discard, c.Stream, int64(length))
		if err != nil {
			return M.Socksaddr{}, c.parent.failure(err)
		}
		return M.Socksaddr{}, io.ErrShortBuffer
	}
	_, err = buffer.ReadFullFrom(c.Stream, length)
	if err != nil {
		return M.Socksaddr{}, c.parent.failure(err)
	}
	return source.Unwrap(), nil
}

func (c *packetConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	destination = destination.Unwrap()
	if buffer.Len() > 65535 {
		return E.New("juicity: a packet of ", buffer.Len(), " bytes is too long")
	}
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	headerLen := M.SocksaddrSerializer.AddrPortLen(destination) + 2
	requestLen := 0
	if !c.requestWritten {
		requestLen = 1 + M.SocksaddrSerializer.AddrPortLen(c.destination)
	}
	packet := buffer
	if buffer.Start() < requestLen+headerLen {
		// not the room that FrontHeadroom asks for
		packet = buf.NewSize(requestLen + headerLen + buffer.Len())
		defer packet.Release()
		packet.Resize(requestLen+headerLen, 0)
		packet.Write(buffer.Bytes())
	}
	payloadLen := buffer.Len()
	header := buf.With(packet.ExtendHeader(requestLen + headerLen))
	if requestLen > 0 {
		header.WriteByte(networkUDP)
		err := M.SocksaddrSerializer.WriteAddrPort(header, c.destination)
		if err != nil {
			return err
		}
	}
	err := M.SocksaddrSerializer.WriteAddrPort(header, destination)
	if err != nil {
		return err
	}
	binary.Write(header, binary.BigEndian, uint16(payloadLen))
	_, err = c.Stream.Write(packet.Bytes())
	if err != nil {
		return c.parent.failure(err)
	}
	c.requestWritten = true
	return nil
}

func (c *packetConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	buffer := buf.With(p)
	source, err := c.ReadPacket(buffer)
	if err != nil {
		return 0, nil, err
	}
	n = buffer.Len()
	if source.IsFqdn() {
		return n, source, nil
	}
	return n, source.UDPAddr(), nil
}

func (c *packetConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	front := c.FrontHeadroom()
	buffer := buf.NewSize(front + len(p))
	buffer.Resize(front, 0)
	buffer.Write(p)
	err = c.WritePacket(buffer, M.SocksaddrFromNet(addr))
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *packetConn) FrontHeadroom() int {
	return 1 + 2*M.MaxSocksaddrLength + 2
}

func (c *packetConn) Close() error {
	c.Stream.CancelRead(0)
	c.Stream.SetWriteDeadline(time.Now())
	c.writeAccess.Lock()
	err := c.Stream.Close()
	c.writeAccess.Unlock()
	c.closeOnce.Do(func() { c.parent.release(c.keepSession) })
	return err
}

func (c *packetConn) LocalAddr() net.Addr {
	return M.Socksaddr{}
}

func (c *packetConn) RemoteAddr() net.Addr {
	return c.destination
}

func (c *packetConn) Upstream() any {
	return c.Stream
}

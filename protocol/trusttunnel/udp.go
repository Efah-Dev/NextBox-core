package trusttunnel

import (
	"context"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
)

// The endpoint tells UDP "connections" apart by the source and the
// destination of the packets. A real client gives the address its
// application has on the tunnel interface; here every packet connection gets
// a port of its own on an address of that kind, and the endpoint's packets
// for that port are the connection's.
var udpSourceAddress = netip.AddrFrom4([4]byte{172, 19, 0, 2})

// packets waiting to be read on one connection; more are dropped, as a
// socket's buffer would
const udpInboxSize = 256

// udpMultiplexer carries the UDP of all packet connections over one stream,
// which is opened with the first packet and again when it was lost.
type udpMultiplexer struct {
	open    func(ctx context.Context) (net.Conn, error)
	resolve func(ctx context.Context, domain string) (netip.Addr, error)

	access   sync.Mutex
	stream   net.Conn
	opening  chan struct{} // closed when the stream being opened is there or failed
	conns    map[uint16]*packetConn
	nextPort uint16

	writeAccess sync.Mutex
}

func newUDPMultiplexer(open func(ctx context.Context) (net.Conn, error), resolve func(ctx context.Context, domain string) (netip.Addr, error)) *udpMultiplexer {
	return &udpMultiplexer{
		open:     open,
		resolve:  resolve,
		conns:    make(map[uint16]*packetConn),
		nextPort: 10000,
	}
}

func (m *udpMultiplexer) listen(destination M.Socksaddr, application string) (*packetConn, error) {
	m.access.Lock()
	defer m.access.Unlock()
	if len(m.conns) >= 50000 {
		return nil, E.New("trusttunnel: too many UDP connections")
	}
	for {
		m.nextPort++
		if m.nextPort < 10000 {
			m.nextPort = 10000
		}
		if _, used := m.conns[m.nextPort]; !used {
			break
		}
	}
	conn := &packetConn{
		multiplexer:  m,
		source:       netip.AddrPortFrom(udpSourceAddress, m.nextPort),
		destination:  destination,
		application:  application,
		inbox:        make(chan incomingPacket, udpInboxSize),
		done:         make(chan struct{}),
		readDeadline: pipe.MakeDeadline(),
		addresses:    make(map[string]netip.Addr),
		names:        make(map[netip.AddrPort]string),
	}
	m.conns[m.nextPort] = conn
	return conn, nil
}

// connected gives the stream, opening it when there is none.
func (m *udpMultiplexer) connected(ctx context.Context) (net.Conn, error) {
	for {
		m.access.Lock()
		if m.stream != nil {
			stream := m.stream
			m.access.Unlock()
			return stream, nil
		}
		opening := m.opening
		if opening == nil {
			opening = make(chan struct{})
			m.opening = opening
			m.access.Unlock()
			// The stream is everyone's: it is opened with a time limit of
			// its own, not with the one of whoever sent the first packet.
			openCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), C.TCPTimeout)
			stream, err := m.open(openCtx)
			cancel()
			m.access.Lock()
			m.opening = nil
			if err == nil {
				m.stream = stream
				go m.receive(stream)
			}
			close(opening)
			m.access.Unlock()
			if err != nil {
				return nil, err
			}
			return stream, nil
		}
		m.access.Unlock()
		select {
		case <-opening:
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		}
	}
}

func (m *udpMultiplexer) send(ctx context.Context, source netip.AddrPort, destination netip.AddrPort, application string, payload []byte) error {
	stream, err := m.connected(ctx)
	if err != nil {
		return err
	}
	packet := buf.NewSize(4 + outgoingHeaderLen + len(application) + len(payload))
	defer packet.Release()
	err = writeOutgoingPacket(packet, source, destination, application, payload)
	if err != nil {
		return err
	}
	m.writeAccess.Lock()
	_, err = stream.Write(packet.Bytes())
	m.writeAccess.Unlock()
	if err != nil {
		m.lost(stream)
	}
	return err
}

// receive hands the endpoint's packets to the connections they are for.
func (m *udpMultiplexer) receive(stream net.Conn) {
	defer m.lost(stream)
	for {
		source, destination, payload, err := readIncomingPacket(stream)
		if err != nil {
			return
		}
		m.access.Lock()
		conn := m.conns[destination.Port()]
		m.access.Unlock()
		if conn == nil || destination.Addr() != udpSourceAddress {
			payload.Release()
			continue
		}
		select {
		case conn.inbox <- incomingPacket{source: source, payload: payload}:
		default:
			payload.Release()
		}
	}
}

// lost forgets a stream that failed; the next packet opens a new one.
func (m *udpMultiplexer) lost(stream net.Conn) {
	m.access.Lock()
	if m.stream == stream {
		m.stream = nil
	}
	m.access.Unlock()
	stream.Close()
}

// reset closes the stream; the connections stay and use the next one.
func (m *udpMultiplexer) reset() {
	m.access.Lock()
	stream := m.stream
	m.stream = nil
	m.access.Unlock()
	if stream != nil {
		stream.Close()
	}
}

func (m *udpMultiplexer) remove(conn *packetConn) {
	m.access.Lock()
	delete(m.conns, conn.source.Port())
	var idle net.Conn
	if len(m.conns) == 0 {
		// nothing to carry any more
		idle = m.stream
		m.stream = nil
	}
	m.access.Unlock()
	if idle != nil {
		idle.Close()
	}
}

type incomingPacket struct {
	source  netip.AddrPort
	payload *buf.Buffer
}

// packetConn is one UDP connection on the multiplexer.
type packetConn struct {
	multiplexer *udpMultiplexer
	source      netip.AddrPort
	destination M.Socksaddr
	application string

	inbox        chan incomingPacket
	done         chan struct{}
	closeOnce    sync.Once
	readDeadline pipe.Deadline

	// The packets carry addresses only. A destination given by name is
	// looked up once, and what comes back from that address is said to come
	// from the name.
	nameAccess sync.Mutex
	addresses  map[string]netip.Addr
	names      map[netip.AddrPort]string
}

var _ N.NetPacketConn = (*packetConn)(nil)

func (c *packetConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	// closed counts before a time limit that also ran out
	select {
	case <-c.done:
		return M.Socksaddr{}, net.ErrClosed
	default:
	}
	select {
	case packet := <-c.inbox:
		defer packet.payload.Release()
		if packet.payload.Len() > buffer.FreeLen() {
			return M.Socksaddr{}, E.New("trusttunnel: a packet of ", packet.payload.Len(), " bytes for a buffer of ", buffer.FreeLen())
		}
		buffer.Write(packet.payload.Bytes())
		c.nameAccess.Lock()
		name := c.names[packet.source]
		c.nameAccess.Unlock()
		if name != "" {
			return M.Socksaddr{Fqdn: name, Port: packet.source.Port()}, nil
		}
		return M.SocksaddrFromNetIP(packet.source), nil
	case <-c.done:
		return M.Socksaddr{}, net.ErrClosed
	case <-c.readDeadline.Wait():
		return M.Socksaddr{}, os.ErrDeadlineExceeded
	}
}

func (c *packetConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	select {
	case <-c.done:
		return net.ErrClosed
	default:
	}
	ctx, cancel := context.WithTimeout(context.Background(), C.TCPTimeout)
	defer cancel()
	destination = destination.Unwrap()
	address := destination.Addr
	if destination.IsFqdn() {
		var err error
		address, err = c.lookup(ctx, destination)
		if err != nil {
			return err
		}
	}
	return c.multiplexer.send(ctx, c.source, netip.AddrPortFrom(address, destination.Port), c.application, buffer.Bytes())
}

func (c *packetConn) lookup(ctx context.Context, destination M.Socksaddr) (netip.Addr, error) {
	c.nameAccess.Lock()
	address, known := c.addresses[destination.Fqdn]
	c.nameAccess.Unlock()
	if known {
		return address, nil
	}
	address, err := c.multiplexer.resolve(ctx, destination.Fqdn)
	if err != nil {
		return netip.Addr{}, E.Cause(err, "trusttunnel: look up ", destination.Fqdn)
	}
	address = address.Unmap()
	c.nameAccess.Lock()
	c.addresses[destination.Fqdn] = address
	c.names[netip.AddrPortFrom(address, destination.Port)] = destination.Fqdn
	c.nameAccess.Unlock()
	return address, nil
}

func (c *packetConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	buffer := buf.With(p)
	source, err := c.ReadPacket(buffer)
	if err != nil {
		return 0, nil, err
	}
	if source.IsFqdn() {
		return buffer.Len(), source, nil
	}
	return buffer.Len(), source.UDPAddr(), nil
}

func (c *packetConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	err = c.WritePacket(buf.As(p).ToOwned(), M.SocksaddrFromNet(addr))
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *packetConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.done)
		c.multiplexer.remove(c)
		for {
			select {
			case packet := <-c.inbox:
				packet.payload.Release()
			default:
				return
			}
		}
	})
	return nil
}

func (c *packetConn) LocalAddr() net.Addr {
	return M.SocksaddrFromNetIP(c.source)
}

func (c *packetConn) RemoteAddr() net.Addr {
	return c.destination
}

func (c *packetConn) SetDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	return nil
}

func (c *packetConn) SetReadDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	return nil
}

func (c *packetConn) SetWriteDeadline(t time.Time) error {
	return nil
}

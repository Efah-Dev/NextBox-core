package trusttunnel

import (
	"context"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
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

	access  sync.Mutex
	stream  net.Conn
	opening chan struct{} // closed when the stream being opened is there or failed
	// generation is raised whenever the stream is given up on purpose (a
	// reset, the last connection gone). A stream whose opening began before
	// that belongs to what was given up, and nobody else would close it.
	generation uint64
	conns      map[uint16]*packetConn
	nextPort   uint16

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
			generation := m.generation
			m.access.Unlock()
			// The stream is everyone's: it is opened with a time limit of
			// its own, not with the one of whoever sent the first packet.
			openCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), C.TCPTimeout)
			stream, err := m.open(openCtx)
			cancel()
			m.access.Lock()
			m.opening = nil
			// reset() and remove() found no stream to close while this one
			// was on its way: kept, it would stay open with nobody using it,
			// or carry packets on a connection that was given up.
			stale := err == nil && m.generation != generation
			wanted := len(m.conns) > 0
			if err == nil && !stale {
				m.stream = stream
				go m.receive(stream)
			}
			close(opening)
			m.access.Unlock()
			if err != nil {
				return nil, err
			}
			if !stale {
				return stream, nil
			}
			stream.Close()
			if !wanted {
				// the sender's own connection was the last, and is closed
				return nil, net.ErrClosed
			}
			if ctx.Err() != nil {
				return nil, context.Cause(ctx)
			}
			// after a reset the connections are still there: the next stream
			continue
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
	packet := buf.NewSize(4 + outgoingHeaderLen + len(application) + len(payload))
	defer packet.Release()
	err := writeOutgoingPacket(packet, source, destination, application, payload)
	if err != nil {
		return err
	}
	// ctx ends at the earlier of the connection's write deadline and the
	// time a packet may take at all (see WritePacket).
	deadline, _ := ctx.Deadline()
	for {
		stream, err := m.connected(ctx)
		if err != nil {
			return err
		}
		m.writeAccess.Lock()
		if ctx.Err() != nil {
			// Nothing of this packet is on the stream: the stream stays.
			m.writeAccess.Unlock()
			if ctx.Err() == context.DeadlineExceeded {
				return os.ErrDeadlineExceeded
			}
			return context.Cause(ctx)
		}
		// Without a limit a write the endpoint does not take (flow control)
		// keeps writeAccess, and with it every other connection, until the
		// session notices that the endpoint is gone.
		if !m.limitWrite(stream, deadline) {
			// While this packet waited for its turn the stream was lost (a
			// write before it timed out, for one): it goes on the next one.
			m.writeAccess.Unlock()
			continue
		}
		_, err = stream.Write(packet.Bytes())
		if err != nil {
			// Also after a write that ran out of time: half of the packet may
			// be on the stream, and what follows it could not be told apart.
			// Before the next packet gets its turn, which would go on it.
			m.lost(stream)
		}
		m.writeAccess.Unlock()
		return err
	}
}

// limitWrite sets the write deadline of the stream if it is still the one in
// use. Both under access: a stream is taken out of use before it is closed,
// and closing an HTTP/3 stream ends a waiting write by a deadline of its own,
// which a deadline set after it would undo.
func (m *udpMultiplexer) limitWrite(stream net.Conn, deadline time.Time) bool {
	m.access.Lock()
	defer m.access.Unlock()
	if m.stream != stream {
		return false
	}
	stream.SetWriteDeadline(deadline)
	return true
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
	m.generation++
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
		m.generation++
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
	// nil or the zero time: a packet has the time WritePacket gives it
	writeDeadline atomic.Pointer[time.Time]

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
	deadline := time.Now().Add(C.TCPTimeout)
	if writeDeadline := c.writeDeadline.Load(); writeDeadline != nil && !writeDeadline.IsZero() && writeDeadline.Before(deadline) {
		deadline = *writeDeadline
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	if ctx.Err() != nil {
		return os.ErrDeadlineExceeded
	}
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
	if known {
		// The answers are told by address and port: a second port of a name
		// that is known already needs its entry too, or what comes back from
		// it is said to come from the address.
		c.names[netip.AddrPortFrom(address, destination.Port)] = destination.Fqdn
	}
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
	c.writeDeadline.Store(&t)
	return nil
}

func (c *packetConn) SetReadDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	return nil
}

func (c *packetConn) SetWriteDeadline(t time.Time) error {
	c.writeDeadline.Store(&t)
	return nil
}

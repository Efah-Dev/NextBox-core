package trusttunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

var udpTestAddress = netip.MustParseAddr("198.51.100.4")

func udpTestResolve(ctx context.Context, domain string) (netip.Addr, error) {
	return udpTestAddress, nil
}

// udpTestStreams hands out one end of a pipe for every stream the multiplexer
// opens; the test keeps the endpoint's end.
type udpTestStreams struct {
	opened chan net.Conn // the endpoint's ends, in the order of opening
	hold   chan struct{} // when set, an opening waits until it is closed
	begun  chan struct{} // gets a value when an opening begins
	count  atomic.Int32
}

func newUDPTestStreams() *udpTestStreams {
	return &udpTestStreams{opened: make(chan net.Conn, 8), begun: make(chan struct{}, 8)}
}

func (s *udpTestStreams) open(t *testing.T) func(ctx context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) {
		s.count.Add(1)
		s.begun <- struct{}{}
		if s.hold != nil {
			<-s.hold
		}
		near, far := net.Pipe()
		t.Cleanup(func() {
			near.Close()
			far.Close()
		})
		s.opened <- far
		return near, nil
	}
}

func (s *udpTestStreams) next(t *testing.T) net.Conn {
	t.Helper()
	select {
	case far := <-s.opened:
		return far
	case <-time.After(5 * time.Second):
		t.Fatal("no stream was opened")
		return nil
	}
}

// readOutgoing reads one packet as the endpoint would, and gives its payload.
func readOutgoing(t *testing.T, far net.Conn) []byte {
	t.Helper()
	far.SetReadDeadline(time.Now().Add(5 * time.Second))
	var head [4 + outgoingHeaderLen]byte
	if _, err := io.ReadFull(far, head[:]); err != nil {
		t.Fatalf("no packet on the stream: %v", err)
	}
	rest := make([]byte, int(binary.BigEndian.Uint32(head[:4]))-outgoingHeaderLen)
	if _, err := io.ReadFull(far, rest); err != nil {
		t.Fatalf("half a packet on the stream: %v", err)
	}
	return rest[int(head[len(head)-1]):]
}

// closedWithout tells that the stream was closed and nothing was sent on it.
func closedWithout(t *testing.T, far net.Conn) {
	t.Helper()
	far.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := far.Read(make([]byte, 1))
	if n != 0 || !errors.Is(err, io.EOF) {
		t.Errorf("the stream given up: read %d bytes, %v; want it closed", n, err)
	}
}

func waitFor(t *testing.T, what string, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: still waiting after 5s", what)
		return nil
	}
}

// One name, two ports on one packet connection: the answers of both ports
// come from the name.
func TestNameOfEveryPort(t *testing.T) {
	streams := newUDPTestStreams()
	var lookups atomic.Int32
	m := newUDPMultiplexer(streams.open(t), func(ctx context.Context, domain string) (netip.Addr, error) {
		lookups.Add(1)
		return udpTestAddress, nil
	})
	conn, err := m.listen(M.ParseSocksaddrHostPort("example.com", 5001), "")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	go func() {
		io.Copy(io.Discard, <-streams.opened)
	}()
	for _, port := range []uint16{5001, 5002} {
		if err := conn.WritePacket(buf.As([]byte("ping")).ToOwned(), M.ParseSocksaddrHostPort("example.com", port)); err != nil {
			t.Fatal(err)
		}
	}
	if lookups.Load() != 1 {
		t.Errorf("the name was looked up %d times, want once", lookups.Load())
	}
	for _, port := range []uint16{5001, 5002, 5003} {
		conn.inbox <- incomingPacket{source: netip.AddrPortFrom(udpTestAddress, port), payload: buf.As([]byte("pong")).ToOwned()}
		buffer := buf.NewSize(64)
		source, err := conn.ReadPacket(buffer)
		buffer.Release()
		if err != nil {
			t.Fatal(err)
		}
		// nothing was sent to port 5003: its packets keep the address
		want := M.Socksaddr{Fqdn: "example.com", Port: port}
		if port == 5003 {
			want = M.SocksaddrFromNetIP(netip.AddrPortFrom(udpTestAddress, port))
		}
		if source != want {
			t.Errorf("the answer from port %d is said to come from %v, want %v", port, source, want)
		}
	}
}

// A stream that takes nothing: the write ends at the connection's deadline,
// the stream (which may hold half a packet) is given up, and another
// connection's packet, which waited behind it, goes on the next stream.
func TestWriteDeadline(t *testing.T) {
	streams := newUDPTestStreams()
	m := newUDPMultiplexer(streams.open(t), udpTestResolve)
	one, _ := m.listen(M.ParseSocksaddrHostPort("198.51.100.4", 5001), "")
	two, _ := m.listen(M.ParseSocksaddrHostPort("198.51.100.4", 5002), "")
	defer one.Close()
	defer two.Close()

	at := time.Now()
	one.SetWriteDeadline(at.Add(300 * time.Millisecond))
	first, second := make(chan error, 1), make(chan error, 1)
	go func() {
		first <- one.WritePacket(buf.As([]byte("one")).ToOwned(), M.ParseSocksaddrHostPort("198.51.100.4", 5001))
	}()
	stuck := streams.next(t) // nobody reads it
	time.Sleep(50 * time.Millisecond)
	go func() {
		second <- two.WritePacket(buf.As([]byte("two")).ToOwned(), M.ParseSocksaddrHostPort("198.51.100.4", 5002))
	}()

	err := waitFor(t, "the write with a deadline", first)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the write with a deadline: %v, want a timeout", err)
	}
	if took := time.Since(at); took < 250*time.Millisecond || took > 2*time.Second {
		t.Errorf("the write with a deadline ended after %v, want about 300ms", took)
	}
	fresh := streams.next(t)
	if payload := readOutgoing(t, fresh); !bytes.Equal(payload, []byte("two")) {
		t.Errorf("the next stream carries %q, want the other connection's packet", payload)
	}
	if err = waitFor(t, "the other connection's write", second); err != nil {
		t.Errorf("the other connection's write: %v", err)
	}
	closedWithout(t, stuck)

	// A deadline that is over before the packet's turn costs nobody the stream.
	one.SetWriteDeadline(time.Now().Add(-time.Second))
	err = one.WritePacket(buf.As([]byte("one")).ToOwned(), M.ParseSocksaddrHostPort("198.51.100.4", 5001))
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("a write after its deadline: %v, want a timeout", err)
	}
	// and no deadline again: the same stream, still whole
	one.SetWriteDeadline(time.Time{})
	third := make(chan error, 1)
	go func() {
		third <- one.WritePacket(buf.As([]byte("again")).ToOwned(), M.ParseSocksaddrHostPort("198.51.100.4", 5001))
	}()
	if payload := readOutgoing(t, fresh); !bytes.Equal(payload, []byte("again")) {
		t.Errorf("after the deadline was taken away the stream carries %q", payload)
	}
	if err = waitFor(t, "the write without a deadline", third); err != nil {
		t.Errorf("the write without a deadline: %v", err)
	}
	if opened := streams.count.Load(); opened != 2 {
		t.Errorf("%d streams were opened, want 2", opened)
	}
}

// A reset while the stream is being opened: that stream belongs to what was
// reset. It is closed, and the packet goes on a stream opened after the reset.
func TestResetWhileOpening(t *testing.T) {
	streams := newUDPTestStreams()
	streams.hold = make(chan struct{})
	m := newUDPMultiplexer(streams.open(t), udpTestResolve)
	conn, _ := m.listen(M.ParseSocksaddrHostPort("198.51.100.4", 5001), "")
	defer conn.Close()

	sent := make(chan error, 1)
	go func() {
		sent <- conn.WritePacket(buf.As([]byte("ping")).ToOwned(), M.ParseSocksaddrHostPort("198.51.100.4", 5001))
	}()
	<-streams.begun
	m.reset()
	close(streams.hold)

	closedWithout(t, streams.next(t))
	fresh := streams.next(t)
	if payload := readOutgoing(t, fresh); !bytes.Equal(payload, []byte("ping")) {
		t.Errorf("the stream opened after the reset carries %q", payload)
	}
	if err := waitFor(t, "the write", sent); err != nil {
		t.Errorf("the write: %v", err)
	}
	if opened := streams.count.Load(); opened != 2 {
		t.Errorf("%d streams were opened, want 2", opened)
	}
}

// The last connection closes while the stream is being opened: nobody is left
// to close that stream later, so it must not be kept.
func TestLastConnectionClosedWhileOpening(t *testing.T) {
	streams := newUDPTestStreams()
	streams.hold = make(chan struct{})
	m := newUDPMultiplexer(streams.open(t), udpTestResolve)
	conn, _ := m.listen(M.ParseSocksaddrHostPort("198.51.100.4", 5001), "")

	sent := make(chan error, 1)
	go func() {
		sent <- conn.WritePacket(buf.As([]byte("ping")).ToOwned(), M.ParseSocksaddrHostPort("198.51.100.4", 5001))
	}()
	<-streams.begun
	conn.Close()
	close(streams.hold)

	if err := waitFor(t, "the write", sent); !errors.Is(err, net.ErrClosed) {
		t.Errorf("the write of the closed connection: %v, want %v", err, net.ErrClosed)
	}
	closedWithout(t, streams.next(t))
	m.access.Lock()
	kept := m.stream != nil
	m.access.Unlock()
	if kept {
		t.Error("a stream is kept though no connection is left")
	}
	if opened := streams.count.Load(); opened != 1 {
		t.Errorf("%d streams were opened, want 1", opened)
	}
}

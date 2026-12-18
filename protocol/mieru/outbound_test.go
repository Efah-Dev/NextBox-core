package mieru

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mierucommon "github.com/enfein/mieru/v3/apis/common"
	mierumodel "github.com/enfein/mieru/v3/apis/model"
	mieruserver "github.com/enfein/mieru/v3/apis/server"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"google.golang.org/protobuf/proto"
)

// freePorts gives a TCP and a UDP port that are free now.
func freePorts(t *testing.T) (tcpPort uint16, udpPort uint16) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	return uint16(listener.Addr().(*net.TCPAddr).Port), uint16(socket.LocalAddr().(*net.UDPAddr).Port)
}

// startEchoServer runs mieru's own server in this process. Whatever a
// connection sends comes back: bytes for TCP, and for UDP the packets as they
// are, so that each seems to come from where it was sent to.
func startEchoServer(t *testing.T) (tcpPort uint16, udpPort uint16, stop func()) {
	tcpPort, udpPort = freePorts(t)
	server := mieruserver.NewServer()
	err := server.Store(&mieruserver.ServerConfig{Config: &appctlpb.ServerConfig{
		ListenIPAddress: proto.String("127.0.0.1"),
		PortBindings: []*appctlpb.PortBinding{
			{Port: proto.Int32(int32(tcpPort)), Protocol: appctlpb.TransportProtocol_TCP.Enum()},
			{Port: proto.Int32(int32(udpPort)), Protocol: appctlpb.TransportProtocol_UDP.Enum()},
		},
		Users: []*appctlpb.User{{Name: proto.String("tester"), Password: proto.String("secret")}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	err = server.Start()
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, _, err := server.Accept()
			if err != nil {
				if !server.IsRunning() {
					return
				}
				continue
			}
			go func() {
				defer conn.Close()
				response := &mierumodel.Response{BindAddr: mierumodel.AddrSpec{IP: net.IPv4zero}}
				if response.WriteToSocks5(conn) != nil {
					return
				}
				io.Copy(conn, conn)
			}()
		}
	}()
	stopped := false
	stop = func() {
		if !stopped {
			stopped = true
			server.Stop()
		}
	}
	t.Cleanup(stop)
	return tcpPort, udpPort, stop
}

// testOutbound is an outbound as NewOutbound makes it, but for the dialer:
// the system's, since there is no sing-box around it here.
func testOutbound(t *testing.T, options option.MieruOutboundOptions) *Outbound {
	options.Server = "127.0.0.1"
	options.Username = "tester"
	if options.Password == "" {
		options.Password = "secret"
	}
	profile, err := buildProfile("test", options)
	if err != nil {
		t.Fatal(err)
	}
	h := &Outbound{
		Adapter:   outbound.NewAdapter(C.TypeMieru, "test", []string{N.NetworkTCP, N.NetworkUDP}, nil),
		logger:    log.NewNOPFactory().Logger(),
		dialer:    N.SystemDialer,
		profile:   profile,
		multiplex: profile.GetMultiplexing().GetLevel() != appctlpb.MultiplexingLevel_MULTIPLEXING_OFF,
	}
	t.Cleanup(func() { h.Close() })
	return h
}

func withTimeout(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func echoStream(t *testing.T, conn net.Conn, size int) {
	t.Helper()
	data := make([]byte, size)
	rand.Read(data)
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	go conn.Write(data)
	got := make([]byte, size)
	_, err := io.ReadFull(conn, got)
	if err != nil {
		t.Fatal("read: ", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("what came back is not what was sent")
	}
}

func echoPackets(t *testing.T, conn net.PacketConn, destination M.Socksaddr) {
	t.Helper()
	packetConn := conn.(N.NetPacketConn)
	for _, size := range []int{1, 100, 1200, 1400, 9000, 3, 60000} {
		payload := make([]byte, size)
		rand.Read(payload)
		// with the room the connection asks for
		buffer := buf.NewSize(packetConn.(N.FrontHeadroom).FrontHeadroom() + size + packetConn.(N.RearHeadroom).RearHeadroom())
		buffer.Resize(packetConn.(N.FrontHeadroom).FrontHeadroom(), 0)
		buffer.Write(payload)
		err := packetConn.WritePacket(buffer, destination)
		if err != nil {
			t.Fatalf("write %d bytes: %v", size, err)
		}
		conn.SetReadDeadline(time.Now().Add(20 * time.Second))
		received := buf.NewSize(65535)
		source, err := packetConn.ReadPacket(received)
		if err != nil {
			t.Fatalf("read %d bytes: %v", size, err)
		}
		if source != destination {
			t.Errorf("a packet for %v came back as from %v", destination, source)
		}
		if !bytes.Equal(received.Bytes(), payload) {
			t.Fatalf("a packet of %d bytes came back as %d bytes, or changed", size, received.Len())
		}
		received.Release()
	}
	// and through the plain net.PacketConn methods
	payload := []byte("through WriteTo and ReadFrom")
	_, err := conn.WriteTo(payload, destination)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 2000)
	n, source, err := conn.ReadFrom(got)
	if err != nil || !bytes.Equal(got[:n], payload) {
		t.Fatalf("ReadFrom: %q, %v", got[:n], err)
	}
	if M.SocksaddrFromNet(source).Unwrap() != destination {
		t.Errorf("ReadFrom says the packet is from %v", source)
	}
}

func TestOutbound(t *testing.T) {
	tcpPort, udpPort, _ := startEchoServer(t)
	for _, c := range []struct {
		name    string
		options option.MieruOutboundOptions
	}{
		{"tcp", option.MieruOutboundOptions{ServerOptions: option.ServerOptions{ServerPort: tcpPort}}},
		{"udp", option.MieruOutboundOptions{ServerOptions: option.ServerOptions{ServerPort: udpPort}, Transport: "udp"}},
		{"tcp no multiplexing", option.MieruOutboundOptions{ServerOptions: option.ServerOptions{ServerPort: tcpPort}, Multiplexing: "off"}},
		{"udp high multiplexing no wait", option.MieruOutboundOptions{ServerOptions: option.ServerOptions{ServerPort: udpPort}, Transport: "udp", Multiplexing: "high", HandshakeMode: "no_wait"}},
		{"tcp no wait", option.MieruOutboundOptions{ServerOptions: option.ServerOptions{ServerPort: tcpPort}, HandshakeMode: "no_wait"}},
		{"both ports", option.MieruOutboundOptions{PortBindings: []option.MieruPortBinding{{Port: tcpPort}, {Port: udpPort, Transport: "udp"}}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := testOutbound(t, c.options)
			for range 3 {
				conn, err := h.DialContext(withTimeout(t), N.NetworkTCP, M.ParseSocksaddrHostPort("example.org", 443))
				if err != nil {
					t.Fatal(err)
				}
				echoStream(t, conn, 700000)
				conn.Close()
			}
			for _, destination := range []M.Socksaddr{
				M.ParseSocksaddrHostPort("192.0.2.7", 5353),
				M.ParseSocksaddrHostPort("2001:db8::7", 53),
				M.ParseSocksaddrHostPort("packets.example.org", 4500),
			} {
				packetConn, err := h.ListenPacket(withTimeout(t), destination)
				if err != nil {
					t.Fatal(err)
				}
				echoPackets(t, packetConn, destination)
				packetConn.Close()
			}
			// a UDP connection to one destination
			destination := M.ParseSocksaddrHostPort("192.0.2.9", 9)
			conn, err := h.DialContext(withTimeout(t), N.NetworkUDP, destination)
			if err != nil {
				t.Fatal(err)
			}
			conn.SetDeadline(time.Now().Add(20 * time.Second))
			conn.Write([]byte("one packet"))
			got := make([]byte, 100)
			n, err := conn.Read(got)
			if err != nil || string(got[:n]) != "one packet" {
				t.Errorf("bound connection: %q, %v", got[:n], err)
			}
			conn.Close()
			if h.MultiplexEnabled() != (c.options.Multiplexing != "off") {
				t.Error("MultiplexEnabled: ", h.MultiplexEnabled())
			}
		})
	}
}

// After the network changed the client is started anew; after Close nothing
// is dialed.
func TestRestartAndClose(t *testing.T) {
	tcpPort, _, _ := startEchoServer(t)
	h := testOutbound(t, option.MieruOutboundOptions{ServerOptions: option.ServerOptions{ServerPort: tcpPort}})
	destination := M.ParseSocksaddrHostPort("example.org", 80)
	conn, err := h.DialContext(withTimeout(t), N.NetworkTCP, destination)
	if err != nil {
		t.Fatal(err)
	}
	echoStream(t, conn, 1000)
	first := h.client
	for range 3 {
		h.InterfaceUpdated(context.Background())
		if h.client != nil {
			t.Fatal("the client is still there after the network changed")
		}
		conn, err = h.DialContext(withTimeout(t), N.NetworkTCP, destination)
		if err != nil {
			t.Fatal("after the network changed: ", err)
		}
		echoStream(t, conn, 1000)
		conn.Close()
	}
	if h.client == first || first.IsRunning() {
		t.Error("the first client was not replaced")
	}
	h.Close()
	_, err = h.DialContext(withTimeout(t), N.NetworkTCP, destination)
	if err == nil {
		t.Error("a connection was opened after Close")
	}
	h.InterfaceUpdated(context.Background())
	_, err = h.ListenPacket(withTimeout(t), destination)
	if err == nil {
		t.Error("a packet connection was opened after Close")
	}
}

func TestWrongPassword(t *testing.T) {
	tcpPort, udpPort, _ := startEchoServer(t)
	for _, options := range []option.MieruOutboundOptions{
		{ServerOptions: option.ServerOptions{ServerPort: tcpPort}, Password: "other"},
		{ServerOptions: option.ServerOptions{ServerPort: udpPort}, Transport: "udp", Password: "other"},
	} {
		h := testOutbound(t, options)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		started := time.Now()
		conn, err := h.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("example.org", 80))
		cancel()
		if time.Since(started) > 4*time.Second {
			t.Errorf("transport %q: the dial went on for %v after its 2 seconds were over", options.Transport, time.Since(started))
		}
		if err == nil {
			conn.Close()
			t.Errorf("transport %q: a connection was opened with a wrong password", options.Transport)
		}
	}
}

func TestServerGone(t *testing.T) {
	tcpPort, _, stop := startEchoServer(t)
	h := testOutbound(t, option.MieruOutboundOptions{ServerOptions: option.ServerOptions{ServerPort: tcpPort}})
	conn, err := h.DialContext(withTimeout(t), N.NetworkTCP, M.ParseSocksaddrHostPort("example.org", 80))
	if err != nil {
		t.Fatal(err)
	}
	echoStream(t, conn, 1000)
	conn.Close()
	stop()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	started := time.Now()
	conn, err = h.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("example.org", 80))
	if err == nil {
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		conn.Write([]byte("anyone"))
		_, err = conn.Read(make([]byte, 10))
		conn.Close()
	}
	if err == nil {
		t.Error("the stopped server still answered")
	}
	if time.Since(started) > 10*time.Second {
		t.Error("it took ", time.Since(started), " to notice that the server is gone")
	}
}

// What packetConn writes is what mieru's own wrappers read, and the other way
// round.
func TestPacketFormat(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	ours := newPacketConn(left)
	theirs := mierucommon.NewUDPAssociateWrapper(mierucommon.NewPacketOverStreamTunnel(right), mierucommon.UDPAssociateReadFromFQDN{})
	for _, destination := range []M.Socksaddr{
		M.ParseSocksaddrHostPort("192.0.2.7", 5353),
		M.ParseSocksaddrHostPort("2001:db8::7", 53),
		M.ParseSocksaddrHostPort("packets.example.org", 4500),
	} {
		payload := make([]byte, 1234)
		rand.Read(payload)

		// ours to theirs, once with the room asked for and once without any
		for _, room := range []bool{true, false} {
			var buffer *buf.Buffer
			if room {
				buffer = buf.NewSize(ours.FrontHeadroom() + len(payload) + ours.RearHeadroom())
				buffer.Resize(ours.FrontHeadroom(), 0)
				buffer.Write(payload)
			} else {
				buffer = buf.As(bytes.Clone(payload))
			}
			go ours.WritePacket(buffer, destination)
			got := make([]byte, 4000)
			n, address, err := theirs.ReadFrom(got)
			if err != nil {
				t.Fatalf("%v, room %v: mieru could not read our packet: %v", destination, room, err)
			}
			if !bytes.Equal(got[:n], payload) {
				t.Fatalf("%v, room %v: mieru read %d bytes, or other bytes", destination, room, n)
			}
			if M.SocksaddrFromNet(address).Unwrap() != destination {
				t.Errorf("mieru read the address as %v, it was %v", address, destination)
			}
		}

		// theirs to ours
		go theirs.WriteTo(payload, destination)
		received := buf.NewSize(4000)
		source, err := ours.ReadPacket(received)
		if err != nil {
			t.Fatalf("%v: could not read mieru's packet: %v", destination, err)
		}
		if !bytes.Equal(received.Bytes(), payload) || source != destination {
			t.Fatalf("%v: read %d bytes from %v", destination, received.Len(), source)
		}
		received.Release()
	}
}

// A packet that does not fit the caller's buffer is dropped whole: the next
// one is read as it is.
func TestPacketTooLong(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	ours := newPacketConn(left)
	theirs := mierucommon.NewUDPAssociateWrapper(mierucommon.NewPacketOverStreamTunnel(right))
	destination := M.ParseSocksaddrHostPort("192.0.2.7", 5353)
	go func() {
		theirs.WriteTo(make([]byte, 3000), destination)
		theirs.WriteTo([]byte("the next one"), destination)
	}()
	small := make([]byte, 500)
	_, _, err := ours.ReadFrom(small)
	if err != io.ErrShortBuffer {
		t.Fatal("a packet longer than the buffer: ", err)
	}
	n, _, err := ours.ReadFrom(small)
	if err != nil || string(small[:n]) != "the next one" {
		t.Fatalf("the packet after it: %q, %v", small[:n], err)
	}
	// a packet too long for the format is not sent at all
	_, err = ours.WriteTo(make([]byte, 65530), destination)
	if err == nil {
		t.Error("a packet too long for the format was sent")
	}
}

func TestBrokenPackets(t *testing.T) {
	for name, stream := range map[string][]byte{
		"wrong start":   {0x01, 0x00, 0x0a, 0, 0, 0, 1, 192, 0, 2, 7, 0, 53, 0xff},
		"wrong end":     {0x00, 0x00, 0x0a, 0, 0, 0, 1, 192, 0, 2, 7, 0, 53, 0x00},
		"fragment":      {0x00, 0x00, 0x0a, 0, 0, 1, 1, 192, 0, 2, 7, 0, 53, 0xff},
		"no header":     {0x00, 0x00, 0x02, 0, 0, 0xff},
		"short address": {0x00, 0x00, 0x05, 0, 0, 0, 1, 192, 0xff},
		"cut off":       {0x00, 0x00, 0x0a, 0, 0, 0},
	} {
		left, right := net.Pipe()
		go func() {
			right.Write(stream)
			right.Close()
		}()
		_, _, err := newPacketConn(left).ReadFrom(make([]byte, 100))
		if err == nil {
			t.Errorf("%s: read without an error", name)
		}
		left.Close()
	}
}

func TestProfile(t *testing.T) {
	base := func() option.MieruOutboundOptions {
		return option.MieruOutboundOptions{
			ServerOptions: option.ServerOptions{Server: "mieru.example.org", ServerPort: 2012},
			Username:      "tester", Password: "secret",
		}
	}
	profile, err := buildProfile("node", base())
	if err != nil {
		t.Fatal(err)
	}
	server := profile.GetServers()[0]
	if server.GetDomainName() != "mieru.example.org" || server.GetIpAddress() != "" || len(server.GetPortBindings()) != 1 ||
		server.GetPortBindings()[0].GetPort() != 2012 || server.GetPortBindings()[0].GetProtocol() != appctlpb.TransportProtocol_TCP ||
		profile.GetProfileName() != "node" || profile.GetUser().GetName() != "tester" || profile.Multiplexing != nil || profile.HandshakeMode != nil {
		t.Errorf("profile: %v", profile)
	}

	options := base()
	options.Server = "::ffff:192.0.2.1"
	options.Transport = "UDP"
	options.Multiplexing = "MULTIPLEXING_MIDDLE"
	options.HandshakeMode = "HANDSHAKE_NO_WAIT"
	options.MTU = 1300
	options.PortBindings = []option.MieruPortBinding{{Port: 1}, {PortRange: "10:20", Transport: "udp"}, {PortRange: "30-40", Transport: "TCP"}}
	profile, err = buildProfile("", options)
	if err != nil {
		t.Fatal(err)
	}
	server = profile.GetServers()[0]
	bindings := server.GetPortBindings()
	if server.GetIpAddress() != "192.0.2.1" || len(bindings) != 3 ||
		bindings[0].GetPort() != 1 || bindings[0].GetProtocol() != appctlpb.TransportProtocol_TCP ||
		bindings[1].GetPortRange() != "10-20" || bindings[1].GetProtocol() != appctlpb.TransportProtocol_UDP ||
		bindings[2].GetPortRange() != "30-40" || bindings[2].GetProtocol() != appctlpb.TransportProtocol_TCP ||
		profile.GetMultiplexing().GetLevel() != appctlpb.MultiplexingLevel_MULTIPLEXING_MIDDLE ||
		profile.GetHandshakeMode() != appctlpb.HandshakeMode_HANDSHAKE_NO_WAIT || profile.GetMtu() != 1300 || profile.GetProfileName() == "" {
		t.Errorf("profile: %v", profile)
	}

	for name, change := range map[string]func(o *option.MieruOutboundOptions){
		"no server":     func(o *option.MieruOutboundOptions) { o.Server = "" },
		"no port":       func(o *option.MieruOutboundOptions) { o.ServerPort = 0 },
		"no user":       func(o *option.MieruOutboundOptions) { o.Username = "" },
		"no password":   func(o *option.MieruOutboundOptions) { o.Password = "" },
		"transport":     func(o *option.MieruOutboundOptions) { o.Transport = "quic" },
		"multiplexing":  func(o *option.MieruOutboundOptions) { o.Multiplexing = "max" },
		"handshake":     func(o *option.MieruOutboundOptions) { o.HandshakeMode = "fast" },
		"pattern":       func(o *option.MieruOutboundOptions) { o.TrafficPattern = "!" },
		"empty binding": func(o *option.MieruOutboundOptions) { o.PortBindings = []option.MieruPortBinding{{}} },
		"double binding": func(o *option.MieruOutboundOptions) {
			o.PortBindings = []option.MieruPortBinding{{Port: 1, PortRange: "1-2"}}
		},
		"binding transport": func(o *option.MieruOutboundOptions) {
			o.PortBindings = []option.MieruPortBinding{{Port: 1, Transport: "sctp"}}
		},
	} {
		options := base()
		change(&options)
		_, err := buildProfile("node", options)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.TrimSpace(err.Error()) == "" {
			t.Errorf("%s: an error that says nothing", name)
		}
	}
}

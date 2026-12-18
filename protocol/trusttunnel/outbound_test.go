//go:build with_quic

package trusttunnel

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	stdtls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	testUser     = "premium"
	testPassword = "s3cretPass"
	// base64 of "premium:s3cretPass"
	testAuthorization = "Basic cHJlbWl1bTpzM2NyZXRQYXNz"
)

// The packet towards the endpoint, byte for byte as the test of the
// endpoint's own decoder builds it (lib/src/http_udp_codec.rs, "decode").
func TestOutgoingPacketFormat(t *testing.T) {
	const application, payload = "test", "hello world!"
	var want []byte
	want = binary.BigEndian.AppendUint32(want, uint32(37+len(application)+len(payload)))
	want = append(want, make([]byte, 12)...)
	want = append(want, 127, 0, 0, 1)
	want = binary.BigEndian.AppendUint16(want, 1234)
	want = append(want, make([]byte, 12)...)
	want = append(want, 255, 255, 255, 255)
	want = binary.BigEndian.AppendUint16(want, 9876)
	want = append(want, byte(len(application)))
	want = append(want, application...)
	want = append(want, payload...)

	buffer := buf.NewSize(200)
	defer buffer.Release()
	err := writeOutgoingPacket(buffer, netip.MustParseAddrPort("127.0.0.1:1234"), netip.MustParseAddrPort("255.255.255.255:9876"), application, []byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buffer.Bytes(), want) {
		t.Fatalf("written\n%x\nthe endpoint's test has\n%x", buffer.Bytes(), want)
	}

	// IPv6 as it is, and an IPv4 address that arrives mapped into IPv6
	buffer.Reset()
	err = writeOutgoingPacket(buffer, netip.MustParseAddrPort("[::ffff:10.1.2.3]:7"), netip.MustParseAddrPort("[2001:db8::9]:53"), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	b := buffer.Bytes()
	if binary.BigEndian.Uint32(b) != 37 || len(b) != 4+37 ||
		!bytes.Equal(b[4:20], append(make([]byte, 12), 10, 1, 2, 3)) ||
		!bytes.Equal(b[22:38], netip.MustParseAddr("2001:db8::9").AsSlice()) || b[40] != 0 {
		t.Fatalf("IPv6 packet: %x", b)
	}

	// what the endpoint would drop is not sent
	buffer.Reset()
	if writeOutgoingPacket(buffer, netip.AddrPort{}, netip.AddrPort{}, "app", make([]byte, maxOutgoingLen-2)) == nil {
		t.Error("a packet too long for the endpoint was written")
	}
	big := buf.NewSize(70000)
	defer big.Release()
	if err = writeOutgoingPacket(big, netip.MustParseAddrPort("10.0.0.1:1"), netip.MustParseAddrPort("10.0.0.2:2"), "app", make([]byte, maxOutgoingLen-3)); err != nil {
		t.Error("the longest packet the endpoint takes: ", err)
	}
}

// The packet from the endpoint, as its encoder writes it
// (http_udp_codec.rs, encode_packet): length, source, destination, payload.
func TestIncomingPacketFormat(t *testing.T) {
	var stream []byte
	add := func(source, destination netip.AddrPort, payload string) {
		stream = binary.BigEndian.AppendUint32(stream, uint32(36+len(payload)))
		for _, address := range []netip.AddrPort{source, destination} {
			if address.Addr().Is4() {
				stream = append(stream, make([]byte, 12)...)
			}
			stream = append(stream, address.Addr().AsSlice()...)
			stream = binary.BigEndian.AppendUint16(stream, address.Port())
		}
		stream = append(stream, payload...)
	}
	add(netip.MustParseAddrPort("8.8.8.8:53"), netip.MustParseAddrPort("172.19.0.2:10001"), "an answer")
	add(netip.MustParseAddrPort("[2001:db8::9]:443"), netip.MustParseAddrPort("172.19.0.2:10002"), "")
	add(netip.MustParseAddrPort("[::2]:9"), netip.MustParseAddrPort("10.0.0.1:1"), "x")
	reader := bytes.NewReader(stream)
	for _, want := range []struct{ source, destination, payload string }{
		{"8.8.8.8:53", "172.19.0.2:10001", "an answer"},
		{"[2001:db8::9]:443", "172.19.0.2:10002", ""},
		// twelve zero bytes in front are read as IPv4, as the endpoint does
		{"0.0.0.2:9", "10.0.0.1:1", "x"},
	} {
		source, destination, payload, err := readIncomingPacket(reader)
		if err != nil {
			t.Fatal(err)
		}
		if source.String() != want.source || destination.String() != want.destination || string(payload.Bytes()) != want.payload {
			t.Errorf("read %v -> %v %q, written %v", source, destination, payload.Bytes(), want)
		}
		payload.Release()
	}
	if _, _, _, err := readIncomingPacket(reader); err != io.EOF {
		t.Error("at the end: ", err)
	}
	for name, broken := range map[string][]byte{
		"shorter than its header": append(binary.BigEndian.AppendUint32(nil, 20), make([]byte, 36)...),
		"impossibly long":         append(binary.BigEndian.AppendUint32(nil, 1<<20), make([]byte, 36)...),
		"cut off":                 append(binary.BigEndian.AppendUint32(nil, 50), make([]byte, 40)...),
	} {
		if _, _, _, err := readIncomingPacket(bytes.NewReader(broken)); err == nil {
			t.Errorf("%s: read without an error", name)
		}
	}
}

// testEndpoint answers as the endpoint does, as far as a client can tell
// (lib/src/http_downstream.rs): 407 without the right credentials, 200 for
// "_check", the UDP multiplexer for "_udp2", and a tunnel for everything
// else. A tunnel echoes; a UDP packet comes back from where it was sent to.
type testEndpoint struct {
	t           *testing.T
	certificate []byte
	address     M.Socksaddr
	closers     []func()

	access      sync.Mutex
	authorities []string
	versions    []int
	userAgents  []string
	apps        []string
	remotes     map[string]bool
	udpStreams  atomic.Int32
	dropUDP     atomic.Bool
}

func startEndpoint(t *testing.T, protocol string) *testEndpoint {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "vpn.example.com"},
		DNSNames:     []string{"vpn.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	rawCert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	e := &testEndpoint{
		t:           t,
		certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rawCert}),
		remotes:     make(map[string]bool),
	}
	tlsConfig := &stdtls.Config{Certificates: []stdtls.Certificate{{Certificate: [][]byte{rawCert}, PrivateKey: key}}}
	// "both" is HTTP/2 and HTTP/3 on one port number, as a real endpoint listens
	address := "127.0.0.1:0"
	if protocol != "http3" {
		h2Config := tlsConfig.Clone()
		h2Config.NextProtos = []string{"h2"}
		listener, err := stdtls.Listen("tcp", address, h2Config)
		if err != nil {
			t.Fatal(err)
		}
		server := &http.Server{Handler: http.HandlerFunc(e.serve)}
		go server.Serve(listener)
		e.address = M.SocksaddrFromNet(listener.Addr())
		address = listener.Addr().String()
		e.closers = append(e.closers, func() { server.Close() })
	}
	if protocol != "http2" {
		socket, err := net.ListenPacket("udp", address)
		if err != nil {
			t.Fatal(err)
		}
		server := &http3.Server{Handler: http.HandlerFunc(e.serve), TLSConfig: http3.ConfigureTLSConfig(tlsConfig)}
		go server.Serve(socket)
		e.address = M.SocksaddrFromNet(socket.LocalAddr())
		e.closers = append(e.closers, func() { server.Close(); socket.Close() })
	}
	t.Cleanup(e.stop)
	return e
}

func (e *testEndpoint) stop() {
	for _, closer := range e.closers {
		closer()
	}
	e.closers = nil
}

func (e *testEndpoint) serve(writer http.ResponseWriter, request *http.Request) {
	e.access.Lock()
	e.authorities = append(e.authorities, request.Host)
	e.versions = append(e.versions, request.ProtoMajor)
	e.userAgents = append(e.userAgents, request.Header.Get("User-Agent"))
	e.remotes[request.RemoteAddr] = true
	e.access.Unlock()
	if request.Header.Get("Proxy-Authorization") != testAuthorization {
		writer.Header().Set("Proxy-Authenticate", "Basic realm=Authorization Required")
		writer.WriteHeader(http.StatusProxyAuthRequired)
		return
	}
	if request.Method != http.MethodConnect {
		writer.WriteHeader(http.StatusBadGateway)
		return
	}
	control := http.NewResponseController(writer)
	switch request.Host {
	case "_check":
		writer.WriteHeader(http.StatusOK)
	case "_udp2":
		writer.WriteHeader(http.StatusOK)
		control.Flush()
		e.udpStreams.Add(1)
		e.multiplex(writer, control, request.Body)
	case "unreachable.example.org:80":
		// the endpoint could not reach the destination
		writer.WriteHeader(http.StatusBadGateway)
	case "slow.example.org:80":
		// a destination that takes long to answer the connection
		select {
		case <-request.Context().Done():
		case <-time.After(30 * time.Second):
		}
	default:
		writer.WriteHeader(http.StatusOK)
		control.Flush()
		buffer := make([]byte, 32*1024)
		for {
			n, err := request.Body.Read(buffer)
			if n > 0 {
				writer.Write(buffer[:n])
				control.Flush()
			}
			if err != nil {
				return
			}
		}
	}
}

// multiplex reads packets as the endpoint's decoder does and sends each back
// with source and destination swapped.
func (e *testEndpoint) multiplex(writer io.Writer, control *http.ResponseController, reader io.Reader) {
	for {
		var head [4 + 37]byte
		if _, err := io.ReadFull(reader, head[:]); err != nil {
			return
		}
		length := int(binary.BigEndian.Uint32(head[:4]))
		nameLen := int(head[40])
		if length < 37+nameLen {
			e.t.Error("a packet shorter than its header: ", length)
			return
		}
		rest := make([]byte, length-37)
		if _, err := io.ReadFull(reader, rest); err != nil {
			return
		}
		e.access.Lock()
		e.apps = append(e.apps, string(rest[:nameLen]))
		e.access.Unlock()
		payload := rest[nameLen:]
		if e.dropUDP.Load() {
			// the session is lost
			return
		}
		var reply []byte
		reply = binary.BigEndian.AppendUint32(reply, uint32(36+len(payload)))
		reply = append(reply, head[4+18:4+36]...) // the destination, as the source
		reply = append(reply, head[4:4+18]...)    // the source, as the destination
		reply = append(reply, payload...)
		if _, err := writer.Write(reply); err != nil {
			return
		}
		control.Flush()
	}
}

// client is an outbound as NewOutbound makes it, but for the dialer and the
// DNS: the system's dialer, and names that end in ".test" for addresses.
func (e *testEndpoint) client(t *testing.T, protocol string, password string) *Outbound {
	newTLSConfig := func() tls.Config {
		tlsConfig, err := tls.NewClientWithOptions(tls.ClientOptions{
			Context:       context.Background(),
			Logger:        log.NewNOPFactory().Logger(),
			ServerAddress: "vpn.example.com",
			Options: option.OutboundTLSOptions{
				Enabled:     true,
				ServerName:  "vpn.example.com",
				Certificate: []string{string(e.certificate)},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return tlsConfig
	}
	var err error
	h := &Outbound{
		Adapter: outbound.NewAdapter(C.TypeTrustTunnel, "test", []string{N.NetworkTCP, N.NetworkUDP}, nil),
		logger:  log.NewNOPFactory().Logger(),
	}
	authorization := credentials(testUser, password)
	var http3Session, http2Session session
	if protocol != "http2" {
		http3Session, err = newHTTP3Session(context.Background(), N.SystemDialer, e.address, newTLSConfig(), authorization, quicSettings{})
		if err != nil {
			t.Fatal(err)
		}
		h.session = http3Session
	}
	if protocol != "http3" {
		http2Session = newHTTP2Session(N.SystemDialer, e.address, newTLSConfig(), authorization, 0, 0)
		h.session = http2Session
	}
	if protocol == "auto" {
		h.session = newAutoSession(http3Session, http2Session)
	}
	h.udp = newUDPMultiplexer(func(ctx context.Context) (net.Conn, error) {
		return h.session.open(ctx, udpAuthority, udpAuthority)
	}, func(ctx context.Context, domain string) (netip.Addr, error) {
		switch domain {
		case "four.test":
			return netip.MustParseAddr("198.51.100.4"), nil
		case "six.test":
			return netip.MustParseAddr("2001:db8::6"), nil
		}
		return netip.Addr{}, errors.New("no such name")
	})
	t.Cleanup(func() { h.Close() })
	return h
}

func withTimeout(t *testing.T, timeout time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	t.Cleanup(cancel)
	return ctx
}

func echoStream(t *testing.T, conn net.Conn, size int) {
	t.Helper()
	data := make([]byte, size)
	rand.Read(data)
	conn.SetReadDeadline(time.Now().Add(20 * time.Second))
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

var protocols = []string{"http2", "http3"}

func TestTunnel(t *testing.T) {
	for _, protocol := range protocols {
		t.Run(protocol, func(t *testing.T) {
			endpoint := startEndpoint(t, protocol)
			h := endpoint.client(t, protocol, testPassword)
			for _, destination := range []string{"192.0.2.7:443", "[2001:db8::7]:8443", "example.org:80"} {
				conn, err := h.DialContext(withTimeout(t, 20*time.Second), N.NetworkTCP, M.ParseSocksaddr(destination))
				if err != nil {
					t.Fatal(destination, ": ", err)
				}
				echoStream(t, conn, 2*1024*1024)
				conn.Close()
			}
			// the other end may answer after this end is through with sending
			conn, err := h.DialContext(withTimeout(t, 20*time.Second), N.NetworkTCP, M.ParseSocksaddr("example.org:81"))
			if err != nil {
				t.Fatal(err)
			}
			conn.Write([]byte("all there is"))
			if err = conn.(N.WriteCloser).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			conn.SetReadDeadline(time.Now().Add(20 * time.Second))
			got, err := io.ReadAll(conn)
			if err != nil || string(got) != "all there is" {
				t.Fatalf("after CloseWrite: %q, %v", got, err)
			}
			conn.Close()

			endpoint.access.Lock()
			defer endpoint.access.Unlock()
			// the authority as the specification writes it, the user agent as the client's source builds it
			want := []string{"192.0.2.7:443", "[2001:db8::7]:8443", "example.org:80", "example.org:81"}
			if strings.Join(endpoint.authorities, " ") != strings.Join(want, " ") {
				t.Errorf("the endpoint saw the authorities %q", endpoint.authorities)
			}
			for _, agent := range endpoint.userAgents {
				if agent != platform()+" unknown" {
					t.Errorf("the endpoint saw the user agent %q", agent)
				}
			}
			if len(endpoint.remotes) != 1 {
				t.Errorf("%d connections to the endpoint were used for 4 tunnels", len(endpoint.remotes))
			}
		})
	}
}

func TestManyAtOnce(t *testing.T) {
	for _, protocol := range protocols {
		t.Run(protocol, func(t *testing.T) {
			endpoint := startEndpoint(t, protocol)
			h := endpoint.client(t, protocol, testPassword)
			var group sync.WaitGroup
			for range 40 {
				group.Add(1)
				go func() {
					defer group.Done()
					conn, err := h.DialContext(withTimeout(t, 20*time.Second), N.NetworkTCP, M.ParseSocksaddr("example.org:80"))
					if err != nil {
						t.Error(err)
						return
					}
					defer conn.Close()
					echoStream(t, conn, 200000)
				}()
			}
			group.Wait()
		})
	}
}

func TestPackets(t *testing.T) {
	for _, protocol := range protocols {
		t.Run(protocol, func(t *testing.T) {
			endpoint := startEndpoint(t, protocol)
			h := endpoint.client(t, protocol, testPassword)
			first, err := h.ListenPacket(withTimeout(t, 20*time.Second), M.ParseSocksaddr("192.0.2.7:5353"))
			if err != nil {
				t.Fatal(err)
			}
			second, err := h.ListenPacket(withTimeout(t, 20*time.Second), M.ParseSocksaddr("192.0.2.7:5353"))
			if err != nil {
				t.Fatal(err)
			}
			exchange := func(conn net.PacketConn, destination string, size int) {
				t.Helper()
				target := M.ParseSocksaddr(destination)
				payload := make([]byte, size)
				rand.Read(payload)
				err := conn.(N.NetPacketConn).WritePacket(buf.As(payload).ToOwned(), target)
				if err != nil {
					t.Fatalf("write %d bytes to %s: %v", size, destination, err)
				}
				conn.SetReadDeadline(time.Now().Add(20 * time.Second))
				received := buf.NewSize(65535)
				defer received.Release()
				source, err := conn.(N.NetPacketConn).ReadPacket(received)
				if err != nil {
					t.Fatalf("read %d bytes from %s: %v", size, destination, err)
				}
				if source != target || !bytes.Equal(received.Bytes(), payload) {
					t.Fatalf("a packet of %d bytes for %v came back as %d bytes from %v", size, target, received.Len(), source)
				}
			}
			// two connections with the same destination, each getting its own answers;
			// several destinations on one; names, which the packets cannot carry
			for _, size := range []int{1, 1200, 9000, 0, 65000} {
				exchange(first, "192.0.2.7:5353", size)
				exchange(second, "192.0.2.7:5353", size)
				exchange(first, "[2001:db8::9]:53", size)
				exchange(first, "four.test:4500", size)
				exchange(second, "six.test:443", size)
			}
			if streams := endpoint.udpStreams.Load(); streams != 1 {
				t.Errorf("%d UDP streams were opened for two connections", streams)
			}
			// a name nobody knows, a packet the endpoint would drop
			if _, err = first.WriteTo([]byte("x"), M.ParseSocksaddr("nowhere.test:1")); err == nil {
				t.Error("a packet for a name that cannot be looked up was sent")
			}
			if _, err = first.WriteTo(make([]byte, 65500), M.ParseSocksaddr("192.0.2.7:1")); err == nil {
				t.Error("a packet too long for the endpoint was sent")
			}
			// the plain methods, a read with nothing to read, and a closed connection
			if _, err = second.WriteTo([]byte("plain"), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 8), Port: 9}); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, 100)
			second.SetReadDeadline(time.Now().Add(20 * time.Second))
			n, source, err := second.ReadFrom(got)
			if err != nil || string(got[:n]) != "plain" || source.String() != "192.0.2.8:9" {
				t.Errorf("ReadFrom: %q from %v, %v", got[:n], source, err)
			}
			second.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			if _, _, err = second.ReadFrom(got); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Error("a read with nothing to read: ", err)
			}
			second.Close()
			if _, _, err = second.ReadFrom(got); !errors.Is(err, net.ErrClosed) {
				t.Error("a read on a closed connection: ", err)
			}
			if _, err = second.WriteTo([]byte("late"), M.ParseSocksaddr("192.0.2.7:1")); err == nil {
				t.Error("a write on a closed connection went out")
			}
			// the other connection is not touched by that
			exchange(first, "192.0.2.7:5353", 100)

			// the stream is lost: the next packet opens a new one, on the same connection
			endpoint.dropUDP.Store(true)
			first.WriteTo([]byte("lost"), M.ParseSocksaddr("192.0.2.7:1"))
			time.Sleep(300 * time.Millisecond)
			endpoint.dropUDP.Store(false)
			exchange(first, "192.0.2.7:5353", 100)
			if streams := endpoint.udpStreams.Load(); streams != 2 {
				t.Errorf("%d UDP streams in all, 2 were expected after one was lost", streams)
			}
			// with the last connection closed the stream is closed, and opened again for the next
			first.Close()
			third, err := h.ListenPacket(withTimeout(t, 20*time.Second), M.ParseSocksaddr("192.0.2.7:5353"))
			if err != nil {
				t.Fatal(err)
			}
			exchange(third, "192.0.2.7:5353", 100)
			third.Close()
			if streams := endpoint.udpStreams.Load(); streams != 3 {
				t.Errorf("%d UDP streams in all, 3 were expected", streams)
			}

			endpoint.access.Lock()
			defer endpoint.access.Unlock()
			for _, app := range endpoint.apps {
				if app != "" {
					t.Errorf("a packet named the application %q", app)
				}
			}
			udpAgents := 0
			for index, authority := range endpoint.authorities {
				if authority == "_udp2" {
					udpAgents++
					if endpoint.userAgents[index] != platform()+" _udp2" {
						t.Errorf("the UDP stream's user agent was %q", endpoint.userAgents[index])
					}
				}
			}
			if udpAgents != 3 {
				t.Errorf("%d requests for _udp2", udpAgents)
			}
		})
	}
}

// A UDP connection to one destination, as DialContext gives it.
func TestBoundPackets(t *testing.T) {
	endpoint := startEndpoint(t, "http2")
	h := endpoint.client(t, "http2", testPassword)
	conn, err := h.DialContext(withTimeout(t, 20*time.Second), N.NetworkUDP, M.ParseSocksaddr("four.test:53"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err = conn.Write([]byte("a question")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 100)
	n, err := conn.Read(got)
	if err != nil || string(got[:n]) != "a question" {
		t.Errorf("%q, %v", got[:n], err)
	}
}

func TestRefused(t *testing.T) {
	for _, protocol := range protocols {
		t.Run(protocol, func(t *testing.T) {
			endpoint := startEndpoint(t, protocol)
			// a wrong password: the endpoint's 407
			wrong := endpoint.client(t, protocol, "other")
			_, err := wrong.DialContext(withTimeout(t, 10*time.Second), N.NetworkTCP, M.ParseSocksaddr("example.org:80"))
			if !errors.Is(err, errAuthentication) {
				t.Error("with a wrong password: ", err)
			}
			packets, err := wrong.ListenPacket(withTimeout(t, 10*time.Second), M.ParseSocksaddr("192.0.2.7:53"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err = packets.WriteTo([]byte("x"), M.ParseSocksaddr("192.0.2.7:53")); !errors.Is(err, errAuthentication) {
				t.Error("a packet with a wrong password: ", err)
			}
			packets.Close()

			h := endpoint.client(t, protocol, testPassword)
			// a destination the endpoint cannot reach: its status is the error
			_, err = h.DialContext(withTimeout(t, 10*time.Second), N.NetworkTCP, M.ParseSocksaddr("unreachable.example.org:80"))
			if err == nil || !strings.Contains(err.Error(), "502") {
				t.Error("an unreachable destination: ", err)
			}
			// a destination that takes longer than the caller waits
			started := time.Now()
			_, err = h.DialContext(withTimeout(t, 2*time.Second), N.NetworkTCP, M.ParseSocksaddr("slow.example.org:80"))
			if err == nil {
				t.Error("a tunnel was opened to a destination that did not answer")
			}
			if time.Since(started) > 4*time.Second {
				t.Error("the dial went on for ", time.Since(started), " after its 2 seconds were over")
			}
			// none of that broke the session
			conn, err := h.DialContext(withTimeout(t, 10*time.Second), N.NetworkTCP, M.ParseSocksaddr("example.org:80"))
			if err != nil {
				t.Fatal("after the refusals: ", err)
			}
			echoStream(t, conn, 1000)
			conn.Close()
		})
	}
}

func TestReconnect(t *testing.T) {
	for _, protocol := range protocols {
		t.Run(protocol, func(t *testing.T) {
			endpoint := startEndpoint(t, protocol)
			h := endpoint.client(t, protocol, testPassword)
			dial := func(step string) net.Conn {
				conn, err := h.DialContext(withTimeout(t, 20*time.Second), N.NetworkTCP, M.ParseSocksaddr("example.org:80"))
				if err != nil {
					t.Fatal(step, ": ", err)
				}
				echoStream(t, conn, 1000)
				return conn
			}
			old := dial("first")
			// the network changed: what was open is gone, the next tunnel gets a new connection
			h.InterfaceUpdated(context.Background())
			old.SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, err := old.Read(make([]byte, 1)); err == nil {
				t.Error("a tunnel outlived its connection")
			}
			old.Close()
			dial("after the network change").Close()
			endpoint.access.Lock()
			connections := len(endpoint.remotes)
			endpoint.access.Unlock()
			if connections != 2 {
				t.Errorf("%d connections to the endpoint, 2 were expected", connections)
			}
			// idle connections are closed on request, and a new one is opened when needed
			h.SetKeepIdleConnections(false)
			dial("with idle connections not kept").Close()
			time.Sleep(100 * time.Millisecond)
			dial("after that one was closed for being idle").Close()
		})
	}
}

func TestEndpointGone(t *testing.T) {
	for _, protocol := range protocols {
		t.Run(protocol, func(t *testing.T) {
			endpoint := startEndpoint(t, protocol)
			h := endpoint.client(t, protocol, testPassword)
			endpoint.stop()
			started := time.Now()
			_, err := h.DialContext(withTimeout(t, 3*time.Second), N.NetworkTCP, M.ParseSocksaddr("example.org:80"))
			if err == nil {
				t.Error("a tunnel was opened with no endpoint there")
			}
			if time.Since(started) > 5*time.Second {
				t.Error("the dial went on for ", time.Since(started), " after its 3 seconds were over")
			}
		})
	}
}

func TestCredentials(t *testing.T) {
	// the example of the deep link specification
	if got := credentials(testUser, testPassword); got != testAuthorization {
		t.Error(got)
	}
	if got := userAgent(""); got != platform()+" unknown" {
		t.Error(got)
	}
	if got := userAgent("chrome.exe"); got != platform()+" chrome.exe" {
		t.Error(got)
	}
}

// "auto": HTTP/3 where it gets through, HTTP/2 where it does not, and the
// choice is kept.
func TestAutoProtocol(t *testing.T) {
	for _, c := range []struct {
		serves string
		want   int
	}{{"both", 3}, {"http2", 2}, {"http3", 3}} {
		t.Run("endpoint with "+c.serves, func(t *testing.T) {
			endpoint := startEndpoint(t, c.serves)
			h := endpoint.client(t, "auto", testPassword)
			started := time.Now()
			conn, err := h.DialContext(withTimeout(t, 20*time.Second), N.NetworkTCP, M.ParseSocksaddr("example.org:80"))
			if err != nil {
				t.Fatal(err)
			}
			echoStream(t, conn, 100000)
			conn.Close()
			if took := time.Since(started); took > 5*time.Second {
				t.Error("the first tunnel took ", took)
			}
			// once chosen, no second is waited for the other protocol
			started = time.Now()
			for range 5 {
				conn, err = h.DialContext(withTimeout(t, 20*time.Second), N.NetworkTCP, M.ParseSocksaddr("example.org:80"))
				if err != nil {
					t.Fatal(err)
				}
				echoStream(t, conn, 1000)
				conn.Close()
			}
			if took := time.Since(started); took > 900*time.Millisecond {
				t.Error("five more tunnels took ", took, ": the choice was not kept")
			}
			// UDP goes the same way
			packets, err := h.ListenPacket(withTimeout(t, 20*time.Second), M.ParseSocksaddr("192.0.2.7:53"))
			if err != nil {
				t.Fatal(err)
			}
			packets.WriteTo([]byte("a question"), M.ParseSocksaddr("192.0.2.7:53"))
			packets.SetReadDeadline(time.Now().Add(10 * time.Second))
			got := make([]byte, 100)
			n, _, err := packets.ReadFrom(got)
			if err != nil || string(got[:n]) != "a question" {
				t.Errorf("UDP: %q, %v", got[:n], err)
			}
			packets.Close()

			endpoint.access.Lock()
			defer endpoint.access.Unlock()
			last := endpoint.versions[len(endpoint.versions)-6:]
			for _, version := range last {
				if version != c.want {
					t.Errorf("the endpoint was reached over HTTP/%d, HTTP/%d was expected: %v", version, c.want, endpoint.versions)
					break
				}
			}
		})
	}
	t.Run("a wrong password", func(t *testing.T) {
		endpoint := startEndpoint(t, "both")
		h := endpoint.client(t, "auto", "other")
		_, err := h.DialContext(withTimeout(t, 10*time.Second), N.NetworkTCP, M.ParseSocksaddr("example.org:80"))
		if !errors.Is(err, errAuthentication) {
			t.Error(err)
		}
	})
	t.Run("no endpoint", func(t *testing.T) {
		endpoint := startEndpoint(t, "both")
		h := endpoint.client(t, "auto", testPassword)
		endpoint.stop()
		started := time.Now()
		_, err := h.DialContext(withTimeout(t, 4*time.Second), N.NetworkTCP, M.ParseSocksaddr("example.org:80"))
		if err == nil {
			t.Error("a tunnel was opened with no endpoint there")
		}
		if time.Since(started) > 6*time.Second {
			t.Error("the dial went on for ", time.Since(started))
		}
	})
	t.Run("the chosen protocol stops working", func(t *testing.T) {
		endpoint := startEndpoint(t, "both")
		h := endpoint.client(t, "auto", testPassword)
		conn, err := h.DialContext(withTimeout(t, 20*time.Second), N.NetworkTCP, M.ParseSocksaddr("example.org:80"))
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		// HTTP/3 goes away, HTTP/2 stays
		endpoint.closers[1]()
		h.session.(*autoSession).http3.reset()
		started := time.Now()
		conn, err = h.DialContext(withTimeout(t, 25*time.Second), N.NetworkTCP, M.ParseSocksaddr("example.org:80"))
		if err != nil {
			t.Fatal("after HTTP/3 went away: ", err)
		}
		if took := time.Since(started); took > 4*time.Second {
			t.Error("the change to HTTP/2 took ", took)
		}
		echoStream(t, conn, 1000)
		conn.Close()
		endpoint.access.Lock()
		defer endpoint.access.Unlock()
		if first, last := endpoint.versions[0], endpoint.versions[len(endpoint.versions)-1]; first != 3 || last != 2 {
			t.Errorf("first over HTTP/%d, then over HTTP/%d", first, last)
		}
	})
}

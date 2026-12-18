//go:build with_quic

package juicity

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	stdtls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var (
	testUUID     = [16]byte{0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55}
	testPassword = "secret"
)

// testServer is a Juicity server as the specification describes it, as far
// as a client can tell: it checks the authentication, then echoes TCP
// streams until the client ends its side, and sends UDP packets back as from
// the address they were for.
type testServer struct {
	t           *testing.T
	listener    *quic.Listener
	certificate []byte // PEM
	rawCert     []byte

	connections atomic.Int32
	streams     atomic.Int32
	refused     atomic.Int32
	access      sync.Mutex
	conns       []*quic.Conn
}

func startTestServer(t *testing.T, maxStreams int64) *testServer {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "juicity.test"},
		DNSNames:     []string{"juicity.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	rawCert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := quic.Listen(socket, &stdtls.Config{
		Certificates: []stdtls.Certificate{{Certificate: [][]byte{rawCert}, PrivateKey: key}},
		NextProtos:   []string{"h3"},
		MinVersion:   stdtls.VersionTLS13,
	}, &quic.Config{MaxIncomingStreams: maxStreams, MaxIncomingUniStreams: 8, MaxIdleTimeout: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	s := &testServer{
		t:           t,
		listener:    listener,
		certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rawCert}),
		rawCert:     rawCert,
	}
	t.Cleanup(func() {
		listener.Close()
		socket.Close()
	})
	go func() {
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			s.connections.Add(1)
			s.access.Lock()
			s.conns = append(s.conns, conn)
			s.access.Unlock()
			go s.serve(conn)
		}
	}()
	return s
}

func (s *testServer) address() M.Socksaddr {
	return M.SocksaddrFromNet(s.listener.Addr())
}

// dropConnections ends every QUIC connection, as a server restart would.
func (s *testServer) dropConnections() {
	s.access.Lock()
	defer s.access.Unlock()
	for _, conn := range s.conns {
		conn.CloseWithError(0x10, "dropped")
	}
	s.conns = nil
}

func (s *testServer) serve(conn *quic.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	authStream, err := conn.AcceptUniStream(ctx)
	cancel()
	if err != nil {
		conn.CloseWithError(1, "no authentication")
		return
	}
	request := make([]byte, authenticateLen)
	_, err = io.ReadFull(authStream, request)
	state := conn.ConnectionState()
	token, _ := state.TLS.ExportKeyingMaterial(string(testUUID[:]), []byte(testPassword), 32)
	if err != nil || request[0] != protocolVersion || request[1] != commandAuthenticate ||
		!bytes.Equal(request[2:18], testUUID[:]) || !bytes.Equal(request[18:], token) {
		s.refused.Add(1)
		conn.CloseWithError(2, "authentication failed")
		return
	}
	for {
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			return
		}
		s.streams.Add(1)
		go s.proxy(stream)
	}
}

func (s *testServer) proxy(stream *quic.Stream) {
	defer stream.Close()
	var network [1]byte
	_, err := io.ReadFull(stream, network[:])
	if err != nil {
		return
	}
	_, err = M.SocksaddrSerializer.ReadAddrPort(stream)
	if err != nil {
		return
	}
	switch network[0] {
	case networkTCP:
		io.Copy(stream, stream)
	case networkUDP:
		for {
			destination, err := M.SocksaddrSerializer.ReadAddrPort(stream)
			if err != nil {
				return
			}
			var length [2]byte
			if _, err = io.ReadFull(stream, length[:]); err != nil {
				return
			}
			payload := make([]byte, binary.BigEndian.Uint16(length[:]))
			if _, err = io.ReadFull(stream, payload); err != nil {
				return
			}
			reply := buf.NewSize(M.SocksaddrSerializer.AddrPortLen(destination) + 2 + len(payload))
			M.SocksaddrSerializer.WriteAddrPort(reply, destination)
			reply.Write(length[:])
			reply.Write(payload)
			_, err = stream.Write(reply.Bytes())
			reply.Release()
			if err != nil {
				return
			}
		}
	default:
		stream.CancelWrite(3)
	}
}

func (s *testServer) client(t *testing.T, password string, change func(tlsOptions *option.OutboundTLSOptions, options *clientOptions)) *client {
	tlsOptions := option.OutboundTLSOptions{
		Enabled:     true,
		ServerName:  "juicity.test",
		ALPN:        []string{"h3"},
		Certificate: []string{string(s.certificate)},
	}
	options := clientOptions{
		Context:       context.Background(),
		Dialer:        N.SystemDialer,
		ServerAddress: s.address(),
		UUID:          testUUID,
		Password:      password,
	}
	if change != nil {
		change(&tlsOptions, &options)
	}
	tlsConfig, err := tls.NewClientWithOptions(tls.ClientOptions{
		Context:       context.Background(),
		Logger:        log.NewNOPFactory().Logger(),
		ServerAddress: "juicity.test",
		Options:       tlsOptions,
	})
	if err != nil {
		t.Fatal(err)
	}
	if options.TLSConfig == nil {
		options.TLSConfig = tlsConfig
	}
	c, err := newClient(options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.closeWithError(net.ErrClosed) })
	return c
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

func TestStream(t *testing.T) {
	server := startTestServer(t, 100)
	for _, congestion := range []string{"", "bbr", "cubic", "new_reno"} {
		c := server.client(t, testPassword, func(_ *option.OutboundTLSOptions, options *clientOptions) {
			options.CongestionControl = congestion
		})
		for _, destination := range []string{"192.0.2.7", "2001:db8::7", "stream.example.org"} {
			conn, err := c.dialConn(withTimeout(t, 20*time.Second), M.ParseSocksaddrHostPort(destination, 443))
			if err != nil {
				t.Fatal(congestion, " ", destination, ": ", err)
			}
			if !conn.(N.EarlyConn).NeedHandshake() {
				t.Error("the request counts as sent before anything was written")
			}
			echoStream(t, conn, 2*1024*1024)
			if conn.(N.EarlyConn).NeedHandshake() {
				t.Error("the request counts as not sent after a write")
			}
			conn.Close()
		}
	}
}

// The other end may answer after this end is through with sending.
func TestHalfClose(t *testing.T) {
	server := startTestServer(t, 100)
	c := server.client(t, testPassword, nil)
	conn, err := c.dialConn(withTimeout(t, 20*time.Second), M.ParseSocksaddrHostPort("example.org", 80))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	_, err = conn.Write([]byte("all there is"))
	if err != nil {
		t.Fatal(err)
	}
	err = conn.(N.WriteCloser).CloseWrite()
	if err != nil {
		t.Fatal(err)
	}
	// the server echoes and, having seen the end, ends its side too
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "all there is" {
		t.Fatalf("after CloseWrite: %q, %v", got, err)
	}

	// with nothing written before, the request still goes out
	conn, err = c.dialConn(withTimeout(t, 20*time.Second), M.ParseSocksaddrHostPort("example.org", 80))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	before := server.streams.Load()
	err = conn.(N.WriteCloser).CloseWrite()
	if err != nil {
		t.Fatal(err)
	}
	got, err = io.ReadAll(conn)
	if err != nil || len(got) != 0 {
		t.Fatalf("after CloseWrite alone: %q, %v", got, err)
	}
	if server.streams.Load() != before+1 {
		t.Error("the server saw no stream for a connection that was only closed for writing")
	}
}

func TestPackets(t *testing.T) {
	server := startTestServer(t, 100)
	c := server.client(t, testPassword, nil)
	for _, first := range []string{"192.0.2.7", "2001:db8::7", "packets.example.org"} {
		conn, err := c.listenPacket(withTimeout(t, 20*time.Second), M.ParseSocksaddrHostPort(first, 5353))
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(20 * time.Second))
		// one connection, several destinations
		for _, destination := range []M.Socksaddr{
			M.ParseSocksaddrHostPort(first, 5353),
			M.ParseSocksaddrHostPort("198.51.100.9", 9),
			M.ParseSocksaddrHostPort("other.example.org", 4500),
			M.ParseSocksaddrHostPort("2001:db8::9", 53),
		} {
			for _, size := range []int{1, 1200, 9000, 0, 65535} {
				payload := make([]byte, size)
				rand.Read(payload)
				// once with the room the connection asks for, once without
				buffer := buf.NewSize(conn.FrontHeadroom() + size)
				buffer.Resize(conn.FrontHeadroom(), 0)
				buffer.Write(payload)
				if size == 1200 {
					buffer = buf.As(bytes.Clone(payload))
				}
				err = conn.WritePacket(buffer, destination)
				if err != nil {
					t.Fatalf("write %d bytes: %v", size, err)
				}
				received := buf.NewSize(65535)
				source, err := conn.ReadPacket(received)
				if err != nil {
					t.Fatalf("read %d bytes: %v", size, err)
				}
				if source != destination || !bytes.Equal(received.Bytes(), payload) {
					t.Fatalf("a packet of %d bytes for %v came back as %d bytes from %v", size, destination, received.Len(), source)
				}
				received.Release()
			}
		}
		// the plain methods, and a packet too long for the caller's buffer
		destination := M.ParseSocksaddrHostPort("198.51.100.9", 9)
		conn.WriteTo(make([]byte, 3000), destination)
		conn.WriteTo([]byte("the next one"), destination)
		small := make([]byte, 500)
		_, _, err = conn.ReadFrom(small)
		if err != io.ErrShortBuffer {
			t.Fatal("a packet longer than the buffer: ", err)
		}
		n, source, err := conn.ReadFrom(small)
		if err != nil || string(small[:n]) != "the next one" || M.SocksaddrFromNet(source).Unwrap() != destination {
			t.Fatalf("the packet after it: %q from %v, %v", small[:n], source, err)
		}
		_, err = conn.WriteTo(make([]byte, 65536), destination)
		if err == nil {
			t.Error("a packet too long for the format was sent")
		}
		conn.Close()
	}
}

// A server lets only so many streams be open on one connection: the rest go
// to further connections, and nothing fails.
func TestStreamLimit(t *testing.T) {
	server := startTestServer(t, 3)
	c := server.client(t, testPassword, nil)
	var conns []net.Conn
	for index := range 8 {
		conn, err := c.dialConn(withTimeout(t, 20*time.Second), M.ParseSocksaddrHostPort("example.org", 80))
		if err != nil {
			t.Fatalf("connection %d: %v", index, err)
		}
		echoStream(t, conn, 1000)
		conns = append(conns, conn)
	}
	if connections := server.connections.Load(); connections != 3 {
		t.Errorf("8 streams with 3 to a connection: %d connections", connections)
	}
	// those opened before the limit was hit still work
	for _, conn := range conns {
		echoStream(t, conn, 1000)
	}
	// once everything is closed, the connections that took no more are gone
	for _, conn := range conns {
		conn.Close()
	}
	conn, err := c.dialConn(withTimeout(t, 20*time.Second), M.ParseSocksaddrHostPort("example.org", 80))
	if err != nil {
		t.Fatal(err)
	}
	echoStream(t, conn, 1000)
	conn.Close()
	if connections := server.connections.Load(); connections != 3 {
		t.Errorf("after closing: %d connections were opened in all, the last one should have been used again", connections)
	}
}

func TestManyAtOnce(t *testing.T) {
	server := startTestServer(t, 10)
	c := server.client(t, testPassword, nil)
	var group sync.WaitGroup
	for range 40 {
		group.Add(1)
		go func() {
			defer group.Done()
			conn, err := c.dialConn(withTimeout(t, 20*time.Second), M.ParseSocksaddrHostPort("example.org", 80))
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			echoStream(t, conn, 200000)
		}()
	}
	group.Wait()
}

func TestWrongPassword(t *testing.T) {
	server := startTestServer(t, 100)
	c := server.client(t, "other", nil)
	// Nothing answers the authentication: the stream opens, and then the
	// server ends the connection.
	conn, err := c.dialConn(withTimeout(t, 10*time.Second), M.ParseSocksaddrHostPort("example.org", 80))
	if err == nil {
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		conn.Write([]byte("anyone"))
		_, err = conn.Read(make([]byte, 10))
		conn.Close()
	}
	if err == nil {
		t.Error("the server answered a client with a wrong password")
	}
	if server.refused.Load() == 0 || server.streams.Load() != 0 {
		t.Errorf("the server refused %d connections and served %d streams", server.refused.Load(), server.streams.Load())
	}
}

func TestReconnect(t *testing.T) {
	server := startTestServer(t, 100)
	c := server.client(t, testPassword, nil)
	destination := M.ParseSocksaddrHostPort("example.org", 80)
	dial := func(step string) net.Conn {
		conn, err := c.dialConn(withTimeout(t, 20*time.Second), destination)
		if err != nil {
			t.Fatal(step, ": ", err)
		}
		echoStream(t, conn, 1000)
		return conn
	}
	old := dial("first")
	// the server drops the connection: the old stream fails, a new one works
	server.dropConnections()
	old.SetDeadline(time.Now().Add(10 * time.Second))
	_, err := old.Read(make([]byte, 1))
	if err == nil {
		t.Error("a stream outlived its connection")
	}
	old.Close()
	dial("after the server dropped the connection").Close()
	// the network changed
	conn := dial("before the network change")
	c.closeWithError(net.ErrClosed)
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, err = conn.Read(make([]byte, 1))
	if err == nil {
		t.Error("a stream outlived the client's connection")
	}
	conn.Close()
	dial("after the network change").Close()
	if connections := server.connections.Load(); connections != 3 {
		t.Errorf("%d connections were opened, 3 were needed", connections)
	}
	// idle connections are closed on request
	c.setKeepIdleConnections(false)
	dial("with idle connections not kept").Close()
	dial("after that one was closed for being idle").Close()
	if connections := server.connections.Load(); connections != 5 {
		t.Errorf("%d connections were opened, 5 were expected with idle ones not kept", connections)
	}
}

func TestServerGone(t *testing.T) {
	server := startTestServer(t, 100)
	c := server.client(t, testPassword, nil)
	address := server.address()
	server.listener.Close()
	started := time.Now()
	_, err := c.dialConn(withTimeout(t, 3*time.Second), M.ParseSocksaddrHostPort("example.org", 80))
	if err == nil {
		t.Error("a connection to ", address, " was opened with no server there")
	}
	if time.Since(started) > 5*time.Second {
		t.Error("the dial went on for ", time.Since(started), " after its 3 seconds were over")
	}
}

func TestPin(t *testing.T) {
	server := startTestServer(t, 100)
	hash := sha256.Sum256(server.rawCert)
	if !bytes.Equal(certChainHash([][]byte{server.rawCert}), hash[:]) {
		t.Fatal("the hash of a chain of one is not the hash of the certificate")
	}
	second := sha256.Sum256([]byte("second"))
	joined := sha256.Sum256(append(hash[:], second[:]...))
	if !bytes.Equal(certChainHash([][]byte{server.rawCert, []byte("second")}), joined[:]) {
		t.Fatal("the hash of a chain of two")
	}
	for _, pin := range []string{
		base64.URLEncoding.EncodeToString(hash[:]),
		base64.StdEncoding.EncodeToString(hash[:]),
		base64.RawURLEncoding.EncodeToString(hash[:]),
		hex.EncodeToString(hash[:]),
	} {
		decoded, err := decodePin(pin)
		if err != nil || !bytes.Equal(decoded, hash[:]) {
			t.Errorf("pin %q: %x, %v", pin, decoded, err)
		}
	}
	for _, pin := range []string{"", "abc", hex.EncodeToString(hash[:16]), "not a hash at all, but long enough to look like one maybe?"} {
		if _, err := decodePin(pin); err == nil {
			t.Errorf("pin %q was taken", pin)
		}
	}

	// a pin, with no certificate to trust
	for _, c := range []struct {
		pin  []byte
		work bool
	}{{hash[:], true}, {second[:], false}} {
		var tlsConfig tls.Config
		client := server.client(t, testPassword, func(tlsOptions *option.OutboundTLSOptions, options *clientOptions) {
			tlsOptions.Certificate = nil
			var err error
			tlsConfig, err = tls.NewClientWithOptions(tls.ClientOptions{
				Context: context.Background(), Logger: log.NewNOPFactory().Logger(), ServerAddress: "juicity.test", Options: *tlsOptions,
			})
			if err != nil {
				t.Fatal(err)
			}
			err = pinCertChain(tlsConfig, hex.EncodeToString(c.pin))
			if err != nil {
				t.Fatal(err)
			}
			options.TLSConfig = tlsConfig
		})
		conn, err := client.dialConn(withTimeout(t, 10*time.Second), M.ParseSocksaddrHostPort("example.org", 80))
		if c.work {
			if err != nil {
				t.Fatal("with the right pin: ", err)
			}
			echoStream(t, conn, 1000)
			conn.Close()
		} else if err == nil {
			conn.Close()
			t.Error("a connection was opened with another pin")
		}
	}
	// without a pin and without the certificate the server is not trusted
	untrusting := server.client(t, testPassword, func(tlsOptions *option.OutboundTLSOptions, _ *clientOptions) {
		tlsOptions.Certificate = nil
	})
	conn, err := untrusting.dialConn(withTimeout(t, 10*time.Second), M.ParseSocksaddrHostPort("example.org", 80))
	if err == nil {
		conn.Close()
		t.Error("a server with an unknown certificate was trusted")
	}
}

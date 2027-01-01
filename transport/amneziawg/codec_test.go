package amneziawg

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

// wire is the network between two PacketConns: what one writes the other reads.
type wire struct {
	packets chan []byte
	closed  chan struct{}
}

func newWire() *wire {
	return &wire{packets: make(chan []byte, 256), closed: make(chan struct{})}
}

// patience is how long a read waits for a packet: a test that expects one
// which was dropped fails instead of standing still.
var patience = 5 * time.Second

func (w *wire) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case packet := <-w.packets:
		return copy(p, packet), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}, nil
	case <-w.closed:
		return 0, nil, io.EOF
	case <-time.After(patience):
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (w *wire) WriteTo(p []byte, _ net.Addr) (int, error) {
	w.packets <- bytes.Clone(p)
	return len(p), nil
}

func (w *wire) take(t *testing.T) []byte {
	t.Helper()
	select {
	case packet := <-w.packets:
		return packet
	default:
		t.Fatal("nothing was sent")
		return nil
	}
}

func (w *wire) Close() error                     { close(w.closed); return nil }
func (w *wire) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (w *wire) SetDeadline(time.Time) error      { return nil }
func (w *wire) SetReadDeadline(time.Time) error  { return nil }
func (w *wire) SetWriteDeadline(time.Time) error { return nil }

type party struct {
	private, public [32]byte
}

func newParty(t *testing.T) party {
	var p party
	rand.Read(p.private[:])
	public, err := curve25519.X25519(p.private[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	p.public = [32]byte(public)
	return p
}

// handshake is a handshake message as a WireGuard device makes it: its type,
// a body, and the checksum for the one it is sent to.
func handshake(kind int, to party) []byte {
	message := make([]byte, messageSize[kind])
	rand.Read(message)
	binary.LittleEndian.PutUint32(message, uint32(kind+1))
	key := labelled("mac1----", to.public)
	sum := mac(key[:], message[:len(message)-2*macSize])
	copy(message[len(message)-2*macSize:], sum[:])
	clear(message[len(message)-macSize:])
	return message
}

// answer is a response to an initiation of this side, as the other side's
// device makes it: it names the initiation's number.
func answer(initiation []byte, to party) []byte {
	message := handshake(kindResponse, to)
	copy(message[8:12], initiation[4:8])
	key := labelled("mac1----", to.public)
	sum := mac(key[:], message[:len(message)-2*macSize])
	copy(message[len(message)-2*macSize:], sum[:])
	return message
}

func transport(size int) []byte {
	message := make([]byte, transportSize+size)
	rand.Read(message)
	binary.LittleEndian.PutUint32(message, uint32(kindTransport+1))
	return message
}

var destination = M.ParseSocksaddrHostPort("127.0.0.1", 1)

func write(t *testing.T, conn *PacketConn, message []byte) {
	t.Helper()
	err := conn.WritePacket(buf.As(bytes.Clone(message)).ToOwned(), destination)
	if err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, conn *PacketConn) []byte {
	t.Helper()
	buffer := buf.NewSize(2048)
	defer buffer.Release()
	_, err := conn.ReadPacket(buffer)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Clone(buffer.Bytes())
}

var full = Options{
	JunkPacketCount: 4, JunkPacketMinSize: 40, JunkPacketMaxSize: 70,
	Padding:          [4]int{15, 68, 21, 9},
	Header:           [4]string{"1020325451", "3288052141-3288052200", "1766607858", "2528465083"},
	SignaturePackets: [5]string{"<b 0xc0ffee><r 16><t>", "", "<rc 8><rd 4><c>"},
}

// What a device writes arrives at the other device as it was, and on the wire
// it has AmneziaWG's form: the padding, the numbers, a checksum that fits the
// bytes as they are sent, and the packets before a handshake.
func TestCodecRoundTrip(t *testing.T) {
	client, server := newParty(t), newParty(t)
	clientCodec, err := NewCodec(full, client.private, [][32]byte{server.public})
	if err != nil {
		t.Fatal(err)
	}
	serverCodec, err := NewCodec(full, server.private, [][32]byte{client.public})
	if err != nil {
		t.Fatal(err)
	}
	if clientCodec.Plain() {
		t.Fatal("these settings change something")
	}
	up, down := newWire(), newWire()
	clientConn := NewPacketConn(pair{up, down}, clientCodec)
	serverConn := NewPacketConn(pair{down, up}, serverCodec)

	// the initiation, with what goes before it
	initiation := handshake(kindInitiation, server)
	write(t, clientConn, initiation)
	first := up.take(t)
	if len(first) != 3+16+4 || !bytes.HasPrefix(first, []byte{0xc0, 0xff, 0xee}) {
		t.Fatalf("first signature packet: % x", first)
	}
	second := up.take(t)
	if len(second) != 8+4+8 || strings.Trim(string(second[:8]), letters) != "" || strings.Trim(string(second[8:12]), digits) != "" {
		t.Fatalf("second signature packet: %q", second)
	}
	if binary.BigEndian.Uint64(second[12:]) != 2 {
		t.Fatalf("it is the second packet sent: % x", second[12:])
	}
	var junk [][]byte
	for range 4 {
		packet := up.take(t)
		if len(packet) < 40 || len(packet) > 70 {
			t.Fatalf("junk of %d bytes", len(packet))
		}
		junk = append(junk, packet)
	}
	sent := up.take(t)
	if len(sent) != 15+initiationSize {
		t.Fatalf("initiation of %d bytes on the wire", len(sent))
	}
	if binary.LittleEndian.Uint32(sent[15:]) != 1020325451 {
		t.Fatalf("initiation's number: %d", binary.LittleEndian.Uint32(sent[15:]))
	}
	key := labelled("mac1----", server.public)
	if sum := mac(key[:], sent[15:15+116]); !bytes.Equal(sum[:], sent[15+116:15+132]) {
		t.Fatal("the checksum on the wire does not fit the bytes on the wire")
	}
	if !bytes.Equal(sent[15+8:15+116], initiation[8:116]) {
		t.Fatal("the message's body was changed")
	}
	// the server reads past everything that is not a message
	for _, packet := range append([][]byte{first, second}, junk...) {
		up.packets <- packet
	}
	up.packets <- sent
	if got := read(t, serverConn); !bytes.Equal(got, initiation) {
		t.Fatalf("the server's device gets\n% x\nwant\n% x", got, initiation)
	}

	// the response the other way
	response := answer(initiation, client)
	write(t, serverConn, response)
	sent = down.take(t)
	number := binary.LittleEndian.Uint32(sent[68:])
	if len(sent) != 68+responseSize || number < 3288052141 || number > 3288052200 {
		t.Fatalf("response on the wire: %d bytes, number %d", len(sent), number)
	}
	down.packets <- sent
	if got := read(t, clientConn); !bytes.Equal(got, response) {
		t.Fatal("the client's device gets another response")
	}

	// data both ways, an empty packet (keepalive) too
	for _, size := range []int{0, 1, 1200} {
		data := transport(size)
		write(t, clientConn, data)
		sent = up.take(t)
		if len(sent) != 9+len(data) || binary.LittleEndian.Uint32(sent[9:]) != 2528465083 || !bytes.Equal(sent[13:], data[4:]) {
			t.Fatalf("transport packet of %d on the wire: %d bytes", len(data), len(sent))
		}
		up.packets <- sent
		if got := read(t, serverConn); !bytes.Equal(got, data) {
			t.Fatalf("transport packet of %d bytes arrives changed", len(data))
		}
	}

	// a message for someone else's key never reaches the device
	stranger := newParty(t)
	strange, err := NewCodec(full, stranger.private, [][32]byte{server.public})
	if err != nil {
		t.Fatal(err)
	}
	strangeConn := NewPacketConn(pair{up, down}, strange)
	write(t, strangeConn, handshake(kindInitiation, stranger))
	write(t, clientConn, transport(5))
	if got := read(t, serverConn); len(got) != transportSize+5 {
		t.Fatalf("the server's device gets %d bytes", len(got))
	}
}

// pair reads from one wire and writes to the other.
type pair struct {
	out, in *wire
}

func (p pair) ReadFrom(b []byte) (int, net.Addr, error)     { return p.in.ReadFrom(b) }
func (p pair) WriteTo(b []byte, addr net.Addr) (int, error) { return p.out.WriteTo(b, addr) }
func (p pair) Close() error                                 { return nil }
func (p pair) LocalAddr() net.Addr                          { return &net.UDPAddr{} }
func (p pair) SetDeadline(time.Time) error                  { return nil }
func (p pair) SetReadDeadline(time.Time) error              { return nil }
func (p pair) SetWriteDeadline(time.Time) error             { return nil }

// A server under load answers with a cookie sealed to the checksum it saw on
// the wire. The codec keeps it, and the next handshake carries the second
// checksum made with it; the device never sees the reply.
func TestCodecCookie(t *testing.T) {
	client, server := newParty(t), newParty(t)
	codec, err := NewCodec(full, client.private, [][32]byte{server.public})
	if err != nil {
		t.Fatal(err)
	}
	up, down := newWire(), newWire()
	conn := NewPacketConn(pair{up, down}, codec)
	write(t, conn, handshake(kindInitiation, server))
	var sent []byte
	for range 2 + 4 + 1 {
		sent = up.take(t)
	}
	message := sent[15:]
	if !bytes.Equal(message[132:], make([]byte, macSize)) {
		t.Fatal("no cookie yet: the second checksum is empty")
	}

	// the reply, as AmneziaWG's server makes it
	cookie := make([]byte, macSize)
	rand.Read(cookie)
	secret := labelled("cookie--", server.public)
	aead, _ := chacha20poly1305.NewX(secret[:])
	reply := make([]byte, 21+8+24, 21+cookieSize)
	rand.Read(reply)
	binary.LittleEndian.PutUint32(reply[21:], 1766607858)
	reply = aead.Seal(reply, reply[21+8:21+32], cookie, message[116:132])
	down.packets <- reply
	down.packets <- append(make([]byte, 9), func() []byte {
		data := transport(3)
		binary.LittleEndian.PutUint32(data, 2528465083)
		return data
	}()...)
	if got := read(t, conn); len(got) != transportSize+3 {
		t.Fatalf("the device gets %d bytes (the cookie reply?)", len(got))
	}

	write(t, conn, handshake(kindInitiation, server))
	for range 2 + 4 + 1 {
		sent = up.take(t)
	}
	message = sent[15:]
	if want := mac(cookie, message[:132]); !bytes.Equal(want[:], message[132:]) {
		t.Fatal("the next handshake does not carry the cookie's checksum")
	}
	// and a cookie reply of the device itself is not sent
	own := make([]byte, cookieSize)
	binary.LittleEndian.PutUint32(own, uint32(kindCookie+1))
	write(t, conn, own)
	select {
	case packet := <-up.packets:
		t.Fatalf("a cookie reply went out: %d bytes", len(packet))
	default:
	}
}

func TestSettings(t *testing.T) {
	party := newParty(t)
	plain, err := NewCodec(Options{Header: [4]string{"1", "", "0", "4"}}, party.private, nil)
	if err != nil || !plain.Plain() {
		t.Fatalf("WireGuard's own values change nothing: %v", err)
	}
	for name, options := range map[string]Options{
		"jmin above jmax":  {JunkPacketCount: 1, JunkPacketMinSize: 9, JunkPacketMaxSize: 8},
		"too much junk":    {JunkPacketCount: 1000},
		"junk too long":    {JunkPacketCount: 1, JunkPacketMaxSize: 9000},
		"negative padding": {Padding: [4]int{-1}},
		"overlapping":      {Header: [4]string{"5-10", "10-20"}},
		"same as another":  {Header: [4]string{"2"}},
		"not a number":     {Header: [4]string{"abc"}},
		"range backwards":  {Header: [4]string{"9-5"}},
		"too large":        {Header: [4]string{"4294967296"}},
		"unknown tag":      {SignaturePackets: [5]string{"<x 1>"}},
		"tag not closed":   {SignaturePackets: [5]string{"<b 0x00"}},
		"odd hexadecimal":  {SignaturePackets: [5]string{"<b 0x0>"}},
		"no length":        {SignaturePackets: [5]string{"<r>"}},
		"negative length":  {SignaturePackets: [5]string{"<r -4>"}},
		"packet too long":  {SignaturePackets: [5]string{"<r 4000>"}},
		"sum too long":     {SignaturePackets: [5]string{"<r 700><r 700>"}},
		"sum past the end": {SignaturePackets: [5]string{"<r 1><r 9223372036854775807>"}},
		"and back again":   {SignaturePackets: [5]string{"<r 1><r 9223372036854775807><r 9223372036854775807><r 5>"}},
	} {
		if _, err := NewCodec(options, party.private, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, spec := range []string{"", "  ", "<wt 10>", "<r 0>", "<d><ds>", "no tag at all"} {
		if packet, err := ParseSignature(spec); err != nil || packet != nil {
			t.Errorf("%q is no packet: %v", spec, err)
		}
	}
	if packet, err := ParseSignature("<b 0XAB><wt 5><r 3>"); err != nil || packet.size != 4 {
		t.Errorf("a packet of four bytes: %v", err)
	}
	// as AmneziaWG reads them: what is between the tags and a tag's further
	// values are passed over, and the tags for data make nothing or zeros
	packet, err := ParseSignature(" x <b 0x01 02> y <d><dz 3><r 0>")
	if err != nil || packet.size != 4 {
		t.Fatalf("a packet of four bytes: %v %v", packet, err)
	}
	written := []byte{9, 9, 9, 9}
	packet.write(written, new(atomic.Uint64))
	if !bytes.Equal(written, []byte{1, 0, 0, 0}) {
		t.Errorf("written: % x", written)
	}
	// junk that is not sent needs no sizes that make sense
	if _, err := NewCodec(Options{JunkPacketMinSize: 9, JunkPacketMaxSize: 3}, party.private, nil); err != nil {
		t.Errorf("sizes of junk that is not sent: %v", err)
	}
}

// The padding in front of a transport packet is taken from the room the
// caller left, and made when there is none.
func TestHeadroom(t *testing.T) {
	client, server := newParty(t), newParty(t)
	codec, err := NewCodec(Options{Padding: [4]int{0, 0, 0, 32}, Header: [4]string{"", "", "", "77"}}, client.private, [][32]byte{server.public})
	if err != nil {
		t.Fatal(err)
	}
	up := newWire()
	conn := NewPacketConn(pair{up, newWire()}, codec)
	if conn.FrontHeadroom() != 32 || conn.ReaderOverhead() != 32 {
		t.Fatalf("room asked for: %d in front, %d more to read", conn.FrontHeadroom(), conn.ReaderOverhead())
	}
	data := transport(100)
	for _, room := range []int{0, 32, 64} {
		buffer := buf.NewSize(room + len(data))
		buffer.Resize(room, 0)
		buffer.Write(data)
		if err := conn.WritePacket(buffer, destination); err != nil {
			t.Fatal(err)
		}
		sent := up.take(t)
		if len(sent) != 32+len(data) || binary.LittleEndian.Uint32(sent[32:]) != 77 || !bytes.Equal(sent[36:], data[4:]) {
			t.Fatalf("with %d bytes of room: %d bytes on the wire", room, len(sent))
		}
	}
	// through the plain net.PacketConn methods as well
	if _, err := conn.WriteTo(data, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}); err != nil {
		t.Fatal(err)
	}
	if sent := up.take(t); len(sent) != 32+len(data) {
		t.Fatalf("WriteTo: %d bytes on the wire", len(sent))
	}
}

// One codec serves every socket of a link, with several goroutines writing
// (data and handshakes) while another reads: run with -race.
func TestCodecConcurrent(t *testing.T) {
	client, server := newParty(t), newParty(t)
	clientCodec, err := NewCodec(full, client.private, [][32]byte{server.public})
	if err != nil {
		t.Fatal(err)
	}
	serverCodec, err := NewCodec(full, server.private, [][32]byte{client.public})
	if err != nil {
		t.Fatal(err)
	}
	// (every message is to arrive here: which of them a device gets is
	// another test's, see guard_test.go)
	serverCodec.guard = nil
	up := &wire{packets: make(chan []byte, 1<<14), closed: make(chan struct{})}
	clientConn := NewPacketConn(pair{up, newWire()}, clientCodec)
	serverConn := NewPacketConn(pair{newWire(), up}, serverCodec)
	const writers, each = 8, 200
	got := make(chan int, 1)
	go func() {
		// everything that is a message arrives, nothing else does
		buffer := buf.NewSize(2048)
		defer buffer.Release()
		n := 0
		for n < writers*each {
			buffer.Reset()
			if _, err := serverConn.ReadPacket(buffer); err != nil {
				break
			}
			n++
		}
		got <- n
	}()
	done := make(chan struct{})
	for w := range writers {
		go func() {
			defer func() { done <- struct{}{} }()
			for i := range each {
				message := transport(i)
				if (w+i)%10 == 0 {
					message = handshake(kindInitiation, server)
				}
				if err := clientConn.WritePacket(buf.As(message).ToOwned(), destination); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	for range writers {
		<-done
	}
	select {
	case n := <-got:
		if n != writers*each {
			t.Fatalf("%d of %d messages arrived", n, writers*each)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the reader did not get every message")
	}
}

// A response as long on the wire as an initiation would be, with bytes in
// its padding that look like the initiation's number: it fails as an
// initiation (the checksum) and is then read as what it is.
func TestSameLength(t *testing.T) {
	client, server := newParty(t), newParty(t)
	options := Options{Padding: [4]int{0, 56, 0, 0}, Header: [4]string{"1000-2000000000", "3000000000-3000000009", "", ""}}
	clientCodec, err := NewCodec(options, client.private, [][32]byte{server.public})
	if err != nil {
		t.Fatal(err)
	}
	serverCodec, err := NewCodec(options, server.private, [][32]byte{client.public})
	if err != nil {
		t.Fatal(err)
	}
	up, down := newWire(), newWire()
	clientConn := NewPacketConn(pair{up, down}, clientCodec)
	serverConn := NewPacketConn(pair{down, up}, serverCodec)
	initiation := handshake(kindInitiation, server)
	write(t, clientConn, initiation)
	response := answer(initiation, client)
	write(t, serverConn, response)
	sent := down.take(t)
	if len(sent) != initiationSize {
		t.Fatalf("%d bytes on the wire", len(sent))
	}
	binary.LittleEndian.PutUint32(sent, 5000) // the padding, by chance
	down.packets <- sent
	down.packets <- func() []byte {
		data := transport(2)
		return data
	}()
	if got := read(t, clientConn); !bytes.Equal(got, response) {
		t.Fatalf("the device gets %d bytes, not the response", len(got))
	}
}

// Junk and signature packets alone: the messages go out and come in exactly
// as they are, also with a peer's reserved bytes after the first byte (a
// WARP node), and the packets before a handshake are still sent.
func TestPrefaceOnly(t *testing.T) {
	client, server := newParty(t), newParty(t)
	codec, err := NewCodec(Options{JunkPacketCount: 2, JunkPacketMinSize: 20, JunkPacketMaxSize: 20, SignaturePackets: [5]string{"<b 0xaa>"}}, client.private, [][32]byte{server.public})
	if err != nil {
		t.Fatal(err)
	}
	if codec.Plain() || !codec.PrefaceOnly() {
		t.Fatal("junk alone leaves the messages alone")
	}
	other, _ := NewCodec(Options{Padding: [4]int{1}}, client.private, nil)
	if other.PrefaceOnly() {
		t.Fatal("padding changes the messages")
	}
	up, down := newWire(), newWire()
	conn := NewPacketConn(pair{up, down}, codec)
	if conn.FrontHeadroom() != 0 || conn.ReaderOverhead() != 0 {
		t.Fatal("no room is asked for")
	}
	initiation := handshake(kindInitiation, server)
	copy(initiation[1:4], []byte{209, 98, 59}) // reserved
	write(t, conn, initiation)
	if sent := up.take(t); !bytes.Equal(sent, []byte{0xaa}) {
		t.Fatalf("the signature packet: % x", sent)
	}
	for range 2 {
		if sent := up.take(t); len(sent) != 20 {
			t.Fatalf("junk of %d bytes", len(sent))
		}
	}
	if sent := up.take(t); !bytes.Equal(sent, initiation) {
		t.Fatal("the initiation was changed")
	}
	data := transport(40)
	copy(data[1:4], []byte{209, 98, 59})
	write(t, conn, data)
	if sent := up.take(t); !bytes.Equal(sent, data) {
		t.Fatal("a transport packet was changed")
	}
	select {
	case packet := <-up.packets:
		t.Fatalf("something more went out: %d bytes", len(packet))
	default:
	}
	// and in: as it is, whatever is no handshake message (the device knows
	// what is not for it), and the answer to the initiation
	for _, packet := range [][]byte{data, {1, 2, 3}, {9, 9, 9, 9, 9}, answer(initiation, client)} {
		down.packets <- packet
		if got := read(t, conn); !bytes.Equal(got, packet) {
			t.Fatalf("read %d bytes of %d", len(got), len(packet))
		}
	}
}

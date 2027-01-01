package amneziawg

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"

	"golang.org/x/crypto/chacha20"
)

// The options AmneziaWG 3 added. What goes over the wire is checked here the
// way AmneziaWG's own code reads it (device/receive.go, device/relay.go of
// amneziawg-go 3.1); that the two really talk is the interop test's
// (nextbox/interop/amneziawg).

const protectionKey = "3a1f8d5e0b9c47a2d6e4f1a0c3b5d7e9f2a4c6e8b0d1f3a5c7e9b1d3f5a7c9e0"

// unmasked reads the header of a packet the way AmneziaWG's receiver does:
// the stream of ChaCha20 under the key, with the packet's first 12 bytes as
// the nonce, over the first size bytes behind the padding.
func unmasked(t *testing.T, key string, packet []byte, padding, size int) []byte {
	t.Helper()
	raw, _ := hex.DecodeString(key)
	cipher, err := chacha20.NewUnauthenticatedCipher(raw, packet[:12])
	if err != nil {
		t.Fatal(err)
	}
	header := bytes.Clone(packet[padding : padding+size])
	cipher.XORKeyStream(header, header)
	return header
}

// nothing expects that the connection gives the device no packet.
func nothing(t *testing.T, conn *PacketConn) {
	t.Helper()
	defer func(previous time.Duration) { patience = previous }(patience)
	patience = 100 * time.Millisecond
	buffer := buf.NewSize(2048)
	defer buffer.Release()
	if _, err := conn.ReadPacket(buffer); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the device gets %d bytes (%v)", buffer.Len(), err)
	}
}

func TestHeaderProtection(t *testing.T) {
	client, server := newParty(t), newParty(t)
	options := full
	options.Padding = [4]int{15, 68, 21, 12}
	options.HeaderProtectionKey = protectionKey
	clientCodec, err := NewCodec(options, client.private, [][32]byte{server.public})
	if err != nil {
		t.Fatal(err)
	}
	// (the same key as AmneziaWG's configuration files write it)
	raw, _ := hex.DecodeString(protectionKey)
	options.HeaderProtectionKey = base64.StdEncoding.EncodeToString(raw)
	serverCodec, err := NewCodec(options, server.private, [][32]byte{client.public})
	if err != nil {
		t.Fatal(err)
	}
	if clientCodec.PrefaceOnly() || clientCodec.PadsContent() {
		t.Fatal("header protection changes the messages, and nothing inside them")
	}
	up, down := newWire(), newWire()
	clientConn := NewPacketConn(pair{up, down}, clientCodec)
	serverConn := NewPacketConn(pair{down, up}, serverCodec)

	// the initiation: on the wire every byte of it is hidden, and under the
	// key it is AmneziaWG's message with a checksum that fits
	initiation := handshake(kindInitiation, server)
	write(t, clientConn, initiation)
	var sent []byte
	for range 2 + 4 + 1 {
		sent = up.take(t)
	}
	if len(sent) != 15+initiationSize {
		t.Fatalf("initiation of %d bytes on the wire", len(sent))
	}
	if bytes.Equal(sent[15+8:15+116], initiation[8:116]) {
		t.Fatal("the initiation is not hidden")
	}
	message := unmasked(t, protectionKey, sent, 15, initiationSize)
	if binary.LittleEndian.Uint32(message) != 1020325451 || !bytes.Equal(message[8:116], initiation[8:116]) {
		t.Fatal("under the key it is not the initiation")
	}
	key := labelled("mac1----", server.public)
	if sum := mac(key[:], message[:116]); !bytes.Equal(sum[:], message[116:132]) {
		t.Fatal("the checksum does not fit the message under the key")
	}
	up.packets <- sent
	if got := read(t, serverConn); !bytes.Equal(got, initiation) {
		t.Fatal("the server's device gets another initiation")
	}

	// the response the other way
	response := answer(initiation, client)
	write(t, serverConn, response)
	sent = down.take(t)
	message = unmasked(t, protectionKey, sent, 68, responseSize)
	if number := binary.LittleEndian.Uint32(message); len(sent) != 68+responseSize || number < 3288052141 || number > 3288052200 {
		t.Fatalf("response on the wire: %d bytes, number %d", len(sent), number)
	}
	down.packets <- sent
	if got := read(t, clientConn); !bytes.Equal(got, response) {
		t.Fatal("the client's device gets another response")
	}

	// data: the first 16 bytes are hidden, the rest is the device's
	for _, size := range []int{0, 1, 1200} {
		data := transport(size)
		write(t, clientConn, data)
		sent = up.take(t)
		if len(sent) != 12+len(data) || !bytes.Equal(sent[12+16:], data[16:]) || bytes.Equal(sent[12+4:12+16], data[4:16]) {
			t.Fatalf("transport packet of %d on the wire: %d bytes", len(data), len(sent))
		}
		header := unmasked(t, protectionKey, sent, 12, 16)
		if binary.LittleEndian.Uint32(header) != 2528465083 || !bytes.Equal(header[4:], data[4:16]) {
			t.Fatal("under the key it is not the packet's header")
		}
		up.packets <- sent
		if got := read(t, serverConn); !bytes.Equal(got, data) {
			t.Fatalf("transport packet of %d bytes arrives changed", len(data))
		}
	}

	// a cookie reply under the key is kept as well (see TestCodecCookie)
	write(t, clientConn, handshake(kindInitiation, server))
	for range 2 + 4 + 1 {
		sent = up.take(t)
	}
	message = unmasked(t, protectionKey, sent, 15, initiationSize)
	cookie := bytes.Repeat([]byte{7}, macSize)
	reply := make([]byte, 21+32, 21+cookieSize)
	copy(reply, bytes.Repeat([]byte{5}, 21+32))
	binary.LittleEndian.PutUint32(reply[21:], 1766607858)
	reply = clientCodec.peers[0].cookie.Seal(reply, reply[21+8:21+32], cookie, message[116:132])
	clientCodec.mask(reply, reply[21:])
	down.packets <- reply
	nothing(t, clientConn)
	write(t, clientConn, handshake(kindInitiation, server))
	for range 2 + 4 + 1 {
		sent = up.take(t)
	}
	message = unmasked(t, protectionKey, sent, 15, initiationSize)
	if want := mac(cookie, message[:132]); !bytes.Equal(want[:], message[132:]) {
		t.Fatal("the next handshake does not carry the cookie's checksum")
	}

	// with another key, or with none, nothing of it is a message
	for _, other := range []string{"3b1f8d5e0b9c47a2d6e4f1a0c3b5d7e9f2a4c6e8b0d1f3a5c7e9b1d3f5a7c9e0", ""} {
		options.HeaderProtectionKey = other
		otherCodec, err := NewCodec(options, server.private, [][32]byte{client.public})
		if err != nil {
			t.Fatal(err)
		}
		otherConn := NewPacketConn(pair{down, up}, otherCodec)
		write(t, clientConn, handshake(kindInitiation, server))
		write(t, clientConn, transport(100))
		nothing(t, otherConn)
		for len(up.packets) > 0 {
			<-up.packets
		}
	}
}

// Random trailers: the handshake's messages get a random number of random
// bytes behind them, fewer than would make them as long as the longest
// transport packet seen, and those of the other side lose theirs.
func TestRandomTrailers(t *testing.T) {
	client, server := newParty(t), newParty(t)
	options := Options{Padding: [4]int{15, 15, 15, 15}, Header: [4]string{"11", "22", "33", "44"}, RandomTrailers: true, MTU: 1400}
	clientCodec, err := NewCodec(options, client.private, [][32]byte{server.public})
	if err != nil {
		t.Fatal(err)
	}
	serverCodec, err := NewCodec(options, server.private, [][32]byte{client.public})
	if err != nil {
		t.Fatal(err)
	}
	serverCodec.guard = nil
	if clientCodec.PrefaceOnly() || !clientCodec.PadsContent() || clientCodec.ContentRoom() != 1400 {
		t.Fatal("random trailers change the packets, those with data from inside")
	}
	up, down := newWire(), newWire()
	clientConn := NewPacketConn(pair{up, down}, clientCodec)
	serverConn := NewPacketConn(pair{down, up}, serverCodec)
	lengths := func(limit int) (shortest, longest int) {
		shortest = 1 << 20
		for range 300 {
			initiation := handshake(kindInitiation, server)
			write(t, clientConn, initiation)
			sent := up.take(t)
			if len(sent) < 15+initiationSize || len(sent) >= limit {
				t.Fatalf("initiation of %d bytes on the wire, with %d the longest packet", len(sent), limit)
			}
			shortest, longest = min(shortest, len(sent)), max(longest, len(sent))
			if binary.LittleEndian.Uint32(sent[15:]) != 11 || !bytes.Equal(sent[15+8:15+116], initiation[8:116]) {
				t.Fatal("the message in front of the trailer was changed")
			}
			up.packets <- sent
			if got := read(t, serverConn); !bytes.Equal(got, initiation) {
				t.Fatalf("the server's device gets %d bytes", len(got))
			}
		}
		return
	}
	// before any data: below AmneziaWG's 500 bytes
	if shortest, longest := lengths(initialWindow); longest-shortest < 200 {
		t.Fatalf("lengths from %d to %d: not random", shortest, longest)
	}
	// a long packet was sent: up to its length now
	data := transport(1200)
	write(t, clientConn, data)
	if sent := up.take(t); len(sent) != 15+len(data) {
		t.Fatalf("a transport packet has nothing behind it: %d bytes", len(sent))
	}
	if shortest, longest := lengths(15 + transportSize + 1200); longest < 800 {
		t.Fatalf("lengths from %d to %d: the longest packet was not taken note of", shortest, longest)
	}
	// one that arrives counts as well (without its tag, as in AmneziaWG),
	// and none counts for more than a full packet of this tunnel
	arrived := append(make([]byte, 15), transport(1300)...)
	binary.LittleEndian.PutUint32(arrived[15:], 44)
	down.packets <- arrived
	read(t, clientConn)
	if window := clientCodec.window.Load(); window != 15+transportSize+1300-macSize {
		t.Fatalf("the longest packet is taken to be %d bytes", window)
	}
	down.packets <- append(arrived, make([]byte, 400)...)
	read(t, clientConn)
	if window := clientCodec.window.Load(); window != 15+transportSize+1400 {
		t.Fatalf("the longest packet is taken to be %d bytes", window)
	}

	// the response with a trailer, and a side that does not expect one
	initiation := handshake(kindInitiation, server)
	write(t, clientConn, initiation)
	up.take(t)
	response := answer(initiation, client)
	serverCodec.window.Store(900)
	write(t, serverConn, response)
	sent := down.take(t)
	for len(sent) == 15+responseSize {
		write(t, serverConn, response)
		sent = down.take(t)
	}
	down.packets <- sent
	if got := read(t, clientConn); !bytes.Equal(got, response) {
		t.Fatal("the client's device gets another response")
	}
	options.RandomTrailers = false
	plainCodec, err := NewCodec(options, client.private, [][32]byte{server.public})
	if err != nil {
		t.Fatal(err)
	}
	plainConn := NewPacketConn(pair{up, down}, plainCodec)
	write(t, plainConn, initiation)
	if exact := up.take(t); len(exact) != 15+initiationSize {
		t.Fatalf("without random trailers: %d bytes", len(exact))
	}
	down.packets <- sent
	nothing(t, plainConn)
}

// A relay's path is the end of an initiation's packet, encrypted with the
// relay's key under the packet's first 12 bytes, with and without anything
// else behind the message.
func TestRelayPath(t *testing.T) {
	client, server := newParty(t), newParty(t)
	const key, path = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20", "c0a80001cafe0000"
	for name, options := range map[string]Options{
		"padding":          {Padding: [4]int{15, 0, 0, 0}},
		"no padding":       {},
		"random trailers":  {Padding: [4]int{15, 15, 15, 15}, RandomTrailers: true},
		"protected header": {Padding: [4]int{12, 12, 12, 12}, HeaderProtectionKey: protectionKey, RandomTrailers: true},
	} {
		options.RelayKey, options.RelayPath = key, path
		codec, err := NewCodec(options, client.private, [][32]byte{server.public})
		if err != nil {
			t.Fatal(name, ": ", err)
		}
		if codec.PrefaceOnly() {
			t.Fatal(name, ": a path changes the initiation's packet")
		}
		up := newWire()
		conn := NewPacketConn(pair{up, newWire()}, codec)
		for range 50 {
			initiation := handshake(kindInitiation, server)
			write(t, conn, initiation)
			sent := up.take(t)
			padding := options.Padding[0]
			if !options.RandomTrailers && len(sent) != padding+initiationSize+8 {
				t.Fatalf("%s: initiation of %d bytes on the wire", name, len(sent))
			}
			if len(sent) < padding+initiationSize+8 || len(sent) >= initialWindow {
				t.Fatalf("%s: initiation of %d bytes on the wire", name, len(sent))
			}
			// as a relay reads it (device/relay_test.go, openTail)
			if tail := unmasked(t, key, sent, len(sent)-8, 8); hex.EncodeToString(tail) != path {
				t.Fatalf("%s: a relay reads % x", name, tail)
			}
			if options.HeaderProtectionKey == "" && !bytes.Equal(sent[padding+8:padding+116], initiation[8:116]) {
				t.Fatalf("%s: the message was changed", name)
			}
		}
		// nothing but the initiation carries it
		response := handshake(kindResponse, server)
		write(t, conn, response)
		if sent := up.take(t); !options.RandomTrailers && len(sent) != options.Padding[1]+responseSize {
			t.Fatalf("%s: response of %d bytes on the wire", name, len(sent))
		}
	}
}

// Content padding: zeros behind an IP packet before it is encrypted, as many
// as the range says, and never so many that the packet would be longer than
// the longest one seen or than the tunnel carries.
func TestContentPadding(t *testing.T) {
	party := newParty(t)
	packet := func(size, room int) *buf.Buffer {
		buffer := buf.NewSize(size + room)
		buffer.Extend(size)
		for i := range buffer.Bytes() {
			buffer.Bytes()[i] = 0xee
		}
		// (what is behind a packet in its buffer is not zero by itself)
		for i := range buffer.FreeBytes() {
			buffer.FreeBytes()[i] = 0xdd
		}
		return buffer
	}
	padded := func(codec *Codec, size, room, reserve int) int {
		buffer := packet(size, room)
		defer buffer.Release()
		codec.PadContent(buffer, reserve)
		content := buffer.Bytes()
		if !bytes.Equal(content[:size], bytes.Repeat([]byte{0xee}, size)) || !bytes.Equal(content[size:], make([]byte, len(content)-size)) {
			t.Fatalf("a packet of %d bytes: not the packet and zeros behind it", size)
		}
		return len(content) - size
	}
	codec, err := NewCodec(Options{Padding: [4]int{0, 0, 0, 20}, ContentPadding: "10-40", MTU: 1400}, party.private, nil)
	if err != nil {
		t.Fatal(err)
	}
	if codec.PrefaceOnly() || !codec.PadsContent() || codec.ContentRoom() != 40 {
		t.Fatal("content padding is the endpoint's to do, with room for 40 bytes")
	}
	seen := make(map[int]bool)
	for range 500 {
		addition := padded(codec, 100, 2000, 31)
		if addition < 10 || addition > 40 {
			t.Fatalf("%d bytes added", addition)
		}
		seen[addition] = true
	}
	if len(seen) != 31 {
		t.Fatalf("%d different lengths out of 31", len(seen))
	}
	// up to the longest packet seen: 500 bytes on the wire before any other
	if addition := padded(codec, initialWindow-20-transportSize-25, 2000, 31); addition < 10 || addition > 25 {
		t.Fatalf("%d bytes added to a packet 25 short of the longest", addition)
	}
	// a longer one is the longest now, with nothing added; then there is room
	if addition := padded(codec, 1000, 2000, 31); addition != 0 {
		t.Fatalf("%d bytes added to the longest packet", addition)
	}
	if addition := padded(codec, 980, 2000, 31); addition < 10 || addition > 20 {
		t.Fatalf("%d bytes added to a packet 20 short of the longest", addition)
	}
	// never beyond the tunnel's MTU, nor beyond the buffer (less what the
	// device still needs there)
	codec.window.Store(9000)
	if addition := padded(codec, 1395, 2000, 31); addition != 5 {
		t.Fatalf("%d bytes added to a packet 5 short of the MTU", addition)
	}
	if addition := padded(codec, 1400, 2000, 31); addition != 0 {
		t.Fatalf("%d bytes added to a full packet", addition)
	}
	if addition := padded(codec, 100, 31+7, 31); addition != 7 {
		t.Fatalf("%d bytes added with room for 7", addition)
	}
	if addition := padded(codec, 100, 16, 31); addition != 0 {
		t.Fatalf("%d bytes added with no room", addition)
	}

	// random trailers alone: any length below the longest packet's
	codec, err = NewCodec(Options{RandomTrailers: true, MTU: 1400}, party.private, nil)
	if err != nil {
		t.Fatal(err)
	}
	var shortest, longest int = 1 << 20, 0
	for range 500 {
		addition := padded(codec, 100, 2000, 31)
		if addition >= initialWindow-transportSize-100 {
			t.Fatalf("%d bytes added", addition)
		}
		shortest, longest = min(shortest, addition), max(longest, addition)
	}
	if shortest > 40 || longest < 300 {
		t.Fatalf("from %d to %d bytes added: not random", shortest, longest)
	}
	// both: the range is what counts for these packets
	codec, err = NewCodec(Options{RandomTrailers: true, ContentPadding: "3", MTU: 1400}, party.private, nil)
	if err != nil {
		t.Fatal(err)
	}
	if addition := padded(codec, 100, 2000, 31); addition != 3 {
		t.Fatalf("%d bytes added", addition)
	}
	// a link without either leaves the packets alone
	codec, err = NewCodec(Options{Padding: [4]int{1}}, party.private, nil)
	if err != nil {
		t.Fatal(err)
	}
	if addition := padded(codec, 100, 2000, 31); addition != 0 || codec.PadsContent() || codec.ContentRoom() != 0 {
		t.Fatalf("%d bytes added", addition)
	}

	// The endpoint tells the device of such a link no MTU, and whoever reads
	// for it reckons with 1500 bytes: the rest is asked for.
	codec, err = NewCodec(Options{ContentPadding: "0-9000", MTU: 9000}, party.private, nil)
	if err != nil {
		t.Fatal(err)
	}
	if conn := NewPacketConn(pair{newWire(), newWire()}, codec); conn.ReaderOverhead() != 7500 || codec.ContentRoom() != 9000 {
		t.Fatalf("%d bytes more to read, room for %d", conn.ReaderOverhead(), codec.ContentRoom())
	}
}

func TestSettingsAmnezia3(t *testing.T) {
	party := newParty(t)
	twelve := [4]int{12, 12, 12, 12}
	for name, options := range map[string]Options{
		"key too short":         {Padding: twelve, HeaderProtectionKey: "0102"},
		"key not a key":         {Padding: twelve, HeaderProtectionKey: "zz" + protectionKey[2:]},
		"key without padding":   {HeaderProtectionKey: protectionKey},
		"one padding too short": {Padding: [4]int{12, 12, 11, 12}, HeaderProtectionKey: protectionKey},
		"padding not a number":  {ContentPadding: "abc"},
		"padding backwards":     {ContentPadding: "9-5"},
		"padding too much":      {ContentPadding: "0-65536"},
		"path without key":      {RelayPath: "0102"},
		"key without path":      {RelayKey: protectionKey},
		"path not hexadecimal":  {RelayKey: protectionKey, RelayPath: "xy"},
		"path too long":         {RelayKey: protectionKey, RelayPath: hex.EncodeToString(make([]byte, 65))},
		"relay key too short":   {RelayKey: "AAAA", RelayPath: "0102"},
	} {
		if _, err := NewCodec(options, party.private, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	raw, _ := hex.DecodeString(protectionKey)
	for name, options := range map[string]Options{
		"key in hexadecimal":        {Padding: twelve, HeaderProtectionKey: protectionKey},
		"key in base64":             {Padding: twelve, HeaderProtectionKey: base64.StdEncoding.EncodeToString(raw)},
		"key in base64, no padding": {Padding: twelve, HeaderProtectionKey: base64.RawStdEncoding.EncodeToString(raw)},
		"random trailers":           {RandomTrailers: true},
		"content padding":           {ContentPadding: " 0-120 "},
		"relay":                     {RelayKey: protectionKey, RelayPath: hex.EncodeToString(make([]byte, 64))},
	} {
		codec, err := NewCodec(options, party.private, nil)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		} else if codec.Plain() || codec.PrefaceOnly() {
			t.Errorf("%s: changes nothing", name)
		}
	}
	// what says "none" is none: the link is plain WireGuard
	for name, options := range map[string]Options{
		"a key of zeros":        {HeaderProtectionKey: hex.EncodeToString(make([]byte, 32))},
		"no zeros to add":       {ContentPadding: "0"},
		"zeros from 0 to 0":     {ContentPadding: "0-0"},
		"a relay key of zeros":  {RelayKey: base64.StdEncoding.EncodeToString(make([]byte, 32))},
		"nothing of AmneziaWG3": {MTU: 1408, Reserved: true},
	} {
		if codec, err := NewCodec(options, party.private, nil); err != nil || !codec.Plain() {
			t.Errorf("%s: plain WireGuard (%v)", name, err)
		}
	}
}

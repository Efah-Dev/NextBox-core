package amneziawg

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

// what sing-wireguard's device takes for load: this many handshake messages
// waiting at once (runHandshakes: an eighth of its queue of 128)
const deviceLoadThreshold = 16

func TestGuard(t *testing.T) {
	// whatever may reach the device at once stays below what it takes for load
	if most := initiationBurst + 2*answersPerInitiation; most >= deviceLoadThreshold {
		t.Fatalf("%d messages at once would put the device under load", most)
	}
	start := time.Now()
	g := newGuard(1)
	var mac1 [macSize]byte

	// initiations: a few at once, then at their pace
	for i := range initiationBurst {
		if !g.initiation(start) {
			t.Fatalf("initiation %d of the burst was held back", i+1)
		}
	}
	if g.initiation(start) || g.initiation(start.Add(initiationInterval-time.Millisecond)) {
		t.Fatal("more than the burst passed")
	}
	if !g.initiation(start.Add(initiationInterval)) || g.initiation(start.Add(initiationInterval)) {
		t.Fatal("one more after the interval, and only one")
	}
	if passed := count(1000, func() bool { return g.initiation(start.Add(3 * initiationInterval)) }); passed != 2 {
		t.Fatalf("%d passed after two more intervals", passed)
	}
	// a long quiet time fills it up again, and no further
	later := start.Add(time.Hour)
	if passed := count(1000, func() bool { return g.initiation(later) }); passed != initiationBurst {
		t.Fatalf("%d passed after an hour", passed)
	}

	// responses: only to an initiation of this side, a few for each
	if g.response(7, start) {
		t.Fatal("a response to nothing passed")
	}
	g.initiated(7, mac1, start)
	g.initiated(7, mac1, start.Add(time.Second)) // the same one, to another address
	if passed := count(1000, func() bool { return g.response(7, start.Add(2*time.Second)) }); passed != answersPerInitiation {
		t.Fatalf("%d responses to one initiation passed", passed)
	}
	if g.response(8, start) {
		t.Fatal("a response to another number passed")
	}
	// cookie replies: as many again, and only those that open
	if g.cookie(7, start, func([]byte) bool { return false }) {
		t.Fatal("a cookie reply that does not open passed")
	}
	if passed := count(1000, func() bool { return g.cookie(7, start, func([]byte) bool { return true }) }); passed != answersPerInitiation {
		t.Fatalf("%d cookie replies to one initiation passed", passed)
	}
	// an initiation does not wait for ever
	g.initiated(9, mac1, start)
	if !g.response(9, start.Add(initiationMemory-time.Second)) || g.response(9, start.Add(initiationMemory)) {
		t.Fatal("an answer is waited for as long as the device tries, no longer")
	}
	// the latest ones are kept: two for every peer and two more
	for index := uint32(100); index < 110; index++ {
		g.initiated(index, mac1, start)
	}
	if g.response(105, start) || !g.response(106, start) || !g.response(109, start) {
		t.Fatal("the four latest initiations are the ones that count")
	}
	// no guard lets everything pass
	var none *guard
	none.initiated(1, mac1, start)
	if !none.initiation(start) || !none.response(1, start) || !none.cookie(1, start, nil) {
		t.Fatal("no guard holds nothing back")
	}
}

func count(tries int, try func() bool) (passed int) {
	for range tries {
		if try() {
			passed++
		}
	}
	return
}

// flood makes what someone who knows this side's public key can send it: the
// packets of handshake messages with a valid first checksum, as codec writes
// them (initiations, and responses to numbers made up).
func flood(t *testing.T, options Options, victim party, packets int) [][]byte {
	t.Helper()
	attacker := newParty(t)
	// (no junk in front of them: the messages are what counts here)
	options.JunkPacketCount, options.SignaturePackets = 0, [5]string{}
	options.RelayKey, options.RelayPath = "", ""
	codec, err := NewCodec(options, attacker.private, [][32]byte{victim.public})
	if err != nil {
		t.Fatal(err)
	}
	out := &wire{packets: make(chan []byte, packets), closed: make(chan struct{})}
	conn := NewPacketConn(pair{out, newWire()}, codec)
	made := make([][]byte, packets)
	for i := range made {
		write(t, conn, handshake(i%2, victim))
		made[i] = out.take(t)
	}
	return made
}

// received tells the kinds of what conn gives the device until marker comes.
func received(t *testing.T, conn *PacketConn, marker []byte) (kinds [kindCount]int, last [kindCount][]byte) {
	t.Helper()
	for {
		packet := read(t, conn)
		if bytes.Equal(packet, marker) {
			return
		}
		kind := deviceKind(packet)
		if kind < 0 {
			t.Fatalf("the device gets %d bytes that are no message", len(packet))
		}
		kinds[kind]++
		last[kind] = packet
	}
}

// A flood of handshake messages with a valid checksum, as anyone can make
// who knows this side's public key: next to nothing of it reaches the device
// (never as much as would make it ask for cookies), and the answer to this
// side's own initiation does.
func TestFlood(t *testing.T) {
	protected := full
	protected.Padding = [4]int{15, 68, 21, 12}
	protected.HeaderProtectionKey = protectionKey
	protected.RandomTrailers = true
	for name, options := range map[string]Options{
		"AmneziaWG 2":                        full,
		"AmneziaWG 3":                        protected,
		"numbers and padding as WireGuard's": {ContentPadding: "1-9"},
	} {
		t.Run(name, func(t *testing.T) {
			client, server := newParty(t), newParty(t)
			clientCodec, err := NewCodec(options, client.private, [][32]byte{server.public})
			if err != nil {
				t.Fatal(err)
			}
			serverCodec, err := NewCodec(options, server.private, [][32]byte{client.public})
			if err != nil {
				t.Fatal(err)
			}
			const packets = 20000
			up := &wire{packets: make(chan []byte, 64), closed: make(chan struct{})}
			down := &wire{packets: make(chan []byte, packets+8), closed: make(chan struct{})}
			clientConn := NewPacketConn(pair{up, down}, clientCodec)
			serverConn := NewPacketConn(pair{down, up}, serverCodec)

			// the handshake this side starts, in the middle of the flood
			initiation := handshake(kindInitiation, server)
			write(t, clientConn, initiation)
			for len(up.packets) > 0 {
				<-up.packets
			}
			response := answer(initiation, client)
			write(t, serverConn, response)
			genuine := down.take(t)
			marker := transport(1)
			write(t, serverConn, marker)
			last := down.take(t)
			made := flood(t, options, client, packets)
			started := time.Now()
			for _, packet := range made[:packets/2] {
				down.packets <- packet
			}
			down.packets <- genuine
			for _, packet := range made[packets/2:] {
				down.packets <- packet
			}
			down.packets <- last

			kinds, got := received(t, clientConn, marker)
			if kinds[kindResponse] != 1 || !bytes.Equal(got[kindResponse], response) {
				t.Fatalf("%d responses reach the device: the one this side waits for is to reach it, and no other", kinds[kindResponse])
			}
			// what the pace allows while the test runs, and no more
			allowed := initiationBurst + int(time.Since(started)/initiationInterval) + 1
			if kinds[kindInitiation] == 0 || kinds[kindInitiation] > allowed {
				t.Fatalf("%d of %d initiations reach the device, %d are allowed", kinds[kindInitiation], packets/2, allowed)
			}
			if kinds[kindCookie] != 0 || kinds[kindTransport] != 0 {
				t.Fatalf("the device gets %v", kinds)
			}
		})
	}
}

// The same on a link whose messages stay WireGuard's own (junk before the
// handshake and nothing else), where no packet is rewritten: what is held
// back is held back as it is, also with a peer's reserved bytes in it.
func TestFloodPrefaceOnly(t *testing.T) {
	for name, reserved := range map[string][]byte{"plain": nil, "reserved bytes": {209, 98, 59}} {
		t.Run(name, func(t *testing.T) {
			client, server := newParty(t), newParty(t)
			codec, err := NewCodec(Options{JunkPacketCount: 1, JunkPacketMinSize: 9, JunkPacketMaxSize: 9, Reserved: reserved != nil}, client.private, [][32]byte{server.public})
			if err != nil {
				t.Fatal(err)
			}
			if !codec.PrefaceOnly() {
				t.Fatal("junk alone leaves the messages alone")
			}
			const packets = 20000
			up := newWire()
			down := &wire{packets: make(chan []byte, 4*packets), closed: make(chan struct{})}
			conn := NewPacketConn(pair{up, down}, codec)
			stamp := func(message []byte) []byte {
				copy(message[1:4], reserved)
				return message
			}

			initiation := stamp(handshake(kindInitiation, server))
			write(t, conn, initiation)
			response := stamp(answer(initiation, client))
			// a cookie reply of the server to that initiation (it is under load)
			cookie := make([]byte, 32, cookieSize)
			rand.Read(cookie)
			binary.LittleEndian.PutUint32(cookie, kindCookie+1)
			copy(cookie[4:8], initiation[4:8])
			cookie = stamp(codec.peers[0].cookie.Seal(cookie, cookie[8:32], make([]byte, macSize), initiation[116:132]))
			marker := stamp(transport(1))

			started := time.Now()
			feed := func() {
				for i := range packets {
					// with a valid checksum, as someone makes them who knows
					// this side's public key ...
					message := stamp(handshake(i%2, client))
					down.packets <- message
					switch i % 4 {
					case 0:
						// ... without one, as anyone can ...
						forged := bytes.Clone(message)
						forged[50] ^= 1
						down.packets <- forged
					case 1:
						// ... and cookie replies: to nothing, and to this
						// side's initiation but not sealed to it
						forged := bytes.Clone(cookie)
						forged[4+i%60] ^= 1
						down.packets <- forged
					}
				}
			}
			feed()
			down.packets <- response
			down.packets <- cookie
			feed()
			down.packets <- marker

			kinds := make(map[byte]int)
			for {
				packet := read(t, conn)
				if bytes.Equal(packet, marker) {
					break
				}
				kinds[packet[0]]++
				switch packet[0] {
				case kindResponse + 1:
					if !bytes.Equal(packet, response) {
						t.Fatal("a response to nothing reaches the device")
					}
				case kindCookie + 1:
					if !bytes.Equal(packet, cookie) {
						t.Fatal("a cookie reply that is none reaches the device")
					}
				}
			}
			allowed := initiationBurst + int(time.Since(started)/initiationInterval) + 1
			if kinds[kindResponse+1] != 1 || kinds[kindCookie+1] != 1 || kinds[kindInitiation+1] == 0 || kinds[kindInitiation+1] > allowed || len(kinds) != 3 {
				t.Fatalf("the device gets %v: one response, one cookie reply and at most %d initiations are to reach it", kinds, allowed)
			}
		})
	}
}

// link is the network between two devices: what one side writes the other
// reads, in order, and a full link makes the writer wait (nothing is lost,
// so that what a test sees is the devices' doing).
type link struct {
	in, out chan []byte
	closed  chan struct{}
	once    *sync.Once
}

func newLink() (a, b *link) {
	one, other, closed, once := make(chan []byte, 256), make(chan []byte, 256), make(chan struct{}), new(sync.Once)
	return &link{one, other, closed, once}, &link{other, one, closed, once}
}

func (l *link) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case packet := <-l.in:
		return copy(p, packet), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}, nil
	case <-l.closed:
		return 0, nil, net.ErrClosed
	}
}

func (l *link) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case l.out <- bytes.Clone(p):
		return len(p), nil
	case <-l.closed:
		return 0, net.ErrClosed
	}
}

func (l *link) Close() error                     { l.once.Do(func() { close(l.closed) }); return nil }
func (l *link) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (l *link) SetDeadline(time.Time) error      { return nil }
func (l *link) SetReadDeadline(time.Time) error  { return nil }
func (l *link) SetWriteDeadline(time.Time) error { return nil }

// station is a real WireGuard device (sing-wireguard's, the one the endpoint
// runs) with its packets going through a connection of this package.
type station struct {
	device *wireguard.Device[struct{}]
	conn   N.NetPacketConn
	// inbound are the IP packets the device has taken out of the tunnel
	inbound chan []byte
	// cookies counts the cookie replies the device wanted to send: it does
	// so only while it takes itself to be under load
	cookies atomic.Int32
	address netip.Addr
}

func newStation(t *testing.T, private [32]byte, peer [32]byte, conn N.NetPacketConn, address, remote string) *station {
	t.Helper()
	s := &station{conn: conn, inbound: make(chan []byte, 64), address: netip.MustParseAddr(address)}
	device, err := wireguard.NewDevice(wireguard.Options[struct{}]{
		Logger: logger.NOP(), PrivateKey: private, MTU: 1280,
		WriteInbound: func(_ *wireguard.Peer[struct{}], packets []*buf.Buffer) error {
			defer buf.ReleaseMulti(packets)
			for _, packet := range packets {
				s.inbound <- bytes.Clone(packet.Bytes())
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	s.device = device
	err = device.SetPeers([]wireguard.PeerOptions{{
		PublicKey: peer, AllowedIPs: []netip.Prefix{netip.MustParsePrefix(remote + "/128")}, Endpoint: s,
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	device.Start()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			buffer := buf.NewSize(2048)
			_, err := s.conn.ReadPacket(buffer)
			if err != nil {
				buffer.Release()
				return
			}
			device.Receive([]wireguard.Datagram{{Source: s, Buffer: buffer}})
		}
	}()
	t.Cleanup(func() {
		conn.Close()
		<-done
		device.Close()
	})
	return s
}

// (a station is its device's way to the other side, and stands for where the
// other side's packets come from)
func (s *station) Send(packets []*buf.Buffer) error {
	for _, packet := range packets {
		if err := s.conn.WritePacket(packet, destination); err != nil {
			return err
		}
	}
	return nil
}

func (s *station) SendInitiation(packet *buf.Buffer) error {
	return s.conn.WritePacket(packet, destination)
}
func (s *station) Authenticated(wireguard.Source) {}
func (s *station) Identity() []byte               { return []byte{127, 0, 0, 1, 0, 1} }
func (s *station) Reply(packet *buf.Buffer) error {
	s.cookies.Add(1)
	return s.conn.WritePacket(packet, destination)
}

// send puts an IP packet for the other side into the tunnel.
func (s *station) send(t *testing.T, to *station, payload byte) []byte {
	t.Helper()
	packet := make([]byte, 40+24)
	packet[0], packet[6], packet[7] = 0x60, 253, 64
	binary.BigEndian.PutUint16(packet[4:], uint16(len(packet)-40))
	copy(packet[8:], s.address.AsSlice())
	copy(packet[24:], to.address.AsSlice())
	for i := 40; i < len(packet); i++ {
		packet[i] = payload
	}
	buffer := s.device.NewPacket(len(packet))
	buffer.Write(packet)
	if unmatched := s.device.WriteBuffers([]*buf.Buffer{buffer}); len(unmatched) != 0 {
		buf.ReleaseMulti(unmatched)
		t.Fatal("no route to the peer")
	}
	return packet
}

// The thing itself: two devices, and a flood at the one that starts the
// handshake. With the guard the handshake completes and the packet arrives
// while the flood goes on, and the device never comes to ask for cookies.
// Without it (as this package was before) the same flood puts the device
// under load: it answers with cookies, which cannot work through a Codec.
func TestFloodDevice(t *testing.T) {
	protected := full
	protected.Padding = [4]int{15, 68, 21, 12}
	protected.HeaderProtectionKey = protectionKey
	protected.RandomTrailers = true
	for _, test := range []struct {
		name    string
		options Options
		// preface: the other side is plain WireGuard (the link only sends
		// junk before its handshakes)
		preface bool
		guarded bool
	}{
		{"AmneziaWG 2", full, false, true},
		{"AmneziaWG 3", protected, false, true},
		{"junk only", Options{JunkPacketCount: 3, JunkPacketMinSize: 20, JunkPacketMaxSize: 60}, true, true},
		{"AmneziaWG 2 without the guard", full, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			client, server := newParty(t), newParty(t)
			clientCodec, err := NewCodec(test.options, client.private, [][32]byte{server.public})
			if err != nil {
				t.Fatal(err)
			}
			if !test.guarded {
				clientCodec.guard = nil
			}
			clientLink, serverLink := newLink()
			var serverConn N.NetPacketConn = bufio.NewPacketConn(serverLink)
			if !test.preface {
				serverCodec, err := NewCodec(test.options, server.private, [][32]byte{client.public})
				if err != nil {
					t.Fatal(err)
				}
				serverConn = NewPacketConn(serverLink, serverCodec)
			}
			clientStation := newStation(t, client.private, server.public, NewPacketConn(clientLink, clientCodec), "fd00::1", "fd00::2")
			serverStation := newStation(t, server.private, client.public, serverConn, "fd00::2", "fd00::1")

			// the flood, from where the server's packets come from
			var made [][]byte
			if test.preface {
				for i := range 512 {
					made = append(made, handshake(i%2, client))
				}
			} else {
				made = flood(t, test.options, client, 512)
			}
			stop, stopped := make(chan struct{}), make(chan struct{})
			var sent atomic.Int64
			go func() {
				defer close(stopped)
				for {
					for _, packet := range made {
						select {
						case clientLink.in <- packet:
							sent.Add(1)
						case <-stop:
							return
						}
					}
				}
			}()
			defer func() {
				close(stop)
				<-stopped
			}()
			// (let it run a while first)
			for sent.Load() < 20000 {
				time.Sleep(time.Millisecond)
			}

			if !test.guarded {
				// The control: this is what the flood does to a device it
				// reaches. (Whether a handshake would still get through is
				// then a matter of luck, and not asked here.)
				deadline := time.Now().Add(10 * time.Second)
				for clientStation.cookies.Load() == 0 && time.Now().Before(deadline) {
					time.Sleep(time.Millisecond)
				}
				if clientStation.cookies.Load() == 0 {
					t.Fatal("the flood does not put an unguarded device under load: it is no test of the guard")
				}
				return
			}
			for round := range 3 {
				before := sent.Load()
				packet := clientStation.send(t, serverStation, byte(round))
				select {
				case got := <-serverStation.inbound:
					if !bytes.Equal(got, packet) {
						t.Fatal("another packet came out of the tunnel")
					}
				case <-time.After(10 * time.Second):
					t.Fatalf("round %d: no handshake in 10 seconds of flood (%d packets)", round, sent.Load()-before)
				}
				// and back, which the client only reads if its session stands
				packet = serverStation.send(t, clientStation, byte(round))
				select {
				case got := <-clientStation.inbound:
					if !bytes.Equal(got, packet) {
						t.Fatal("another packet came out of the tunnel")
					}
				case <-time.After(10 * time.Second):
					t.Fatalf("round %d: nothing came back in 10 seconds of flood", round)
				}
				if round == 0 {
					// a new handshake in the flood, not only the first one
					// (later than the first by more than a handshake's
					// timestamp tells apart, or it would count as a replay)
					time.Sleep(50 * time.Millisecond)
					clientStation.device.Peer(server.public).Restart()
				}
			}
			if cookies := clientStation.cookies.Load(); cookies != 0 {
				t.Fatalf("the device answered %d times with a cookie: it was under load", cookies)
			}
			if sent.Load() < 20000 {
				t.Fatal("no flood to speak of")
			}
		})
	}
}

package wireguard

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/amneziawg"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// NextBox-core: the endpoint's part of AmneziaWG, with the device the
// endpoint runs. What is checked here is what the library is relied on for:
// that a device told no MTU sends a packet as long as it was handed in (the
// zeros of content padding are exact, not rounded up to 16 again), and that
// the other side cuts them off.

type testPeer struct {
	private, public [32]byte
}

func newTestPeer(t *testing.T) testPeer {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testPeer{[32]byte(key.Bytes()), [32]byte(key.PublicKey().Bytes())}
}

func TestAmneziaOptions(t *testing.T) {
	local, remote := newTestPeer(t), newTestPeer(t)
	peers := []peerConfig{{options: wireguard.PeerOptions{PublicKey: remote.public}}}
	withReserved := []peerConfig{{options: wireguard.PeerOptions{PublicKey: remote.public}, reserved: [3]byte{1, 2, 3}}}
	const key = "3a1f8d5e0b9c47a2d6e4f1a0c3b5d7e9f2a4c6e8b0d1f3a5c7e9b1d3f5a7c9e0"
	for name, test := range map[string]struct {
		amnezia *option.AmneziaWGOptions
		peers   []peerConfig
		port    uint16
		// a word of the error, "" for none; "plain" for no codec at all
		want string
	}{
		"none":                      {nil, peers, 0, "plain"},
		"nothing set":               {&option.AmneziaWGOptions{}, peers, 0, "plain"},
		"junk":                      {&option.AmneziaWGOptions{JunkPacketCount: 3, JunkPacketMaxSize: 40}, peers, 0, ""},
		"junk and reserved":         {&option.AmneziaWGOptions{JunkPacketCount: 3, JunkPacketMaxSize: 40}, withReserved, 0, ""},
		"padding and reserved":      {&option.AmneziaWGOptions{InitiationPadding: 8}, withReserved, 0, "`h1`-`h4` and `s1`-`s4`"},
		"header protection":         {&option.AmneziaWGOptions{InitiationPadding: 12, ResponsePadding: 12, CookiePadding: 12, TransportPadding: 12, HeaderProtectionKey: key}, peers, 0, ""},
		"protection, short padding": {&option.AmneziaWGOptions{InitiationPadding: 12, ResponsePadding: 12, CookiePadding: 12, TransportPadding: 11, HeaderProtectionKey: key}, peers, 0, "s4 must be at least 12"},
		"trailers and reserved":     {&option.AmneziaWGOptions{RandomTrailers: true}, withReserved, 0, "`random_trailers`"},
		"content padding, a port":   {&option.AmneziaWGOptions{ContentPaddingAddition: "0-64"}, peers, 51820, "listen_port"},
		"relay without its path":    {&option.AmneziaWGOptions{RelayKey: key}, peers, 0, "relay_key needs relay_path"},
		"relay":                     {&option.AmneziaWGOptions{RelayKey: key, RelayPath: "0a000001"}, peers, 0, ""},
	} {
		codec, err := newAmneziaCodec(option.WireGuardEndpointOptions{Amnezia: test.amnezia, ListenPort: test.port}, local.private, test.peers)
		switch {
		case test.want == "plain":
			if codec != nil || err != nil {
				t.Errorf("%s: plain WireGuard needs no codec (%v)", name, err)
			}
		case test.want == "":
			if codec == nil || err != nil {
				t.Errorf("%s: %v", name, err)
			}
		case err == nil || !strings.Contains(err.Error(), test.want):
			t.Errorf("%s: %v, want an error about %s", name, err, test.want)
		}
	}
	// nothing but s4 takes from the default MTU
	for _, amnezia := range []*option.AmneziaWGOptions{
		{InitiationPadding: 12, ResponsePadding: 12, CookiePadding: 12, TransportPadding: 12, HeaderProtectionKey: key, RandomTrailers: true, ContentPaddingAddition: "0-500"},
		{RandomTrailers: true, RelayKey: key, RelayPath: "0a000001"},
	} {
		if overhead := amneziaOverhead(amnezia); overhead != 0 {
			t.Errorf("%d bytes off the MTU", overhead)
		}
	}
	// a device is changed only for a link that pads content
	var untouched wireguard.Options[struct{}]
	untouched.MTU = 1408
	codec, err := newAmneziaCodec(option.WireGuardEndpointOptions{Amnezia: &option.AmneziaWGOptions{InitiationPadding: 8}}, local.private, peers)
	if err != nil {
		t.Fatal(err)
	}
	amneziaDeviceOptions(codec, &untouched)
	amneziaDeviceOptions(nil, &untouched)
	if untouched.MTU != 1408 || untouched.RearHeadroom != 0 || untouched.PrepareOutbound != nil {
		t.Error("a device without content padding was changed")
	}
}

// testLink carries the packets of one side to the other and keeps the
// lengths of what went through.
type testLink struct {
	in, out chan []byte
	closed  chan struct{}
	once    *sync.Once
	access  sync.Mutex
	lengths []int
}

func newTestLink() (*testLink, *testLink) {
	one, other, closed, once := make(chan []byte, 256), make(chan []byte, 256), make(chan struct{}), new(sync.Once)
	return &testLink{in: one, out: other, closed: closed, once: once}, &testLink{in: other, out: one, closed: closed, once: once}
}

func (l *testLink) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case packet := <-l.in:
		return copy(p, packet), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}, nil
	case <-l.closed:
		return 0, nil, net.ErrClosed
	}
}

func (l *testLink) WriteTo(p []byte, _ net.Addr) (int, error) {
	l.access.Lock()
	l.lengths = append(l.lengths, len(p))
	l.access.Unlock()
	select {
	case l.out <- bytes.Clone(p):
		return len(p), nil
	case <-l.closed:
		return 0, net.ErrClosed
	}
}

func (l *testLink) written() []int {
	l.access.Lock()
	defer l.access.Unlock()
	return append([]int(nil), l.lengths...)
}

func (l *testLink) Close() error                     { l.once.Do(func() { close(l.closed) }); return nil }
func (l *testLink) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (l *testLink) SetDeadline(time.Time) error      { return nil }
func (l *testLink) SetReadDeadline(time.Time) error  { return nil }
func (l *testLink) SetWriteDeadline(time.Time) error { return nil }

// testDevice is the device as the endpoint makes it for a link with these
// AmneziaWG options, with its packets going through the codec.
type testDevice struct {
	device  *wireguard.Device[struct{}]
	conn    N.NetPacketConn
	inbound chan []byte
	address netip.Addr
}

var testDestination = M.ParseSocksaddrHostPort("127.0.0.1", 1)

func newTestDevice(t *testing.T, amnezia *option.AmneziaWGOptions, self, peer testPeer, link *testLink, address, remote string) *testDevice {
	t.Helper()
	const mtu = 1408
	codec, err := newAmneziaCodec(option.WireGuardEndpointOptions{Amnezia: amnezia, MTU: mtu}, self.private, []peerConfig{{options: wireguard.PeerOptions{PublicKey: peer.public}}})
	if err != nil || codec == nil {
		t.Fatal("no codec: ", err)
	}
	d := &testDevice{conn: amneziawg.NewPacketConn(link, codec), inbound: make(chan []byte, 256), address: netip.MustParseAddr(address)}
	options := wireguard.Options[struct{}]{
		Logger: logger.NOP(), PrivateKey: self.private, MTU: mtu,
		WriteInbound: func(_ *wireguard.Peer[struct{}], packets []*buf.Buffer) error {
			defer buf.ReleaseMulti(packets)
			for _, packet := range packets {
				d.inbound <- bytes.Clone(packet.Bytes())
			}
			return nil
		},
	}
	amneziaDeviceOptions(codec, &options)
	d.device, err = wireguard.NewDevice(options)
	if err != nil {
		t.Fatal(err)
	}
	err = d.device.SetPeers([]wireguard.PeerOptions{{
		PublicKey: peer.public, AllowedIPs: []netip.Prefix{netip.MustParsePrefix(remote + "/128")}, Endpoint: d,
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.device.Start()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			buffer := buf.NewSize(2048)
			_, err := d.conn.ReadPacket(buffer)
			if err != nil {
				buffer.Release()
				return
			}
			d.device.Receive([]wireguard.Datagram{{Source: d, Buffer: buffer}})
		}
	}()
	t.Cleanup(func() {
		d.conn.Close()
		<-done
		d.device.Close()
	})
	return d
}

func (d *testDevice) Send(packets []*buf.Buffer) error {
	for _, packet := range packets {
		if err := d.conn.WritePacket(packet, testDestination); err != nil {
			return err
		}
	}
	return nil
}

func (d *testDevice) SendInitiation(packet *buf.Buffer) error {
	return d.conn.WritePacket(packet, testDestination)
}
func (d *testDevice) Authenticated(wireguard.Source) {}
func (d *testDevice) Identity() []byte               { return []byte{127, 0, 0, 1, 0, 1} }
func (d *testDevice) Reply(packet *buf.Buffer) error {
	return d.conn.WritePacket(packet, testDestination)
}

// exchange sends an IP packet of size bytes through the tunnel, in a buffer
// with the room the device asks for, and expects it unchanged at the other
// side.
func (d *testDevice) exchange(t *testing.T, to *testDevice, size int) {
	t.Helper()
	packet := make([]byte, size)
	rand.Read(packet[40:])
	packet[0], packet[6], packet[7] = 0x60, 253, 64
	binary.BigEndian.PutUint16(packet[4:], uint16(size-40))
	copy(packet[8:], d.address.AsSlice())
	copy(packet[24:], to.address.AsSlice())
	buffer := d.device.NewPacket(size)
	buffer.Write(packet)
	if unmatched := d.device.WriteBuffers([]*buf.Buffer{buffer}); len(unmatched) != 0 {
		buf.ReleaseMulti(unmatched)
		t.Fatal("no route to the peer")
	}
	select {
	case got := <-to.inbound:
		if !bytes.Equal(got, packet) {
			t.Fatalf("a packet of %d bytes comes out of the tunnel as %d bytes", size, len(got))
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("a packet of %d bytes did not come out of the tunnel", size)
	}
}

func TestAmneziaContentPadding(t *testing.T) {
	const key = "3a1f8d5e0b9c47a2d6e4f1a0c3b5d7e9f2a4c6e8b0d1f3a5c7e9b1d3f5a7c9e0"
	// transport packets on the wire: s4, 16 bytes of header, the content, its tag
	const s4, frame = 16, 16 + 16
	for name, test := range map[string]struct {
		amnezia option.AmneziaWGOptions
		// what a packet of size bytes weighs on the wire at least and at most
		least, most func(size int) int
		exact       bool
	}{
		// without either the device rounds the content up to 16, as WireGuard does
		"none": {
			option.AmneziaWGOptions{},
			func(size int) int { return s4 + frame + (size+15)&^15 }, func(size int) int { return s4 + frame + (size+15)&^15 }, false,
		},
		"seven zeros": {
			option.AmneziaWGOptions{ContentPaddingAddition: "7"},
			func(size int) int { return s4 + frame + size + 7 }, func(size int) int { return s4 + frame + size + 7 }, true,
		},
		"a range": {
			option.AmneziaWGOptions{ContentPaddingAddition: "1-40", HeaderProtectionKey: key},
			func(size int) int { return s4 + frame + size + 1 }, func(size int) int { return s4 + frame + size + 40 }, true,
		},
		"random trailers": {
			option.AmneziaWGOptions{RandomTrailers: true},
			func(size int) int { return s4 + frame + size }, func(size int) int { return 500 - 1 }, true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			amnezia := test.amnezia
			amnezia.InitiationPadding, amnezia.ResponsePadding, amnezia.CookiePadding, amnezia.TransportPadding = 24, 24, 24, s4
			amnezia.InitiationHeader, amnezia.ResponseHeader, amnezia.CookieHeader, amnezia.TransportHeader = "11", "22", "33", "44"
			client, server := newTestPeer(t), newTestPeer(t)
			clientLink, serverLink := newTestLink()
			clientDevice := newTestDevice(t, &amnezia, client, server, clientLink, "fd00::1", "fd00::2")
			serverDevice := newTestDevice(t, &amnezia, server, client, serverLink, "fd00::2", "fd00::1")
			if rear := clientDevice.device.RearHeadroom(); test.exact != (rear > wireguard.Tailroom) {
				t.Fatalf("the device asks for %d bytes behind a packet", rear)
			}
			// the handshake, then packets of one size in both directions
			const size, packets = 101, 60
			clientDevice.exchange(t, serverDevice, size)
			serverDevice.exchange(t, clientDevice, size)
			before := len(clientLink.written())
			for range packets {
				clientDevice.exchange(t, serverDevice, size)
			}
			lengths := clientLink.written()[before:]
			odd := 0
			distinct := make(map[int]bool)
			for _, length := range lengths {
				if length == s4+frame {
					continue // a keepalive
				}
				if length < test.least(size) || length > test.most(size) {
					t.Fatalf("a packet of %d bytes weighs %d on the wire, not %d to %d", size, length, test.least(size), test.most(size))
				}
				distinct[length] = true
				if (length-s4-frame)%16 != 0 {
					odd++
				}
			}
			switch {
			case !test.exact && odd != 0:
				t.Fatal("plain WireGuard rounds the content up to 16")
			case test.exact && odd == 0:
				t.Fatal("every packet's content is a multiple of 16 bytes long: the device rounded it up")
			case test.least(size) != test.most(size) && len(distinct) < 10:
				t.Fatalf("%d different lengths in %d packets: not random", len(distinct), packets)
			}
			// a full packet passes as it is
			clientDevice.exchange(t, serverDevice, 1408)
			lengths = clientLink.written()
			if last := lengths[len(lengths)-1]; last != s4+frame+1408 {
				t.Fatalf("a full packet weighs %d on the wire", last)
			}
		})
	}
}

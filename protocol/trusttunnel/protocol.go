// Package trusttunnel is the outbound for TrustTunnel
// (https://github.com/TrustTunnel/TrustTunnel), the protocol of AdGuard VPN.
//
// NextBox-core: sing-box has no such outbound. This is written for sing-box
// after the protocol's specification (PROTOCOL.md of TrustTunnel v1.3.1) and
// the endpoint's and the client's source for what the specification leaves
// open.
//
// A session is an HTTP/2 connection over TLS or an HTTP/3 connection over
// QUIC. A TCP connection is a CONNECT request for its destination, with HTTP
// Basic credentials in proxy-authorization; after the endpoint's 200 the
// stream is the connection. UDP of all destinations goes over one stream, a
// CONNECT for the reserved host "_udp2", as packets that each carry both
// addresses.
package trusttunnel

import (
	"encoding/base64"
	"encoding/binary"
	"io"
	"net/netip"
	"runtime"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	udpAuthority = "_udp2"

	addressLen = 16
	// what follows the length of a packet towards the endpoint, before the
	// application's name: two addresses with their ports and the length of
	// the name
	outgoingHeaderLen = 2*(addressLen+2) + 1
	// what follows the length of a packet from the endpoint: two addresses
	// with their ports
	incomingHeaderLen = 2 * (addressLen + 2)
	// the endpoint drops what would not fit an IPv4 UDP packet with its
	// header in front
	maxOutgoingLen = 65535 - 20 - 8 - outgoingHeaderLen
)

// platform is the first word of the user-agent, as TrustTunnel's client
// names the system it runs on.
func platform() string {
	switch runtime.GOOS {
	case "windows":
		return "Windows"
	case "android":
		return "Android"
	case "darwin":
		return "Mac"
	case "ios":
		return "iOS"
	default:
		return "Linux"
	}
}

func userAgent(application string) string {
	if application == "" {
		application = "unknown"
	}
	return platform() + " " + application
}

func credentials(username string, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))
}

// putAddress writes an address in the 16 bytes it has in a packet: IPv6 as
// it is, IPv4 after twelve zero bytes.
func putAddress(buffer *buf.Buffer, address netip.Addr) {
	address = address.Unmap()
	if address.Is4() {
		buffer.Write(make([]byte, addressLen-4))
		ipv4 := address.As4()
		buffer.Write(ipv4[:])
		return
	}
	ipv6 := address.As16()
	buffer.Write(ipv6[:])
}

// readAddress is the reverse: twelve zero bytes in front mean IPv4, as the
// endpoint reads it.
func readAddress(b []byte) netip.Addr {
	for _, value := range b[:addressLen-4] {
		if value != 0 {
			return netip.AddrFrom16([addressLen]byte(b))
		}
	}
	return netip.AddrFrom4([4]byte(b[addressLen-4 : addressLen]))
}

// writeOutgoingPacket writes a UDP packet as it goes to the endpoint: the
// length of all that follows (4 bytes), the source, the destination, the
// application's name with its length in a byte, the payload.
func writeOutgoingPacket(buffer *buf.Buffer, source netip.AddrPort, destination netip.AddrPort, application string, payload []byte) error {
	if len(application) > 255 {
		application = application[:255]
	}
	if len(payload) > maxOutgoingLen-len(application) {
		return E.New("trusttunnel: a packet of ", len(payload), " bytes is too long")
	}
	binary.Write(buffer, binary.BigEndian, uint32(outgoingHeaderLen+len(application)+len(payload)))
	putAddress(buffer, source.Addr())
	binary.Write(buffer, binary.BigEndian, source.Port())
	putAddress(buffer, destination.Addr())
	binary.Write(buffer, binary.BigEndian, destination.Port())
	buffer.WriteByte(byte(len(application)))
	buffer.WriteString(application)
	buffer.Write(payload)
	return nil
}

// readIncomingPacket reads a UDP packet as it comes from the endpoint: the
// length of all that follows, where it comes from, whom it is for (the
// source this end gave), the payload, which is read into a new buffer.
func readIncomingPacket(reader io.Reader) (source netip.AddrPort, destination netip.AddrPort, payload *buf.Buffer, err error) {
	var header [4 + incomingHeaderLen]byte
	_, err = io.ReadFull(reader, header[:])
	if err != nil {
		return
	}
	length := int(binary.BigEndian.Uint32(header[:4]))
	if length < incomingHeaderLen || length > incomingHeaderLen+65535 {
		// The lengths that follow cannot be trusted any more.
		err = E.New("trusttunnel: a packet of impossible length ", length)
		return
	}
	body := header[4:]
	source = netip.AddrPortFrom(readAddress(body), binary.BigEndian.Uint16(body[addressLen:]))
	body = body[addressLen+2:]
	destination = netip.AddrPortFrom(readAddress(body), binary.BigEndian.Uint16(body[addressLen:]))
	payload = buf.NewSize(length - incomingHeaderLen)
	_, err = payload.ReadFullFrom(reader, length-incomingHeaderLen)
	if err != nil {
		payload.Release()
		payload = nil
	}
	return
}

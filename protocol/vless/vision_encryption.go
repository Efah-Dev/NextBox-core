package vless

import (
	"net"
	"reflect"
	"unsafe"

	"github.com/sagernet/sing-box/common/vlessenc"
	_ "github.com/sagernet/sing-vmess/vless"
)

// NextBox-core: the Vision flow over VLESS encryption.
//
// Vision (github.com/sagernet/sing-vmess/vless) reads the buffers of the
// secure connection under it and, once the traffic inside is TLS 1.3, writes
// past that connection. It knows crypto/tls and uTLS connections through a
// list of its own; Xray-core's VLESS encryption connection has buffers of the
// same names and types for exactly this use, and is added to that list here.
// As in Xray-core (proxy.UnwrapRawConn), what is written past it goes to the
// connection under the encryption, which for the "random" mode is the XOR
// layer and not the socket.
//
// The list is not exported, hence the linkname. If sing-vmess renames it the
// build stops here.
//
//go:linkname visionTLSRegistry github.com/sagernet/sing-vmess/vless.tlsRegistry
var visionTLSRegistry []func(conn net.Conn) (loaded bool, netConn net.Conn, reflectType reflect.Type, reflectPointer uintptr)

func init() {
	visionTLSRegistry = append(visionTLSRegistry, func(conn net.Conn) (loaded bool, netConn net.Conn, reflectType reflect.Type, reflectPointer uintptr) {
		encrypted, isEncrypted := conn.(*vlessenc.CommonConn)
		if !isEncrypted {
			return
		}
		return true, encrypted.Conn, reflect.TypeOf(encrypted).Elem(), uintptr(unsafe.Pointer(encrypted))
	})
}

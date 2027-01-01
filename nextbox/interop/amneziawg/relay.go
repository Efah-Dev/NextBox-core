//go:build ignore

// relay stands between the client and the server of the interop test, on the loopback, and prints the length of
// every packet it passes on ("up 163", "down 92"): what the two send is seen from outside here.
//
//	relay <listen port> <server port> [relay key in hexadecimal]
//
// With a key it is a relay as AmneziaWG means it: it passes a client's packets on only from the packet on whose
// end, decrypted with the key (ChaCha20, the packet's first 12 bytes as the nonce), names the way on: four bytes of
// an IPv4 address and two of a port, here 127.0.0.1 and the server's port. That packet is the handshake initiation
// of a client with `relay_key` and `relay_path`; whatever a client sends before it (junk) is dropped.
package main

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20"
)

func main() {
	if len(os.Args) != 3 && len(os.Args) != 4 {
		fmt.Println("usage: relay <listen port> <server port> [relay key]")
		os.Exit(1)
	}
	listenPort, _ := strconv.Atoi(os.Args[1])
	serverPort, _ := strconv.Atoi(os.Args[2])
	server := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(serverPort))
	var key []byte
	if len(os.Args) == 4 {
		var err error
		key, err = hex.DecodeString(os.Args[3])
		if err != nil || len(key) != 32 {
			fmt.Println("the relay key is 32 bytes in hexadecimal")
			os.Exit(1)
		}
	}
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: listenPort})
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	// (the lines are written out a few times a second, not one by one: a relay that is slow loses packets)
	listener.SetReadBuffer(4 << 20)
	var access sync.Mutex
	output := bufio.NewWriterSize(os.Stdout, 1<<16)
	report := func(format string, args ...any) {
		access.Lock()
		fmt.Fprintf(output, format+"\n", args...)
		access.Unlock()
	}
	go func() {
		for range time.Tick(100 * time.Millisecond) {
			access.Lock()
			output.Flush()
			access.Unlock()
		}
	}()
	fmt.Println("ready")
	// one socket towards the server for every client
	flows := make(map[netip.AddrPort]*net.UDPConn)
	buffer := make([]byte, 65535)
	for {
		n, client, err := listener.ReadFromUDPAddrPort(buffer)
		if err != nil {
			return
		}
		packet := buffer[:n]
		upstream := flows[client]
		if upstream == nil {
			if key != nil {
				way, ok := path(key, packet)
				if !ok || way != server {
					report("dropped %d", n)
					continue
				}
				report("path %s", way)
			}
			upstream, err = net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(server))
			if err != nil {
				report("%v", err)
				continue
			}
			upstream.SetReadBuffer(4 << 20)
			flows[client] = upstream
			go func() {
				back := make([]byte, 65535)
				for {
					n, err := upstream.Read(back)
					if err != nil {
						return
					}
					report("down %d", n)
					listener.WriteToUDPAddrPort(back[:n], client)
				}
			}()
		}
		report("up %d", n)
		upstream.Write(packet)
	}
}

// path reads the way on from the end of a packet, as a relay does (amneziawg-go, device/relay.go).
func path(key, packet []byte) (netip.AddrPort, bool) {
	if len(packet) < 12+6 {
		return netip.AddrPort{}, false
	}
	cipher, err := chacha20.NewUnauthenticatedCipher(key, packet[:12])
	if err != nil {
		return netip.AddrPort{}, false
	}
	var tail [6]byte
	cipher.XORKeyStream(tail[:], packet[len(packet)-6:])
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte(tail[:4])), binary.BigEndian.Uint16(tail[4:])), true
}

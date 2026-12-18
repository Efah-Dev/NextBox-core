//go:build ignore

// udpcheck sends UDP packets to the echo server through a SOCKS5 proxy and expects them back.
//
//	udpcheck <proxy> <echo server> [longest]     e.g. udpcheck 127.0.0.1:20812 127.0.0.1:20815 2000
//
// The echo server may be a name: it then goes to the proxy as a name. Packets longer than "longest" bytes are left
// out, for a server that does not carry them. Prints "ok <packets>" or what went wrong.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"time"
)

func fail(format string, args ...any) {
	fmt.Printf(format+"\n", args...)
	os.Exit(1)
}

func main() {
	if len(os.Args) != 3 && len(os.Args) != 4 {
		fail("usage: udpcheck <proxy> <echo server> [longest]")
	}
	longest := 65507
	if len(os.Args) == 4 {
		longest, _ = strconv.Atoi(os.Args[3])
	}
	control, err := net.DialTimeout("tcp", os.Args[1], 5*time.Second)
	if err != nil {
		fail("proxy: %v", err)
	}
	defer control.Close()
	control.SetDeadline(time.Now().Add(20 * time.Second))
	control.Write([]byte{5, 1, 0})
	reply := make([]byte, 2)
	if _, err = io.ReadFull(control, reply); err != nil || reply[1] != 0 {
		fail("greeting: %v %v", reply, err)
	}
	control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	reply = make([]byte, 10)
	if _, err = io.ReadFull(control, reply); err != nil || reply[1] != 0 || reply[3] != 1 {
		fail("associate: %v %v", reply, err)
	}
	relay := &net.UDPAddr{IP: net.IP(reply[4:8]), Port: int(binary.BigEndian.Uint16(reply[8:]))}
	if relay.IP.IsUnspecified() {
		relay.IP = net.IPv4(127, 0, 0, 1)
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		fail("socket: %v", err)
	}
	defer conn.Close()

	host, portText, err := net.SplitHostPort(os.Args[2])
	if err != nil {
		fail("echo server: %v", err)
	}
	port, _ := strconv.Atoi(portText)
	header := []byte{0, 0, 0}
	if ip := net.ParseIP(host).To4(); ip != nil {
		header = append(append(header, 1), ip...)
	} else {
		header = append(append(header, 3, byte(len(host))), host...)
	}
	header = binary.BigEndian.AppendUint16(header, uint16(port))

	var sizes []int
	for _, size := range []int{1, 17, 300, 1200, 1400, 4000, 9000, 1, 64, 1200, 1200, 512, 2, 1350, 33, 800} {
		if size <= longest {
			sizes = append(sizes, size)
		}
	}
	sent := make(map[string]bool)
	for index, size := range sizes {
		payload := make([]byte, size)
		rand.Read(payload)
		if size >= 2 {
			payload[0], payload[1] = byte(index), byte(size)
		}
		sent[string(payload)] = true
		if _, err = conn.WriteToUDP(append(append([]byte{}, header...), payload...), relay); err != nil {
			fail("send: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	buffer := make([]byte, 65536)
	got := 0
	for got < len(sizes) {
		conn.SetReadDeadline(time.Now().Add(8 * time.Second))
		n, _, err := conn.ReadFromUDP(buffer)
		if err != nil {
			fail("after %d of %d packets: %v", got, len(sizes), err)
		}
		packet := buffer[:n]
		if n < 10 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
			fail("a packet without a datagram header")
		}
		var payload []byte
		switch packet[3] {
		case 1:
			payload = packet[10:]
		case 4:
			payload = packet[22:]
		case 3:
			payload = packet[7+int(packet[4]):]
		default:
			fail("address type %d", packet[3])
		}
		if !sent[string(payload)] && !bytes.Equal(payload, []byte{}) {
			fail("a packet of %d bytes came back that was not sent", len(payload))
		}
		delete(sent, string(payload))
		got++
	}
	fmt.Printf("ok %d\n", got)
}

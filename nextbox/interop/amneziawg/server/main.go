// An AmneziaWG server for the interop test: AmneziaWG's own Go implementation
// with a network stack in user space, an HTTP server and a UDP echo inside the
// tunnel (10.9.0.1).
//
//	server <listen port> <uapi settings, lines separated by ';'> [address inside the tunnel]
//
// The address is 10.9.0.1 unless another is given (a public one, for a client
// that sends private addresses past its tunnel).
//
// The keys are fixed test keys (see run.sh); nothing of this leaves the loopback.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
)

func main() {
	if len(os.Args) < 3 {
		log.Fatal("usage: server <listen port> <settings> [address]")
	}
	address := "10.9.0.1"
	if len(os.Args) > 3 {
		address = os.Args[3]
	}
	tun, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(address)}, nil, 1408)
	if err != nil {
		log.Fatal(err)
	}
	level := device.LogLevelError
	if os.Getenv("AWG_VERBOSE") != "" {
		level = device.LogLevelVerbose
	}
	dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(level, ""))
	// (an empty line would end the settings: empty parts are left out)
	settings := "listen_port=" + os.Args[1] + "\n"
	for _, line := range strings.Split(os.Args[2], ";") {
		if line = strings.TrimSpace(line); line != "" {
			settings += line + "\n"
		}
	}
	err = dev.IpcSet(settings)
	if err != nil {
		log.Fatal("settings: ", err)
	}
	err = dev.Up()
	if err != nil {
		log.Fatal(err)
	}

	big := make([]byte, 3<<20)
	for i := range big {
		big[i] = byte(i * 7)
	}
	listener, err := tnet.ListenTCP(&net.TCPAddr{Port: 80})
	if err != nil {
		log.Fatal(err)
	}
	http.HandleFunc("/", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodPost {
			hash := sha256.New()
			n, _ := io.Copy(hash, request.Body)
			fmt.Fprintf(writer, "%d %s", n, hex.EncodeToString(hash.Sum(nil)))
			return
		}
		if request.URL.RawQuery == "big" {
			writer.Write(big)
			return
		}
		io.WriteString(writer, "hello from inside the tunnel")
	})
	echo, err := tnet.ListenUDP(&net.UDPAddr{Port: 7})
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, addr, err := echo.ReadFrom(buffer)
			if err != nil {
				return
			}
			echo.WriteTo(buffer[:n], addr)
		}
	}()
	fmt.Println("ready")
	log.Fatal(http.Serve(listener, nil))
}

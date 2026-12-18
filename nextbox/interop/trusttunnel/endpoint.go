//go:build ignore

// endpoint is a TrustTunnel endpoint for the tests, written after the protocol's specification and the behaviour
// of the real endpoint's source as far as a client meets it: Basic credentials or 407, "_check", the UDP
// multiplexer "_udp2", and CONNECT tunnels, over HTTP/2 (TCP) and HTTP/3 (UDP) on the same port number.
//
// It is NOT the real endpoint (which runs on Linux and macOS only): it stands in for it where that cannot run.
//
//	go build -o ttendpoint.exe nextbox/interop/trusttunnel/endpoint.go      (in the repository)
//	ttendpoint -listen 127.0.0.1:20841 -cert cert.pem -key key.pem -user nbuser -password nbpass -name page.interop.test=127.0.0.1
package main

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/quic-go/http3"
)

var (
	authorization string
	names         = map[string]string{}
)

func main() {
	listen := flag.String("listen", "127.0.0.1:20841", "address, for HTTP/2 on TCP and HTTP/3 on UDP")
	cert := flag.String("cert", "cert.pem", "certificate")
	key := flag.String("key", "key.pem", "private key")
	user := flag.String("user", "", "user name")
	password := flag.String("password", "", "password")
	name := flag.String("name", "", "name=address, a host name only this endpoint knows")
	flag.Parse()
	authorization = "Basic " + base64.StdEncoding.EncodeToString([]byte(*user+":"+*password))
	if host, address, isPair := strings.Cut(*name, "="); isPair {
		names[host] = address
	}
	certificate, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		log.Fatal(err)
	}
	tlsConfig := &tls.Config{Certificates: []tls.Certificate{certificate}}
	socket, err := net.ListenPacket("udp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		log.Fatal((&http3.Server{Handler: http.HandlerFunc(serve), TLSConfig: http3.ConfigureTLSConfig(tlsConfig)}).Serve(socket))
	}()
	h2Config := tlsConfig.Clone()
	h2Config.NextProtos = []string{"h2"}
	listener, err := tls.Listen("tcp", *listen, h2Config)
	if err != nil {
		log.Fatal(err)
	}
	log.Print("listening on ", *listen)
	log.Fatal((&http.Server{Handler: http.HandlerFunc(serve)}).Serve(listener))
}

func serve(writer http.ResponseWriter, request *http.Request) {
	if request.Header.Get("Proxy-Authorization") != authorization {
		writer.Header().Set("Proxy-Authenticate", "Basic realm=Authorization Required")
		writer.WriteHeader(http.StatusProxyAuthRequired)
		return
	}
	if request.Method != http.MethodConnect {
		writer.WriteHeader(http.StatusBadGateway)
		return
	}
	control := http.NewResponseController(writer)
	switch request.Host {
	case "_check":
		writer.WriteHeader(http.StatusOK)
	case "_udp2":
		writer.WriteHeader(http.StatusOK)
		control.Flush()
		multiplex(writer, control, request.Body)
	case "_icmp":
		writer.WriteHeader(http.StatusBadGateway)
	default:
		host, port, err := net.SplitHostPort(request.Host)
		if err != nil {
			writer.WriteHeader(http.StatusBadGateway)
			return
		}
		if address, known := names[host]; known {
			host = address
		}
		target, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), 10*time.Second)
		if err != nil {
			writer.WriteHeader(http.StatusBadGateway)
			return
		}
		defer target.Close()
		writer.WriteHeader(http.StatusOK)
		control.Flush()
		go func() {
			io.Copy(target, request.Body)
			target.(*net.TCPConn).CloseWrite()
		}()
		buffer := make([]byte, 64*1024)
		for {
			n, err := target.Read(buffer)
			if n > 0 {
				if _, writeErr := writer.Write(buffer[:n]); writeErr != nil {
					return
				}
				control.Flush()
			}
			if err != nil {
				return
			}
		}
	}
}

const addressLen = 16

func readAddress(b []byte) netip.Addr {
	for _, value := range b[:addressLen-4] {
		if value != 0 {
			return netip.AddrFrom16([addressLen]byte(b))
		}
	}
	return netip.AddrFrom4([4]byte(b[addressLen-4 : addressLen]))
}

func appendAddress(b []byte, address netip.AddrPort) []byte {
	if address.Addr().Is4() {
		b = append(b, make([]byte, addressLen-4)...)
	}
	b = append(b, address.Addr().AsSlice()...)
	return binary.BigEndian.AppendUint16(b, address.Port())
}

// multiplex relays UDP: a socket for each pair of source and destination, as the real endpoint tracks them.
func multiplex(writer io.Writer, control *http.ResponseController, reader io.Reader) {
	type pair struct{ source, destination netip.AddrPort }
	var (
		writeAccess sync.Mutex
		sockets     = map[pair]*net.UDPConn{}
	)
	defer func() {
		for _, socket := range sockets {
			socket.Close()
		}
	}()
	for {
		var head [4 + 37]byte
		if _, err := io.ReadFull(reader, head[:]); err != nil {
			return
		}
		length := int(binary.BigEndian.Uint32(head[:4]))
		nameLen := int(head[40])
		if length < 37+nameLen || length > 65535 {
			return
		}
		rest := make([]byte, length-37)
		if _, err := io.ReadFull(reader, rest); err != nil {
			return
		}
		key := pair{
			source:      netip.AddrPortFrom(readAddress(head[4:]), binary.BigEndian.Uint16(head[20:])),
			destination: netip.AddrPortFrom(readAddress(head[22:]), binary.BigEndian.Uint16(head[38:])),
		}
		socket := sockets[key]
		if socket == nil {
			var err error
			socket, err = net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(key.destination))
			if err != nil {
				continue
			}
			sockets[key] = socket
			go func() {
				buffer := make([]byte, 65535)
				for {
					n, err := socket.Read(buffer)
					if err != nil {
						return
					}
					reply := binary.BigEndian.AppendUint32(nil, uint32(36+n))
					reply = appendAddress(reply, key.destination)
					reply = appendAddress(reply, key.source)
					reply = append(reply, buffer[:n]...)
					writeAccess.Lock()
					_, err = writer.Write(reply)
					control.Flush()
					writeAccess.Unlock()
					if err != nil {
						return
					}
				}
			}()
		}
		socket.Write(rest[nameLen:])
	}
}

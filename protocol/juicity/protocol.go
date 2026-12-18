// Package juicity is the outbound for Juicity
// (https://github.com/juicity/juicity), a proxy protocol on QUIC.
//
// NextBox-core: sing-box has no such outbound. This is written for sing-box
// after the protocol's specification (docs/spec_en.md of juicity v0.5.0) and
// checked against juicity's own server.
//
// A QUIC connection (TLS 1.3, ALPN h3) carries any number of proxied
// connections. The client proves who it is once per QUIC connection, on a
// one-way stream: the version, the command, the user's UUID and a token
// derived from the TLS session with the UUID and the password. Each proxied
// connection is a stream that starts with the network (TCP or UDP) and an
// address. A TCP stream then is the connection's bytes. A UDP stream carries
// packets, each as address, length (2 bytes) and payload, in both directions.
package juicity

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	protocolVersion     = 0x00
	commandAuthenticate = 0x00
	networkTCP          = 0x01
	networkUDP          = 0x03
	authenticateLen     = 2 + 16 + 32
)

// certChainHash is juicity's hash of a certificate chain: the hash of the
// first certificate, then for each further one the hash of what there is so
// far followed by the hash of that certificate.
func certChainHash(rawCerts [][]byte) []byte {
	var chainHash []byte
	for _, cert := range rawCerts {
		certHash := sha256.Sum256(cert)
		if chainHash == nil {
			chainHash = certHash[:]
		} else {
			joined := sha256.Sum256(append(chainHash, certHash[:]...))
			chainHash = joined[:]
		}
	}
	return chainHash
}

// decodePin reads a pin as juicity's client does: base64 in the URL or the
// standard alphabet, or hex.
func decodePin(pin string) ([]byte, error) {
	for _, decode := range []func(string) ([]byte, error){
		base64.URLEncoding.DecodeString,
		base64.StdEncoding.DecodeString,
		base64.RawURLEncoding.DecodeString,
		base64.RawStdEncoding.DecodeString,
		hex.DecodeString,
	} {
		hash, err := decode(pin)
		if err == nil && len(hash) == sha256.Size {
			return hash, nil
		}
	}
	return nil, E.New("pinned_certchain_sha256 is not a SHA-256 hash in base64 or hex")
}

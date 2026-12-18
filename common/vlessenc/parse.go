package vlessenc

import (
	"encoding/base64"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
)

// NewClient makes the client side of VLESS encryption from the value of a
// VLESS user's "encryption", as Xray-core writes it:
//
//	mlkem768x25519plus.<native|xorpub|random>.<1rtt|0rtt>[.<padding>...].<key>[.<key>...]
//
// Each key is an X25519 public key (32 bytes) or an ML-KEM-768 encapsulation
// key (1184 bytes) in unpadded URL-safe Base64; the parts before the keys that
// are shorter than 20 characters are the padding rule. It follows the parsing
// in Xray-core's infra/conf/vless.go and proxy/vless/outbound.
//
// An empty value and "none" mean no encryption: nil is returned.
func NewClient(encryption string) (*ClientInstance, error) {
	if encryption == "" || encryption == "none" {
		return nil, nil
	}
	parts := strings.Split(encryption, ".")
	if len(parts) < 4 || parts[0] != "mlkem768x25519plus" {
		return nil, E.New("unsupported VLESS encryption: ", encryption)
	}
	var xorMode, seconds uint32
	switch parts[1] {
	case "native":
	case "xorpub":
		xorMode = 1
	case "random":
		xorMode = 2
	default:
		return nil, E.New("unsupported VLESS encryption mode: ", parts[1])
	}
	switch parts[2] {
	case "1rtt":
	case "0rtt":
		seconds = 1
	default:
		return nil, E.New("unsupported VLESS encryption session: ", parts[2])
	}
	var padding []string
	var keys [][]byte
	for _, part := range parts[3:] {
		if len(part) < 20 {
			if len(keys) > 0 {
				return nil, E.New("VLESS encryption: padding after a key: ", part)
			}
			padding = append(padding, part)
			continue
		}
		key, err := base64.RawURLEncoding.DecodeString(part)
		if err != nil || (len(key) != 32 && len(key) != 1184) {
			return nil, E.New("VLESS encryption: not an X25519 or ML-KEM-768 public key: ", part)
		}
		keys = append(keys, key)
	}
	if len(keys) == 0 {
		return nil, E.New("VLESS encryption: no key")
	}
	client := &ClientInstance{}
	err := client.Init(keys, xorMode, seconds, strings.Join(padding, "."))
	if err != nil {
		return nil, E.Cause(err, "VLESS encryption")
	}
	return client, nil
}

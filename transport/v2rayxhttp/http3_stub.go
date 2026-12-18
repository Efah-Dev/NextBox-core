//go:build !with_quic

package v2rayxhttp

import (
	"github.com/sagernet/sing-box/common/tls"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func newHTTP3Transport(dialer N.Dialer, serverAddr M.Socksaddr, tlsConfig tls.Config) (roundTripper, error) {
	return nil, E.New("XHTTP over HTTP/3 needs a build with QUIC (with_quic)")
}

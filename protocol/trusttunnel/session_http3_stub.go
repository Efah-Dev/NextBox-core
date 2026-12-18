//go:build !with_quic

package trusttunnel

import (
	"context"

	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func newHTTP3Session(ctx context.Context, dialer N.Dialer, serverAddr M.Socksaddr, tlsConfig tls.Config, authorization string, options quicSettings) (session, error) {
	return nil, C.ErrQUICNotIncluded
}

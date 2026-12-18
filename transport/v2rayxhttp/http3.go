//go:build with_quic

package v2rayxhttp

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/common/tls"
	sQUIC "github.com/sagernet/sing-quic"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// http3Transport sends everything over one QUIC connection, which is opened
// again when it is gone.
type http3Transport struct {
	dialer     N.Dialer
	serverAddr M.Socksaddr
	tlsConfig  tls.Config

	access    sync.Mutex
	transport *http3.Transport
}

func newHTTP3Transport(dialer N.Dialer, serverAddr M.Socksaddr, tlsConfig tls.Config) (roundTripper, error) {
	tlsConfig.SetNextProtos([]string{http3.NextProtoH3})
	_, err := tlsConfig.STDConfig()
	if err != nil {
		return nil, E.Cause(err, "XHTTP over HTTP/3 (uTLS and REALITY do not apply to QUIC)")
	}
	t := &http3Transport{
		dialer:     dialer,
		serverAddr: serverAddr,
		tlsConfig:  tlsConfig,
	}
	t.transport = t.newTransport()
	return t, nil
}

func (t *http3Transport) newTransport() *http3.Transport {
	return &http3.Transport{
		QUICConfig: &quic.Config{
			// As Xray-core sets them.
			MaxIdleTimeout:     300 * time.Second,
			KeepAlivePeriod:    10 * time.Second,
			MaxIncomingStreams: -1,
		},
		Dial: func(ctx context.Context, _ string, _ *tls.STDConfig, config *quic.Config) (*quic.Conn, error) {
			conn, err := t.dialer.DialContext(ctx, N.NetworkUDP, t.serverAddr)
			if err != nil {
				return nil, err
			}
			quicConn, err := sQUIC.DialEarly(ctx, conn, t.tlsConfig, config, nil)
			if err != nil {
				conn.Close()
				return nil, err
			}
			// quic-go leaves the socket open when the connection ends.
			go func() {
				<-quicConn.Context().Done()
				conn.Close()
			}()
			return quicConn, nil
		},
	}
}

func (t *http3Transport) Lane() lane {
	return http3Lane{t}
}

type http3Lane struct {
	transport *http3Transport
}

func (l http3Lane) RoundTrip(ctx context.Context, request *http.Request) (*http.Response, func(), error) {
	l.transport.access.Lock()
	transport := l.transport.transport
	l.transport.access.Unlock()
	response, err := transport.RoundTrip(request)
	if err != nil {
		return nil, nil, err
	}
	return response, func() {}, nil
}

func (l http3Lane) Close() {}

func (t *http3Transport) Multiplex() bool {
	return true
}

func (t *http3Transport) SetKeepIdleConnections(keep bool) {
	if !keep {
		t.CloseIdleConnections()
	}
}

func (t *http3Transport) CloseIdleConnections() {
	t.access.Lock()
	transport := t.transport
	t.access.Unlock()
	transport.CloseIdleConnections()
}

func (t *http3Transport) Close() error {
	t.access.Lock()
	transport := t.transport
	t.transport = t.newTransport()
	t.access.Unlock()
	return transport.Close()
}

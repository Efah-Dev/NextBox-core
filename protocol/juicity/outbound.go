//go:build with_quic

package juicity

import (
	"bytes"
	"context"
	"crypto/x509"
	"net"
	"os"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	qtls "github.com/sagernet/sing-quic"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/gofrs/uuid/v5"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.JuicityOutboundOptions](registry, C.TypeJuicity, NewOutbound)
}

var (
	_ adapter.OutboundWithMultiplex   = (*Outbound)(nil)
	_ adapter.InterfaceUpdateListener = (*Outbound)(nil)
	_ adapter.IdleConnectionKeeper    = (*Outbound)(nil)
)

type Outbound struct {
	outbound.Adapter
	logger log.ContextLogger
	client *client
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.JuicityOutboundOptions) (adapter.Outbound, error) {
	if options.TLS == nil || !options.TLS.Enabled {
		return nil, C.ErrTLSRequired
	}
	tlsOptions := common.PtrValueOrDefault(options.TLS)
	// The protocol asks for h3, whatever the options say.
	tlsOptions.ALPN = []string{"h3"}
	tlsConfig, err := tls.NewClientWithOptions(tls.ClientOptions{
		Context:        ctx,
		Logger:         logger,
		ServerAddress:  options.Server,
		Options:        tlsOptions,
		DomainResolver: options.DomainResolver,
	})
	if err != nil {
		return nil, err
	}
	if options.PinnedCertChainSHA256 != "" {
		err = pinCertChain(tlsConfig, options.PinnedCertChainSHA256)
		if err != nil {
			return nil, err
		}
	}
	userUUID, err := uuid.FromString(options.UUID)
	if err != nil {
		return nil, E.Cause(err, "invalid uuid")
	}
	if options.Password == "" {
		return nil, E.New("missing password")
	}
	outboundDialer, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain())
	if err != nil {
		return nil, err
	}
	client, err := newClient(clientOptions{
		Context:       ctx,
		Dialer:        outboundDialer,
		ServerAddress: options.ServerOptions.Build(),
		TLSConfig:     tlsConfig,
		QUICOptions: qtls.QUICOptions{
			IdleTimeout:             options.IdleTimeout.Build(),
			KeepAlivePeriod:         options.KeepAlivePeriod.Build(),
			StreamReceiveWindow:     options.StreamReceiveWindow.Value(),
			ConnectionReceiveWindow: options.ConnectionReceiveWindow.Value(),
			MaxConcurrentStreams:    options.MaxConcurrentStreams,
			InitialPacketSize:       options.InitialPacketSize,
			DisablePathMTUDiscovery: options.DisablePathMTUDiscovery,
		},
		UUID:              userUUID,
		Password:          options.Password,
		CongestionControl: options.CongestionControl,
	})
	if err != nil {
		return nil, err
	}
	return &Outbound{
		Adapter: outbound.NewAdapterWithDialerOptions(C.TypeJuicity, tag, options.Network.Build(), options.DialerOptions),
		logger:  logger,
		client:  client,
	}, nil
}

// pinCertChain makes the TLS configuration accept the server whose
// certificate chain has the pinned hash, and no other. As in juicity's own
// client the chain is then not checked in any other way: the pin is the
// trust.
func pinCertChain(tlsConfig tls.Config, pin string) error {
	pinned, err := decodePin(pin)
	if err != nil {
		return err
	}
	stdConfig, err := tlsConfig.STDConfig()
	if err != nil {
		return E.Cause(err, "pinned_certchain_sha256 with this kind of TLS")
	}
	stdConfig.InsecureSkipVerify = true
	stdConfig.VerifyConnection = nil
	stdConfig.VerifyPeerCertificate = func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
		if !bytes.Equal(certChainHash(rawCerts), pinned) {
			return E.New("the server's certificate chain is not the pinned one")
		}
		return nil
	}
	return nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		return h.client.dialConn(ctx, destination)
	case N.NetworkUDP:
		h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
		conn, err := h.client.listenPacket(ctx, destination)
		if err != nil {
			return nil, err
		}
		return bufio.NewBindPacketConn(conn, destination), nil
	}
	return nil, os.ErrInvalid
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	return h.client.listenPacket(ctx, destination)
}

func (h *Outbound) InterfaceUpdated(ctx context.Context) {
	h.client.closeWithError(E.New("network changed"))
}

func (h *Outbound) MultiplexEnabled() bool {
	return true
}

func (h *Outbound) SetKeepIdleConnections(keep bool) {
	h.client.setKeepIdleConnections(keep)
}

func (h *Outbound) CloseIdleConnections() {
	h.client.closeIdleConnections()
}

func (h *Outbound) Close() error {
	h.client.closeWithError(os.ErrClosed)
	return nil
}

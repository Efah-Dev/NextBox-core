package trusttunnel

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.TrustTunnelOutboundOptions](registry, C.TypeTrustTunnel, NewOutbound)
}

var (
	_ adapter.OutboundWithMultiplex   = (*Outbound)(nil)
	_ adapter.InterfaceUpdateListener = (*Outbound)(nil)
	_ adapter.IdleConnectionKeeper    = (*Outbound)(nil)
)

type Outbound struct {
	outbound.Adapter
	logger       log.ContextLogger
	session      session
	udp          *udpMultiplexer
	dnsRouter    adapter.DNSRouter
	queryOptions adapter.DNSQueryOptions
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TrustTunnelOutboundOptions) (adapter.Outbound, error) {
	if options.TLS == nil || !options.TLS.Enabled {
		return nil, C.ErrTLSRequired
	}
	if options.Username == "" {
		return nil, E.New("missing username")
	}
	if options.Password == "" {
		return nil, E.New("missing password")
	}
	if strings.Contains(options.Username, ":") {
		return nil, E.New("the username cannot have a colon in it")
	}
	http3 := false
	switch strings.ToLower(options.UpstreamProtocol) {
	case "", "http2", "h2":
	case "http3", "h3":
		http3 = true
	default:
		return nil, E.New("unknown upstream_protocol: ", options.UpstreamProtocol)
	}
	tlsConfig, err := tls.NewClientWithOptions(tls.ClientOptions{
		Context:        ctx,
		Logger:         logger,
		ServerAddress:  options.Server,
		Options:        common.PtrValueOrDefault(options.TLS),
		DomainResolver: options.DomainResolver,
	})
	if err != nil {
		return nil, err
	}
	outboundDialer, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain())
	if err != nil {
		return nil, err
	}
	h := &Outbound{
		Adapter:   outbound.NewAdapterWithDialerOptions(C.TypeTrustTunnel, tag, options.Network.Build(), options.DialerOptions),
		logger:    logger,
		dnsRouter: service.FromContext[adapter.DNSRouter](ctx),
	}
	if resolveDialer, isResolveDialer := outboundDialer.(dialer.ResolveDialer); isResolveDialer {
		h.queryOptions = resolveDialer.QueryOptions()
	}
	authorization := credentials(options.Username, options.Password)
	if http3 {
		h.session, err = newHTTP3Session(ctx, outboundDialer, options.ServerOptions.Build(), tlsConfig, authorization, quicSettings{
			IdleTimeout:             options.IdleTimeout.Build(),
			KeepAlivePeriod:         options.KeepAlivePeriod.Build(),
			StreamReceiveWindow:     options.StreamReceiveWindow.Value(),
			ConnectionReceiveWindow: options.ConnectionReceiveWindow.Value(),
			MaxConcurrentStreams:    options.MaxConcurrentStreams,
			InitialPacketSize:       options.InitialPacketSize,
			DisablePathMTUDiscovery: options.DisablePathMTUDiscovery,
		})
		if err != nil {
			return nil, err
		}
	} else {
		h.session = newHTTP2Session(outboundDialer, options.ServerOptions.Build(), tlsConfig, authorization, options.IdleTimeout.Build(), 0)
	}
	h.udp = newUDPMultiplexer(func(ctx context.Context) (net.Conn, error) {
		return h.session.open(ctx, udpAuthority, udpAuthority)
	}, h.resolve)
	return h, nil
}

// resolve looks up a UDP destination given by name: the protocol's packets
// carry addresses only.
func (h *Outbound) resolve(ctx context.Context, domain string) (netip.Addr, error) {
	if h.dnsRouter == nil {
		return netip.Addr{}, E.New("missing DNS router")
	}
	addresses, err := h.dnsRouter.Lookup(ctx, domain, h.queryOptions)
	if err != nil {
		return netip.Addr{}, err
	}
	if len(addresses) == 0 {
		return netip.Addr{}, E.New("no address found")
	}
	return addresses[0], nil
}

// application is the name of the program a connection comes from, when
// sing-box knows it: TrustTunnel's client sends it with every request.
func application(ctx context.Context) string {
	metadata := adapter.ContextFrom(ctx)
	if metadata == nil || metadata.ProcessInfo == nil {
		return ""
	}
	if len(metadata.ProcessInfo.ProcessPaths) > 0 {
		return filepath.Base(strings.ReplaceAll(metadata.ProcessInfo.ProcessPaths[0], "\\", "/"))
	}
	if len(metadata.ProcessInfo.PackageNames) > 0 {
		return metadata.ProcessInfo.PackageNames[0]
	}
	return ""
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	name := application(ctx)
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		if _, hasDeadline := ctx.Deadline(); !hasDeadline {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, C.TCPTimeout)
			defer cancel()
		}
		return h.session.open(ctx, destination.Unwrap().String(), name)
	case N.NetworkUDP:
		h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
		conn, err := h.udp.listen(destination, name)
		if err != nil {
			return nil, err
		}
		return bufio.NewBindPacketConn(conn, destination), nil
	}
	return nil, os.ErrInvalid
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	name := application(ctx)
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	return h.udp.listen(destination, name)
}

func (h *Outbound) InterfaceUpdated(ctx context.Context) {
	h.udp.reset()
	h.session.reset()
}

func (h *Outbound) MultiplexEnabled() bool {
	return true
}

func (h *Outbound) SetKeepIdleConnections(keep bool) {
	h.session.setKeepIdleConnections(keep)
}

func (h *Outbound) CloseIdleConnections() {
	h.session.closeIdleConnections()
}

func (h *Outbound) Close() error {
	h.udp.reset()
	h.session.reset()
	return nil
}

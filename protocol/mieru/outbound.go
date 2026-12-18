// Package mieru is the outbound for mieru (https://github.com/enfein/mieru).
//
// NextBox-core: sing-box has no such outbound. The protocol itself is mieru's
// own code, used through the API it has for other programs
// (github.com/enfein/mieru/v3/apis); this package joins it to sing-box:
// options, dialing through sing-box's dialer and DNS, and UDP.
package mieru

import (
	"context"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	mieruclient "github.com/enfein/mieru/v3/apis/client"
	mierucommon "github.com/enfein/mieru/v3/apis/common"
	mierumodel "github.com/enfein/mieru/v3/apis/model"
	"github.com/enfein/mieru/v3/apis/trafficpattern"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"google.golang.org/protobuf/proto"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.MieruOutboundOptions](registry, C.TypeMieru, NewOutbound)
}

var (
	_ adapter.OutboundWithMultiplex   = (*Outbound)(nil)
	_ adapter.InterfaceUpdateListener = (*Outbound)(nil)
)

type Outbound struct {
	outbound.Adapter
	logger       log.ContextLogger
	dialer       N.Dialer
	dnsRouter    adapter.DNSRouter
	queryOptions adapter.DNSQueryOptions
	profile      *appctlpb.ClientProfile
	multiplex    bool

	access sync.Mutex
	client mieruclient.Client
	closed bool
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.MieruOutboundOptions) (adapter.Outbound, error) {
	profile, err := buildProfile(tag, options)
	if err != nil {
		return nil, err
	}
	if options.DialerOptions.TCPFastOpen {
		return nil, E.New("tcp_fast_open is not supported with mieru outbound")
	}
	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:        ctx,
		Options:        options.DialerOptions,
		RemoteIsDomain: options.ServerIsDomain(),
	})
	if err != nil {
		return nil, err
	}
	h := &Outbound{
		Adapter:   outbound.NewAdapterWithDialerOptions(C.TypeMieru, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.DialerOptions),
		logger:    logger,
		dialer:    outboundDialer,
		dnsRouter: service.FromContext[adapter.DNSRouter](ctx),
		profile:   profile,
		multiplex: profile.GetMultiplexing().GetLevel() != appctlpb.MultiplexingLevel_MULTIPLEXING_OFF,
	}
	if resolveDialer, isResolveDialer := outboundDialer.(dialer.ResolveDialer); isResolveDialer {
		h.queryOptions = resolveDialer.QueryOptions()
	}
	// mieru checks the profile when it is stored: what is wrong with it is
	// said now and not at the first connection.
	err = mieruclient.NewClient().Store(h.clientConfig())
	if err != nil {
		return nil, err
	}
	return h, nil
}

func transportProtocol(name string) (appctlpb.TransportProtocol, error) {
	switch strings.ToLower(name) {
	case "", "tcp":
		return appctlpb.TransportProtocol_TCP, nil
	case "udp":
		return appctlpb.TransportProtocol_UDP, nil
	}
	return 0, E.New("unknown transport: ", name)
}

func buildProfile(tag string, options option.MieruOutboundOptions) (*appctlpb.ClientProfile, error) {
	if options.Server == "" {
		return nil, E.New("missing server")
	}
	if options.Username == "" {
		return nil, E.New("missing username")
	}
	if options.Password == "" {
		return nil, E.New("missing password")
	}
	server := new(appctlpb.ServerEndpoint)
	if address, err := netip.ParseAddr(options.Server); err == nil {
		server.IpAddress = proto.String(address.Unmap().String())
	} else {
		server.DomainName = proto.String(options.Server)
	}
	if len(options.PortBindings) == 0 {
		if options.ServerPort == 0 {
			return nil, E.New("missing server_port")
		}
		protocol, err := transportProtocol(options.Transport)
		if err != nil {
			return nil, err
		}
		server.PortBindings = []*appctlpb.PortBinding{{
			Port:     proto.Int32(int32(options.ServerPort)),
			Protocol: protocol.Enum(),
		}}
	}
	for index, binding := range options.PortBindings {
		protocol, err := transportProtocol(binding.Transport)
		if err != nil {
			return nil, E.Cause(err, "port_bindings[", index, "]")
		}
		portBinding := &appctlpb.PortBinding{Protocol: protocol.Enum()}
		switch {
		case binding.Port != 0 && binding.PortRange != "":
			return nil, E.New("port_bindings[", index, "]: port and port_range are both set")
		case binding.Port != 0:
			portBinding.Port = proto.Int32(int32(binding.Port))
		case binding.PortRange != "":
			// sing-box writes port ranges with a colon elsewhere; take both.
			portBinding.PortRange = proto.String(strings.Replace(binding.PortRange, ":", "-", 1))
		default:
			return nil, E.New("port_bindings[", index, "]: missing port or port_range")
		}
		server.PortBindings = append(server.PortBindings, portBinding)
	}

	name := tag
	if name == "" {
		name = "default"
	}
	profile := &appctlpb.ClientProfile{
		ProfileName: proto.String(name),
		User: &appctlpb.User{
			Name:     proto.String(options.Username),
			Password: proto.String(options.Password),
		},
		Servers: []*appctlpb.ServerEndpoint{server},
	}
	if options.MTU != 0 {
		profile.Mtu = proto.Int32(int32(options.MTU))
	}
	switch strings.ToLower(strings.TrimPrefix(strings.ToUpper(options.Multiplexing), "MULTIPLEXING_")) {
	case "", "default":
	case "off":
		profile.Multiplexing = &appctlpb.MultiplexingConfig{Level: appctlpb.MultiplexingLevel_MULTIPLEXING_OFF.Enum()}
	case "low":
		profile.Multiplexing = &appctlpb.MultiplexingConfig{Level: appctlpb.MultiplexingLevel_MULTIPLEXING_LOW.Enum()}
	case "middle":
		profile.Multiplexing = &appctlpb.MultiplexingConfig{Level: appctlpb.MultiplexingLevel_MULTIPLEXING_MIDDLE.Enum()}
	case "high":
		profile.Multiplexing = &appctlpb.MultiplexingConfig{Level: appctlpb.MultiplexingLevel_MULTIPLEXING_HIGH.Enum()}
	default:
		return nil, E.New("unknown multiplexing: ", options.Multiplexing)
	}
	switch strings.ToLower(strings.TrimPrefix(strings.ToUpper(options.HandshakeMode), "HANDSHAKE_")) {
	case "", "default":
	case "standard":
		profile.HandshakeMode = appctlpb.HandshakeMode_HANDSHAKE_STANDARD.Enum()
	case "no_wait", "no-wait":
		profile.HandshakeMode = appctlpb.HandshakeMode_HANDSHAKE_NO_WAIT.Enum()
	default:
		return nil, E.New("unknown handshake_mode: ", options.HandshakeMode)
	}
	if options.TrafficPattern != "" {
		pattern, err := trafficpattern.Decode(options.TrafficPattern)
		if err != nil {
			return nil, E.Cause(err, "traffic_pattern")
		}
		profile.TrafficPattern = pattern
	}
	return profile, nil
}

func (h *Outbound) clientConfig() *mieruclient.ClientConfig {
	return &mieruclient.ClientConfig{
		Profile:      h.profile,
		Dialer:       streamDialer{h},
		PacketDialer: packetDialer{h},
		Resolver:     resolver{h},
		// The stream dialer is sing-box's, which resolves the server's name
		// by the outbound's own settings; the resolver is only asked for the
		// UDP transport.
		DNSConfig: &mierucommon.ClientDNSConfig{BypassDialerDNS: true},
	}
}

// streamDialer opens mieru's TCP connections to the server.
type streamDialer struct {
	*Outbound
}

func (d streamDialer) DialContext(ctx context.Context, network string, address string) (net.Conn, error) {
	// The connection is shared by those that follow, so it is not tied to
	// the one that happened to open it.
	return d.dialer.DialContext(adapter.ContextForMultiplexSession(ctx), N.NetworkTCP, M.ParseSocksaddr(address))
}

// packetDialer opens the socket of mieru's UDP transport.
type packetDialer struct {
	*Outbound
}

func (d packetDialer) ListenPacket(ctx context.Context, network string, localAddress string, remoteAddress string) (net.PacketConn, error) {
	return d.dialer.ListenPacket(adapter.ContextForMultiplexSession(ctx), M.ParseSocksaddr(remoteAddress))
}

// resolver looks up the server's name for the UDP transport.
type resolver struct {
	*Outbound
}

func (r resolver) LookupIP(ctx context.Context, network string, host string) ([]net.IP, error) {
	if r.dnsRouter == nil {
		return nil, E.New("missing DNS router")
	}
	addresses, err := r.dnsRouter.Lookup(ctx, host, r.queryOptions)
	if err != nil {
		return nil, err
	}
	var result []net.IP
	for _, address := range addresses {
		address = address.Unmap()
		switch network {
		case "ip4":
			if !address.Is4() {
				continue
			}
		case "ip6":
			if !address.Is6() {
				continue
			}
		}
		result = append(result, address.AsSlice())
	}
	if len(result) == 0 {
		return nil, E.New("no address found for ", host)
	}
	return result, nil
}

// running gives the mieru client, starting one when there is none.
func (h *Outbound) running() (mieruclient.Client, error) {
	h.access.Lock()
	defer h.access.Unlock()
	if h.closed {
		return nil, net.ErrClosed
	}
	if h.client != nil {
		return h.client, nil
	}
	client := mieruclient.NewClient()
	err := client.Store(h.clientConfig())
	if err != nil {
		return nil, err
	}
	err = client.Start()
	if err != nil {
		return nil, err
	}
	h.client = client
	return client, nil
}

// stop ends the client; mieru's client cannot be started again, so the next
// connection gets a new one.
func (h *Outbound) stop(final bool) {
	h.access.Lock()
	client := h.client
	h.client = nil
	if final {
		h.closed = true
	}
	h.access.Unlock()
	if client != nil {
		client.Stop()
	}
}

func destinationAddress(network string, destination M.Socksaddr) mierumodel.NetAddrSpec {
	destination = destination.Unwrap()
	address := mierumodel.NetAddrSpec{Net: network}
	address.Port = int(destination.Port)
	if destination.IsFqdn() {
		address.FQDN = destination.Fqdn
	} else {
		address.IP = destination.Addr.AsSlice()
	}
	return address
}

func (h *Outbound) dial(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	client, err := h.running()
	if err != nil {
		return nil, err
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, C.TCPTimeout)
		defer cancel()
	}
	// mieru waits for the server's answer with a time limit of its own and
	// does not look at the context meanwhile (a server that does not know
	// the user says nothing at all), so the context is watched here.
	type dialResult struct {
		conn net.Conn
		err  error
	}
	result := make(chan dialResult, 1)
	go func() {
		conn, err := client.DialContext(ctx, destinationAddress(network, destination))
		result <- dialResult{conn, err}
	}()
	select {
	case dialed := <-result:
		if dialed.err != nil {
			// mieru may give the connection together with the error
			if dialed.conn != nil {
				dialed.conn.Close()
			}
			return nil, dialed.err
		}
		return dialed.conn, nil
	case <-ctx.Done():
		go func() {
			if dialed := <-result; dialed.conn != nil {
				dialed.conn.Close()
			}
		}()
		return nil, context.Cause(ctx)
	}
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		return h.dial(ctx, N.NetworkTCP, destination)
	case N.NetworkUDP:
		h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
		conn, err := h.dial(ctx, N.NetworkUDP, destination)
		if err != nil {
			return nil, err
		}
		return bufio.NewBindPacketConn(newPacketConn(conn), destination), nil
	}
	return nil, os.ErrInvalid
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	conn, err := h.dial(ctx, N.NetworkUDP, destination)
	if err != nil {
		return nil, err
	}
	return newPacketConn(conn), nil
}

func (h *Outbound) MultiplexEnabled() bool {
	return h.multiplex
}

// InterfaceUpdated drops the connections to the server, which went over the
// network that is gone.
func (h *Outbound) InterfaceUpdated(ctx context.Context) {
	h.stop(false)
}

func (h *Outbound) Close() error {
	h.stop(true)
	return nil
}

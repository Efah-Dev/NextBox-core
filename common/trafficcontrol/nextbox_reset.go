package trafficcontrol

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"

	"github.com/gofrs/uuid/v5"
)

// NextBox-core: a reset that leaves the direct connections alone.

// IsProxyType tells whether connections of an outbound of this type leave
// through a server (a proxy, a tunnel), not straight from this machine.
func IsProxyType(outboundType string) bool {
	switch outboundType {
	case "", C.TypeDirect, C.TypeBlock, C.TypeDNS:
		return false
	}
	return true
}

// ResetProxied closes the connections that leave through a proxy and has
// every proxy outbound and every endpoint drop the connections it keeps open
// to its server, as it does when the machine moves to another network. The
// direct connections stay. It returns the number of connections closed.
func (m *Manager) ResetProxied(ctx context.Context, outbounds []adapter.Outbound, endpoints []adapter.Endpoint) int {
	var closed int
	m.connections.Range(func(_ uuid.UUID, tracker Tracker) bool {
		if IsProxyType(tracker.Metadata().OutboundType) {
			tracker.Close()
			closed++
		}
		return true
	})
	for _, outbound := range outbounds {
		if !IsProxyType(outbound.Type()) {
			continue
		}
		if listener, isListener := outbound.(adapter.InterfaceUpdateListener); isListener {
			listener.InterfaceUpdated(ctx)
		}
	}
	for _, endpoint := range endpoints {
		if listener, isListener := endpoint.(adapter.InterfaceUpdateListener); isListener {
			listener.InterfaceUpdated(ctx)
		}
	}
	return closed
}

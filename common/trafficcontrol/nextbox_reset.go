package trafficcontrol

import (
	"context"
	"slices"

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

// ResetOutbound is ResetProxied for one outbound or endpoint: it closes the
// proxied connections whose chain has the tag (the chain is what the API
// shows as "chains": the outbound a connection leaves through and the groups
// that chose it), and only the outbound or endpoint of that tag drops the
// connections it keeps open to its server. The other nodes' connections stay,
// which is the point: one node that stalls is not a reason to cut the rest.
// A tag that nothing has closes nothing.
func (m *Manager) ResetOutbound(ctx context.Context, tag string, outbounds []adapter.Outbound, endpoints []adapter.Endpoint) int {
	var closed int
	m.connections.Range(func(_ uuid.UUID, tracker Tracker) bool {
		metadata := tracker.Metadata()
		if IsProxyType(metadata.OutboundType) && slices.Contains(metadata.Chain, tag) {
			tracker.Close()
			closed++
		}
		return true
	})
	for _, outbound := range outbounds {
		if outbound.Tag() != tag || !IsProxyType(outbound.Type()) {
			continue
		}
		if listener, isListener := outbound.(adapter.InterfaceUpdateListener); isListener {
			listener.InterfaceUpdated(ctx)
		}
	}
	for _, endpoint := range endpoints {
		if endpoint.Tag() != tag {
			continue
		}
		if listener, isListener := endpoint.(adapter.InterfaceUpdateListener); isListener {
			listener.InterfaceUpdated(ctx)
		}
	}
	return closed
}

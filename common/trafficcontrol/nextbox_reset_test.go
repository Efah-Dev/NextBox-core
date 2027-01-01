package trafficcontrol

import (
	"context"
	"net"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/gofrs/uuid/v5"
)

type fakeTracker struct {
	metadata TrackerMetadata
	closed   bool
}

func (t *fakeTracker) Metadata() *TrackerMetadata { return &t.metadata }
func (t *fakeTracker) Close() error               { t.closed = true; return nil }

type fakeOutbound struct {
	kind    string
	tag     string // empty: the type is the tag
	updated int
}

func (o *fakeOutbound) Type() string { return o.kind }
func (o *fakeOutbound) Tag() string {
	if o.tag != "" {
		return o.tag
	}
	return o.kind
}
func (o *fakeOutbound) Network() []string      { return nil }
func (o *fakeOutbound) Dependencies() []string { return nil }
func (o *fakeOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, nil
}

func (o *fakeOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, nil
}
func (o *fakeOutbound) InterfaceUpdated(context.Context) { o.updated++ }

func TestResetProxied(t *testing.T) {
	manager := NewManager()
	kinds := []string{C.TypeHTTP, C.TypeDirect, C.TypeAnyTLS, C.TypeBlock, C.TypeDNS, ""}
	trackers := make([]*fakeTracker, len(kinds))
	for i, kind := range kinds {
		trackers[i] = &fakeTracker{metadata: TrackerMetadata{ID: uuid.Must(uuid.NewV4()), OutboundType: kind}}
		manager.join(trackers[i])
	}
	proxy := &fakeOutbound{kind: C.TypeHTTP}
	direct := &fakeOutbound{kind: C.TypeDirect}
	closed := manager.ResetProxied(context.Background(), []adapter.Outbound{proxy, direct}, nil)
	if closed != 2 {
		t.Fatalf("closed %d connections, want 2", closed)
	}
	for i, tracker := range trackers {
		if want := IsProxyType(kinds[i]); tracker.closed != want {
			t.Errorf("connection through %q: closed %v, want %v", kinds[i], tracker.closed, want)
		}
	}
	if proxy.updated != 1 {
		t.Errorf("the proxy outbound was told %d times, want 1", proxy.updated)
	}
	if direct.updated != 0 {
		t.Errorf("the direct outbound was told %d times, want 0", direct.updated)
	}
}

// fakeEndpoint is an endpoint as far as a reset looks at it.
type fakeEndpoint struct {
	adapter.Endpoint
	tag     string
	updated int
}

func (e *fakeEndpoint) Type() string                     { return C.TypeWireGuard }
func (e *fakeEndpoint) Tag() string                      { return e.tag }
func (e *fakeEndpoint) InterfaceUpdated(context.Context) { e.updated++ }

func TestResetOutbound(t *testing.T) {
	type tracked struct {
		kind  string
		chain []string
	}
	// the chains as the API shows them: the outbound first, then the groups
	connections := []tracked{
		{C.TypeHTTP, []string{"node-a", "proxy"}},
		{C.TypeHTTP, []string{"node-a", "auto", "proxy"}},
		{C.TypeAnyTLS, []string{"node-b", "proxy"}},
		{C.TypeWireGuard, []string{"tunnel", "proxy"}},
		{C.TypeDirect, []string{"direct"}},
		// a name alike is another outbound
		{C.TypeHTTP, []string{"node-a2", "proxy"}},
	}
	for _, test := range []struct {
		tag     string
		closed  []bool
		updated string // the tag of the one outbound or endpoint that was told
	}{
		{"node-a", []bool{true, true, false, false, false, false}, "node-a"},
		{"node-b", []bool{false, false, true, false, false, false}, "node-b"},
		{"tunnel", []bool{false, false, false, true, false, false}, "tunnel"},
		// a group: what went through it, and the nodes keep their connections to the servers
		{"auto", []bool{false, true, false, false, false, false}, "auto"},
		// the direct connections are not a reset's to close, by any name
		{"direct", []bool{false, false, false, false, false, false}, ""},
		{"nowhere", []bool{false, false, false, false, false, false}, ""},
		{"", []bool{false, false, false, false, false, false}, ""},
	} {
		manager := NewManager()
		trackers := make([]*fakeTracker, len(connections))
		for i, connection := range connections {
			trackers[i] = &fakeTracker{metadata: TrackerMetadata{ID: uuid.Must(uuid.NewV4()), OutboundType: connection.kind, Chain: connection.chain}}
			manager.join(trackers[i])
		}
		outbounds := []*fakeOutbound{
			{kind: C.TypeHTTP, tag: "node-a"},
			{kind: C.TypeHTTP, tag: "node-a2"},
			{kind: C.TypeAnyTLS, tag: "node-b"},
			{kind: C.TypeURLTest, tag: "auto"},
			{kind: C.TypeSelector, tag: "proxy"},
			{kind: C.TypeDirect, tag: "direct"},
		}
		endpoint := &fakeEndpoint{tag: "tunnel"}
		var all []adapter.Outbound
		for _, outbound := range outbounds {
			all = append(all, outbound)
		}
		closed := manager.ResetOutbound(context.Background(), test.tag, all, []adapter.Endpoint{endpoint})
		var want int
		for i, tracker := range trackers {
			if test.closed[i] {
				want++
			}
			if tracker.closed != test.closed[i] {
				t.Errorf("reset of %q: the connection through %v: closed %v, want %v", test.tag, connections[i].chain, tracker.closed, test.closed[i])
			}
		}
		if closed != want {
			t.Errorf("reset of %q: %d connections reported closed, want %d", test.tag, closed, want)
		}
		told := map[string]int{endpoint.tag: endpoint.updated}
		for _, outbound := range outbounds {
			told[outbound.tag] = outbound.updated
		}
		for tag, times := range told {
			wantTimes := 0
			if tag == test.updated {
				wantTimes = 1
			}
			if times != wantTimes {
				t.Errorf("reset of %q: %s was told %d times, want %d", test.tag, tag, times, wantTimes)
			}
		}
	}
}
